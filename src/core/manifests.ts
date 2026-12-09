import { type Ecosystem, parseCargoSpec, parseNpmSpec, parsePypiSpec, type VersionSpec } from './versions.ts';

export interface ManifestPackage {
  ecosystem: Ecosystem;
  name: string;
  spec: VersionSpec;
}

export interface ParsedManifest {
  /** Plain name of the format, for the scan's own text. */
  format: string;
  /** True when the file pins exact installed versions. */
  lockfile: boolean;
  packages: ManifestPackage[];
}

import { SUPPORTED_FILES } from './catalog.ts';

export { SUPPORTED_FILES };

export class ManifestError extends Error {}

const exact = (version: string): VersionSpec => ({ kind: 'exact', version, raw: version });

function baseName(filename: string): string {
  return (filename.split(/[\\/]/).pop() ?? filename).trim();
}

/**
 * Reads one dependency file. The format is decided by its name, and for JSON SBOMs by their
 * own format marker; a file Garda does not recognize is refused with the list of what it reads.
 */
export function parseManifest(filename: string, content: string): ParsedManifest {
  const name = baseName(filename);
  const lower = name.toLowerCase();
  const text = content.replace(/^﻿/, '');
  if (!text.trim()) throw new ManifestError('The file is empty.');

  let parsed: ParsedManifest | null = null;
  if (lower === 'package-lock.json' || lower === 'npm-shrinkwrap.json') parsed = parseNpmLock(text, name);
  else if (lower === 'yarn.lock') parsed = parseYarnLock(text);
  else if (lower === 'pnpm-lock.yaml') parsed = parsePnpmLock(text);
  else if (lower === 'bun.lock') parsed = parseBunLock(text);
  else if (lower === 'package.json') parsed = parsePackageJson(text);
  else if (lower.includes('requirements') && /\.(txt|in)$/.test(lower)) parsed = parseRequirements(text);
  else if (lower === 'pipfile.lock') parsed = parsePipfileLock(text);
  else if (lower === 'poetry.lock') parsed = parseTomlPackages(text, 'PyPI', 'poetry.lock');
  else if (lower === 'uv.lock') parsed = parseTomlPackages(text, 'PyPI', 'uv.lock');
  else if (lower === 'go.mod') parsed = parseGoMod(text);
  else if (lower === 'cargo.lock') parsed = parseTomlPackages(text, 'crates.io', 'Cargo.lock');
  else if (lower === 'cargo.toml') parsed = parseCargoToml(text);
  else if (lower === 'gemfile.lock') parsed = parseGemfileLock(text);
  else if (lower === 'composer.lock') parsed = parseComposerLock(text);
  else if (lower.endsWith('.json')) parsed = parseJsonSbom(text, name);

  if (!parsed) {
    throw new ManifestError(`Garda does not read "${name}". It reads: ${SUPPORTED_FILES.join(', ')}.`);
  }
  const packages = dedupe(parsed.packages);
  if (packages.length === 0) throw new ManifestError(`No dependencies were found in ${name}.`);
  return { ...parsed, packages };
}

function dedupe(packages: ManifestPackage[]): ManifestPackage[] {
  const seen = new Set<string>();
  const out: ManifestPackage[] = [];
  for (const p of packages) {
    const key = `${p.ecosystem}:${p.name}@${p.spec.kind === 'exact' ? p.spec.version : p.spec.raw}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(p);
  }
  return out;
}

function parseJson(text: string, name: string): Record<string, unknown> {
  try {
    const v = JSON.parse(text);
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('not an object');
    return v as Record<string, unknown>;
  } catch {
    throw new ManifestError(`${name} is not valid JSON.`);
  }
}

/* ------------------------------------------------------------------ npm */

function parsePackageJson(text: string): ParsedManifest {
  const json = parseJson(text, 'package.json');
  const packages: ManifestPackage[] = [];
  for (const section of ['dependencies', 'devDependencies', 'optionalDependencies'] as const) {
    const deps = json[section];
    if (!deps || typeof deps !== 'object' || Array.isArray(deps)) continue;
    for (const [name, raw] of Object.entries(deps as Record<string, unknown>)) {
      if (typeof raw !== 'string') continue;
      // An alias ("my-alias": "npm:real-pkg@^1.2.0") installs real-pkg: check that package.
      const alias = /^npm:((?:@[^/@\s]+\/)?[^@\s]+)(?:@(.*))?$/i.exec(raw.trim());
      if (alias) packages.push({ ecosystem: 'npm', name: alias[1], spec: parseNpmSpec(alias[2] ?? '') });
      else packages.push({ ecosystem: 'npm', name, spec: parseNpmSpec(raw) });
    }
  }
  return { format: 'package.json', lockfile: false, packages };
}

function parseNpmLock(text: string, name: string): ParsedManifest {
  const json = parseJson(text, name);
  const packages: ManifestPackage[] = [];
  const modern = json.packages;
  if (modern && typeof modern === 'object' && !Array.isArray(modern)) {
    for (const [path, meta] of Object.entries(modern as Record<string, { name?: string; version?: string; link?: boolean; resolved?: string }>)) {
      if (!path || !meta || typeof meta !== 'object' || meta.link) continue;
      const idx = path.lastIndexOf('node_modules/');
      if (idx === -1 || typeof meta.version !== 'string') continue;
      if (meta.resolved && !/^https?:/.test(meta.resolved)) continue;
      // An alias ("my-alias": "npm:real-pkg@1.2.3") is installed under the alias; `name` is the published package.
      const name = typeof meta.name === 'string' && meta.name ? meta.name : path.slice(idx + 'node_modules/'.length);
      packages.push({ ecosystem: 'npm', name, spec: exact(meta.version) });
    }
  } else {
    const walk = (deps: unknown) => {
      if (!deps || typeof deps !== 'object') return;
      for (const [depName, meta] of Object.entries(deps as Record<string, { version?: string; dependencies?: unknown }>)) {
        if (meta && typeof meta.version === 'string' && /^\d/.test(meta.version)) {
          packages.push({ ecosystem: 'npm', name: depName, spec: exact(meta.version) });
        }
        walk(meta?.dependencies);
      }
    };
    walk(json.dependencies);
  }
  return { format: name, lockfile: true, packages };
}

/** "@scope/name@range" or "name@npm:range" → "@scope/name"; an alias, "alias@npm:real@range", → "real". */
function npmNameFromDescriptor(descriptor: string): string | null {
  const d = descriptor.trim().replace(/^"|"$/g, '');
  const at = d.indexOf('@', d.startsWith('@') ? 1 : 0);
  if (at <= 0) return null;
  const aliased = /^npm:((?:@[^/@]+\/)?[^/@]+)@/.exec(d.slice(at + 1));
  return aliased ? aliased[1] : d.slice(0, at);
}

/** "name@npm:1.2.3", or "name@patch:name@npm%3A1.2.3#…" (a local patch of a registry package). */
const YARN_REGISTRY_RESOLUTION = /^(?:@[^/@]+\/)?[^/@]+@(?:npm:|patch:.*npm%3A)/;

function parseYarnLock(text: string): ParsedManifest {
  const packages: ManifestPackage[] = [];
  const lines = text.split(/\r?\n/);
  let currentName: string | null = null;
  let version: string | null = null;
  let resolution = '';
  // Yarn 2+ writes `version` above `resolution`, so an entry is kept or skipped once its block ends.
  // Its entries name where they came from: only the npm registry, or a patch of a registry package,
  // has versions to look up; git, tarball, workspace and path entries do not. Yarn v1 has no resolution.
  const flush = () => {
    if (currentName && version && (!resolution || YARN_REGISTRY_RESOLUTION.test(resolution))) {
      packages.push({ ecosystem: 'npm', name: currentName, spec: exact(version) });
    }
    currentName = null;
    version = null;
    resolution = '';
  };
  for (const line of lines) {
    if (!line.trim() || line.trimStart().startsWith('#')) continue;
    if (!/^\s/.test(line)) {
      flush();
      if (line.startsWith('__metadata')) continue;
      const first = line.replace(/:$/, '').split(',')[0];
      currentName = npmNameFromDescriptor(first);
      continue;
    }
    if (!currentName) continue;
    const res = /^\s+resolution:\s*"?([^"]+)"?/.exec(line);
    if (res) resolution = res[1];
    const ver = /^\s+version:?\s+"?([^"\s]+)"?/.exec(line);
    if (ver && version === null) version = ver[1];
  }
  flush();
  return { format: 'yarn.lock', lockfile: true, packages };
}

function parsePnpmLock(text: string): ParsedManifest {
  const packages: ManifestPackage[] = [];
  let inPackages = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\S/.test(line)) {
      inPackages = /^(packages|snapshots):\s*$/.test(line);
      continue;
    }
    if (!inPackages) continue;
    const m = /^ {2}([^\s].*?):\s*$/.exec(line);
    if (!m) continue;
    const key = m[1]
      .replace(/^['"]|['"]$/g, '')
      .replace(/^\//, '')
      .replace(/\(.*$/, '');
    let name: string | null = null;
    let version: string | null = null;
    // lockfile v5: /name/1.2.3 or /@scope/name/1.2.3_peer@1.0.0
    const v5 = /^((?:@[^/]+\/)?[^/@]+)\/(\d[^/]*)$/.exec(key);
    if (v5) {
      name = v5[1];
      version = v5[2];
    } else {
      const at = key.lastIndexOf('@');
      if (at > 0) {
        name = key.slice(0, at);
        version = key.slice(at + 1);
      }
    }
    if (version) version = version.replace(/_.*$/, '');
    if (name && version && /^\d/.test(version)) packages.push({ ecosystem: 'npm', name, spec: exact(version) });
  }
  return { format: 'pnpm-lock.yaml', lockfile: true, packages };
}

function parseBunLock(text: string): ParsedManifest {
  const withoutComments = text.replace(/^\s*\/\/.*$/gm, '');
  const withoutTrailingCommas = withoutComments.replace(/,(\s*[}\]])/g, '$1');
  const json = parseJson(withoutTrailingCommas, 'bun.lock');
  const packages: ManifestPackage[] = [];
  const entries = json.packages;
  if (entries && typeof entries === 'object') {
    for (const value of Object.values(entries as Record<string, unknown>)) {
      if (!Array.isArray(value) || typeof value[0] !== 'string') continue;
      const descriptor = value[0];
      const at = descriptor.lastIndexOf('@');
      if (at <= 0) continue;
      const name = descriptor.slice(0, at);
      const version = descriptor.slice(at + 1);
      if (!/^\d/.test(version)) continue;
      packages.push({ ecosystem: 'npm', name, spec: exact(version) });
    }
  }
  return { format: 'bun.lock', lockfile: true, packages };
}

/* ----------------------------------------------------------------- Python */

function parseRequirements(text: string): ParsedManifest {
  const packages: ManifestPackage[] = [];
  const joined = text.replace(/\\\r?\n/g, ' ');
  for (const rawLine of joined.split(/\r?\n/)) {
    const line = rawLine
      .replace(/\s#.*$/, '')
      .replace(/^#.*$/, '')
      .trim();
    if (!line || line.startsWith('-')) continue;
    const withoutMarkers = line
      .split(';')[0]
      .replace(/\s--hash=\S+/g, '')
      .trim();
    if (/\s@\s|:\/\//.test(withoutMarkers)) continue;
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$/.exec(withoutMarkers);
    if (!m) continue;
    const spec = m[2].trim();
    packages.push({
      ecosystem: 'PyPI',
      name: m[1],
      spec: spec ? parsePypiSpec(spec) : { kind: 'unknown', raw: '', reason: 'no version given' },
    });
  }
  return { format: 'requirements.txt', lockfile: false, packages };
}

function parsePipfileLock(text: string): ParsedManifest {
  const json = parseJson(text, 'Pipfile.lock');
  const packages: ManifestPackage[] = [];
  for (const section of ['default', 'develop']) {
    const deps = json[section];
    if (!deps || typeof deps !== 'object') continue;
    for (const [name, meta] of Object.entries(deps as Record<string, { version?: string }>)) {
      const v = meta?.version?.replace(/^==/, '');
      if (v) packages.push({ ecosystem: 'PyPI', name, spec: exact(v) });
    }
  }
  return { format: 'Pipfile.lock', lockfile: true, packages };
}

/** `[[package]]` blocks with name and version lines: Cargo.lock, poetry.lock, uv.lock. */
function parseTomlPackages(text: string, ecosystem: Ecosystem, format: string): ParsedManifest {
  const packages: ManifestPackage[] = [];
  const blocks = text.split(/^\[\[package\]\]\s*$/m).slice(1);
  for (const block of blocks) {
    const body = block.split(/^\[/m)[0];
    const name = /^name\s*=\s*"([^"]+)"/m.exec(body)?.[1];
    const version = /^version\s*=\s*"([^"]+)"/m.exec(body)?.[1];
    const source = /^source\s*=\s*(.+)$/m.exec(body)?.[1] ?? '';
    if (!name || !version) continue;
    if (format === 'Cargo.lock' && !/registry\+|sparse\+/.test(source)) continue;
    // uv names every source; only `registry` ones come from a package index (not git, path, url, editable or virtual).
    if (format === 'uv.lock' && !/[{,]\s*registry\s*=/.test(source)) continue;
    // Poetry writes a [package.source] table for anything not from PyPI; `legacy` is another package index.
    if (format === 'poetry.lock') {
      const sourceTable = block.split(/^\[/m).find((part) => part.startsWith('package.source]'));
      const type = sourceTable ? /^type\s*=\s*"([^"]+)"/m.exec(sourceTable)?.[1] : undefined;
      if (type && type !== 'legacy') continue;
    }
    packages.push({ ecosystem, name, spec: exact(version) });
  }
  return { format, lockfile: true, packages };
}

/* ----------------------------------------------------------------- Go, Rust, Ruby, PHP */

function parseGoMod(text: string): ParsedManifest {
  const packages: ManifestPackage[] = [];
  let inRequire = false;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/\/\/.*$/, '').trim();
    if (!line) continue;
    if (/^require\s*\($/.test(line)) {
      inRequire = true;
      continue;
    }
    if (inRequire && line === ')') {
      inRequire = false;
      continue;
    }
    const body = inRequire ? line : /^require\s+(.+)$/.exec(line)?.[1];
    if (!body) continue;
    const [module, version] = body.split(/\s+/);
    if (module && version && version.startsWith('v')) packages.push({ ecosystem: 'Go', name: module, spec: exact(version) });
  }
  return { format: 'go.mod', lockfile: true, packages };
}

function parseCargoToml(text: string): ParsedManifest {
  const packages: ManifestPackage[] = [];
  let section = '';
  // A `[dependencies.<name>]` table, read to its end: `package = "real"` may come after the version.
  let tableDep: { name: string; version?: string; rename?: string } | null = null;
  const flushTable = () => {
    if (tableDep?.version) packages.push({ ecosystem: 'crates.io', name: tableDep.rename ?? tableDep.name, spec: parseCargoSpec(tableDep.version) });
    tableDep = null;
  };
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/\s#.*$/, '').trim();
    if (!line || line.startsWith('#')) continue;
    const header = /^\[(.+)\]$/.exec(line);
    if (header) {
      flushTable();
      section = header[1].trim();
      const dotted = /(?:^|\.)(?:dev-|build-)?dependencies\.([A-Za-z0-9_-]+)$/.exec(section);
      tableDep = dotted ? { name: dotted[1] } : null;
      continue;
    }
    if (tableDep) {
      const v = /^version\s*=\s*"([^"]+)"/.exec(line);
      if (v) tableDep.version = v[1];
      const rename = /^package\s*=\s*"([^"]+)"/.exec(line);
      if (rename) tableDep.rename = rename[1];
      continue;
    }
    if (!/(?:^|\.)(?:dev-|build-)?dependencies$/.test(section)) continue;
    const simple = /^([A-Za-z0-9_-]+)\s*=\s*"([^"]+)"/.exec(line);
    if (simple) {
      packages.push({ ecosystem: 'crates.io', name: simple[1], spec: parseCargoSpec(simple[2]) });
      continue;
    }
    const inline = /^([A-Za-z0-9_-]+)\s*=\s*\{(.*)\}/.exec(line);
    if (inline) {
      const body = inline[2];
      const version = /version\s*=\s*"([^"]+)"/.exec(body)?.[1];
      const pkgRename = /package\s*=\s*"([^"]+)"/.exec(body)?.[1];
      const crate = pkgRename ?? inline[1];
      if (version) packages.push({ ecosystem: 'crates.io', name: crate, spec: parseCargoSpec(version) });
      else
        packages.push({
          ecosystem: 'crates.io',
          name: crate,
          spec: { kind: 'unknown', raw: body.trim(), reason: /workspace\s*=\s*true/.test(body) ? 'version set by the workspace' : 'not from crates.io' },
        });
    }
  }
  flushTable();
  return { format: 'Cargo.toml', lockfile: false, packages };
}

function parseGemfileLock(text: string): ParsedManifest {
  const packages: ManifestPackage[] = [];
  let inGemSpecs = false;
  let section = '';
  for (const line of text.split(/\r?\n/)) {
    if (/^\S/.test(line)) {
      section = line.trim();
      inGemSpecs = false;
      continue;
    }
    if (section === 'GEM' && /^ {2}specs:\s*$/.test(line)) {
      inGemSpecs = true;
      continue;
    }
    if (!inGemSpecs) continue;
    const m = /^ {4}([A-Za-z0-9_.-]+) \(([^)]+)\)\s*$/.exec(line);
    if (!m) continue;
    const version = m[2].replace(/-(?:x86|x64|arm|aarch|universal|java|mingw|mswin|darwin|linux|musl)[\w.-]*$/i, '');
    packages.push({ ecosystem: 'RubyGems', name: m[1], spec: exact(version) });
  }
  return { format: 'Gemfile.lock', lockfile: true, packages };
}

function parseComposerLock(text: string): ParsedManifest {
  const json = parseJson(text, 'composer.lock');
  const packages: ManifestPackage[] = [];
  for (const section of ['packages', 'packages-dev']) {
    const list = json[section];
    if (!Array.isArray(list)) continue;
    for (const entry of list as Array<{ name?: string; version?: string }>) {
      const version = entry?.version?.replace(/^v/, '');
      if (entry?.name && version && /^\d/.test(version)) packages.push({ ecosystem: 'Packagist', name: entry.name, spec: exact(version) });
    }
  }
  return { format: 'composer.lock', lockfile: true, packages };
}

/* ----------------------------------------------------------------- SBOMs */

const PURL_ECOSYSTEM: Record<string, Ecosystem> = {
  npm: 'npm',
  pypi: 'PyPI',
  golang: 'Go',
  cargo: 'crates.io',
  gem: 'RubyGems',
  composer: 'Packagist',
  maven: 'Maven',
  nuget: 'NuGet',
};

export function parsePurl(purl: string): ManifestPackage | null {
  const m = /^pkg:([a-z]+)\/(.+?)(?:@([^?#]+))?(?:[?#].*)?$/i.exec(purl.trim());
  if (!m) return null;
  const ecosystem = PURL_ECOSYSTEM[m[1].toLowerCase()];
  if (!ecosystem) return null;
  const path = m[2].split('/').map((part) => decodeURIComponent(part));
  const name = ecosystem === 'Maven' ? path.join(':') : path.join('/');
  const version = m[3] ? decodeURIComponent(m[3]) : null;
  return { ecosystem, name, spec: version ? exact(version) : { kind: 'unknown', raw: '', reason: 'no version in the SBOM' } };
}

function parseJsonSbom(text: string, name: string): ParsedManifest | null {
  let json: Record<string, unknown>;
  try {
    json = parseJson(text, name);
  } catch {
    return null;
  }
  const packages: ManifestPackage[] = [];
  if (json.bomFormat === 'CycloneDX') {
    const walk = (components: unknown) => {
      if (!Array.isArray(components)) return;
      for (const c of components as Array<{ purl?: string; components?: unknown }>) {
        const p = c?.purl ? parsePurl(c.purl) : null;
        if (p) packages.push(p);
        walk(c?.components);
      }
    };
    walk(json.components);
    return { format: 'CycloneDX SBOM', lockfile: true, packages };
  }
  if (typeof json.spdxVersion === 'string') {
    for (const pkg of (json.packages as Array<{ externalRefs?: Array<{ referenceType?: string; referenceLocator?: string }> }>) ?? []) {
      const purl = pkg?.externalRefs?.find((r) => r.referenceType === 'purl')?.referenceLocator;
      const p = purl ? parsePurl(purl) : null;
      if (p) packages.push(p);
    }
    return { format: 'SPDX SBOM', lockfile: true, packages };
  }
  return null;
}
