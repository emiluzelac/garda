/**
 * Finds the dependency files under a folder for the machine agent.
 *
 * The search goes level by level, nearest folders first, so one deep folder with a great many
 * entries cannot use up the budget before a lockfile near the top is seen. A package.json that
 * belongs to a workspace (pnpm, npm, Yarn or Bun) whose root holds a lockfile is skipped: that
 * lockfile pins what the member installs, and the member's own ranges would be judged without it.
 */
import fs from 'node:fs/promises';
import path from 'node:path';

export const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'vendor',
  'target',
  'dist',
  'build',
  '.venv',
  'venv',
  '__pycache__',
  '.next',
  '.cache',
  'coverage',
  '.tox',
  '.terraform',
  'Library',
]);
const DEP_FILES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lock',
  'package.json',
  'Pipfile.lock',
  'poetry.lock',
  'uv.lock',
  'go.mod',
  'Cargo.lock',
  'Cargo.toml',
  'Gemfile.lock',
  'composer.lock',
]);
const NPM_LOCKS = ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock'];

export interface DependencyFileSearch {
  files: string[];
  /** The search reached its file or folder-entry limit. */
  truncated: boolean;
  /** package.json files left out because a workspace lockfile above them pins their packages. */
  covered: number;
}

export interface SearchLimits {
  maxDepth?: number;
  maxFiles?: number;
  maxEntries?: number;
}

/** The `packages:` list of a pnpm-workspace.yaml. Reads the plain block list pnpm writes. */
export function pnpmWorkspacePatterns(text: string): string[] {
  const out: string[] = [];
  let inList = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, '');
    if (/^packages\s*:/.test(line)) {
      inList = true;
      continue;
    }
    if (!inList || !line.trim()) continue;
    const item = line.match(/^\s+-\s+(.*)$/);
    if (!item) {
      if (/^\S/.test(line)) inList = false;
      continue;
    }
    const value = item[1].trim().replace(/^(['"])(.*)\1$/, '$2');
    if (value) out.push(value);
  }
  return out;
}

/** The `workspaces` of a package.json: a list, or `{ packages: [...] }`. */
export function packageJsonWorkspacePatterns(text: string): string[] {
  try {
    const json = JSON.parse(text.replace(/^\uFEFF/, '')) as { workspaces?: unknown };
    const ws = json.workspaces;
    const list = Array.isArray(ws) ? ws : ws && typeof ws === 'object' && Array.isArray((ws as { packages?: unknown }).packages) ? (ws as { packages: unknown[] }).packages : [];
    return list.filter((p): p is string => typeof p === 'string' && p.length > 0);
  } catch {
    return [];
  }
}

function patternRegExp(pattern: string): RegExp {
  const clean = pattern.replace(/^\.\//, '').replace(/\/+$/, '');
  let re = '';
  for (let i = 0; i < clean.length; i++) {
    const c = clean[i];
    if (c === '*' && clean[i + 1] === '*') {
      // "**/" spans any number of folders, none included.
      if (clean[i + 2] === '/') {
        re += '(?:.*/)?';
        i += 2;
      } else {
        re += '.*';
        i += 1;
      }
    } else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`);
}

/** Whether a folder, relative to the workspace root with forward slashes, is one of its members. */
export function isWorkspaceMember(rel: string, patterns: string[]): boolean {
  let member = false;
  for (const p of patterns) {
    const negated = p.startsWith('!');
    if (patternRegExp(negated ? p.slice(1) : p).test(rel)) member = !negated;
  }
  return member;
}

export async function findDependencyFiles(root: string, limits: SearchLimits = {}): Promise<DependencyFileSearch> {
  const { maxDepth = 4, maxFiles = 100, maxEntries = 200_000 } = limits;
  const found: string[] = [];
  const workspaces: { dir: string; patterns: string[] }[] = [];
  let visited = 0;
  let truncated = false;
  let level = [root];
  for (let depth = 0; depth <= maxDepth && level.length > 0; depth++) {
    const next: string[] = [];
    for (const dir of level) {
      if (visited > maxEntries) {
        truncated = true;
        break;
      }
      const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => []);
      visited += entries.length;
      const names = new Set(entries.filter((e) => e.isFile()).map((e) => e.name));
      const locked = NPM_LOCKS.some((l) => names.has(l));
      if (locked) {
        const patterns: string[] = [];
        if (names.has('pnpm-workspace.yaml')) patterns.push(...pnpmWorkspacePatterns(await fs.readFile(path.join(dir, 'pnpm-workspace.yaml'), 'utf8').catch(() => '')));
        if (names.has('package.json')) patterns.push(...packageJsonWorkspacePatterns(await fs.readFile(path.join(dir, 'package.json'), 'utf8').catch(() => '')));
        if (patterns.length > 0) workspaces.push({ dir, patterns });
      }
      for (const name of [...names].sort()) {
        const isReq = /^requirements[\w.-]*\.(txt|in)$/i.test(name);
        if (!DEP_FILES.has(name) && !isReq) continue;
        // A lockfile pins what the manifest beside it only allows.
        if (name === 'package.json' && locked) continue;
        if (name === 'Cargo.toml' && names.has('Cargo.lock')) continue;
        found.push(path.join(dir, name));
      }
      if (depth < maxDepth) {
        for (const e of entries) {
          if (e.isDirectory() && !e.name.startsWith('.') && !SKIP_DIRS.has(e.name)) next.push(path.join(dir, e.name));
        }
      }
    }
    if (truncated) break;
    level = next.sort();
  }
  const kept = found.filter((file) => {
    if (path.basename(file) !== 'package.json') return true;
    const dir = path.dirname(file);
    return !workspaces.some((w) => {
      const rel = path.relative(w.dir, dir).split(path.sep).join('/');
      return rel !== '' && !rel.startsWith('..') && isWorkspaceMember(rel, w.patterns);
    });
  });
  const covered = found.length - kept.length;
  if (kept.length > maxFiles) {
    truncated = true;
    kept.length = maxFiles;
  }
  return { files: kept, truncated, covered };
}
