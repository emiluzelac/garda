import semver from 'semver';

import { DEPS_DEV_SYSTEM, type Ecosystem, ECOSYSTEMS } from './catalog.ts';

export { DEPS_DEV_SYSTEM, type Ecosystem, ECOSYSTEMS };

/**
 * What a dependency file says about one package's version:
 * - `exact`: one version (a lockfile entry, `==1.2.3`, `"1.2.3"`).
 * - `range`: a set of versions (`^8.3.0`, `>=2.0,<3`); the installed one is unknown.
 * - `unknown`: nothing checkable (`latest`, `*`, a git URL, a local path).
 */
export type VersionSpec = { kind: 'exact'; version: string; raw: string } | { kind: 'range'; raw: string } | { kind: 'unknown'; raw: string; reason: string };

const NPM_NON_REGISTRY = /^(?:workspace:|file:|link:|portal:|git\+|git:|github:|https?:|npm:)/i;

export function parseNpmSpec(raw: string): VersionSpec {
  const spec = raw.trim();
  if (!spec || spec === '*' || spec === 'latest' || spec === 'x') {
    return { kind: 'unknown', raw, reason: `"${spec || 'empty'}" does not name a version` };
  }
  if (NPM_NON_REGISTRY.test(spec) || spec.includes('/')) {
    return { kind: 'unknown', raw, reason: 'not installed from the npm registry' };
  }
  const exact = semver.valid(spec.replace(/^=+/, '').replace(/^v/, ''));
  if (exact) return { kind: 'exact', version: exact, raw };
  if (semver.validRange(spec)) return { kind: 'range', raw };
  return { kind: 'unknown', raw, reason: `"${spec}" is not a version or range npm understands` };
}

/** Cargo treats a bare "1.2" as "^1.2". */
export function parseCargoSpec(raw: string): VersionSpec {
  const spec = raw.trim();
  if (!spec || spec === '*') return { kind: 'unknown', raw, reason: 'no version given' };
  if (/^=\s*\d/.test(spec)) {
    const v = semver.coerce(spec.replace(/^=\s*/, ''), { includePrerelease: true });
    return v ? { kind: 'exact', version: v.version, raw } : { kind: 'unknown', raw, reason: 'unreadable version' };
  }
  // A bare wildcard ("1.2.*") already means what Cargo means; a caret would widen it to "<2.0.0".
  const asNpm = /^\d/.test(spec) && !spec.includes('*') ? `^${spec}` : spec.replace(/,/g, ' ');
  return semver.validRange(asNpm) ? { kind: 'range', raw: asNpm } : { kind: 'unknown', raw, reason: 'unreadable version requirement' };
}

/** The lowest and highest versions a range allows, chosen from the versions that exist. */
export function semverBounds(range: string, published: string[]): { lowest: string | null; newest: string | null } {
  const valid = published.filter((v) => semver.valid(v));
  const lowest = semver.minSatisfying(valid, range);
  const newest = semver.maxSatisfying(valid, range);
  return { lowest, newest };
}

/* ---------------- PyPI: enough of PEP 440 to read requirement specifiers ---------------- */

interface Pep440 {
  epoch: number;
  release: number[];
  pre: number | null; // a/b/rc folded into one ordinal, null when final
  post: number | null;
  dev: number | null;
}

const PEP440_RE =
  /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|alpha|b|beta|rc|c|pre|preview)[-_.]?(\d*))?(?:-(\d+)|[-_.]?(?:post|rev|r)[-_.]?(\d*))?(?:[-_.]?dev[-_.]?(\d*))?(?:\+[a-z0-9.]+)?$/i;

export function parsePep440(input: string): Pep440 | null {
  const m = PEP440_RE.exec(input.trim().toLowerCase());
  if (!m) return null;
  const preKind = m[3];
  const preOrder = preKind ? (preKind.startsWith('a') ? 0 : preKind.startsWith('b') ? 1 : 2) : null;
  return {
    epoch: m[1] ? Number(m[1]) : 0,
    release: m[2].split('.').map(Number),
    pre: preOrder === null ? null : preOrder * 1e6 + Number(m[4] || 0),
    post: m[5] !== undefined ? Number(m[5]) : m[6] !== undefined ? Number(m[6] || 0) : null,
    dev: m[7] !== undefined ? Number(m[7] || 0) : null,
  };
}

export function comparePep440(a: string, b: string): number {
  const x = parsePep440(a);
  const y = parsePep440(b);
  if (!x || !y) return a.localeCompare(b);
  if (x.epoch !== y.epoch) return x.epoch - y.epoch;
  const len = Math.max(x.release.length, y.release.length);
  for (let i = 0; i < len; i++) {
    const d = (x.release[i] ?? 0) - (y.release[i] ?? 0);
    if (d !== 0) return d;
  }
  // dev < pre < final < post
  const rank = (v: Pep440) => (v.pre === null && v.dev !== null && v.post === null ? -2 : v.pre !== null ? -1 : 0);
  const r = rank(x) - rank(y);
  if (r !== 0) return r;
  if (x.pre !== null && y.pre !== null && x.pre !== y.pre) return x.pre - y.pre;
  const px = x.post ?? -1;
  const py = y.post ?? -1;
  if (px !== py) return px - py;
  const dx = x.dev ?? Number.POSITIVE_INFINITY;
  const dy = y.dev ?? Number.POSITIVE_INFINITY;
  return dx === dy ? 0 : dx < dy ? -1 : 1;
}

function isPep440Prerelease(v: string): boolean {
  const p = parsePep440(v);
  return Boolean(p && (p.pre !== null || p.dev !== null));
}

/** Parses "==1.2", ">=2.0,<3", "~=1.4.2" and friends into clauses; null when unreadable. */
export function parsePep440Specifier(spec: string): Array<{ op: string; version: string }> | null {
  const clauses = spec
    .split(',')
    .map((c) => c.trim())
    .filter(Boolean);
  const out: Array<{ op: string; version: string }> = [];
  for (const clause of clauses) {
    const m = /^(===|==|!=|~=|<=|>=|<|>)\s*([A-Za-z0-9_.!+*-]+)$/.exec(clause);
    if (!m) return null;
    out.push({ op: m[1], version: m[2] });
  }
  return out;
}

export function satisfiesPep440(version: string, clauses: Array<{ op: string; version: string }>): boolean {
  for (const { op, version: target } of clauses) {
    if (target.endsWith('.*')) {
      const prefix = target.slice(0, -2);
      const matches = version === prefix || version.startsWith(`${prefix}.`);
      if (op === '==' && !matches) return false;
      if (op === '!=' && matches) return false;
      continue;
    }
    const c = comparePep440(version, target);
    if (op === '==' || op === '===') {
      if (c !== 0) return false;
    } else if (op === '!=') {
      if (c === 0) return false;
    } else if (op === '>=') {
      if (c < 0) return false;
    } else if (op === '<=') {
      if (c > 0) return false;
    } else if (op === '>') {
      if (c <= 0) return false;
    } else if (op === '<') {
      if (c >= 0) return false;
    } else if (op === '~=') {
      if (c < 0) return false;
      const parts = (parsePep440(target)?.release ?? []).slice(0, -1);
      const upper = [...parts];
      upper[upper.length - 1] = (upper[upper.length - 1] ?? 0) + 1;
      if (comparePep440(version, upper.join('.')) >= 0) return false;
    }
  }
  return true;
}

export function parsePypiSpec(raw: string): VersionSpec {
  const spec = raw.trim();
  if (!spec) return { kind: 'unknown', raw, reason: 'no version given' };
  const clauses = parsePep440Specifier(spec);
  if (!clauses) return { kind: 'unknown', raw, reason: `"${spec}" is not a version specifier` };
  const pinned = clauses.length === 1 && (clauses[0].op === '==' || clauses[0].op === '===') && !clauses[0].version.endsWith('.*');
  if (pinned) return { kind: 'exact', version: clauses[0].version, raw };
  return { kind: 'range', raw: spec };
}

export function pypiBounds(spec: string, published: string[]): { lowest: string | null; newest: string | null } {
  const clauses = parsePep440Specifier(spec);
  if (!clauses) return { lowest: null, newest: null };
  const stable = published.filter((v) => parsePep440(v) && !isPep440Prerelease(v));
  const fitting = stable.filter((v) => satisfiesPep440(v, clauses)).sort(comparePep440);
  return { lowest: fitting[0] ?? null, newest: fitting[fitting.length - 1] ?? null };
}

/** The lowest and newest published versions a range allows, for the ecosystems that have ranges. */
export function rangeBounds(ecosystem: Ecosystem, range: string, published: string[]): { lowest: string | null; newest: string | null } {
  if (ecosystem === 'PyPI') return pypiBounds(range, published);
  return semverBounds(range, published);
}
