import { type Ecosystem, ECOSYSTEMS } from './catalog.ts';
import type { ScanRequest } from './requests.ts';
import type { ScanSummary } from './types.ts';

/**
 * A scan's address names what was scanned, never an internal id: /npm/express@4.21.2,
 * /github/expressjs/cors, /dns/example.com. When the same thing was scanned more than once, the
 * address alone is the newest scan and ?run=N (1 = the oldest) picks an earlier one.
 */

const ECOSYSTEM_SLUG: Record<Ecosystem, string> = {
  npm: 'npm',
  PyPI: 'pypi',
  Go: 'go',
  'crates.io': 'crates',
  RubyGems: 'rubygems',
  Packagist: 'packagist',
  Maven: 'maven',
  NuGet: 'nuget',
};

const SLUG_ECOSYSTEM = new Map<string, Ecosystem>(ECOSYSTEMS.map((e) => [ECOSYSTEM_SLUG[e], e]));

/** The first path segment of every scan address. The server and the static host send the app for these and nothing else. */
export const ROUTE_PREFIXES = [...ECOSYSTEMS.map((e) => ECOSYSTEM_SLUG[e]), 'github', 'dns', 'web', 'lockfile', 'advisories', 'machine'];

export function ecosystemSlug(ecosystem: string): string | null {
  const e = ECOSYSTEMS.find((x) => x.toLowerCase() === ecosystem.toLowerCase());
  return e ? ECOSYSTEM_SLUG[e] : null;
}

/** Percent-encodes a path, keeping the characters names are made of readable. */
function encodePath(path: string): string {
  return path
    .split('/')
    .map((seg) => encodeURIComponent(seg).replace(/%40/g, '@').replace(/%3A/gi, ':').replace(/%2B/gi, '+'))
    .join('/');
}

function decodePath(path: string): string {
  try {
    return decodeURIComponent(path);
  } catch {
    return path;
  }
}

/** The address of a scan, without the run number. */
export function scanPath(s: Pick<ScanSummary, 'sourceType' | 'sourceTarget' | 'title'>): string {
  const target = s.sourceTarget.trim();
  switch (s.sourceType) {
    case 'package': {
      const cut = target.indexOf('/');
      const slug = cut > 0 ? ecosystemSlug(target.slice(0, cut)) : null;
      const name = cut > 0 ? target.slice(cut + 1) : target;
      // The title carries the version that was checked once it is known: name@version.
      const version = s.title.startsWith(`${name}@`) ? s.title.slice(name.length + 1) : '';
      return encodePath(`/${slug ?? 'package'}/${name}${version ? `@${version}` : ''}`);
    }
    case 'github':
      return encodePath(`/github/${target}`);
    case 'dns':
      return encodePath(`/dns/${target.toLowerCase()}`);
    case 'web': {
      try {
        const url = new URL(target);
        const rest = url.pathname === '/' ? '' : url.pathname.replace(/\/+$/, '');
        return encodePath(`/web/${url.host}${rest}`);
      } catch {
        return encodePath(`/web/${target}`);
      }
    }
    case 'dependencies':
      return encodePath(`/lockfile/${target || s.title}`);
    case 'advisories': {
      const slug = ecosystemSlug(target);
      return slug ? `/advisories/${slug}` : '/advisories';
    }
    case 'agent':
      return encodePath(`/machine/${target || s.title}`);
  }
}

const same = (a: string, b: string) => decodePath(a).toLowerCase() === decodePath(b).toLowerCase();

/** What scans of the same thing share: their address, compared without case or encoding. */
export function addressKey(s: Pick<ScanSummary, 'sourceType' | 'sourceTarget' | 'title'>): string {
  return decodePath(scanPath(s)).toLowerCase();
}

/** The order of the runs at one address, oldest first; the last is the one the bare address shows. */
export function runOrder(a: Pick<ScanSummary, 'startedAt' | 'id'>, b: Pick<ScanSummary, 'startedAt' | 'id'>): number {
  return a.startedAt.localeCompare(b.startedAt) || a.id.localeCompare(b.id);
}

/** Every scan of the same thing, oldest first. */
function runsOf(path: string, all: ScanSummary[]): ScanSummary[] {
  return all.filter((s) => same(scanPath(s), path)).sort(runOrder);
}

/** The full address of a scan: its path, and ?run=N when a newer scan of the same thing exists. */
export function scanAddress(scan: ScanSummary, all: ScanSummary[]): string {
  const path = scanPath(scan);
  const runs = runsOf(path, all.some((s) => s.id === scan.id) ? all : [...all, scan]);
  const index = runs.findIndex((s) => s.id === scan.id);
  return index === -1 || index === runs.length - 1 ? path : `${path}?run=${index + 1}`;
}

/** Which scan an address names, or null when none here matches it. */
export function resolveAddress(pathname: string, search: string, all: ScanSummary[]): ScanSummary | null {
  const path = pathname.replace(/\/+$/, '');
  if (!path) return null;
  const runs = runsOf(path, all);
  if (runs.length === 0) return null;
  const run = Number(new URLSearchParams(search).get('run'));
  if (Number.isInteger(run) && run >= 1) return runs[run - 1] ?? null;
  return runs[runs.length - 1];
}

/** True for an address the app answers (a scan's, or the start page). */
export function isAppPath(pathname: string): boolean {
  if (pathname === '/' || pathname === '') return true;
  const first = pathname.split('/')[1]?.toLowerCase() ?? '';
  return ROUTE_PREFIXES.includes(first);
}

/** A human name for what an address points at, for "no scan of … here yet". */
export function describeAddress(pathname: string): string | null {
  const [, first = '', ...rest] = decodePath(pathname.replace(/\/+$/, '')).split('/');
  const name = rest.join('/');
  const ecosystem = SLUG_ECOSYSTEM.get(first.toLowerCase());
  if (ecosystem && name) return `the ${ecosystem} package ${name}`;
  switch (first.toLowerCase()) {
    case 'github':
      return name ? `the repository ${name}` : null;
    case 'dns':
      return name ? `the domain ${name}` : null;
    case 'web':
      return name ? `the website ${name}` : null;
    case 'lockfile':
      return name ? `the file ${name}` : null;
    case 'machine':
      return name ? `the machine ${name}` : null;
    case 'advisories':
      return name ? `${SLUG_ECOSYSTEM.get(name.toLowerCase()) ?? name} advisories` : 'the newest advisories';
    default:
      return null;
  }
}

/**
 * The scan an address asks for, so an address opened where no such scan exists can offer to run
 * it. Lockfiles and machines need something only the person has, so they have none.
 */
export function requestFromAddress(pathname: string): ScanRequest | null {
  const [, first = '', ...rest] = decodePath(pathname.replace(/\/+$/, '')).split('/');
  const name = rest.join('/');
  const ecosystem = SLUG_ECOSYSTEM.get(first.toLowerCase());
  if (ecosystem && name) {
    // The version follows the last @ that is not the first character (@scope/name has one there).
    const at = name.lastIndexOf('@');
    return at > 0 ? { type: 'package', ecosystem, name: name.slice(0, at), version: name.slice(at + 1) } : { type: 'package', ecosystem, name };
  }
  switch (first.toLowerCase()) {
    case 'github':
      return /^[\w.-]+\/[\w.-]+$/.test(name) ? { type: 'github', repository: name } : null;
    case 'dns':
      return name && !name.includes('/') ? { type: 'dns', domain: name } : null;
    case 'web':
      return name ? { type: 'web', url: `https://${name}` } : null;
    case 'advisories': {
      if (!name) return { type: 'advisories' };
      const e = SLUG_ECOSYSTEM.get(name.toLowerCase());
      return e ? { type: 'advisories', ecosystem: e } : null;
    }
    default:
      return null;
  }
}

/** A file name for a downloaded scan: what it scanned and when, nothing internal. */
export function downloadName(s: Pick<ScanSummary, 'sourceType' | 'sourceTarget' | 'title' | 'startedAt'>): string {
  const what = decodePath(scanPath(s))
    .replace(/^\//, '')
    .replace(/[^a-zA-Z0-9.@_-]+/g, '-')
    .replace(/@/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .toLowerCase();
  // Local time, as the person saw it on screen: 2026-12-08-22-45.
  const d = new Date(s.startedAt);
  const two = (n: number) => String(n).padStart(2, '0');
  const when = Number.isNaN(d.getTime()) ? 'undated' : `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}-${two(d.getHours())}-${two(d.getMinutes())}`;
  return `garda-${what || 'scan'}-${when}.json`;
}
