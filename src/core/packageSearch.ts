import type { Ecosystem } from './catalog.ts';
import { fetchJson } from './http.ts';

/**
 * Package names as you type, from the registries that offer a search a browser may call. A bare
 * name is often someone else's package: on npm, "icona" is an empty 0.0.0 placeholder, while the
 * icon set is @emiluzelac/icona. Showing the scope and the downloads beside each name makes the
 * right one obvious before anything is scanned.
 */

export interface PackageSuggestion {
  name: string;
  version: string | null;
  description: string | null;
  /** Downloads over `period`, when the registry says. */
  downloads: number | null;
  period: 'a month' | 'in 90 days' | 'in all';
}

/** The ecosystems with a public search that answers browsers (CORS). */
export const SEARCHABLE_ECOSYSTEMS: readonly Ecosystem[] = ['npm', 'crates.io', 'NuGet', 'Packagist'];

export function canSearch(ecosystem: string): boolean {
  return SEARCHABLE_ECOSYSTEMS.some((e) => e.toLowerCase() === ecosystem.toLowerCase());
}

/** The hosts those searches reach, for the page's Content-Security-Policy. */
export const SEARCH_HOSTS = ['https://registry.npmjs.org', 'https://crates.io', 'https://azuresearch-usnc.nuget.org', 'https://packagist.org'];

const LIMIT = 8;

const text = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null);
const count = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null);

type Raw = Record<string, unknown>;

/** An array field of a registry answer; anything else reads as empty. */
function items(body: unknown, key: string): Raw[] {
  const v = body && typeof body === 'object' ? (body as Raw)[key] : undefined;
  return Array.isArray(v) ? v.filter((x): x is Raw => Boolean(x) && typeof x === 'object') : [];
}

export function parseNpm(body: unknown): PackageSuggestion[] {
  const objects = items(body, 'objects');
  return objects.flatMap((o) => {
    const pkg = (o.package ?? {}) as Raw;
    const name = text(pkg.name);
    if (!name) return [];
    return [{ name, version: text(pkg.version), description: text(pkg.description), downloads: count((o.downloads as Raw | undefined)?.monthly), period: 'a month' as const }];
  });
}

export function parseCrates(body: unknown): PackageSuggestion[] {
  const crates = items(body, 'crates');
  return crates.flatMap((c) => {
    const name = text(c.name);
    if (!name) return [];
    return [
      { name, version: text(c.max_stable_version) ?? text(c.max_version), description: text(c.description), downloads: count(c.recent_downloads), period: 'in 90 days' as const },
    ];
  });
}

export function parseNuGet(body: unknown): PackageSuggestion[] {
  const data = items(body, 'data');
  return data.flatMap((d) => {
    const name = text(d.id);
    if (!name) return [];
    return [{ name, version: text(d.version), description: text(d.description), downloads: count(d.totalDownloads), period: 'in all' as const }];
  });
}

export function parsePackagist(body: unknown): PackageSuggestion[] {
  const results = items(body, 'results');
  return results.flatMap((r) => {
    const name = text(r.name);
    if (!name || r.virtual === true || r.abandoned) return [];
    return [{ name, version: null, description: text(r.description), downloads: count(r.downloads), period: 'in all' as const }];
  });
}

/** Puts a package named exactly what was typed first, so it is never hidden behind better-known ones. */
export function rankSuggestions(query: string, list: PackageSuggestion[]): PackageSuggestion[] {
  const q = query.trim().toLowerCase();
  const seen = new Set<string>();
  const unique = list.filter((s) => !seen.has(s.name.toLowerCase()) && seen.add(s.name.toLowerCase()));
  const exact = unique.filter((s) => s.name.toLowerCase() === q);
  return [...exact, ...unique.filter((s) => s.name.toLowerCase() !== q)].slice(0, LIMIT);
}

/** Packages matching what was typed. Empty for ecosystems without a search, or a query under two characters. */
export async function searchPackages(ecosystem: string, query: string, signal?: AbortSignal): Promise<PackageSuggestion[]> {
  const q = query.trim();
  if (q.length < 2 || q.length > 214 || !canSearch(ecosystem)) return [];
  const e = encodeURIComponent(q);
  const opts = { signal, timeoutMs: 6000 };
  switch (ecosystem.toLowerCase()) {
    case 'npm':
      return rankSuggestions(q, parseNpm(await fetchJson(`https://registry.npmjs.org/-/v1/search?text=${e}&size=${LIMIT}`, opts)));
    case 'crates.io':
      return rankSuggestions(q, parseCrates(await fetchJson(`https://crates.io/api/v1/crates?q=${e}&per_page=${LIMIT}`, opts)));
    case 'nuget':
      return rankSuggestions(q, parseNuGet(await fetchJson(`https://azuresearch-usnc.nuget.org/query?q=${e}&take=${LIMIT}&prerelease=false&semVerLevel=2.0.0`, opts)));
    case 'packagist':
      return rankSuggestions(q, parsePackagist(await fetchJson(`https://packagist.org/search.json?q=${e}&per_page=${LIMIT}`, opts)));
    default:
      return [];
  }
}

const COMPACT = new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 1 });

/** 2104 → "2.1K", 10038357843 → "10B". */
export function shortCount(n: number): string {
  return COMPACT.format(n);
}
