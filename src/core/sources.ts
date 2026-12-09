import { fetchJson, mapLimit } from './http.ts';
import { DEPS_DEV_SYSTEM, type Ecosystem } from './versions.ts';

/* ------------------------------------------------------------------ OSV.dev */

export interface OsvEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

export interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  published?: string;
  modified?: string;
  withdrawn?: string;
  database_specific?: { severity?: string };
  severity?: Array<{ type: string; score: string }>;
  affected?: Array<{
    package?: { name?: string; ecosystem?: string; purl?: string };
    ranges?: Array<{ type?: string; events?: OsvEvent[] }>;
    versions?: string[];
    database_specific?: Record<string, unknown>;
  }>;
  references?: Array<{ type: string; url: string }>;
}

const OSV = 'https://api.osv.dev/v1';
/** OSV accepts at most 1000 queries in one batch. */
const OSV_BATCH_LIMIT = 1000;

export interface PackageQuery {
  ecosystem: Ecosystem;
  name: string;
  version: string;
}

/** Advisory ids affecting each queried version, in query order. One request per 1000 queries. */
export async function osvQueryBatch(
  queries: PackageQuery[],
  signal: AbortSignal,
  onBatch?: (batchIndex: number, size: number) => { done: (ok: boolean, note?: string) => void }
): Promise<string[][]> {
  const out: string[][] = [];
  for (let i = 0; i < queries.length; i += OSV_BATCH_LIMIT) {
    const chunk = queries.slice(i, i + OSV_BATCH_LIMIT);
    const handle = onBatch?.(i / OSV_BATCH_LIMIT, chunk.length);
    try {
      const res = await fetchJson<{ results?: Array<{ vulns?: Array<{ id: string }> }> }>(`${OSV}/querybatch`, {
        body: { queries: chunk.map((q) => ({ package: { name: q.name, ecosystem: q.ecosystem }, version: q.version })) },
        signal,
        timeoutMs: 20_000,
      });
      const results = res?.results ?? [];
      for (let j = 0; j < chunk.length; j++) out.push((results[j]?.vulns ?? []).map((v) => v.id));
      handle?.done(true);
    } catch (err) {
      handle?.done(false, err instanceof Error ? err.message : undefined);
      throw err;
    }
  }
  return out;
}

/** Every advisory OSV lists for a package; with a version, only those affecting that version. */
export async function osvQuery(ecosystem: Ecosystem, name: string, version: string | null, signal: AbortSignal): Promise<OsvVuln[]> {
  const vulns: OsvVuln[] = [];
  let pageToken: string | undefined;
  for (let page = 0; page < 10; page++) {
    const res = await fetchJson<{ vulns?: OsvVuln[]; next_page_token?: string }>(`${OSV}/query`, {
      body: {
        package: { name, ecosystem },
        ...(version ? { version } : {}),
        ...(pageToken ? { page_token: pageToken } : {}),
      },
      signal,
      timeoutMs: 15_000,
    });
    vulns.push(...(res?.vulns ?? []));
    pageToken = res?.next_page_token;
    if (!pageToken) break;
  }
  return vulns;
}

export async function osvVuln(id: string, signal: AbortSignal): Promise<OsvVuln | null> {
  return fetchJson<OsvVuln>(`${OSV}/vulns/${encodeURIComponent(id)}`, { signal, timeoutMs: 10_000 });
}

export async function osvVulns(ids: string[], signal: AbortSignal): Promise<Map<string, OsvVuln | null>> {
  const unique = [...new Set(ids)];
  const fetched = await mapLimit(unique, 8, async (id) => {
    try {
      return await osvVuln(id, signal);
    } catch {
      return null;
    }
  });
  return new Map(unique.map((id, i) => [id, fetched[i]]));
}

/** The versions an advisory names as fixed for one package. */
export function fixedVersions(vuln: OsvVuln, ecosystem: string, name: string): string[] {
  const fixed = new Set<string>();
  for (const a of vuln.affected ?? []) {
    if (a.package?.ecosystem && a.package.ecosystem !== ecosystem) continue;
    if (a.package?.name && a.package.name.toLowerCase() !== name.toLowerCase()) continue;
    for (const r of a.ranges ?? []) for (const e of r.events ?? []) if (e.fixed) fixed.add(e.fixed);
  }
  return [...fixed];
}

export function advisoryUrl(vuln: OsvVuln): string {
  const ref = vuln.references?.find((r) => r.type === 'ADVISORY') ?? vuln.references?.find((r) => r.type === 'WEB');
  return ref?.url ?? `https://osv.dev/vulnerability/${encodeURIComponent(vuln.id)}`;
}

export function preferredAlias(vuln: OsvVuln): string {
  return vuln.aliases?.find((a) => a.startsWith('CVE-')) ?? vuln.id;
}

/* ----------------------------------------------------------------- deps.dev */

export interface PublishedVersions {
  versions: string[];
  /** The version a package manager installs by default (deps.dev's `isDefault`). */
  defaultVersion: string | null;
}

/** Published versions of a package, from deps.dev. Null when deps.dev does not know it. */
export async function publishedVersions(ecosystem: Ecosystem, name: string, signal: AbortSignal): Promise<PublishedVersions | null> {
  const system = DEPS_DEV_SYSTEM[ecosystem];
  if (!system) return null;
  const res = await fetchJson<{ versions?: Array<{ versionKey?: { version?: string }; isDefault?: boolean }> }>(
    `https://api.deps.dev/v3/systems/${system}/packages/${encodeURIComponent(name)}`,
    { signal, timeoutMs: 10_000 }
  );
  if (!res) return null;
  const versions: string[] = [];
  let defaultVersion: string | null = null;
  for (const v of res.versions ?? []) {
    const version = v.versionKey?.version;
    if (!version) continue;
    versions.push(version);
    if (v.isDefault) defaultVersion = version;
  }
  return { versions, defaultVersion };
}
