import { fetchJson } from '../http.ts';
import { rateAdvisory } from '../severity.ts';
import { osvQueryBatch, type PackageQuery } from '../sources.ts';
import { ScanRecorder, stage } from '../trace.ts';
import type { InventoryEntry, RanOn, ScanEvent, ScanRecord } from '../types.ts';
import { type Ecosystem, ECOSYSTEMS } from '../versions.ts';

export const ADVISORY_STAGES = [
  stage(0, 'Scope', 'The newest reviewed advisories and your inventory'),
  stage(1, 'Fetch', 'GitHub Advisory Database'),
  stage(2, 'Match', 'Your package versions against those advisories (OSV.dev)'),
  stage(3, 'Check', 'One check per advisory'),
];

interface GitHubAdvisory {
  ghsa_id: string;
  cve_id: string | null;
  summary: string;
  description: string | null;
  severity: string;
  html_url: string;
  published_at: string;
  cvss?: { score?: number | null; vector_string?: string | null } | null;
  cvss_severities?: {
    cvss_v3?: { vector_string?: string | null; score?: number | null } | null;
    cvss_v4?: { vector_string?: string | null; score?: number | null } | null;
  } | null;
  vulnerabilities?: Array<{
    package?: { ecosystem?: string; name?: string } | null;
    vulnerable_version_range?: string | null;
    first_patched_version?: string | null;
  }>;
}

/** GitHub's ecosystem names to OSV's. */
const GHSA_ECOSYSTEM: Record<string, Ecosystem> = {
  npm: 'npm',
  pip: 'PyPI',
  go: 'Go',
  rust: 'crates.io',
  rubygems: 'RubyGems',
  composer: 'Packagist',
  maven: 'Maven',
  nuget: 'NuGet',
};

export interface AdvisoryScanInput {
  /** OSV ecosystem name, or empty for all. */
  ecosystem?: string;
  /** Package versions from earlier dependency scans. */
  inventory: InventoryEntry[];
  ranOn: RanOn;
  token?: string;
  id?: string;
  onEvent?: (event: ScanEvent) => void;
  signal?: AbortSignal;
}

/**
 * Reads the newest reviewed advisories from the GitHub Advisory Database and checks each one
 * against the package versions your earlier dependency scans found. An advisory becomes a
 * finding only when OSV.dev confirms it affects a version you have.
 */
export async function scanAdvisoryFeed(input: AdvisoryScanInput): Promise<ScanRecord> {
  const ecosystem = input.ecosystem ? ECOSYSTEMS.find((e) => e.toLowerCase() === input.ecosystem?.toLowerCase()) : undefined;
  const ghEcosystem = ecosystem ? Object.entries(GHSA_ECOSYSTEM).find(([, v]) => v === ecosystem)?.[0] : undefined;
  const inventory = dedupeInventory(input.inventory);
  const label = ecosystem ? `${ecosystem} advisories` : 'Newest advisories';

  const rec = new ScanRecorder({
    id: input.id ?? `adv-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    sourceType: 'advisories',
    sourceTarget: ecosystem ?? 'all ecosystems',
    ranOn: input.ranOn,
    stages: ADVISORY_STAGES,
    title: label,
    subtitle: `GitHub Advisory Database · ${inventory.length} package versions in your inventory`,
    description:
      inventory.length > 0
        ? `The newest reviewed advisories, checked against ${inventory.length} package versions from your dependency scans.`
        : 'The newest reviewed advisories. Run a dependency scan first: with no inventory, nothing can be matched.',
    onEvent: input.onEvent,
    signal: input.signal,
    deadlineMs: 60_000,
  });
  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label, target: `${inventory.length} package versions` });

  try {
    const headers: Record<string, string> = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
    if (input.token) headers.Authorization = `Bearer ${input.token}`;
    const qs = new URLSearchParams({ type: 'reviewed', per_page: '30', sort: 'published', direction: 'desc' });
    if (ghEcosystem) qs.set('ecosystem', ghEcosystem);
    const feedStep = rec.step({ parent: root, stage: 1, kind: 'api', label: 'Newest reviewed advisories', target: `api.github.com/advisories?${qs}` });
    const advisories = (await rec.track(feedStep, fetchJson<GitHubAdvisory[]>(`https://api.github.com/advisories?${qs}`, { headers, signal: rec.signal }))) ?? [];

    // Which inventory entries share a package with any advisory in the feed?
    const byPackage = new Map<string, InventoryEntry[]>();
    for (const entry of inventory) {
      const key = `${entry.ecosystem}|${entry.name.toLowerCase()}`;
      byPackage.set(key, [...(byPackage.get(key) ?? []), entry]);
    }
    const candidates: Array<{ adv: GitHubAdvisory; entry: InventoryEntry }> = [];
    for (const adv of advisories) {
      for (const v of adv.vulnerabilities ?? []) {
        const eco = GHSA_ECOSYSTEM[v.package?.ecosystem ?? ''];
        const name = v.package?.name;
        if (!eco || !name) continue;
        for (const entry of byPackage.get(`${eco}|${name.toLowerCase()}`) ?? []) candidates.push({ adv, entry });
      }
    }

    // Ask OSV.dev which of those versions each advisory affects.
    const queries: PackageQuery[] = [];
    const queryKey = new Map<string, number>();
    for (const { entry } of candidates) {
      const key = `${entry.ecosystem}|${entry.name}|${entry.version}`;
      if (queryKey.has(key)) continue;
      queryKey.set(key, queries.length);
      queries.push({ ecosystem: entry.ecosystem as Ecosystem, name: entry.name, version: entry.version });
    }
    let matchStep = feedStep;
    let results: string[][] = [];
    if (queries.length > 0) {
      results = await osvQueryBatch(queries, rec.signal, (_i, size) => {
        const step = rec.step({ parent: feedStep, stage: 2, kind: 'api', label: `OSV.dev: ${size} of your package versions`, target: 'api.osv.dev/v1/querybatch' });
        matchStep = step;
        return { done: (ok, note) => rec.end(step, ok ? 'ok' : 'error', note ? { detail: note } : undefined) };
      });
    }

    for (const adv of advisories) {
      const ids = [adv.ghsa_id, adv.cve_id].filter(Boolean) as string[];
      const packages = (adv.vulnerabilities ?? [])
        .map((v) => (v.package?.name ? `${v.package.ecosystem}:${v.package.name}` : null))
        .filter(Boolean)
        .join(', ');
      const mine = candidates.filter((c) => c.adv === adv);
      const affected = mine.filter((c) => {
        const i = queryKey.get(`${c.entry.ecosystem}|${c.entry.name}|${c.entry.version}`);
        return i !== undefined && (results[i] ?? []).some((id) => ids.includes(id));
      });
      const ref = adv.cve_id ?? adv.ghsa_id;
      if (inventory.length === 0) {
        rec.check({
          parent: feedStep,
          name: `${ref}: ${adv.summary}`,
          category: 'Advisory feed',
          target: packages || adv.ghsa_id,
          status: 'not-checked',
          note: 'No inventory to match against yet. Run a dependency scan first.',
        });
        continue;
      }
      if (affected.length === 0) {
        rec.check({
          parent: mine.length ? matchStep : feedStep,
          name: `${ref} does not affect your packages`,
          category: 'Advisory feed',
          target: packages || adv.ghsa_id,
          status: 'passed',
          note: mine.length
            ? `You use ${[...new Set(mine.map((m) => m.entry.name))].join(', ')}, but not an affected version.`
            : `Affects ${packages || 'packages you do not use'}.`,
        });
        continue;
      }
      const rated = rateAdvisory({
        label: adv.severity,
        vectors: [
          { score: adv.cvss_severities?.cvss_v4?.vector_string ?? undefined },
          { score: adv.cvss_severities?.cvss_v3?.vector_string ?? adv.cvss?.vector_string ?? undefined },
        ],
        numericScore: adv.cvss?.score,
      });
      for (const hit of affected) {
        const patched = adv.vulnerabilities?.find((v) => v.package?.name?.toLowerCase() === hit.entry.name.toLowerCase())?.first_patched_version;
        rec.check({
          parent: matchStep,
          name: `${ref} affects ${hit.entry.name}@${hit.entry.version}`,
          category: 'Advisory feed',
          target: `${hit.entry.name}@${hit.entry.version}`,
          status: 'failed',
          finding: {
            title: `${ref}: ${adv.summary}`,
            severity: rated.severity,
            category: `${hit.entry.ecosystem} dependency`,
            description: (adv.description ?? adv.summary).slice(0, 900),
            evidence: `Published ${adv.published_at.slice(0, 10)}. OSV.dev confirms ${hit.entry.name}@${hit.entry.version} (${hit.entry.basis === 'exact' ? 'an exact version from your scans' : `the ${hit.entry.basis} version a range of yours allows`}) is affected. Severity: ${rated.basis}.`,
            remediation: patched ? `Upgrade ${hit.entry.name} to ${patched} or later.` : 'No patched version is published yet; read the advisory for workarounds.',
            target: `${hit.entry.name}@${hit.entry.version}`,
            referenceId: ref,
            referenceUrl: adv.html_url,
            cvss: rated.cvss,
            confidence: hit.entry.basis === 'exact' ? 'confirmed' : 'likely',
          },
        });
      }
    }
    rec.setMeta({ subtitle: `GitHub Advisory Database · ${advisories.length} advisories · ${inventory.length} package versions in your inventory` });
    rec.end(root, 'ok');
    return rec.finish();
  } catch (err) {
    return rec.fail(err);
  }
}

function dedupeInventory(entries: InventoryEntry[]): InventoryEntry[] {
  const seen = new Map<string, InventoryEntry>();
  for (const e of entries) {
    const key = `${e.ecosystem}|${e.name}|${e.version}`;
    const prev = seen.get(key);
    if (!prev || (prev.basis !== 'exact' && e.basis === 'exact')) seen.set(key, e);
  }
  return [...seen.values()].slice(0, 5000);
}
