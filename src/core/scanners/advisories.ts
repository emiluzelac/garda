import semver from 'semver';

import { fetchJson, mapLimit } from '../http.ts';
import { rateAdvisory } from '../severity.ts';
import { osvQueryBatch, osvVuln, type PackageQuery } from '../sources.ts';
import { errorMessage, ScanRecorder, stage } from '../trace.ts';
import type { InventoryEntry, RanOn, ScanEvent, ScanRecord, Step } from '../types.ts';
import { comparePep440, type Ecosystem, ECOSYSTEMS, parsePep440 } from '../versions.ts';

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
  /** Package versions that earlier scans found. */
  inventory: InventoryEntry[];
  ranOn: RanOn;
  token?: string;
  id?: string;
  onEvent?: (event: ScanEvent) => void;
  signal?: AbortSignal;
}

/**
 * Reads the newest reviewed advisories from the GitHub Advisory Database and checks each one
 * against the package versions your earlier scans found. An advisory becomes a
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
        ? `The newest reviewed advisories, checked against ${inventory.length} package versions from your earlier scans.`
        : 'The newest reviewed advisories. Scan a package, lockfile, repository or machine first: with no package versions, nothing can be matched.',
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
    // An advisory can list one package several times, once per affected version branch; each
    // version you have is still one candidate, so it gets one check and at most one finding.
    const byCandidate = new Map<string, { adv: GitHubAdvisory; entry: InventoryEntry }>();
    for (const adv of advisories) {
      for (const v of adv.vulnerabilities ?? []) {
        const eco = GHSA_ECOSYSTEM[v.package?.ecosystem ?? ''];
        const name = v.package?.name;
        if (!eco || !name) continue;
        for (const entry of byPackage.get(`${eco}|${name.toLowerCase()}`) ?? []) {
          const key = `${adv.ghsa_id}|${entry.ecosystem}|${entry.name.toLowerCase()}|${entry.version}`;
          const prev = byCandidate.get(key);
          if (!prev || (prev.entry.basis !== 'exact' && entry.basis === 'exact')) byCandidate.set(key, { adv, entry });
        }
      }
    }
    const candidates = [...byCandidate.values()];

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

    const idsOf = (adv: GitHubAdvisory) => [adv.ghsa_id, adv.cve_id].filter(Boolean) as string[];
    const affectedBy = (adv: GitHubAdvisory) =>
      candidates.filter((c) => {
        if (c.adv !== adv) return false;
        const i = queryKey.get(`${c.entry.ecosystem}|${c.entry.name}|${c.entry.version}`);
        return i !== undefined && (results[i] ?? []).some((id) => idsOf(adv).includes(id));
      });

    // OSV.dev imports new GitHub advisories with a delay. An advisory it has no record of yet matches
    // nothing, which must not read as "does not affect your packages", so those are looked up by id.
    const seenIds = new Set(results.flat());
    const unmatched = advisories.filter((adv) => candidates.some((c) => c.adv === adv) && affectedBy(adv).length === 0 && !idsOf(adv).some((id) => seenIds.has(id)));
    const osvRecord = new Map<GitHubAdvisory, { step: Step; known: boolean | null }>();
    await mapLimit(unmatched, 6, async (adv) => {
      const step = rec.step({ parent: matchStep, stage: 2, kind: 'api', label: `Advisory ${adv.ghsa_id}`, target: `api.osv.dev/v1/vulns/${adv.ghsa_id}` });
      try {
        const known = (await osvVuln(adv.ghsa_id, rec.signal)) !== null;
        rec.end(step, known ? 'ok' : 'skipped', known ? undefined : { detail: 'OSV.dev has no record of this advisory yet.' });
        osvRecord.set(adv, { step, known });
      } catch (err) {
        rec.end(step, 'error', { detail: errorMessage(err) });
        osvRecord.set(adv, { step, known: null });
      }
    });

    for (const adv of advisories) {
      const packages = (adv.vulnerabilities ?? [])
        .map((v) => (v.package?.name ? `${v.package.ecosystem}:${v.package.name}` : null))
        .filter(Boolean)
        .join(', ');
      const mine = candidates.filter((c) => c.adv === adv);
      const used = [...new Set(mine.map((m) => m.entry.name))].join(', ');
      const affected = affectedBy(adv);
      const ref = adv.cve_id ?? adv.ghsa_id;
      if (inventory.length === 0) {
        rec.check({
          parent: feedStep,
          name: `${ref}: ${adv.summary}`,
          category: 'Advisory feed',
          target: packages || adv.ghsa_id,
          status: 'not-checked',
          note: 'No package versions to match against yet. Scan a package, lockfile, repository or machine first.',
        });
        continue;
      }
      const lookup = osvRecord.get(adv);
      if (lookup && lookup.known !== true) {
        rec.check({
          parent: lookup.step,
          name: `${ref}: not checked`,
          category: 'Advisory feed',
          target: packages || adv.ghsa_id,
          status: 'not-checked',
          note: `You use ${used}, but ${lookup.known === false ? 'OSV.dev has no record of this advisory yet' : 'Garda could not ask OSV.dev about this advisory'}, so your versions could not be matched against it.`,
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
          note: mine.length ? `You use ${used}, but not an affected version.` : `Affects ${packages || 'packages you do not use'}.`,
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
        const branch = branchOf(adv, hit.entry);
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
            remediation: !branch
              ? `Garda could not tell which of the advisory's version ranges ${hit.entry.name}@${hit.entry.version} is in, so its fixed version is unknown. Read the advisory for it.`
              : branch.first_patched_version
                ? `Upgrade ${hit.entry.name} to ${branch.first_patched_version} or later.`
                : 'No patched version is published yet; read the advisory for workarounds.',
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

type Vulnerability = NonNullable<GitHubAdvisory['vulnerabilities']>[number];

/**
 * The advisory's entry for the version branch `entry` is in. An advisory lists a package once per
 * branch, each with its own fix; when Garda cannot tell which branch applies, it returns null.
 */
function branchOf(adv: GitHubAdvisory, entry: InventoryEntry): Vulnerability | null {
  const mine = (adv.vulnerabilities ?? []).filter(
    (v) => GHSA_ECOSYSTEM[v.package?.ecosystem ?? ''] === entry.ecosystem && v.package?.name?.toLowerCase() === entry.name.toLowerCase()
  );
  const ecosystem = entry.ecosystem as Ecosystem;
  const open = mine.filter((v) => inGitHubRange(ecosystem, entry.version, v.vulnerable_version_range ?? '') !== false);
  return open.find((v) => inGitHubRange(ecosystem, entry.version, v.vulnerable_version_range ?? '') === true) ?? (open.length === 1 ? open[0] : null);
}

/**
 * Whether `version` is in a GitHub Advisory range such as ">= 2.0.0, < 2.0.5". Null when the range
 * or the versions are not ones Garda can compare in that ecosystem.
 */
export function inGitHubRange(ecosystem: Ecosystem, version: string, range: string): boolean | null {
  const clauses = range
    .split(',')
    .map((c) => c.trim())
    .filter(Boolean);
  if (clauses.length === 0) return null;
  let unknown = false;
  for (const clause of clauses) {
    const m = /^(>=|<=|!=|=|>|<)\s*(\S+)$/.exec(clause);
    const c = m ? compareVersions(ecosystem, version, m[2]) : null;
    if (!m || c === null) {
      unknown = true;
      continue;
    }
    const op = m[1];
    const holds = op === '>=' ? c >= 0 : op === '<=' ? c <= 0 : op === '>' ? c > 0 : op === '<' ? c < 0 : op === '=' ? c === 0 : c !== 0;
    if (!holds) return false;
  }
  return unknown ? null : true;
}

/** Orders two versions of one ecosystem; null when either is not a version Garda can order there. */
function compareVersions(ecosystem: Ecosystem, a: string, b: string): number | null {
  if (ecosystem === 'PyPI') return parsePep440(a) && parsePep440(b) ? comparePep440(a, b) : null;
  const x = semver.valid(a);
  const y = semver.valid(b);
  if (x && y) return semver.compare(x, y);
  // Plain dotted numbers, as Maven, NuGet and RubyGems often use ("2.13.4.2").
  if (/^\d+(\.\d+)*$/.test(a) && /^\d+(\.\d+)*$/.test(b)) {
    const p = a.split('.').map(Number);
    const q = b.split('.').map(Number);
    for (let i = 0; i < Math.max(p.length, q.length); i++) {
      const d = (p[i] ?? 0) - (q[i] ?? 0);
      if (d !== 0) return d;
    }
    return 0;
  }
  return null;
}

function dedupeInventory(entries: InventoryEntry[]): InventoryEntry[] {
  const seen = new Map<string, InventoryEntry>();
  for (const e of entries) {
    // Matching ignores the case of names, so counting does too.
    const key = `${e.ecosystem}|${e.name.toLowerCase()}|${e.version}`;
    const prev = seen.get(key);
    if (!prev || (prev.basis !== 'exact' && e.basis === 'exact')) seen.set(key, e);
  }
  return [...seen.values()].slice(0, 5000);
}
