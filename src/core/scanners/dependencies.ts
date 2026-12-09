import { mapLimit } from '../http.ts';
import { ManifestError, type ManifestPackage, type ParsedManifest, parseManifest } from '../manifests.ts';
import { rateAdvisory } from '../severity.ts';
import { advisoryUrl, fixedVersions, osvQueryBatch, type OsvVuln, osvVulns, type PackageQuery, preferredAlias, publishedVersions } from '../sources.ts';
import { ScanRecorder, stage } from '../trace.ts';
import type { InventoryEntry, RanOn, ScanEvent, ScanRecord, Step } from '../types.ts';
import { type Ecosystem, rangeBounds } from '../versions.ts';
import semver from 'semver';

export const DEPENDENCY_STAGES = [
  stage(0, 'Scope', 'The file and what it pins'),
  stage(1, 'Parse', 'Reading the dependency file'),
  stage(2, 'Resolve', 'Which published versions each range allows (deps.dev)'),
  stage(3, 'Query', 'Advisory lookups (OSV.dev)'),
  stage(4, 'Check', 'One check per package version and advisory'),
];

/** Lanes a dependency audit writes to, so other scanners can embed one. */
export interface DependencyLanes {
  parse: number;
  resolve: number;
  query: number;
  check: number;
}

export class ScanInputError extends Error {}

interface Target {
  pkg: ManifestPackage;
  /** The step every check for this package hangs from. */
  parent: Step;
  exact?: string;
  lowest?: string | null;
  newest?: string | null;
}

/**
 * Checks every package in a parsed dependency file against OSV.dev and records each request and
 * check. Exact versions give confirmed findings. A range only says which versions are allowed, so
 * its lowest and newest allowed versions are checked and any finding is marked likely.
 */
export async function auditPackages(rec: ScanRecorder, parent: Step, manifest: ParsedManifest, lanes: DependencyLanes, sourceLabel: string): Promise<InventoryEntry[]> {
  const inventory: InventoryEntry[] = [];
  const targets: Target[] = [];

  for (const pkg of manifest.packages) {
    if (pkg.spec.kind === 'unknown') {
      rec.check({
        parent,
        stage: lanes.check,
        name: `${pkg.name}: not checked`,
        category: `${pkg.ecosystem} dependency`,
        target: `${pkg.name} ${pkg.spec.raw}`.trim(),
        status: 'not-checked',
        note: `${capitalize(pkg.spec.reason)}.`,
      });
    } else if (pkg.spec.kind === 'exact') {
      targets.push({ pkg, parent, exact: pkg.spec.version });
    } else {
      targets.push({ pkg, parent });
    }
  }

  // Ranges: ask deps.dev which published versions fall inside, one request per package.
  const ranged = targets.filter((t) => !t.exact);
  await mapLimit(ranged, 6, async (t) => {
    const range = t.pkg.spec.raw;
    const step = rec.step({
      parent,
      stage: lanes.resolve,
      kind: 'api',
      label: `Versions of ${t.pkg.name} allowed by ${range}`,
      target: `deps.dev ${t.pkg.ecosystem}/${t.pkg.name}`,
    });
    t.parent = step;
    try {
      const published = await publishedVersions(t.pkg.ecosystem, t.pkg.name, rec.signal);
      if (published && published.versions.length > 0) {
        const b = rangeBounds(t.pkg.ecosystem, range, published.versions);
        t.lowest = b.lowest;
        t.newest = b.newest;
        rec.end(step, 'ok', { detail: b.newest ? `${b.lowest} to ${b.newest}` : 'No published version fits this range.' });
      } else {
        t.lowest = fallbackLowest(t.pkg.ecosystem, range);
        t.newest = null;
        rec.end(step, 'skipped', { detail: 'deps.dev does not list this package; only the range floor is checked.' });
      }
    } catch (err) {
      t.lowest = fallbackLowest(t.pkg.ecosystem, range);
      t.newest = null;
      rec.end(step, 'error', { detail: `${err instanceof Error ? err.message : 'Lookup failed'} Only the range floor is checked.` });
    }
  });

  // Every version to look up, once.
  const queries: PackageQuery[] = [];
  const queryIndex = new Map<string, number>();
  const want = (ecosystem: Ecosystem, name: string, version: string | null | undefined) => {
    if (!version) return;
    const key = `${ecosystem}|${name}|${version}`;
    if (queryIndex.has(key)) return;
    queryIndex.set(key, queries.length);
    queries.push({ ecosystem, name, version });
  };
  for (const t of targets) {
    want(t.pkg.ecosystem, t.pkg.name, t.exact);
    want(t.pkg.ecosystem, t.pkg.name, t.lowest);
    want(t.pkg.ecosystem, t.pkg.name, t.newest);
  }

  let batchStep: Step | null = null;
  let idsPerQuery: string[][] = [];
  if (queries.length > 0) {
    idsPerQuery = await osvQueryBatch(queries, rec.signal, (index, size) => {
      const step = rec.step({
        parent,
        stage: lanes.query,
        kind: 'api',
        label: `OSV.dev batch ${index + 1}: ${size} package versions`,
        target: 'api.osv.dev/v1/querybatch',
      });
      batchStep ??= step;
      return { done: (ok, note) => rec.end(step, ok ? 'ok' : 'error', note ? { detail: note } : undefined) };
    });
  }

  // Advisory details, once per advisory.
  const allIds = idsPerQuery.flat();
  const detailSteps = new Map<string, Step>();
  let details = new Map<string, OsvVuln | null>();
  if (allIds.length > 0) {
    const unique = [...new Set(allIds)];
    for (const id of unique) {
      detailSteps.set(id, rec.step({ parent: batchStep ?? parent, stage: lanes.query, kind: 'api', label: `Advisory ${id}`, target: `api.osv.dev/v1/vulns/${id}` }));
    }
    details = await osvVulns(unique, rec.signal);
    for (const id of unique) {
      const step = detailSteps.get(id);
      if (step) rec.end(step, details.get(id) ? 'ok' : 'error', details.get(id) ? undefined : { detail: 'OSV.dev did not return this advisory.' });
    }
  }

  const idsFor = (ecosystem: Ecosystem, name: string, version: string | null | undefined): string[] => {
    if (!version) return [];
    const i = queryIndex.get(`${ecosystem}|${name}|${version}`);
    return i === undefined ? [] : (idsPerQuery[i] ?? []);
  };

  for (const t of targets) {
    const { ecosystem, name } = t.pkg;
    const queryParent = batchStep ?? t.parent;
    if (t.exact) {
      inventory.push({ ecosystem, name, version: t.exact, basis: 'exact' });
      const ids = idsFor(ecosystem, name, t.exact);
      if (ids.length === 0) {
        rec.check({
          parent: queryParent,
          stage: lanes.check,
          name: `${name}@${t.exact}: no known advisories`,
          category: `${ecosystem} dependency`,
          target: `${name}@${t.exact}`,
          status: 'passed',
        });
      }
      for (const id of ids) {
        recordAdvisoryCheck(rec, detailSteps.get(id) ?? queryParent, lanes, details.get(id) ?? null, id, {
          ecosystem,
          name,
          version: t.exact,
          sourceLabel,
          confidence: 'confirmed',
          title: (v) => `${name}@${t.exact} is affected by ${v}`,
        });
      }
      continue;
    }

    const range = t.pkg.spec.raw;
    if (t.lowest) inventory.push({ ecosystem, name, version: t.lowest, basis: 'lowest' });
    if (t.newest && t.newest !== t.lowest) inventory.push({ ecosystem, name, version: t.newest, basis: 'newest' });
    if (!t.lowest && !t.newest) {
      rec.check({
        parent: t.parent,
        stage: lanes.check,
        name: `${name} ${range}: not checked`,
        category: `${ecosystem} dependency`,
        target: `${name} ${range}`,
        status: 'not-checked',
        note: 'No published version could be matched to this range.',
      });
      continue;
    }
    const newestIds = new Set(idsFor(ecosystem, name, t.newest));
    const lowestIds = idsFor(ecosystem, name, t.lowest).filter((id) => !newestIds.has(id));
    if (newestIds.size === 0 && lowestIds.length === 0) {
      rec.check({
        parent: t.parent,
        stage: lanes.check,
        name: `${name} ${range}: no known advisories`,
        category: `${ecosystem} dependency`,
        target: `${name} ${range}`,
        status: 'passed',
        note: t.newest ? `Checked the lowest (${t.lowest}) and newest (${t.newest}) versions the range allows.` : `Checked the lowest version the range allows (${t.lowest}).`,
      });
      continue;
    }
    for (const id of newestIds) {
      recordAdvisoryCheck(rec, detailSteps.get(id) ?? t.parent, lanes, details.get(id) ?? null, id, {
        ecosystem,
        name,
        version: t.newest as string,
        sourceLabel,
        confidence: 'likely',
        title: (v) => `${name} ${range} installs ${t.newest} today, which is affected by ${v}`,
        rangeNote: `The newest version ${range} allows (${t.newest}) is affected, so a fresh install gets an affected version.`,
      });
    }
    for (const id of lowestIds) {
      recordAdvisoryCheck(rec, detailSteps.get(id) ?? t.parent, lanes, details.get(id) ?? null, id, {
        ecosystem,
        name,
        version: t.lowest as string,
        sourceLabel,
        confidence: 'likely',
        title: (v) => `${name} ${range} still allows ${t.lowest}, which is affected by ${v}`,
        rangeNote: t.newest
          ? `The newest allowed version (${t.newest}) is not affected; whether you run an affected one depends on your lockfile.`
          : 'Only the lowest allowed version could be checked.',
      });
    }
  }
  return inventory;
}

function recordAdvisoryCheck(
  rec: ScanRecorder,
  parent: Step,
  lanes: DependencyLanes,
  vuln: OsvVuln | null,
  id: string,
  ctx: {
    ecosystem: Ecosystem;
    name: string;
    version: string;
    sourceLabel: string;
    confidence: 'confirmed' | 'likely';
    title: (advisory: string) => string;
    rangeNote?: string;
  }
): void {
  const alias = vuln ? preferredAlias(vuln) : id;
  const rated = rateAdvisory({ label: vuln?.database_specific?.severity, vectors: vuln?.severity });
  const fixed = vuln ? fixedVersions(vuln, ctx.ecosystem, ctx.name) : [];
  const remediation = !vuln
    ? `Garda could not fetch the details of ${id}, so its fixed versions are unknown. Read the advisory for them.`
    : fixed.length > 0
      ? `Upgrade ${ctx.name} to ${sortVersions(fixed).join(' or ')} or later${ctx.confidence === 'likely' ? ', and raise the lowest version your range allows to match' : ''}.`
      : `No fixed version of ${ctx.name} is published for ${alias}. Read the advisory for workarounds, or replace the package.`;
  const summary = vuln?.summary?.trim() || (vuln?.details ?? '').split('\n')[0].trim() || `A known vulnerability in ${ctx.name}.`;
  const severityNote = vuln ? `Severity: ${rated.basis}.` : `Severity: the advisory's details could not be fetched from OSV.dev, so it is shown as ${rated.severity}.`;
  const evidence = [`${ctx.name}@${ctx.version} (${ctx.sourceLabel}) matched ${id}${alias !== id ? ` (${alias})` : ''} on OSV.dev.`, ctx.rangeNote, severityNote]
    .filter(Boolean)
    .join(' ');
  rec.check({
    parent,
    stage: lanes.check,
    name: ctx.title(alias),
    category: `${ctx.ecosystem} dependency`,
    target: `${ctx.name}@${ctx.version}`,
    status: 'failed',
    finding: {
      title: `${alias}: ${truncate(summary, 140)}`,
      severity: rated.severity,
      category: `${ctx.ecosystem} dependency`,
      description: truncate((vuln?.details || summary).trim(), 900),
      evidence,
      remediation,
      target: `${ctx.name}@${ctx.version}`,
      referenceId: alias,
      referenceUrl: vuln ? advisoryUrl(vuln) : `https://osv.dev/vulnerability/${encodeURIComponent(id)}`,
      cvss: rated.cvss,
      confidence: ctx.confidence,
    },
  });
}

function fallbackLowest(ecosystem: Ecosystem, range: string): string | null {
  if (ecosystem === 'npm' || ecosystem === 'crates.io') return semver.minVersion(range)?.version ?? null;
  if (ecosystem === 'PyPI') {
    const m = /(?:>=|==|~=)\s*([0-9][A-Za-z0-9.]*)/.exec(range);
    return m ? m[1] : null;
  }
  return null;
}

/** Distinct versions, lowest first when every one reads as a version, and at most four. */
export function sortVersions(versions: string[]): string[] {
  const unique = [...new Set(versions)];
  return unique.every((v) => semver.valid(semver.coerce(v))) ? unique.sort((a, b) => semver.compare(semver.coerce(a)!, semver.coerce(b)!)).slice(0, 4) : unique.slice(0, 4);
}

function truncate(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1).trimEnd()}…` : text;
}

function capitalize(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export interface DependencyScanInput {
  filename: string;
  content: string;
  ranOn: RanOn;
  id?: string;
  onEvent?: (event: ScanEvent) => void;
  signal?: AbortSignal;
}

export interface DependencyScanResult {
  scan: ScanRecord;
  inventory: InventoryEntry[];
}

/** Audits one dependency file. Throws ScanInputError, before anything is recorded, when the file cannot be read. */
export async function scanDependencyFile(input: DependencyScanInput): Promise<DependencyScanResult> {
  const filename = (input.filename.split(/[\\/]/).pop() ?? input.filename).slice(0, 120);
  if (input.content.length > 8 * 1024 * 1024) throw new ScanInputError('The file is larger than 8 MB.');

  let manifest: ParsedManifest;
  const parseStarted = globalThis.performance.now();
  try {
    manifest = parseManifest(filename, input.content);
  } catch (err) {
    if (err instanceof ManifestError) throw new ScanInputError(err.message);
    throw err;
  }
  const parseMs = globalThis.performance.now() - parseStarted;

  const rec = new ScanRecorder({
    id: input.id ?? `dep-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    sourceType: 'dependencies',
    sourceTarget: filename,
    ranOn: input.ranOn,
    stages: DEPENDENCY_STAGES,
    title: filename,
    subtitle: `${manifest.format} · ${manifest.packages.length} packages`,
    description: manifest.lockfile
      ? `Exact versions from ${manifest.format}, checked against OSV.dev.`
      : `${manifest.format} lists version ranges, not installed versions. Garda checked the lowest and newest version each range allows and marks those results likely; upload the lockfile for exact results.`,
    onEvent: input.onEvent,
    signal: input.signal,
    deadlineMs: 120_000,
  });

  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: filename, target: manifest.format });
  try {
    const parse = rec.step({
      parent: root,
      stage: 1,
      kind: 'parse',
      label: `Read ${manifest.packages.length} packages`,
      detail: `${manifest.format}, parsed in ${parseMs.toFixed(1)} ms before the scan clock started.`,
    });
    rec.end(parse, 'ok');
    const inventory = await auditPackages(rec, parse, manifest, { parse: 1, resolve: 2, query: 3, check: 4 }, manifest.format);
    rec.end(root, 'ok');
    const scan = rec.finish();
    return { scan: { ...scan, inventory }, inventory };
  } catch (err) {
    return { scan: rec.fail(err), inventory: [] };
  }
}
