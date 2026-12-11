/**
 * Garda's scan record. Everything in it was measured while the scan ran: every step has the
 * real start and end time of the work it stands for, and every check names the step it read.
 * Nothing is generated for show. Screen positions are computed on the client and never stored.
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];

export type SourceType = 'web' | 'dependencies' | 'package' | 'github' | 'dns' | 'advisories' | 'agent';

/** Where the work happened: the visitor's browser, the self-hosted server, or a machine agent. */
export type RanOn = 'browser' | 'server' | 'agent';

/** What a step did, used for the legend and its color. */
export type StepKind = 'scope' | 'dns' | 'http' | 'tls' | 'api' | 'parse' | 'host' | 'check';

export type StepStatus = 'running' | 'ok' | 'finding' | 'skipped' | 'error';

export interface StageDef {
  /** Two-digit lane number, "00". */
  code: string;
  label: string;
  description: string;
}

export interface Step {
  id: string;
  parentId: string | null;
  /** Index into the scan's `stages`. */
  stage: number;
  kind: StepKind;
  label: string;
  detail?: string;
  target?: string;
  /** Milliseconds since the scan started. */
  startMs: number;
  /** Null while the step is still running. */
  endMs: number | null;
  status: StepStatus;
}

export interface CvssRating {
  version: string;
  vector: string;
  score: number;
}

export interface Finding {
  id: string;
  stepId: string;
  atMs: number;
  title: string;
  severity: Severity;
  category: string;
  description: string;
  evidence: string;
  remediation: string;
  target: string;
  referenceId?: string;
  referenceUrl?: string;
  cvss?: CvssRating;
  /**
   * `confirmed`: the scanner observed it directly (a header, an exact pinned version).
   * `likely`: inferred, for example from a version range in a manifest without a lockfile.
   */
  confidence: 'confirmed' | 'likely';
}

export type CheckStatus = 'passed' | 'failed' | 'not-checked';

export interface Check {
  id: string;
  stepId: string;
  atMs: number;
  name: string;
  category: string;
  target: string;
  status: CheckStatus;
  /** Why a check failed or could not run, in a sentence. */
  note?: string;
  findingId?: string;
}

export type ScanStatus = 'running' | 'finished' | 'failed';

/** What the advisory feed can be matched against: distinct package versions, from how many scans. */
export interface InventorySize {
  versions: number;
  scans: number;
}

/** Counts distinct package versions in an inventory. */
export function inventorySize(perScan: InventoryEntry[][]): InventorySize {
  const seen = new Set<string>();
  for (const list of perScan) for (const e of list) seen.add(`${e.ecosystem}|${e.name.toLowerCase()}|${e.version}`);
  return { versions: seen.size, scans: perScan.filter((l) => l.length > 0).length };
}

/** One package version a dependency scan checked, kept so later advisories can be matched to it. */
export interface InventoryEntry {
  ecosystem: string;
  name: string;
  version: string;
  /** `exact`: pinned or locked. `lowest` / `newest`: the ends of a version range. */
  basis: 'exact' | 'lowest' | 'newest';
}

export interface ScanRecord {
  schema: 2;
  id: string;
  title: string;
  subtitle: string;
  description: string;
  sourceType: SourceType;
  sourceTarget: string;
  ranOn: RanOn;
  /** Wall-clock start, ISO 8601. */
  startedAt: string;
  /** Measured duration; while running, the time so far. */
  durationMs: number;
  status: ScanStatus;
  error?: string;
  stages: StageDef[];
  steps: Step[];
  findings: Finding[];
  checks: Check[];
  /** Dependency scans only: every package version that was checked. */
  inventory?: InventoryEntry[];
}

/** What the scan list shows without loading every step. */
export interface ScanSummary {
  id: string;
  title: string;
  sourceType: SourceType;
  sourceTarget: string;
  ranOn: RanOn;
  startedAt: string;
  durationMs: number;
  status: ScanStatus;
  findingCounts: Record<Severity, number>;
  /**
   * How many of those findings are accepted (see core/accepted.ts), so open = found - accepted.
   * A server fills it in; absent means none are known to be accepted.
   */
  acceptedCounts?: Record<Severity, number>;
  checkCounts: Record<CheckStatus, number>;
}

export interface AgentTokenSummary {
  id: string;
  label: string;
  platform: 'linux' | 'macos' | 'windows' | 'any';
  prefix: string;
  createdAtIso: string;
  lastSeenIso: string | null;
  lastHostname: string | null;
}

/** Incremental updates a running scan emits, in order. */
export type ScanEvent =
  { type: 'begin'; scan: ScanRecord } | { type: 'step'; step: Step } | { type: 'finding'; finding: Finding } | { type: 'check'; check: Check } | { type: 'end'; scan: ScanRecord };

export function summarizeScan(scan: ScanRecord): ScanSummary {
  const findingCounts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of scan.findings) findingCounts[f.severity] += 1;
  const checkCounts: Record<CheckStatus, number> = { passed: 0, failed: 0, 'not-checked': 0 };
  for (const c of scan.checks) checkCounts[c.status] += 1;
  return {
    id: scan.id,
    title: scan.title,
    sourceType: scan.sourceType,
    sourceTarget: scan.sourceTarget,
    ranOn: scan.ranOn,
    startedAt: scan.startedAt,
    durationMs: scan.durationMs,
    status: scan.status,
    findingCounts,
    checkCounts,
  };
}

export function isScanRecord(value: unknown): value is ScanRecord {
  if (!value || typeof value !== 'object') return false;
  const v = value as Partial<ScanRecord>;
  return v.schema === 2 && typeof v.id === 'string' && Array.isArray(v.steps) && Array.isArray(v.findings) && Array.isArray(v.checks) && Array.isArray(v.stages);
}
