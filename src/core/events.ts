import {
  type Check,
  type CheckStatus,
  type CvssRating,
  type Finding,
  type InventoryEntry,
  type RanOn,
  type ScanEvent,
  type ScanRecord,
  SEVERITIES,
  type Severity,
  type SourceType,
  type StageDef,
  type Step,
  type StepKind,
  type StepStatus,
} from './types.ts';
import { ECOSYSTEMS } from './catalog.ts';

/**
 * Applies one event to a scan being followed live. Pure: returns a new record and leaves the old
 * one untouched, so React state and the server's job table can share it.
 */
export function applyScanEvent(current: ScanRecord | null, event: ScanEvent): ScanRecord | null {
  switch (event.type) {
    case 'begin':
    case 'end':
      return event.scan;
    case 'step': {
      if (!current) return current;
      const i = current.steps.findIndex((s) => s.id === event.step.id);
      const steps = i === -1 ? [...current.steps, event.step] : current.steps.map((s, j) => (j === i ? event.step : s));
      return { ...current, steps, durationMs: Math.max(current.durationMs, event.step.endMs ?? event.step.startMs) };
    }
    case 'finding':
      if (!current || current.findings.some((f) => f.id === event.finding.id)) return current;
      return { ...current, findings: [...current.findings, event.finding] };
    case 'check':
      if (!current || current.checks.some((c) => c.id === event.check.id)) return current;
      return { ...current, checks: [...current.checks, event.check] };
    default:
      return current;
  }
}

// ---------------------------------------------------------------------------------------------
// Validation for records that arrive from outside: an agent, an import, or browser storage.
// Every string is capped, every enum checked, every reference must point at something real.
// ---------------------------------------------------------------------------------------------

export class ScanValidationError extends Error {}

const STEP_KINDS: StepKind[] = ['scope', 'dns', 'http', 'tls', 'api', 'parse', 'host', 'check'];
const STEP_STATUSES: StepStatus[] = ['running', 'ok', 'finding', 'skipped', 'error'];
const CHECK_STATUSES: CheckStatus[] = ['passed', 'failed', 'not-checked'];
const SOURCE_TYPES: SourceType[] = ['web', 'dependencies', 'package', 'github', 'dns', 'advisories', 'agent'];
const RAN_ON: RanOn[] = ['browser', 'server', 'agent'];
const MAX_MS = 60 * 60 * 1000;

export const LIMITS = { stages: 12, steps: 20_000, findings: 5_000, checks: 20_000, inventory: 20_000 };

function str(value: unknown, max: number, fallback = ''): string {
  if (typeof value !== 'string') return fallback;
  // Control characters other than tab and newline have no place in scan text.
  // eslint-disable-next-line no-control-regex
  return value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').slice(0, max);
}

function optStr(value: unknown, max: number): string | undefined {
  const s = str(value, max);
  return s ? s : undefined;
}

function ms(value: unknown): number {
  const n = typeof value === 'number' ? value : Number.NaN;
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.min(Math.round(n * 100) / 100, MAX_MS);
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[], fallback: T): T {
  return allowed.includes(value as T) ? (value as T) : fallback;
}

function httpUrl(value: unknown): string | undefined {
  const s = str(value, 500);
  if (!s) return undefined;
  try {
    const u = new URL(s);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.href : undefined;
  } catch {
    return undefined;
  }
}

function idOf(value: unknown, prefix: string): string | null {
  return typeof value === 'string' && new RegExp(`^${prefix}\\d{1,7}$`).test(value) ? value : null;
}

export function sanitizeStage(raw: unknown): StageDef {
  const r = (raw ?? {}) as Record<string, unknown>;
  return { code: str(r.code, 4, '00'), label: str(r.label, 40, 'Stage'), description: str(r.description, 200) };
}

export function sanitizeStep(raw: unknown, stageCount: number, finished: boolean): Step | null {
  const r = (raw ?? {}) as Record<string, unknown>;
  const id = idOf(r.id, 's');
  if (!id) return null;
  const startMs = ms(r.startMs);
  let endMs: number | null = r.endMs === null || r.endMs === undefined ? null : Math.max(startMs, ms(r.endMs));
  let status = oneOf(r.status, STEP_STATUSES, 'skipped');
  if (finished && (endMs === null || status === 'running')) {
    endMs = endMs ?? startMs;
    status = status === 'running' ? 'skipped' : status;
  }
  const stage = Number.isInteger(r.stage) ? Math.min(Math.max(0, r.stage as number), Math.max(0, stageCount - 1)) : 0;
  return {
    id,
    parentId: idOf(r.parentId, 's'),
    stage,
    kind: oneOf(r.kind, STEP_KINDS, 'host'),
    label: str(r.label, 300, 'Step'),
    detail: optStr(r.detail, 1000),
    target: optStr(r.target, 300),
    startMs,
    endMs,
    status,
  };
}

function sanitizeCvss(raw: unknown): CvssRating | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const r = raw as Record<string, unknown>;
  const score = typeof r.score === 'number' && r.score >= 0 && r.score <= 10 ? r.score : null;
  const version = oneOf(r.version, ['3.0', '3.1', '4.0'] as const, '3.1');
  const vector = str(r.vector, 200);
  return score === null || !vector ? undefined : { version, vector, score };
}

export function sanitizeFinding(raw: unknown): Finding | null {
  const r = (raw ?? {}) as Record<string, unknown>;
  const id = idOf(r.id, 'f');
  const stepId = idOf(r.stepId, 's');
  if (!id || !stepId) return null;
  return {
    id,
    stepId,
    atMs: ms(r.atMs),
    title: str(r.title, 300, 'Finding'),
    severity: oneOf<Severity>(r.severity, SEVERITIES, 'medium'),
    category: str(r.category, 80, 'General'),
    description: str(r.description, 2000),
    evidence: str(r.evidence, 2000),
    remediation: str(r.remediation, 1000),
    target: str(r.target, 300),
    referenceId: optStr(r.referenceId, 80),
    referenceUrl: httpUrl(r.referenceUrl),
    cvss: sanitizeCvss(r.cvss),
    confidence: oneOf(r.confidence, ['confirmed', 'likely'] as const, 'confirmed'),
  };
}

export function sanitizeCheck(raw: unknown): Check | null {
  const r = (raw ?? {}) as Record<string, unknown>;
  const id = idOf(r.id, 'c');
  const stepId = idOf(r.stepId, 's');
  if (!id || !stepId) return null;
  return {
    id,
    stepId,
    atMs: ms(r.atMs),
    name: str(r.name, 300, 'Check'),
    category: str(r.category, 80, 'General'),
    target: str(r.target, 300),
    status: oneOf(r.status, CHECK_STATUSES, 'not-checked'),
    note: optStr(r.note, 1000),
    findingId: idOf(r.findingId, 'f') ?? undefined,
  };
}

function sanitizeInventory(raw: unknown): InventoryEntry[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: InventoryEntry[] = [];
  for (const item of raw.slice(0, LIMITS.inventory)) {
    const r = (item ?? {}) as Record<string, unknown>;
    const ecosystem = ECOSYSTEMS.find((e) => e === r.ecosystem);
    const name = str(r.name, 214);
    const version = str(r.version, 100);
    if (!ecosystem || !name || !version) continue;
    out.push({ ecosystem, name, version, basis: oneOf(r.basis, ['exact', 'lowest', 'newest'] as const, 'exact') });
  }
  return out;
}

export interface ForcedIdentity {
  id?: string;
  sourceType?: SourceType;
  ranOn?: RanOn;
}

/**
 * Rebuilds a scan record from untrusted JSON. Drops anything that references a step, finding or
 * check that does not exist, closes steps left running in a finished scan, and caps every list.
 * Throws when the value is not a scan record at all.
 */
export function sanitizeScanRecord(raw: unknown, forced: ForcedIdentity = {}): ScanRecord {
  if (!raw || typeof raw !== 'object') throw new ScanValidationError('Not a scan record.');
  const r = raw as Record<string, unknown>;
  if (r.schema !== 2) throw new ScanValidationError('This file is not a Garda scan (schema 2).');
  if (!Array.isArray(r.steps) || !Array.isArray(r.stages)) throw new ScanValidationError('The scan has no steps.');

  const status = oneOf(r.status, ['running', 'finished', 'failed'] as const, 'failed');
  const finished = status !== 'running';
  const stages = (r.stages as unknown[]).slice(0, LIMITS.stages).map(sanitizeStage);
  if (stages.length === 0) throw new ScanValidationError('The scan has no stages.');

  const steps: Step[] = [];
  const stepIds = new Set<string>();
  for (const item of (r.steps as unknown[]).slice(0, LIMITS.steps)) {
    const step = sanitizeStep(item, stages.length, finished);
    if (!step || stepIds.has(step.id)) continue;
    // A parent must be recorded before its children.
    if (step.parentId && !stepIds.has(step.parentId)) step.parentId = null;
    stepIds.add(step.id);
    steps.push(step);
  }

  const findings: Finding[] = [];
  const findingIds = new Set<string>();
  for (const item of (Array.isArray(r.findings) ? r.findings : []).slice(0, LIMITS.findings)) {
    const f = sanitizeFinding(item);
    if (!f || findingIds.has(f.id) || !stepIds.has(f.stepId)) continue;
    findingIds.add(f.id);
    findings.push(f);
  }

  const checks: Check[] = [];
  const checkIds = new Set<string>();
  for (const item of (Array.isArray(r.checks) ? r.checks : []).slice(0, LIMITS.checks)) {
    const c = sanitizeCheck(item);
    if (!c || checkIds.has(c.id) || !stepIds.has(c.stepId)) continue;
    if (c.findingId && !findingIds.has(c.findingId)) c.findingId = undefined;
    checkIds.add(c.id);
    checks.push(c);
  }

  const startedAt = typeof r.startedAt === 'string' && !Number.isNaN(Date.parse(r.startedAt)) ? new Date(r.startedAt).toISOString() : new Date().toISOString();
  const lastEnd = steps.reduce((m, s) => Math.max(m, s.endMs ?? s.startMs), 0);
  const id = forced.id ?? (typeof r.id === 'string' && /^[a-z]{2,12}-[a-z0-9-]{4,64}$/.test(r.id) ? r.id : null);
  if (!id) throw new ScanValidationError('The scan has no valid id.');

  return {
    schema: 2,
    id,
    title: str(r.title, 200, 'Untitled scan'),
    subtitle: str(r.subtitle, 300),
    description: str(r.description, 1000),
    sourceType: forced.sourceType ?? oneOf(r.sourceType, SOURCE_TYPES, 'dependencies'),
    sourceTarget: str(r.sourceTarget, 300),
    ranOn: forced.ranOn ?? oneOf(r.ranOn, RAN_ON, 'browser'),
    startedAt,
    durationMs: Math.max(ms(r.durationMs), lastEnd),
    status,
    error: optStr(r.error, 500),
    stages,
    steps,
    findings,
    checks,
    inventory: sanitizeInventory(r.inventory),
  };
}

/** Checks one live event from an agent before it is shown to anyone. */
export function sanitizeScanEvent(raw: unknown, stageCount: number, forced: ForcedIdentity): ScanEvent | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  switch (r.type) {
    case 'begin':
    case 'end': {
      try {
        return { type: r.type, scan: sanitizeScanRecord(r.scan, forced) };
      } catch {
        return null;
      }
    }
    case 'step': {
      const step = sanitizeStep(r.step, stageCount, false);
      return step ? { type: 'step', step } : null;
    }
    case 'finding': {
      const finding = sanitizeFinding(r.finding);
      return finding ? { type: 'finding', finding } : null;
    }
    case 'check': {
      const check = sanitizeCheck(r.check);
      return check ? { type: 'check', check } : null;
    }
    default:
      return null;
  }
}
