import type { Check, Finding, ScanRecord, Severity, Step, StepKind } from '../core/types.ts';

/**
 * Everything the explorer draws is derived here from the scan record: positions from the tree
 * of steps, and what is visible from the playhead (milliseconds of the real scan).
 */

export interface LayoutNode {
  step: Step;
  x: number;
  y: number;
  /** Findings recorded on this step, worst first. */
  findings: Finding[];
  check: Check | null;
}

export interface Layout {
  nodes: LayoutNode[];
  byId: Map<string, LayoutNode>;
  children: Map<string, string[]>;
  lanes: number;
}

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

const recorded = (id: string) => Number(/\d+$/.exec(id)?.[0] ?? 0);

/** Newest first: the order findings arrive in while a scan plays out. Ties go worst first, then the later recorded. */
export function foundOrder(a: Finding, b: Finding): number {
  return b.atMs - a.atMs || SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || recorded(b.id) - recorded(a.id);
}

export function worstSeverity(findings: Finding[]): Severity | null {
  let best: Severity | null = null;
  for (const f of findings) if (!best || SEVERITY_RANK[f.severity] < SEVERITY_RANK[best]) best = f.severity;
  return best;
}

function hash(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

/** A stable pseudo-random number in [0, 1) for a string. */
function unit(key: string): number {
  return (hash(key) % 100_000) / 100_000;
}

/**
 * Lanes are the scan's stages, top to bottom. Across, steps keep the order of the tree (a
 * depth-first walk, children by start time), so a parent sits over the middle of its own
 * subtree and edges do not cross.
 */
export function computeLayout(scan: ScanRecord): Layout {
  const lanes = Math.max(1, scan.stages.length);
  const children = new Map<string, string[]>();
  const roots: Step[] = [];
  const stepById = new Map(scan.steps.map((s) => [s.id, s]));
  for (const s of scan.steps) {
    if (s.parentId && stepById.has(s.parentId)) children.set(s.parentId, [...(children.get(s.parentId) ?? []), s.id]);
    else roots.push(s);
  }
  for (const list of children.values()) list.sort((a, b) => (stepById.get(a)?.startMs ?? 0) - (stepById.get(b)?.startMs ?? 0));

  // Depth-first order; each step's span is the range of leaf positions under it.
  const order = new Map<string, number>();
  const span = new Map<string, [number, number]>();
  let leaf = 0;
  const visit = (id: string) => {
    order.set(id, order.size);
    const kids = children.get(id) ?? [];
    if (kids.length === 0) {
      span.set(id, [leaf, leaf]);
      leaf += 1;
      return;
    }
    for (const k of kids) visit(k);
    span.set(id, [span.get(kids[0])![0], span.get(kids[kids.length - 1])![1]]);
  };
  for (const r of roots.sort((a, b) => a.startMs - b.startMs)) visit(r.id);
  const leaves = Math.max(1, leaf);
  const center = (id: string) => {
    const [a, b] = span.get(id) ?? [0, 0];
    return leaves === 1 ? 0.5 : 0.06 + ((a + b) / 2 / (leaves - 1)) * 0.88;
  };

  const findingsByStep = new Map<string, Finding[]>();
  for (const f of scan.findings) findingsByStep.set(f.stepId, [...(findingsByStep.get(f.stepId) ?? []), f]);
  for (const list of findingsByStep.values()) list.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
  const checkByStep = new Map(scan.checks.map((c) => [c.stepId, c]));

  const byLane = new Map<number, Step[]>();
  for (const s of scan.steps) byLane.set(s.stage, [...(byLane.get(s.stage) ?? []), s]);

  const nodes: LayoutNode[] = [];
  for (const [lane, steps] of byLane) {
    const sorted = [...steps].sort((a, b) => (order.get(a.id) ?? 0) - (order.get(b.id) ?? 0));
    const count = sorted.length;
    const crowd = Math.min(1, count / 60);
    // A small tree uses the whole width, each step over its own subtree. A crowded lane leans
    // toward even spacing, so hundreds of checks do not pile up under a few busy parents.
    const evenShare = Math.min(0.62, count / 80);
    sorted.forEach((step, i) => {
      const even = count === 1 ? 0.5 : 0.06 + (i / (count - 1)) * 0.88;
      const x = count === 1 ? center(step.id) : even * evenShare + center(step.id) * (1 - evenShare);
      // Crowded lanes spread vertically into a band, so hundreds of checks stay visible.
      const wobble = (unit(step.id + scan.id) - 0.5) * (0.16 + 0.5 * crowd);
      const y = (lane + 0.5 + (count > 6 ? wobble : 0)) / lanes;
      nodes.push({ step, x: Math.min(0.97, Math.max(0.03, x)), y, findings: findingsByStep.get(step.id) ?? [], check: checkByStep.get(step.id) ?? null });
    });
  }
  return { nodes, byId: new Map(nodes.map((n) => [n.step.id, n])), children, lanes };
}

export interface LaneCount {
  total: number;
  done: number;
  running: number;
}

export interface ActivityItem {
  key: string;
  atMs: number;
  kind: 'start' | 'end' | 'finding';
  stepId: string;
  text: string;
  severity?: Severity;
  status?: Step['status'];
}

export interface Snapshot {
  playheadMs: number;
  lanes: LaneCount[];
  running: number;
  done: number;
  /** Steps that did work (not the scope marker, not checks): how many exist, ended, are in flight. */
  work: LaneCount;
  findings: Finding[];
  checks: { passed: number; failed: number; notChecked: number; total: number };
  severity: Record<Severity, number>;
  activity: ActivityItem[];
}

export function snapshotAt(scan: ScanRecord, playheadMs: number): Snapshot {
  const lanes: LaneCount[] = scan.stages.map(() => ({ total: 0, done: 0, running: 0 }));
  let running = 0;
  let done = 0;
  const work: LaneCount = { total: 0, done: 0, running: 0 };
  for (const s of scan.steps) {
    const lane = lanes[s.stage] ?? lanes[lanes.length - 1];
    const isWork = s.kind !== 'check' && s.kind !== 'scope';
    lane.total += 1;
    if (isWork) work.total += 1;
    if (s.startMs > playheadMs) continue;
    if (s.endMs !== null && s.endMs <= playheadMs) {
      done += 1;
      lane.done += 1;
      if (isWork) work.done += 1;
    } else {
      running += 1;
      lane.running += 1;
      if (isWork) work.running += 1;
    }
  }
  const findings = scan.findings.filter((f) => f.atMs <= playheadMs).sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || b.atMs - a.atMs);
  const severity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) severity[f.severity] += 1;
  const checks = { passed: 0, failed: 0, notChecked: 0, total: scan.checks.length };
  for (const c of scan.checks) {
    if (c.atMs > playheadMs) continue;
    if (c.status === 'passed') checks.passed += 1;
    else if (c.status === 'failed') checks.failed += 1;
    else checks.notChecked += 1;
  }
  return { playheadMs, lanes, running, done, work, findings, checks, severity, activity: activityAt(scan, playheadMs, 40) };
}

/** The findings the playhead has reached. */
export function findingsAt(findings: Finding[], playheadMs: number): Finding[] {
  return findings.filter((f) => f.atMs <= playheadMs);
}

/**
 * A step's status at the playhead: in flight until its end, then how it ended. A step that a later
 * finding marked reads as OK until the playhead reaches that finding.
 */
export function stepStatusAt(step: Step, findings: Finding[], playheadMs: number): Step['status'] {
  if (step.endMs === null || step.endMs > playheadMs) return 'running';
  if (step.status === 'finding' && !findings.some((f) => f.stepId === step.id && f.atMs <= playheadMs)) return 'ok';
  return step.status;
}

/** The newest things that happened up to the playhead: requests starting and ending, findings. */
export function activityAt(scan: ScanRecord, playheadMs: number, limit: number): ActivityItem[] {
  const items: ActivityItem[] = [];
  for (const s of scan.steps) {
    if (s.kind === 'check' || s.kind === 'scope') continue;
    if (s.startMs <= playheadMs) items.push({ key: `${s.id}-s`, atMs: s.startMs, kind: 'start', stepId: s.id, text: s.label });
    if (s.endMs !== null && s.endMs <= playheadMs && s.endMs > s.startMs)
      items.push({ key: `${s.id}-e`, atMs: s.endMs, kind: 'end', stepId: s.id, text: s.label, status: s.status });
  }
  for (const f of scan.findings) if (f.atMs <= playheadMs) items.push({ key: f.id, atMs: f.atMs, kind: 'finding', stepId: f.stepId, text: f.title, severity: f.severity });
  items.sort((a, b) => b.atMs - a.atMs || (a.kind === 'finding' ? -1 : 1));
  return items.slice(0, limit);
}

/** Replay speeds, as fractions of real time. */
/** One mark on the replay track: every finding that lands on the same spot, drawn once. */
export interface TrackTick {
  /** Position along the track, 0 to 100. */
  left: number;
  /** The worst severity among the findings at this spot. */
  severity: Severity;
  /** When the first of them was found; the mark lights up once the playhead reaches it. */
  atMs: number;
  count: number;
}

/**
 * Findings as marks on the replay track. Findings that fall within the same two-thousandth of
 * the track share one mark, colored by the worst of them: hundreds of findings from one lockfile
 * arrive in the same instant, and one mark each stacked their glows into a blob above the track.
 */
export function trackTicks(findings: Finding[], durationMs: number): TrackTick[] {
  const SLOTS = 2000;
  const rank = (s: Severity) => ['critical', 'high', 'medium', 'low'].indexOf(s);
  const bySlot = new Map<number, TrackTick>();
  for (const f of findings) {
    const share = durationMs > 0 ? Math.min(1, Math.max(0, f.atMs / durationMs)) : 0;
    const slot = Math.round(share * SLOTS);
    const tick = bySlot.get(slot);
    if (!tick) bySlot.set(slot, { left: (slot / SLOTS) * 100, severity: f.severity, atMs: f.atMs, count: 1 });
    else {
      tick.count += 1;
      tick.atMs = Math.min(tick.atMs, f.atMs);
      if (rank(f.severity) < rank(tick.severity)) tick.severity = f.severity;
    }
  }
  return [...bySlot.values()].sort((a, b) => a.left - b.left);
}

export const SPEEDS = [1, 0.25, 0.1, 0.025, 0.01] as const;

/** The speed that makes a replay last closest to about twelve seconds, never faster than real time. */
export function defaultSpeed(durationMs: number): number {
  const target = 12_000;
  let best: number = SPEEDS[0];
  let bestErr = Number.POSITIVE_INFINITY;
  for (const s of SPEEDS) {
    const err = Math.abs(Math.log(durationMs / s / target));
    if (err < bestErr) {
      best = s;
      bestErr = err;
    }
  }
  return best;
}

export function speedLabel(speed: number): string {
  return speed === 1 ? 'Real time' : `1/${Math.round(1 / speed)} speed`;
}

export function formatMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '0 ms';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(ms < 10_000 ? 2 : 1)} s`;
  // Round to whole seconds first, so 119.6 s reads "2 min 00 s", not "1 min 60 s".
  const total = Math.round(ms / 1000);
  const m = Math.floor(total / 60);
  const s = total % 60;
  return `${m} min ${String(s).padStart(2, '0')} s`;
}

/** The clock beside the scrubber: seconds with milliseconds, like T+1.234. */
export function formatClock(ms: number): string {
  // Whole milliseconds first, so 119,999.6 ms reads "2:00.000", not "1:60.000".
  const s = Math.round(Math.max(0, ms)) / 1000;
  return s < 60 ? `${s.toFixed(3)}` : `${Math.floor(s / 60)}:${(s % 60).toFixed(3).padStart(6, '0')}`;
}

export const KIND_LABEL: Record<StepKind, string> = {
  scope: 'Scope',
  dns: 'DNS',
  http: 'HTTP',
  tls: 'TLS',
  api: 'API',
  parse: 'Parse',
  host: 'Host',
  check: 'Check',
};
