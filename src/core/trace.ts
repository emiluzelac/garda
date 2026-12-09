import type { Check, CheckStatus, Finding, RanOn, ScanEvent, ScanRecord, SourceType, StageDef, Step, StepKind, StepStatus } from './types.ts';

export type FindingInput = Omit<Finding, 'id' | 'stepId' | 'atMs' | 'confidence'> & {
  confidence?: Finding['confidence'];
};

export interface StepInput {
  parent: Step | null;
  stage: number;
  kind: StepKind;
  label: string;
  detail?: string;
  target?: string;
}

export interface CheckInput {
  parent: Step;
  name: string;
  category: string;
  target: string;
  status: CheckStatus;
  note?: string;
  /** Required when the check failed and the failure is a security finding. */
  finding?: FindingInput;
  /** Defaults to the last stage. */
  stage?: number;
}

export interface RecorderOptions {
  id: string;
  sourceType: SourceType;
  sourceTarget: string;
  ranOn: RanOn;
  stages: StageDef[];
  title: string;
  subtitle?: string;
  description?: string;
  onEvent?: (event: ScanEvent) => void;
  /** Aborts every request the scan makes; the scan fails with this reason. */
  signal?: AbortSignal;
  /** Hard limit for the whole scan, in milliseconds. */
  deadlineMs?: number;
  /** Injectable clocks for tests. */
  now?: () => number;
  wallClock?: () => Date;
}

function defaultNow(): number {
  return globalThis.performance.now();
}

export function stage(code: number, label: string, description: string): StageDef {
  return { code: String(code).padStart(2, '0'), label, description };
}

/**
 * Records what a scan actually does, as it does it. Each scanner opens a step before a request
 * or a parse and closes it when the work ends, so durations and order come from the work itself.
 */
export class ScanRecorder {
  readonly signal: AbortSignal;
  private readonly now: () => number;
  private readonly t0: number;
  private readonly controller = new AbortController();
  private readonly deadlineTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly onEvent?: (event: ScanEvent) => void;
  private readonly record: ScanRecord;
  private seq = { step: 0, finding: 0, check: 0 };
  private readonly stepsWithFindings = new Set<string>();
  private closed = false;

  constructor(options: RecorderOptions) {
    this.now = options.now ?? defaultNow;
    this.t0 = this.now();
    this.onEvent = options.onEvent;
    const wall = options.wallClock?.() ?? new Date();
    this.record = {
      schema: 2,
      id: options.id,
      title: options.title,
      subtitle: options.subtitle ?? '',
      description: options.description ?? '',
      sourceType: options.sourceType,
      sourceTarget: options.sourceTarget,
      ranOn: options.ranOn,
      startedAt: wall.toISOString(),
      durationMs: 0,
      status: 'running',
      stages: options.stages,
      steps: [],
      findings: [],
      checks: [],
    };

    if (options.signal) {
      if (options.signal.aborted) this.controller.abort(options.signal.reason);
      else options.signal.addEventListener('abort', () => this.controller.abort(options.signal?.reason), { once: true });
    }
    if (options.deadlineMs && options.deadlineMs > 0) {
      const limit = options.deadlineMs;
      this.deadlineTimer = setTimeout(() => {
        this.controller.abort(new Error(`The scan stopped at its ${Math.round(limit / 1000)} s time limit.`));
      }, limit);
    }
    this.signal = this.controller.signal;
    this.emit({ type: 'begin', scan: this.snapshot() });
  }

  elapsed(): number {
    return Math.max(0, this.now() - this.t0);
  }

  setMeta(meta: Partial<Pick<ScanRecord, 'title' | 'subtitle' | 'description' | 'sourceTarget'>>): void {
    Object.assign(this.record, meta);
  }

  /** Opens a step. Close it with `end`. */
  step(input: StepInput): Step {
    this.assertOpen();
    const step: Step = {
      id: `s${++this.seq.step}`,
      parentId: input.parent?.id ?? null,
      stage: input.stage,
      kind: input.kind,
      label: input.label,
      detail: input.detail,
      target: input.target,
      startMs: round(this.elapsed()),
      endMs: null,
      status: 'running',
    };
    this.record.steps.push(step);
    this.emit({ type: 'step', step: { ...step } });
    return step;
  }

  end(step: Step, status: Exclude<StepStatus, 'running'>, patch?: { label?: string; detail?: string }): Step {
    if (step.endMs !== null) return step;
    step.endMs = round(this.elapsed());
    step.status = status === 'ok' && this.stepsWithFindings.has(step.id) ? 'finding' : status;
    if (patch?.label) step.label = patch.label;
    if (patch?.detail !== undefined) step.detail = patch.detail;
    this.emit({ type: 'step', step: { ...step } });
    return step;
  }

  /**
   * Runs `fn` inside a step: the step opens before and closes after, `error` if `fn` throws.
   * `statusOf` decides the closing status from the result (default `ok`).
   */
  async run<T>(input: StepInput, fn: (step: Step) => Promise<T>, statusOf?: (result: T) => Exclude<StepStatus, 'running'>): Promise<T> {
    const step = this.step(input);
    try {
      const result = await fn(step);
      this.end(step, statusOf ? statusOf(result) : 'ok');
      return result;
    } catch (err) {
      this.end(step, 'error', { detail: errorMessage(err) });
      throw err;
    }
  }

  /** Closes an already opened step when `promise` settles: `ok` (or `statusOf`) on success, `error` on failure. */
  async track<T>(step: Step, promise: Promise<T>, statusOf?: (result: T) => Exclude<StepStatus, 'running'>): Promise<T> {
    try {
      const result = await promise;
      this.end(step, statusOf ? statusOf(result) : 'ok');
      return result;
    } catch (err) {
      this.end(step, 'error', { detail: errorMessage(err) });
      throw err;
    }
  }

  /** Records a finding on an existing step and marks the step as having found something. */
  finding(step: Step, input: FindingInput): Finding {
    const finding: Finding = {
      ...input,
      confidence: input.confidence ?? 'confirmed',
      id: `f${++this.seq.finding}`,
      stepId: step.id,
      atMs: round(this.elapsed()),
    };
    this.record.findings.push(finding);
    this.stepsWithFindings.add(step.id);
    this.emit({ type: 'finding', finding: { ...finding } });
    if (step.status !== 'running' && step.status !== 'finding') {
      step.status = 'finding';
      this.emit({ type: 'step', step: { ...step } });
    }
    return finding;
  }

  /**
   * Records one evaluated check as its own step. A check reads data an earlier step fetched, so it
   * takes as long as the evaluation itself: start and end are the same moment.
   */
  check(input: CheckInput): Check {
    this.assertOpen();
    const stageIndex = input.stage ?? this.record.stages.length - 1;
    const at = round(this.elapsed());
    const stepStatus: StepStatus = input.status === 'passed' ? 'ok' : input.status === 'failed' ? (input.finding ? 'finding' : 'error') : 'skipped';
    const step: Step = {
      id: `s${++this.seq.step}`,
      parentId: input.parent.id,
      stage: stageIndex,
      kind: 'check',
      label: input.name,
      detail: input.note,
      target: input.target,
      startMs: at,
      endMs: at,
      status: stepStatus,
    };
    this.record.steps.push(step);
    this.emit({ type: 'step', step: { ...step } });

    let findingId: string | undefined;
    if (input.status === 'failed' && input.finding) {
      const finding: Finding = {
        ...input.finding,
        confidence: input.finding.confidence ?? 'confirmed',
        id: `f${++this.seq.finding}`,
        stepId: step.id,
        atMs: at,
      };
      this.record.findings.push(finding);
      this.emit({ type: 'finding', finding: { ...finding } });
      findingId = finding.id;
    }

    const check: Check = {
      id: `c${++this.seq.check}`,
      stepId: step.id,
      atMs: at,
      name: input.name,
      category: input.category,
      target: input.target,
      status: input.status,
      note: input.note,
      findingId,
    };
    this.record.checks.push(check);
    this.emit({ type: 'check', check: { ...check } });
    return check;
  }

  /** Closes the scan. Steps still open are closed as skipped at this moment. */
  finish(): ScanRecord {
    return this.close('finished');
  }

  /** Closes the scan as failed, keeping everything recorded so far. */
  fail(err: unknown): ScanRecord {
    return this.close('failed', errorMessage(err));
  }

  snapshot(): ScanRecord {
    return {
      ...this.record,
      // Once closed, the duration is the measured one, not the time since the scan began.
      durationMs: this.closed ? this.record.durationMs : round(this.elapsed()),
      stages: [...this.record.stages],
      steps: this.record.steps.map((s) => ({ ...s })),
      findings: this.record.findings.map((f) => ({ ...f })),
      checks: this.record.checks.map((c) => ({ ...c })),
    };
  }

  private close(status: 'finished' | 'failed', error?: string): ScanRecord {
    if (!this.closed) {
      this.closed = true;
      if (this.deadlineTimer) clearTimeout(this.deadlineTimer);
      const endAt = round(this.elapsed());
      for (const step of this.record.steps) {
        if (step.endMs === null) {
          step.endMs = endAt;
          step.status = status === 'failed' ? 'error' : 'skipped';
          // A step cut short by the scan's failure says why, unless it already says something.
          if (status === 'failed' && error && !step.detail) step.detail = error;
        }
      }
      this.record.durationMs = endAt;
      this.record.status = status;
      if (error) this.record.error = error;
      this.emit({ type: 'end', scan: this.snapshot() });
    }
    return this.snapshot();
  }

  private assertOpen(): void {
    if (this.closed) throw new Error('This scan has already ended.');
    if (this.signal.aborted) throw abortReason(this.signal);
  }

  private emit(event: ScanEvent): void {
    try {
      this.onEvent?.(event);
    } catch {
      // A listener's failure must never change the scan.
    }
  }
}

function round(ms: number): number {
  return Math.round(ms * 100) / 100;
}

export function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (typeof err === 'string') return err;
  return 'Unknown error';
}

export function abortReason(signal: AbortSignal): Error {
  const reason = signal.reason;
  if (reason instanceof Error) return reason;
  return new Error(typeof reason === 'string' ? reason : 'The scan was canceled.');
}
