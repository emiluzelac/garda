import crypto from 'node:crypto';
import { applyScanEvent, sanitizeScanEvent, sanitizeScanRecord } from '../core/events.ts';
import { stage } from '../core/trace.ts';
import type { ScanEvent, ScanRecord, ScanSummary, SourceType } from '../core/types.ts';
import { LimitError, type Store } from './store.ts';

export type ServerMessage =
  | { type: 'hello'; running: ScanRecord[] }
  | { type: 'scan-events'; scanId: string; events: ScanEvent[] }
  | { type: 'scan-saved'; summary: ScanSummary }
  | { type: 'scan-deleted'; scanId: string }
  | { type: 'agents-changed' }
  | { type: 'accepted-changed' };

interface Job {
  id: string;
  record: ScanRecord | null;
  controller: AbortController;
  pending: ScanEvent[];
}

interface AgentSession {
  scanId: string;
  agentId: string;
  /** A waiting record from the moment the scan is opened, so it shows as running and can be stopped; then the agent's own. */
  record: ScanRecord;
  /** True once the agent's begin event has arrived. */
  begun: boolean;
  lastSeen: number;
}

/** What became of a batch of agent events: taken, refused because the scan was stopped in Garda, or no such scan for this token. */
export type AgentUpload = 'accepted' | 'stopped' | 'unknown';

const AGENT_TIMEOUT_MS = 10 * 60_000;

const ID_PREFIX: Record<SourceType, string> = {
  web: 'web',
  dependencies: 'dep',
  package: 'pkg',
  github: 'gh',
  dns: 'dns',
  advisories: 'adv',
  agent: 'agent',
};

export function newScanId(type: SourceType): string {
  return `${ID_PREFIX[type]}-${Date.now().toString(36)}-${crypto.randomBytes(4).toString('hex')}`;
}

/**
 * Runs scans on the server and relays their events to every signed-in browser, batched every
 * 50 ms. Agent scans arrive the same way, after their events are checked.
 */
export class Jobs {
  private readonly jobs = new Map<string, Job>();
  private readonly agents = new Map<string, AgentSession>();
  /** Agent scans stopped from the app, remembered so the agent's next upload learns why it is refused. */
  private readonly stopped = new Map<string, { agentId: string; at: number }>();
  /** Scan records being written, which shutdown waits for. */
  private readonly writes = new Set<Promise<unknown>>();
  /** Finished scans whose records are being written: no longer running, not yet in the store. */
  private readonly saving = new Map<string, ScanRecord>();
  private closing = false;
  private readonly listeners = new Set<(msg: ServerMessage) => void>();
  private flushTimer: ReturnType<typeof setInterval>;
  readonly maxConcurrent: number;

  constructor(
    private readonly store: Store,
    maxConcurrent = 4
  ) {
    this.maxConcurrent = maxConcurrent;
    this.flushTimer = setInterval(() => {
      this.flush();
      this.expireAgents();
    }, 50);
    this.flushTimer.unref?.();
  }

  subscribe(fn: (msg: ServerMessage) => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  broadcast(msg: ServerMessage): void {
    for (const fn of this.listeners) {
      try {
        fn(msg);
      } catch {
        // one broken socket must not stop the others
      }
    }
  }

  running(): ScanRecord[] {
    return [...this.jobs.values(), ...this.agents.values()].map((j) => j.record).filter((r): r is ScanRecord => r !== null);
  }

  /** Finished scans whose records are still being written. */
  savingNow(): ScanRecord[] {
    return [...this.saving.values()];
  }

  get(id: string): ScanRecord | null {
    return this.jobs.get(id)?.record ?? this.agents.get(id)?.record ?? this.saving.get(id) ?? null;
  }

  busy(): boolean {
    return this.jobs.size >= this.maxConcurrent;
  }

  /** True once shutdown has begun; no new scan may start. */
  isClosing(): boolean {
    return this.closing;
  }

  cancel(id: string): boolean {
    const job = this.jobs.get(id);
    if (job) {
      job.controller.abort(new Error('Canceled.'));
      return true;
    }
    const session = this.agents.get(id);
    if (!session) return false;
    // The agent cannot be reached from here; the answer to its next upload tells it to stop.
    this.agents.delete(id);
    this.stopped.set(id, { agentId: session.agentId, at: Date.now() });
    this.closeAgentScan(session, 'Canceled.');
    return true;
  }

  /**
   * Starts a scan. Resolves once the scan has begun (so input errors thrown before the first
   * event reach the caller as a rejection) and keeps running in the background.
   */
  start(id: string, run: (hooks: { onEvent: (e: ScanEvent) => void; signal: AbortSignal }) => Promise<ScanRecord>): Promise<void> {
    const job: Job = { id, record: null, controller: new AbortController(), pending: [] };
    this.jobs.set(id, job);
    let begun!: () => void;
    const begin = new Promise<void>((resolve) => {
      begun = resolve;
    });
    const onEvent = (event: ScanEvent) => {
      job.record = applyScanEvent(job.record, event);
      if (event.type === 'end') return; // the saved record goes out as scan-saved
      job.pending.push(event);
      if (event.type === 'begin') begun();
    };
    const done = run({ onEvent, signal: job.controller.signal })
      .then(async (scan) => {
        this.flushJob(job);
        const saved = this.save(scan);
        this.jobs.delete(id);
        this.broadcast({ type: 'scan-saved', summary: await saved });
      })
      .catch((err) => {
        this.jobs.delete(id);
        if (job.record) console.error(`Scan ${id} could not be saved:`, err);
        throw err;
      });
    this.track(done);
    return Promise.race([begin, done]);
  }

  // --- agents --------------------------------------------------------------------------------

  /** Opens a scan for an agent. It shows as running at once, so every scan that holds one of the token's three places can be seen and stopped. */
  openAgentScan(agentId: string, hostname: string): string {
    const active = [...this.agents.values()].filter((s) => s.agentId === agentId).length;
    if (active >= 3) throw new LimitError('This agent token already has three scans running.', 429);
    const scanId = newScanId('agent');
    const record = waitingRecord(scanId, hostname);
    this.agents.set(scanId, { scanId, agentId, record, begun: false, lastSeen: Date.now() });
    this.broadcast({ type: 'scan-events', scanId, events: [{ type: 'begin', scan: record }] });
    return scanId;
  }

  /** Applies a batch of agent events. */
  async agentEvents(scanId: string, agentId: string, rawEvents: unknown[]): Promise<AgentUpload> {
    const session = this.agents.get(scanId);
    if (!session || session.agentId !== agentId) return this.stopped.get(scanId)?.agentId === agentId ? 'stopped' : 'unknown';
    session.lastSeen = Date.now();
    const forced = { id: scanId, sourceType: 'agent' as const, ranOn: 'agent' as const };
    const accepted: ScanEvent[] = [];
    for (const raw of rawEvents.slice(0, 2000)) {
      const stageCount = session.begun ? session.record.stages.length : 12;
      const event = sanitizeScanEvent(raw, stageCount, forced);
      if (!event) continue;
      if (event.type !== 'begin' && !session.begun) continue;
      if (event.type === 'end') {
        const saved = this.save(sanitizeScanRecord(event.scan, forced));
        this.agents.delete(scanId);
        if (accepted.length) this.broadcast({ type: 'scan-events', scanId, events: accepted });
        this.broadcast({ type: 'scan-saved', summary: await saved });
        return 'accepted';
      }
      if (event.type === 'begin') session.begun = true;
      session.record = applyScanEvent(session.record, event) ?? session.record;
      accepted.push(event);
    }
    if (accepted.length) this.broadcast({ type: 'scan-events', scanId, events: accepted });
    return 'accepted';
  }

  /** Saves what an agent scan recorded so far, even nothing, as a failed scan with `error`. */
  private closeAgentScan(session: AgentSession, error: string): void {
    // Before its begin, the scan has lasted from its opening until now.
    const durationMs = session.begun ? session.record.durationMs : Date.now() - Date.parse(session.record.startedAt);
    const failed = sanitizeScanRecord({ ...session.record, durationMs, status: 'failed', error }, { id: session.scanId, sourceType: 'agent', ranOn: 'agent' });
    this.save(failed)
      .then((summary) => this.broadcast({ type: 'scan-saved', summary }))
      .catch((err) => console.error(`Scan ${session.scanId} could not be saved:`, err));
  }

  /** Writes a finished scan's record. Until it is written, `get` still answers with it, so the scan never reads as missing. */
  private save(scan: ScanRecord): Promise<ScanSummary> {
    this.saving.set(scan.id, scan);
    const write = this.store.saveScan(scan).finally(() => {
      if (this.saving.get(scan.id) === scan) this.saving.delete(scan.id);
    });
    this.track(write);
    return write;
  }

  private expireAgents(now = Date.now()): void {
    for (const session of this.agents.values()) {
      if (now - session.lastSeen < AGENT_TIMEOUT_MS) continue;
      this.agents.delete(session.scanId);
      this.closeAgentScan(session, 'The agent stopped reporting.');
    }
    for (const [scanId, { at }] of this.stopped) if (now - at >= AGENT_TIMEOUT_MS) this.stopped.delete(scanId);
  }

  private track(write: Promise<unknown>): void {
    const settled = write.catch(() => undefined);
    this.writes.add(settled);
    void settled.then(() => this.writes.delete(settled));
  }

  // --- batching ------------------------------------------------------------------------------

  private flushJob(job: Job): void {
    if (!job.pending.length) return;
    const events = job.pending;
    job.pending = [];
    this.broadcast({ type: 'scan-events', scanId: job.id, events });
  }

  private flush(): void {
    for (const job of this.jobs.values()) this.flushJob(job);
  }

  /**
   * Stops taking scans, aborts the running ones and waits up to `waitMs` for their records (each
   * saved as failed, with what it recorded so far) to be written. Open machine scans are saved the
   * same way: their agents cannot report to a server that is gone.
   */
  async close(waitMs = 4000): Promise<void> {
    this.closing = true;
    for (const job of this.jobs.values()) job.controller.abort(new Error('The server is shutting down.'));
    for (const session of [...this.agents.values()]) {
      this.agents.delete(session.scanId);
      this.closeAgentScan(session, 'The server is shutting down.');
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    const limit = new Promise<void>((resolve) => {
      timer = setTimeout(resolve, waitMs);
    });
    await Promise.race([Promise.all(this.writes), limit]);
    clearTimeout(timer);
    clearInterval(this.flushTimer);
  }
}

/** What an agent scan shows from its opening until the agent's own begin event replaces it. */
function waitingRecord(scanId: string, hostname: string): ScanRecord {
  return sanitizeScanRecord(
    {
      schema: 2,
      id: scanId,
      title: hostname,
      subtitle: 'Machine agent',
      description: 'The agent opened this scan and has not sent its first results yet.',
      startedAt: new Date().toISOString(),
      durationMs: 0,
      status: 'running',
      stages: [stage(0, 'Scope', 'This machine')],
      steps: [],
      sourceTarget: hostname,
    },
    { id: scanId, sourceType: 'agent', ranOn: 'agent' }
  );
}
