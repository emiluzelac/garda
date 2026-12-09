import crypto from 'node:crypto';
import { applyScanEvent, sanitizeScanEvent, sanitizeScanRecord } from '../core/events.ts';
import type { ScanEvent, ScanRecord, ScanSummary, SourceType } from '../core/types.ts';
import type { Store } from './store.ts';

export type ServerMessage =
  | { type: 'hello'; running: ScanRecord[] }
  | { type: 'scan-events'; scanId: string; events: ScanEvent[] }
  | { type: 'scan-saved'; summary: ScanSummary }
  | { type: 'scan-deleted'; scanId: string }
  | { type: 'agents-changed' };

interface Job {
  id: string;
  record: ScanRecord | null;
  controller: AbortController;
  pending: ScanEvent[];
}

interface AgentSession {
  scanId: string;
  agentId: string;
  record: ScanRecord | null;
  lastSeen: number;
}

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

  get(id: string): ScanRecord | null {
    return this.jobs.get(id)?.record ?? this.agents.get(id)?.record ?? null;
  }

  busy(): boolean {
    return this.jobs.size >= this.maxConcurrent;
  }

  cancel(id: string): boolean {
    const job = this.jobs.get(id);
    if (!job) return false;
    job.controller.abort(new Error('Canceled.'));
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
        this.jobs.delete(id);
        const summary = await this.store.saveScan(scan);
        this.broadcast({ type: 'scan-saved', summary });
      })
      .catch((err) => {
        this.jobs.delete(id);
        if (job.record) console.error(`Scan ${id} could not be saved:`, err);
        throw err;
      });
    return Promise.race([begin, done]);
  }

  // --- agents --------------------------------------------------------------------------------

  openAgentScan(agentId: string): string {
    const active = [...this.agents.values()].filter((s) => s.agentId === agentId).length;
    if (active >= 3) throw new Error('This agent token already has three scans running.');
    const scanId = newScanId('agent');
    this.agents.set(scanId, { scanId, agentId, record: null, lastSeen: Date.now() });
    return scanId;
  }

  /** Applies a batch of agent events. Returns false when the scan is not this agent's. */
  async agentEvents(scanId: string, agentId: string, rawEvents: unknown[]): Promise<boolean> {
    const session = this.agents.get(scanId);
    if (!session || session.agentId !== agentId) return false;
    session.lastSeen = Date.now();
    const forced = { id: scanId, sourceType: 'agent' as const, ranOn: 'agent' as const };
    const accepted: ScanEvent[] = [];
    for (const raw of rawEvents.slice(0, 2000)) {
      const stageCount = session.record?.stages.length ?? 12;
      const event = sanitizeScanEvent(raw, stageCount, forced);
      if (!event) continue;
      if (event.type !== 'begin' && !session.record) continue;
      if (event.type === 'end') {
        this.agents.delete(scanId);
        if (accepted.length) this.broadcast({ type: 'scan-events', scanId, events: accepted });
        const summary = await this.store.saveScan(sanitizeScanRecord(event.scan, forced));
        this.broadcast({ type: 'scan-saved', summary });
        return true;
      }
      session.record = applyScanEvent(session.record, event);
      accepted.push(event);
    }
    if (accepted.length) this.broadcast({ type: 'scan-events', scanId, events: accepted });
    return true;
  }

  private expireAgents(now = Date.now()): void {
    for (const session of this.agents.values()) {
      if (now - session.lastSeen < 10 * 60_000) continue;
      this.agents.delete(session.scanId);
      if (!session.record) continue;
      const failed = sanitizeScanRecord(
        { ...session.record, status: 'failed', error: 'The agent stopped reporting.' },
        { id: session.scanId, sourceType: 'agent', ranOn: 'agent' }
      );
      void this.store.saveScan(failed).then((summary) => this.broadcast({ type: 'scan-saved', summary }));
    }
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

  close(): void {
    clearInterval(this.flushTimer);
    for (const job of this.jobs.values()) job.controller.abort(new Error('The server is shutting down.'));
  }
}
