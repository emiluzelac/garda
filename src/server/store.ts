import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { type AcceptedFinding, acceptedCounts, cleanReason, makeAccepted, MAX_ACCEPTED, MAX_REASON, MIN_REASON, sanitizeAccepted } from '../core/accepted.ts';
import { sanitizeScanRecord } from '../core/events.ts';
import { addressKey, runOrder } from '../core/routes.ts';
import { type AgentTokenSummary, type InventoryEntry, type ScanRecord, type ScanSummary, summarizeScan } from '../core/types.ts';

/**
 * Everything Garda keeps on disk, under one data directory:
 *
 *   workspace.json   passcode hash, session generation, agent tokens (hashed)
 *   session.key      the key that signs session cookies (made on first start, 0600)
 *   scans/<id>.json  one file per scan
 *   index.json       the scan list, rebuilt from scans/ when missing
 *   accepted.json    findings someone accepted, each with its reason
 */

interface StoredAgentToken extends AgentTokenSummary {
  tokenHash: string;
}

interface Workspace {
  passcodeHash: string | null;
  /** Bumped when the passcode changes, which signs every session out. */
  sessionGeneration: number;
  agentTokens: StoredAgentToken[];
}

interface IndexEntry extends ScanSummary {
  hasInventory: boolean;
  /** When the scan reached this server; an import arrives when it is imported. Older indexes lack it. */
  savedAt?: string;
}

/** How old a scan is to this server: from its arrival, or its start when that was never recorded. */
const arrival = (e: IndexEntry) => e.savedAt ?? e.startedAt;

/**
 * The scans to delete to get back to `max`: earlier runs of something scanned more than once go
 * first, the latest scan of each address only when there are no earlier runs left, and within each
 * group the one that arrived first. Never `keep`, the scan just saved.
 */
export function pruneOrder(entries: IndexEntry[], max: number, keep: string): string[] {
  const excess = entries.length - max;
  if (excess <= 0) return [];
  const latest = new Map<string, IndexEntry>();
  for (const e of entries) {
    const key = addressKey(e);
    const seen = latest.get(key);
    if (!seen || runOrder(seen, e) < 0) latest.set(key, e);
  }
  const isLatest = (e: IndexEntry) => latest.get(addressKey(e)) === e;
  return entries
    .filter((e) => e.id !== keep)
    .sort((a, b) => Number(isLatest(a)) - Number(isLatest(b)) || arrival(a).localeCompare(arrival(b)) || a.id.localeCompare(b.id))
    .slice(0, excess)
    .map((e) => e.id);
}

const MAX_SCANS = 1000;
const SCAN_ID = /^[a-z]{2,12}-[a-z0-9-]{4,64}$/;

/** A request refused because a limit is reached; the API answers with `status` and the message. */
export class LimitError extends Error {
  constructor(
    message: string,
    readonly status: 409 | 429
  ) {
    super(message);
  }
}

export class Store {
  private readonly scansDir: string;
  private index: IndexEntry[] | null = null;
  private workspace: Workspace | null = null;
  private accepted: AcceptedFinding[] | null = null;
  private chain: Promise<unknown> = Promise.resolve();
  /** The last arrival time given out, so two scans saved in one millisecond still arrive in order. */
  private lastArrival = 0;

  constructor(
    readonly dataDir: string,
    private readonly maxScans = MAX_SCANS
  ) {
    this.scansDir = path.join(dataDir, 'scans');
  }

  /** Runs `fn` after every earlier write has settled. A failed write never blocks later ones. */
  private locked<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.chain.then(fn, fn);
    this.chain = run.catch(() => undefined);
    return run;
  }

  async init(): Promise<void> {
    await fs.mkdir(this.scansDir, { recursive: true, mode: 0o700 });
    await this.loadWorkspace();
    await this.loadAccepted();
    await this.loadIndex();
  }

  private async writeAtomic(file: string, data: string): Promise<void> {
    const tmp = `${file}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    await fs.writeFile(tmp, data, { mode: 0o600 });
    await fs.rename(tmp, file);
  }

  // --- session key ---------------------------------------------------------------------------

  async sessionKey(): Promise<Buffer> {
    const file = path.join(this.dataDir, 'session.key');
    try {
      const raw = await fs.readFile(file, 'utf8');
      if (/^[0-9a-f]{64}$/.test(raw.trim())) return Buffer.from(raw.trim(), 'hex');
    } catch {
      // made below
    }
    const key = crypto.randomBytes(32);
    await this.writeAtomic(file, key.toString('hex'));
    return key;
  }

  // --- workspace -----------------------------------------------------------------------------

  private async loadWorkspace(): Promise<Workspace> {
    if (this.workspace) return this.workspace;
    try {
      const raw = JSON.parse(await fs.readFile(path.join(this.dataDir, 'workspace.json'), 'utf8')) as Partial<Workspace>;
      this.workspace = {
        passcodeHash: typeof raw.passcodeHash === 'string' ? raw.passcodeHash : null,
        sessionGeneration: Number.isInteger(raw.sessionGeneration) ? (raw.sessionGeneration as number) : 1,
        agentTokens: Array.isArray(raw.agentTokens) ? raw.agentTokens : [],
      };
    } catch {
      this.workspace = { passcodeHash: null, sessionGeneration: 1, agentTokens: [] };
    }
    return this.workspace;
  }

  private async saveWorkspace(): Promise<void> {
    await this.writeAtomic(path.join(this.dataDir, 'workspace.json'), JSON.stringify(this.workspace, null, 2));
  }

  async getWorkspace(): Promise<Readonly<Workspace>> {
    return this.loadWorkspace();
  }

  setPasscodeHash(hash: string): Promise<number> {
    return this.locked(async () => {
      const ws = await this.loadWorkspace();
      ws.passcodeHash = hash;
      ws.sessionGeneration += 1;
      await this.saveWorkspace();
      return ws.sessionGeneration;
    });
  }

  async listAgentTokens(): Promise<AgentTokenSummary[]> {
    const ws = await this.loadWorkspace();
    return ws.agentTokens.map(({ tokenHash: _hash, ...summary }) => summary);
  }

  createAgentToken(label: string, platform: AgentTokenSummary['platform']): Promise<{ token: string; summary: AgentTokenSummary }> {
    return this.locked(async () => {
      const ws = await this.loadWorkspace();
      if (ws.agentTokens.length >= 50) throw new LimitError('There are 50 agent tokens already. Revoke one first.', 409);
      const token = `garda_${crypto.randomBytes(24).toString('base64url')}`;
      const summary: AgentTokenSummary = {
        id: `agt-${crypto.randomBytes(6).toString('hex')}`,
        label: label.trim().slice(0, 64) || 'This machine',
        platform,
        prefix: token.slice(0, 10),
        createdAtIso: new Date().toISOString(),
        lastSeenIso: null,
        lastHostname: null,
      };
      ws.agentTokens = [{ ...summary, tokenHash: sha256(token) }, ...ws.agentTokens];
      await this.saveWorkspace();
      return { token, summary };
    });
  }

  revokeAgentToken(id: string): Promise<boolean> {
    return this.locked(async () => {
      const ws = await this.loadWorkspace();
      const before = ws.agentTokens.length;
      ws.agentTokens = ws.agentTokens.filter((t) => t.id !== id);
      if (ws.agentTokens.length === before) return false;
      await this.saveWorkspace();
      return true;
    });
  }

  /** Finds the token's owner; records when and from which host it was last used. */
  async authenticateAgent(rawToken: string | undefined, hostname?: string): Promise<AgentTokenSummary | null> {
    if (!rawToken || !/^garda_[A-Za-z0-9_-]{20,64}$/.test(rawToken)) return null;
    const candidate = Buffer.from(sha256(rawToken), 'hex');
    const ws = await this.loadWorkspace();
    const match = ws.agentTokens.find((t) => {
      const stored = Buffer.from(t.tokenHash, 'hex');
      return stored.length === candidate.length && crypto.timingSafeEqual(stored, candidate);
    });
    if (!match) return null;
    if (hostname !== undefined) {
      await this.locked(async () => {
        match.lastSeenIso = new Date().toISOString();
        match.lastHostname = hostname.slice(0, 128);
        await this.saveWorkspace();
      });
    }
    const { tokenHash: _hash, ...summary } = match;
    return summary;
  }

  // --- scans ---------------------------------------------------------------------------------

  private scanFile(id: string): string {
    if (!SCAN_ID.test(id)) throw new Error('Invalid scan id.');
    return path.join(this.scansDir, `${id}.json`);
  }

  private async loadIndex(): Promise<IndexEntry[]> {
    if (this.index) return this.index;
    try {
      const raw = JSON.parse(await fs.readFile(path.join(this.dataDir, 'index.json'), 'utf8'));
      if (Array.isArray(raw)) {
        this.index = raw as IndexEntry[];
        return this.index;
      }
    } catch {
      // rebuilt below
    }
    const entries: IndexEntry[] = [];
    for (const name of await fs.readdir(this.scansDir).catch(() => [] as string[])) {
      if (!name.endsWith('.json')) continue;
      try {
        const file = path.join(this.scansDir, name);
        const scan = sanitizeScanRecord(JSON.parse(await fs.readFile(file, 'utf8')));
        // The file's last write is the best record of when the scan arrived.
        const savedAt = (await fs.stat(file)).mtime.toISOString();
        entries.push({ ...summarizeScan(scan), acceptedCounts: acceptedCounts(scan, await this.loadAccepted()), hasInventory: Boolean(scan.inventory?.length), savedAt });
      } catch {
        // an unreadable file is left alone, not listed
      }
    }
    entries.sort((a, b) => b.startedAt.localeCompare(a.startedAt));
    this.index = entries;
    await this.writeAtomic(path.join(this.dataDir, 'index.json'), JSON.stringify(entries));
    return entries;
  }

  async listScans(): Promise<ScanSummary[]> {
    return (await this.loadIndex()).map(({ hasInventory: _h, savedAt: _s, ...s }) => s);
  }

  async getScan(id: string): Promise<ScanRecord | null> {
    try {
      return JSON.parse(await fs.readFile(this.scanFile(id), 'utf8')) as ScanRecord;
    } catch {
      return null;
    }
  }

  saveScan(scan: ScanRecord): Promise<ScanSummary> {
    return this.locked(async () => {
      const index = await this.loadIndex();
      await this.writeAtomic(this.scanFile(scan.id), JSON.stringify(scan));
      // A scan saved again (renamed, or an agent's final record) keeps the time it first arrived.
      this.lastArrival = Math.max(Date.now(), this.lastArrival + 1);
      const savedAt = index.find((e) => e.id === scan.id)?.savedAt ?? new Date(this.lastArrival).toISOString();
      const summary: ScanSummary = { ...summarizeScan(scan), acceptedCounts: acceptedCounts(scan, await this.loadAccepted()) };
      const entry: IndexEntry = { ...summary, hasInventory: Boolean(scan.inventory?.length), savedAt };
      let next = [entry, ...index.filter((e) => e.id !== scan.id)].sort((a, b) => b.startedAt.localeCompare(a.startedAt));
      const pruned = new Set(pruneOrder(next, this.maxScans, scan.id));
      for (const id of pruned) await fs.rm(this.scanFile(id), { force: true });
      if (pruned.size) next = next.filter((e) => !pruned.has(e.id));
      this.index = next;
      await this.writeAtomic(path.join(this.dataDir, 'index.json'), JSON.stringify(next));
      return summary;
    });
  }

  deleteScan(id: string): Promise<boolean> {
    return this.locked(async () => {
      const index = await this.loadIndex();
      if (!index.some((e) => e.id === id)) return false;
      await fs.rm(this.scanFile(id), { force: true });
      this.index = index.filter((e) => e.id !== id);
      await this.writeAtomic(path.join(this.dataDir, 'index.json'), JSON.stringify(this.index));
      return true;
    });
  }

  // --- accepted findings ---------------------------------------------------------------------

  private async loadAccepted(): Promise<AcceptedFinding[]> {
    if (this.accepted) return this.accepted;
    try {
      this.accepted = sanitizeAccepted(JSON.parse(await fs.readFile(path.join(this.dataDir, 'accepted.json'), 'utf8')));
    } catch {
      this.accepted = [];
    }
    return this.accepted;
  }

  /** Every accepted finding, the newest decision first. */
  async listAccepted(): Promise<AcceptedFinding[]> {
    return [...(await this.loadAccepted())];
  }

  /**
   * Counts again for every stored scan of one address, after a decision about it changed.
   * Returns the summaries that changed, for the open pages.
   */
  private async recount(address: string): Promise<ScanSummary[]> {
    const index = await this.loadIndex();
    const accepted = await this.loadAccepted();
    const changed: ScanSummary[] = [];
    for (const entry of index) {
      if (addressKey(entry) !== address) continue;
      const scan = await this.getScan(entry.id);
      if (!scan) continue;
      const counts = acceptedCounts(scan, accepted);
      const before = entry.acceptedCounts;
      if (before && before.critical === counts.critical && before.high === counts.high && before.medium === counts.medium && before.low === counts.low) continue;
      entry.acceptedCounts = counts;
      const { hasInventory: _h, savedAt: _s, ...summary } = entry;
      changed.push(summary);
    }
    if (changed.length) await this.writeAtomic(path.join(this.dataDir, 'index.json'), JSON.stringify(index));
    return changed;
  }

  /**
   * Records that a finding of a finished scan is accepted, and why. The decision holds for the
   * same finding in every scan of the same thing, earlier and later.
   */
  acceptFinding(scan: ScanRecord, findingId: string, rawReason: unknown): Promise<{ accepted: AcceptedFinding; changed: ScanSummary[] }> {
    return this.locked(async () => {
      const finding = scan.findings.find((f) => f.id === findingId);
      if (!finding) throw new LimitError('That scan has no such finding.', 409);
      const reason = cleanReason(rawReason);
      if (!reason) throw new LimitError(`Say why it is acceptable, in ${MIN_REASON} to ${MAX_REASON} characters.`, 409);
      const list = await this.loadAccepted();
      const entry = makeAccepted(scan, finding, reason);
      const rest = list.filter((a) => a.key !== entry.key);
      if (rest.length >= MAX_ACCEPTED) throw new LimitError(`There are ${MAX_ACCEPTED} accepted findings already. Reopen some first.`, 409);
      this.accepted = [entry, ...rest];
      await this.writeAtomic(path.join(this.dataDir, 'accepted.json'), JSON.stringify(this.accepted, null, 2));
      return { accepted: entry, changed: await this.recount(entry.address) };
    });
  }

  /** Takes a decision back: the finding is open again wherever it is found. */
  reopenFinding(key: string): Promise<{ reopened: boolean; changed: ScanSummary[] }> {
    return this.locked(async () => {
      const list = await this.loadAccepted();
      const entry = list.find((a) => a.key === key);
      if (!entry) return { reopened: false, changed: [] };
      this.accepted = list.filter((a) => a !== entry);
      await this.writeAtomic(path.join(this.dataDir, 'accepted.json'), JSON.stringify(this.accepted, null, 2));
      return { reopened: true, changed: await this.recount(entry.address) };
    });
  }

  /** Package versions from the newest scans that recorded any, for the advisory feed. */
  async inventory(limitScans = 50): Promise<InventoryEntry[]> {
    return (await this.inventoryByScan(limitScans)).flat();
  }

  /** The same, one list per scan. */
  async inventoryByScan(limitScans = 50): Promise<InventoryEntry[][]> {
    const ids = (await this.loadIndex())
      .filter((e) => e.hasInventory && e.status === 'finished')
      .slice(0, limitScans)
      .map((e) => e.id);
    const out: InventoryEntry[][] = [];
    for (const id of ids) out.push((await this.getScan(id))?.inventory ?? []);
    return out;
  }
}

export function sha256(raw: string): string {
  return crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
}

export function isScanId(id: string): boolean {
  return SCAN_ID.test(id);
}
