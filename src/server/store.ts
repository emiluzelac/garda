import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { sanitizeScanRecord } from '../core/events.ts';
import { type AgentTokenSummary, type InventoryEntry, type ScanRecord, type ScanSummary, summarizeScan } from '../core/types.ts';

/**
 * Everything Garda keeps on disk, under one data directory:
 *
 *   workspace.json   passcode hash, session generation, agent tokens (hashed)
 *   session.key      the key that signs session cookies (made on first start, 0600)
 *   scans/<id>.json  one file per scan
 *   index.json       the scan list, rebuilt from scans/ when missing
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
  private chain: Promise<unknown> = Promise.resolve();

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
        const scan = sanitizeScanRecord(JSON.parse(await fs.readFile(path.join(this.scansDir, name), 'utf8')));
        entries.push({ ...summarizeScan(scan), hasInventory: Boolean(scan.inventory?.length) });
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
    return (await this.loadIndex()).map(({ hasInventory: _h, ...s }) => s);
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
      const entry: IndexEntry = { ...summarizeScan(scan), hasInventory: Boolean(scan.inventory?.length) };
      let next = [entry, ...index.filter((e) => e.id !== scan.id)].sort((a, b) => b.startedAt.localeCompare(a.startedAt));
      // The oldest scans go, but never the one just saved: an imported scan can be older than all the others.
      const excess = next.length - this.maxScans;
      if (excess > 0) {
        const pruned = new Set(
          next
            .filter((e) => e.id !== scan.id)
            .slice(-excess)
            .map((e) => e.id)
        );
        for (const id of pruned) await fs.rm(this.scanFile(id), { force: true });
        next = next.filter((e) => !pruned.has(e.id));
      }
      this.index = next;
      await this.writeAtomic(path.join(this.dataDir, 'index.json'), JSON.stringify(next));
      return summarizeScan(scan);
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
