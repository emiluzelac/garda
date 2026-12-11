import { type AcceptedFinding, cleanReason, makeAccepted, MAX_ACCEPTED, MAX_REASON, MIN_REASON, sanitizeAccepted } from '../core/accepted.ts';
import { type PackageSuggestion, searchPackages } from '../core/packageSearch.ts';
import { applyScanEvent, sanitizeScanRecord } from '../core/events.ts';
import type { RunHooks, ScanRequest } from '../core/requests.ts';
import {
  type AgentTokenSummary,
  type InventoryEntry,
  inventorySize,
  type InventorySize,
  type ScanEvent,
  type ScanRecord,
  type ScanSummary,
  type SourceType,
  summarizeScan,
} from '../core/types.ts';

/**
 * Where scans run and live. A self-hosted Garda server runs them (web scans included) and keeps
 * them on disk; the browser build runs them in this tab and keeps them in IndexedDB. Both speak
 * the same messages, so the explorer does not care which one it has.
 */

export type LiveMessage =
  | { type: 'hello'; running: ScanRecord[] }
  | { type: 'scan-events'; scanId: string; events: ScanEvent[] }
  | { type: 'scan-saved'; summary: ScanSummary }
  /** The browser build finished a scan but could not store it: the record lives only in this page. */
  | { type: 'scan-unsaved'; scan: ScanRecord; error: string }
  | { type: 'scan-deleted'; scanId: string }
  | { type: 'agents-changed' }
  | { type: 'accepted-changed' }
  | { type: 'connection'; state: 'live' | 'reconnecting' };

export interface Backend {
  mode: 'server' | 'browser';
  /** Scan types this backend can run. */
  supports: (type: ScanRequest['type']) => boolean;
  list(): Promise<ScanSummary[]>;
  get(id: string): Promise<ScanRecord | null>;
  start(request: ScanRequest): Promise<string>;
  cancel(id: string): Promise<void>;
  remove(id: string): Promise<void>;
  importScan(raw: unknown): Promise<string>;
  subscribe(fn: (msg: LiveMessage) => void): () => void;
  /** Package names matching what was typed, for the ecosystems with a public search. */
  searchPackages(ecosystem: string, query: string, signal?: AbortSignal): Promise<PackageSuggestion[]>;
  /** How many package versions earlier scans found, for the advisory feed to match. */
  inventory(): Promise<InventorySize>;
  /** Every finding someone accepted, with the reason. */
  accepted(): Promise<AcceptedFinding[]>;
  /** Accepts a finding of a stored scan; the same finding in other scans of the same thing follows. */
  accept(scanId: string, findingId: string, reason: string): Promise<void>;
  /** Takes an acceptance back. */
  reopen(key: string): Promise<void>;
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number
  ) {
    super(message);
  }
}

async function api<T>(path: string, init?: RequestInit & { json?: unknown }): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { ...(init?.json !== undefined ? { 'Content-Type': 'application/json' } : {}), ...init?.headers },
    body: init?.json !== undefined ? JSON.stringify(init.json) : init?.body,
    credentials: 'same-origin',
  });
  const body = (await res.json().catch(() => null)) as { error?: string } | null;
  if (!res.ok) throw new ApiError(body?.error ?? `The server answered ${res.status}.`, res.status);
  return body as T;
}

export interface SessionInfo {
  signedIn: boolean;
  setup: 'needed' | 'done' | 'environment';
  version: string;
}

export const session = {
  get: () => api<SessionInfo>('/api/session'),
  login: (passcode: string) => api<{ signedIn: boolean }>('/api/session/login', { method: 'POST', json: { passcode } }),
  setup: (setupCode: string, passcode: string) => api<{ signedIn: boolean }>('/api/session/setup', { method: 'POST', json: { setupCode, passcode } }),
  logout: () => api<{ signedIn: boolean }>('/api/session/logout', { method: 'POST', json: {} }),
};

export type AgentPlatform = AgentTokenSummary['platform'];

/** Machine agent tokens (server mode only). A new token is shown once, then only its prefix. */
export const agents = {
  list: async () => (await api<{ tokens: AgentTokenSummary[] }>('/api/agents')).tokens,
  create: (label: string, platform: AgentPlatform) => api<{ token: string; summary: AgentTokenSummary }>('/api/agents', { method: 'POST', json: { label, platform } }),
  revoke: (id: string) => api<{ revoked: boolean }>(`/api/agents/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  downloadUrl: '/api/agents/download',
};

/** Server mode is detected by asking; the static demo build skips the question. */
export async function detectMode(): Promise<'server' | 'browser'> {
  if (import.meta.env.VITE_GARDA_MODE === 'browser') return 'browser';
  try {
    const res = await fetch('/api/health', { signal: AbortSignal.timeout(4000) });
    const body = (await res.json()) as { service?: string };
    return body.service === 'garda' ? 'server' : 'browser';
  } catch {
    return 'browser';
  }
}

// ---------------------------------------------------------------------------------------------

export function serverBackend(): Backend {
  const listeners = new Set<(msg: LiveMessage) => void>();
  let socket: WebSocket | null = null;
  let retry = 0;
  let closed = false;

  const emit = (msg: LiveMessage) => {
    for (const fn of listeners) fn(msg);
  };
  const connect = () => {
    if (closed) return;
    const url = new URL('/api/live', location.href);
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
    socket = new WebSocket(url);
    socket.onopen = () => {
      retry = 0;
      emit({ type: 'connection', state: 'live' });
    };
    socket.onmessage = (e) => {
      try {
        emit(JSON.parse(String(e.data)) as LiveMessage);
      } catch {
        // a malformed message is dropped
      }
    };
    socket.onclose = () => {
      socket = null;
      if (closed || listeners.size === 0) return;
      emit({ type: 'connection', state: 'reconnecting' });
      retry = Math.min(retry + 1, 6);
      setTimeout(connect, 500 * 2 ** retry);
    };
  };

  return {
    mode: 'server',
    supports: () => true,
    list: async () => (await api<{ scans: ScanSummary[] }>('/api/scans')).scans,
    get: async (id) => {
      try {
        return (await api<{ scan: ScanRecord }>(`/api/scans/${encodeURIComponent(id)}`)).scan;
      } catch (err) {
        if (err instanceof ApiError && err.status === 404) return null;
        throw err;
      }
    },
    start: async (request) => (await api<{ id: string }>('/api/scans', { method: 'POST', json: request })).id,
    cancel: async (id) => {
      await api(`/api/scans/${encodeURIComponent(id)}/cancel`, { method: 'POST', json: {} });
    },
    remove: async (id) => {
      await api(`/api/scans/${encodeURIComponent(id)}`, { method: 'DELETE' });
    },
    importScan: async (raw) => (await api<{ id: string }>('/api/scans/import', { method: 'POST', json: raw })).id,
    searchPackages: async (ecosystem, query, signal) =>
      (await api<{ packages: PackageSuggestion[] }>(`/api/packages/search?${new URLSearchParams({ ecosystem, q: query })}`, { signal })).packages,
    inventory: () => api<InventorySize>('/api/inventory'),
    accepted: async () => sanitizeAccepted((await api<{ accepted: unknown }>('/api/accepted')).accepted),
    accept: async (scanId, findingId, reason) => {
      await api('/api/accepted', { method: 'POST', json: { scanId, findingId, reason } });
    },
    reopen: async (key) => {
      await api('/api/accepted', { method: 'DELETE', json: { key } });
    },
    subscribe: (fn) => {
      listeners.add(fn);
      closed = false;
      if (!socket) connect();
      return () => {
        listeners.delete(fn);
        // Wait a tick: a component that re-subscribes at once (React's dev double mount) keeps the socket.
        setTimeout(() => {
          if (listeners.size > 0) return;
          closed = true;
          socket?.close();
        }, 0);
      };
    },
  };
}

// ---------------------------------------------------------------------------------------------
// The browser build: scans run in this tab, records live in IndexedDB.

const DB_NAME = 'garda';
const DB_VERSION = 2;

export const NO_STORAGE = 'IndexedDB is not available, so this browser cannot keep scans. A private window or a strict privacy setting can block it.';
export const SAVE_FAILED = 'The browser refused to store the scan. Its storage for this site may be full.';
export const DELETE_FAILED = 'The browser refused to delete the scan.';
export const DECISION_FAILED = 'The browser refused to store that decision. Its storage for this site may be full.';

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    // No IndexedDB at all, or one the browser blocks for this site: either way scans cannot be kept.
    const fail = () => reject(new Error(NO_STORAGE));
    let req: IDBOpenDBRequest;
    try {
      req = indexedDB.open(DB_NAME, DB_VERSION);
    } catch {
      fail();
      return;
    }
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains('scans')) db.createObjectStore('scans', { keyPath: 'id' });
      if (!db.objectStoreNames.contains('summaries')) db.createObjectStore('summaries', { keyPath: 'id' });
      if (!db.objectStoreNames.contains('accepted')) db.createObjectStore('accepted', { keyPath: 'key' });
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = fail;
  });
}

/**
 * One write to the stores. Whatever goes wrong reads as `failure`: the browser's own reasons
 * (a full quota, a closed connection) come as technical exceptions. A failed request aborts its
 * transaction, so the abort is the one place a failure shows.
 */
async function write(db: IDBDatabase, failure: string, fn: (tx: IDBTransaction) => void): Promise<void> {
  try {
    const tx = db.transaction(['scans', 'summaries', 'accepted'], 'readwrite');
    fn(tx);
    await new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onabort = () => reject(tx.error);
    });
  } catch {
    throw new Error(failure);
  }
}

function request<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

const PREFIX: Record<SourceType, string> = { web: 'web', dependencies: 'dep', package: 'pkg', github: 'gh', dns: 'dns', advisories: 'adv', agent: 'agent' };

function newId(type: SourceType): string {
  const rand = crypto.getRandomValues(new Uint8Array(4));
  return `${PREFIX[type]}-${Date.now().toString(36)}-${[...rand].map((b) => b.toString(16).padStart(2, '0')).join('')}`;
}

export function browserBackend(): Backend {
  const listeners = new Set<(msg: LiveMessage) => void>();
  const running = new Map<string, { record: ScanRecord | null; controller: AbortController }>();
  const dbp = openDb();
  // Each use reports the failure; this keeps the browser from also logging it as unhandled.
  dbp.catch(() => undefined);
  const emit = (msg: LiveMessage) => {
    for (const fn of listeners) fn(msg);
  };

  const save = async (scan: ScanRecord) => {
    await write(await dbp, SAVE_FAILED, (tx) => {
      tx.objectStore('scans').put(scan);
      tx.objectStore('summaries').put(summarizeScan(scan));
    });
    emit({ type: 'scan-saved', summary: summarizeScan(scan) });
  };

  const inventoryByScan = async (): Promise<InventoryEntry[][]> => {
    const db = await dbp;
    const all = (await request(db.transaction('scans').objectStore('scans').getAll())) as ScanRecord[];
    return all.filter((s) => s.status === 'finished' && s.inventory?.length).map((s) => s.inventory ?? []);
  };
  const inventory = async (): Promise<InventoryEntry[]> => (await inventoryByScan()).flat();
  const acceptedList = async (): Promise<AcceptedFinding[]> => {
    const db = await dbp;
    const all = sanitizeAccepted(await request(db.transaction('accepted').objectStore('accepted').getAll()));
    return all.sort((a, b) => b.acceptedAt.localeCompare(a.acceptedAt));
  };

  return {
    mode: 'browser',
    supports: (type) => type !== 'web',
    searchPackages: (ecosystem, query, signal) => searchPackages(ecosystem, query, signal),
    inventory: async () => inventorySize(await inventoryByScan()),
    accepted: acceptedList,
    accept: async (scanId, findingId, rawReason) => {
      const db = await dbp;
      const scan = (await request(db.transaction('scans').objectStore('scans').get(scanId))) as ScanRecord | undefined;
      const finding = scan?.findings.find((f) => f.id === findingId);
      if (!scan || !finding) throw new Error('That scan is not stored in this browser, so the decision has nothing to hold on to.');
      const reason = cleanReason(rawReason);
      if (!reason) throw new Error(`Say why it is acceptable, in ${MIN_REASON} to ${MAX_REASON} characters.`);
      const entry = makeAccepted(scan, finding, reason);
      const others = (await acceptedList()).filter((a) => a.key !== entry.key);
      if (others.length >= MAX_ACCEPTED) throw new Error(`There are ${MAX_ACCEPTED} accepted findings already. Reopen some first.`);
      await write(db, DECISION_FAILED, (tx) => {
        tx.objectStore('accepted').put(entry);
      });
      emit({ type: 'accepted-changed' });
    },
    reopen: async (key) => {
      await write(await dbp, DECISION_FAILED, (tx) => {
        tx.objectStore('accepted').delete(key);
      });
      emit({ type: 'accepted-changed' });
    },
    list: async () => {
      const db = await dbp;
      const all = (await request(db.transaction('summaries').objectStore('summaries').getAll())) as ScanSummary[];
      return all.sort((a, b) => b.startedAt.localeCompare(a.startedAt));
    },
    get: async (id) => {
      const live = running.get(id)?.record;
      if (live) return live;
      const db = await dbp;
      return ((await request(db.transaction('scans').objectStore('scans').get(id))) as ScanRecord | undefined) ?? null;
    },
    start: async (req) => {
      if (req.type === 'web') throw new Error('Website scans need a self-hosted Garda server: a browser cannot read another site’s headers or certificate.');
      const id = newId(req.type);
      const controller = new AbortController();
      const entry = { record: null as ScanRecord | null, controller };
      running.set(id, entry);
      let begun!: () => void;
      const begin = new Promise<void>((r) => {
        begun = r;
      });
      const hooks: RunHooks = {
        id,
        ranOn: 'browser',
        signal: controller.signal,
        inventory,
        onEvent: (event) => {
          entry.record = applyScanEvent(entry.record, event);
          if (event.type === 'end') return;
          emit({ type: 'scan-events', scanId: id, events: [event] });
          if (event.type === 'begin') begun();
        },
      };
      // The scanners load the first time a scan runs in this tab, not with the page.
      const finished = import('../core/requests.ts').then(({ runPortableScan }) => runPortableScan(req, hooks)).finally(() => running.delete(id));
      // A failure before the scan begins reaches the caller; a failed save comes after, so it is sent to the explorer.
      await Promise.race([begin, finished]);
      void finished.then((scan) => save(scan).catch((err: unknown) => emit({ type: 'scan-unsaved', scan, error: err instanceof Error ? err.message : SAVE_FAILED })));
      return id;
    },
    cancel: async (id) => {
      running.get(id)?.controller.abort(new Error('Canceled.'));
    },
    remove: async (id) => {
      await write(await dbp, DELETE_FAILED, (tx) => {
        tx.objectStore('scans').delete(id);
        tx.objectStore('summaries').delete(id);
      });
      emit({ type: 'scan-deleted', scanId: id });
    },
    importScan: async (raw) => {
      const checked = sanitizeScanRecord(raw, { id: 'import-pending' });
      const scan = { ...checked, id: newId(checked.sourceType) };
      if (scan.status === 'running') throw new Error('That scan had not finished.');
      await save(scan);
      return scan.id;
    },
    subscribe: (fn) => {
      listeners.add(fn);
      fn({ type: 'hello', running: [...running.values()].map((r) => r.record).filter((r): r is ScanRecord => r !== null) });
      fn({ type: 'connection', state: 'live' });
      return () => listeners.delete(fn);
    },
  };
}
