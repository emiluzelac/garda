import test from 'node:test';
import assert from 'node:assert/strict';
import { browserBackend, type LiveMessage, NO_STORAGE, SAVE_FAILED } from './backend.ts';

/**
 * The browser build's storage failures, with a stand-in for IndexedDB: Node has none. Each test
 * puts its own stand-in on globalThis and takes it away again.
 */

type Handler = (() => void) | null;

function setIndexedDb(value: unknown): () => void {
  const had = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
  Object.defineProperty(globalThis, 'indexedDB', { value, configurable: true, writable: true });
  return () => {
    if (had) Object.defineProperty(globalThis, 'indexedDB', had);
    else delete (globalThis as { indexedDB?: unknown }).indexedDB;
  };
}

/** An IndexedDB whose open request fails, the way a browser that blocks storage for the site answers. */
function blockedDb() {
  return {
    open() {
      const req: { error: unknown; onerror: Handler; onsuccess: Handler; onupgradeneeded: Handler } = { error: null, onerror: null, onsuccess: null, onupgradeneeded: null };
      setTimeout(() => {
        req.error = new Error('The operation is insecure.');
        req.onerror?.();
      }, 0);
      return req;
    },
  };
}

/** An IndexedDB that opens, lists nothing, and aborts every write as over quota. */
function fullDb() {
  const getAll = () => {
    const req: { result: unknown[]; onsuccess: Handler; onerror: Handler } = { result: [], onsuccess: null, onerror: null };
    setTimeout(() => req.onsuccess?.(), 0);
    return req;
  };
  const db = {
    transaction(_stores: string | string[], mode?: string) {
      const tx: { error: unknown; oncomplete: Handler; onabort: Handler; objectStore: () => unknown } = {
        error: null,
        oncomplete: null,
        onabort: null,
        objectStore: () => ({ put: () => undefined, delete: () => undefined, getAll, get: getAll }),
      };
      if (mode === 'readwrite')
        setTimeout(() => {
          tx.error = new Error('QuotaExceededError');
          tx.onabort?.();
        }, 0);
      return tx;
    },
  };
  return {
    open() {
      const req: { result: unknown; onerror: Handler; onsuccess: Handler; onupgradeneeded: Handler } = { result: db, onerror: null, onsuccess: null, onupgradeneeded: null };
      setTimeout(() => req.onsuccess?.(), 0);
      return req;
    },
  };
}

const finishedScan = {
  schema: 2,
  id: 'x',
  sourceType: 'dns',
  sourceTarget: 'example.com',
  ranOn: 'browser',
  title: 'example.com',
  subtitle: '',
  description: '',
  startedAt: '2026-01-01T00:00:00.000Z',
  durationMs: 10,
  status: 'finished',
  stages: [{ code: 'A', label: 'Scope' }],
  steps: [{ id: 's1', parentId: null, stage: 0, kind: 'scope', label: 'example.com', startMs: 0, endMs: 10, status: 'ok' }],
  findings: [],
  checks: [],
};

test('without IndexedDB the list fails with a sentence the explorer can show', async () => {
  const restore = setIndexedDb(undefined);
  try {
    const backend = browserBackend();
    await assert.rejects(backend.list(), { message: NO_STORAGE });
    await assert.rejects(backend.importScan(finishedScan), { message: NO_STORAGE });
  } finally {
    restore();
  }
});

test('an IndexedDB the browser blocks fails the same way, not with the browser’s own wording', async () => {
  const restore = setIndexedDb(blockedDb());
  try {
    await assert.rejects(browserBackend().list(), { message: NO_STORAGE });
  } finally {
    restore();
  }
});

test('a write the browser aborts reads as a refused save', async () => {
  const restore = setIndexedDb(fullDb());
  try {
    const backend = browserBackend();
    assert.deepEqual(await backend.list(), []);
    await assert.rejects(backend.importScan(finishedScan), { message: SAVE_FAILED });
  } finally {
    restore();
  }
});

test('a scan whose save fails ends, and the explorer is told why', async () => {
  const restore = setIndexedDb(fullDb());
  const realFetch = globalThis.fetch;
  // No network in tests: every lookup fails at once, and the scan still ends.
  globalThis.fetch = (() => Promise.reject(new Error('offline'))) as typeof fetch;
  try {
    const backend = browserBackend();
    const unsaved = new Promise<Extract<LiveMessage, { type: 'scan-unsaved' }>>((resolve) => {
      backend.subscribe((msg) => {
        if (msg.type === 'scan-unsaved') resolve(msg);
        assert.notEqual(msg.type, 'scan-saved');
      });
    });
    const content = JSON.stringify({ name: 'demo', lockfileVersion: 3, packages: { '': { name: 'demo' }, 'node_modules/left-pad': { version: '1.3.0' } } });
    const id = await backend.start({ type: 'dependencies', filename: 'package-lock.json', content });
    const msg = await unsaved;
    assert.equal(msg.scan.id, id);
    assert.notEqual(msg.scan.status, 'running');
    assert.equal(msg.error, SAVE_FAILED);
  } finally {
    globalThis.fetch = realFetch;
    restore();
  }
});
