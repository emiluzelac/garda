import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { scanDomain } from '../core/scanners/dns.ts';
import { abortReason, ScanRecorder, stage } from '../core/trace.ts';
import type { ScanEvent, ScanRecord } from '../core/types.ts';
import { Jobs, newScanId, type ServerMessage } from './jobs.ts';
import { LimitError, Store } from './store.ts';

async function setup(t: { after: (fn: () => Promise<void>) => void }): Promise<{ store: Store; jobs: Jobs; messages: ServerMessage[] }> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'garda-jobs-test-'));
  const store = new Store(dir);
  await store.init();
  const jobs = new Jobs(store);
  const messages: ServerMessage[] = [];
  jobs.subscribe((m) => messages.push(m));
  t.after(async () => {
    // Closing saves open machine scans: wait for those writes before the folder goes.
    await jobs.close();
    await fs.rm(dir, { recursive: true, force: true });
  });
  return { store, jobs, messages };
}

/** The events an agent sends for a scan that has begun and is inside its first step. */
function agentEvents(): ScanEvent[] {
  const events: ScanEvent[] = [];
  const rec = new ScanRecorder({
    id: 'agent-local-test',
    sourceType: 'agent',
    sourceTarget: 'build-01',
    ranOn: 'agent',
    stages: [stage(0, 'Scope', 'This machine'), stage(1, 'Inspect', 'Commands')],
    title: 'build-01',
    onEvent: (e) => events.push(e),
  });
  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: 'build-01' });
  rec.step({ parent: root, stage: 1, kind: 'host', label: 'ss -tlnpH' });
  return events;
}

function savedOnce(messages: ServerMessage[]): Promise<void> {
  return new Promise((resolve) => {
    const tick = setInterval(() => {
      if (messages.some((m) => m.type === 'scan-saved')) {
        clearInterval(tick);
        resolve();
      }
    }, 5);
  });
}

/** A scan that runs until it is aborted, then takes `saveDelayMs` to close, like a scanner finishing its last request. */
function waitingScan(id: string, saveDelayMs: number, ignoreAbort = false) {
  return async ({ onEvent, signal }: { onEvent: (e: ScanEvent) => void; signal: AbortSignal }): Promise<ScanRecord> => {
    const rec = new ScanRecorder({ id, sourceType: 'dns', sourceTarget: 'example.test', ranOn: 'server', stages: [stage(0, 'Scope', '')], title: 'example.test', onEvent, signal });
    rec.step({ parent: null, stage: 0, kind: 'scope', label: 'example.test' });
    await new Promise<void>((resolve) => {
      if (!ignoreAbort) rec.signal.addEventListener('abort', () => resolve(), { once: true });
    });
    await new Promise((r) => setTimeout(r, saveDelayMs));
    return rec.fail(abortReason(rec.signal));
  };
}

test('stopping an agent scan saves it as canceled and refuses its next upload', async (t) => {
  const { store, jobs, messages } = await setup(t);
  const scanId = jobs.openAgentScan('agt-one', 'build-01');
  assert.equal(await jobs.agentEvents(scanId, 'agt-one', agentEvents()), 'accepted');
  assert.equal(jobs.running().length, 1);

  assert.equal(jobs.cancel(scanId), true);
  assert.equal(jobs.running().length, 0);
  await savedOnce(messages);
  const saved = await store.getScan(scanId);
  assert.equal(saved?.status, 'failed');
  assert.equal(saved?.error, 'Canceled.');
  assert.equal(saved?.sourceType, 'agent');
  assert.equal(saved?.steps.length, 2);
  assert.ok(saved?.steps.every((s) => s.endMs !== null && s.status !== 'running'));

  // The agent's next batch, its end event included, is refused; another token learns nothing.
  assert.equal(await jobs.agentEvents(scanId, 'agt-one', agentEvents()), 'stopped');
  assert.equal(await jobs.agentEvents(scanId, 'agt-two', agentEvents()), 'unknown');
  assert.equal(await jobs.agentEvents('agent-missing-1', 'agt-one', []), 'unknown');
  assert.equal(jobs.cancel(scanId), false);
  assert.equal(jobs.cancel('agent-missing-1'), false);
});

test('a fourth open scan for one agent token is refused with 429 and a reason', async (t) => {
  const { jobs } = await setup(t);
  for (let i = 0; i < 3; i++) jobs.openAgentScan('agt-one', 'build-01');
  assert.throws(
    () => jobs.openAgentScan('agt-one', 'build-01'),
    (err: unknown) => err instanceof LimitError && err.status === 429 && err.message === 'This agent token already has three scans running.'
  );
  // Other tokens have their own three.
  assert.ok(jobs.openAgentScan('agt-two', 'build-02'));
});

test('close aborts running scans and waits for their records to be written', async (t) => {
  const { store, jobs } = await setup(t);
  const id = newScanId('dns');
  await jobs.start(id, waitingScan(id, 50));
  assert.equal(jobs.isClosing(), false);
  await jobs.close();
  assert.equal(jobs.isClosing(), true);
  const saved = await store.getScan(id);
  assert.equal(saved?.status, 'failed');
  assert.equal(saved?.error, 'The server is shutting down.');
});

test('close does not wait longer than it is told for a scan that will not stop', async (t) => {
  const { jobs } = await setup(t);
  const id = newScanId('dns');
  await jobs.start(id, waitingScan(id, 0, true));
  const started = Date.now();
  await jobs.close(100);
  assert.ok(Date.now() - started < 1000);
});

test('stopping a Domain scan saves it as canceled, and the lookups it never read do not end the process', async (t) => {
  const { store, jobs, messages } = await setup(t);
  const unhandled: unknown[] = [];
  const listener = (reason: unknown) => unhandled.push(reason);
  process.on('unhandledRejection', listener);
  t.after(() => process.off('unhandledRejection', listener));
  // dns.google never answers; each request fails, as fetch does, once the scan is stopped.
  const realFetch = globalThis.fetch;
  globalThis.fetch = ((_url: unknown, init?: RequestInit) =>
    new Promise<Response>((_resolve, reject) => init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true }))) as typeof fetch;
  t.after(() => {
    globalThis.fetch = realFetch;
  });

  const id = newScanId('dns');
  await jobs.start(id, ({ onEvent, signal }) => scanDomain({ domain: 'example.com', ranOn: 'server', id, onEvent, signal }));
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(jobs.cancel(id), true);
  await savedOnce(messages);
  await new Promise((r) => setTimeout(r, 20));
  const saved = await store.getScan(id);
  assert.equal(saved?.status, 'failed');
  assert.equal(saved?.error, 'Canceled.');
  assert.ok(saved && saved.steps.length > 10 && saved.steps.every((s) => s.status !== 'running'));
  assert.deepEqual(unhandled, []);
});

test('a machine scan shows as running from its opening, and stopped before its first upload it is saved and frees its place', async (t) => {
  const { store, jobs, messages } = await setup(t);
  const ids = [0, 1, 2].map(() => jobs.openAgentScan('agt-one', 'build-01'));
  // Every place the token holds is a scan Garda shows and can stop.
  assert.deepEqual(
    jobs.running().map((r) => r.id),
    ids
  );
  assert.ok(jobs.running().every((r) => r.title === 'build-01' && r.status === 'running' && r.steps.length === 0));
  assert.ok(messages.some((m) => m.type === 'scan-events' && m.scanId === ids[0] && m.events[0]?.type === 'begin'));
  assert.throws(() => jobs.openAgentScan('agt-one', 'build-01'), LimitError);

  assert.equal(jobs.cancel(ids[0]), true);
  await savedOnce(messages);
  const saved = await store.getScan(ids[0]);
  assert.equal(saved?.status, 'failed');
  assert.equal(saved?.error, 'Canceled.');
  assert.equal(saved?.title, 'build-01');
  assert.equal(saved?.sourceType, 'agent');
  assert.deepEqual(saved?.steps, []);
  assert.equal(await jobs.agentEvents(ids[0], 'agt-one', agentEvents()), 'stopped');

  assert.equal(jobs.running().length, 2);
  assert.ok(jobs.openAgentScan('agt-one', 'build-01'));
});

test('a machine scan whose agent never sends anything is saved when it times out, and frees its place', async (t) => {
  const { store, jobs, messages } = await setup(t);
  const scanId = jobs.openAgentScan('agt-one', 'build-01');
  (jobs as unknown as { expireAgents(now: number): void }).expireAgents(Date.now() + 11 * 60_000);
  assert.deepEqual(jobs.running(), []);
  await savedOnce(messages);
  const saved = await store.getScan(scanId);
  assert.equal(saved?.status, 'failed');
  assert.equal(saved?.error, 'The agent stopped reporting.');
});

test('close saves open machine scans as failed, with what they recorded so far', async (t) => {
  const { store, jobs } = await setup(t);
  const waiting = jobs.openAgentScan('agt-one', 'build-01');
  const begun = jobs.openAgentScan('agt-two', 'build-02');
  assert.equal(await jobs.agentEvents(begun, 'agt-two', agentEvents()), 'accepted');
  await jobs.close();
  assert.deepEqual(jobs.running(), []);
  for (const id of [waiting, begun]) {
    const saved = await store.getScan(id);
    assert.equal(saved?.status, 'failed', id);
    assert.equal(saved?.error, 'The server is shutting down.', id);
  }
  assert.ok(((await store.getScan(begun))?.steps.length ?? 0) > 0, 'the begun scan keeps its steps');
});

test("the agent's own begin replaces the waiting record, and events before it are ignored", async (t) => {
  const { jobs } = await setup(t);
  const scanId = jobs.openAgentScan('agt-one', 'build-01');
  const [begin, ...rest] = agentEvents();
  assert.equal(await jobs.agentEvents(scanId, 'agt-one', rest), 'accepted');
  assert.deepEqual(jobs.get(scanId)?.steps, []);
  assert.equal(await jobs.agentEvents(scanId, 'agt-one', [begin, ...rest]), 'accepted');
  assert.equal(jobs.get(scanId)?.stages.length, 2);
  assert.equal(jobs.get(scanId)?.steps.length, 2);
});

/** Makes every write to the store wait until `release` is called. */
function slowWrites(store: Store): { release: () => void } {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const saveScan = store.saveScan.bind(store);
  store.saveScan = async (scan) => {
    await gate;
    return saveScan(scan);
  };
  return { release };
}

test('a scan that has finished can still be read while its record is being written', async (t) => {
  const { store, jobs, messages } = await setup(t);
  const writes = slowWrites(store);
  const id = newScanId('dns');
  await jobs.start(id, async ({ onEvent, signal }) => {
    const rec = new ScanRecorder({ id, sourceType: 'dns', sourceTarget: 'example.test', ranOn: 'server', stages: [stage(0, 'Scope', '')], title: 'example.test', onEvent, signal });
    rec.end(rec.step({ parent: null, stage: 0, kind: 'scope', label: 'example.test' }), 'ok');
    await new Promise((r) => setTimeout(r, 5));
    return rec.finish();
  });
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(jobs.get(id)?.status, 'finished');
  assert.deepEqual(jobs.running(), []);
  assert.equal(jobs.cancel(id), false);
  writes.release();
  await savedOnce(messages);
  assert.equal((await store.getScan(id))?.status, 'finished');
  assert.equal(jobs.get(id), null);
});

test("a machine scan's end can be read while its record is being written", async (t) => {
  const { store, jobs } = await setup(t);
  const writes = slowWrites(store);
  const scanId = jobs.openAgentScan('agt-one', 'build-01');
  const events: ScanEvent[] = [];
  const rec = new ScanRecorder({
    id: scanId,
    sourceType: 'agent',
    sourceTarget: 'build-01',
    ranOn: 'agent',
    stages: [stage(0, 'Scope', 'This machine')],
    title: 'build-01',
    onEvent: (e) => events.push(e),
  });
  rec.end(rec.step({ parent: null, stage: 0, kind: 'scope', label: 'build-01' }), 'ok');
  rec.finish();
  const upload = jobs.agentEvents(scanId, 'agt-one', events);
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(jobs.get(scanId)?.status, 'finished');
  assert.deepEqual(jobs.running(), []);
  writes.release();
  assert.equal(await upload, 'accepted');
  assert.equal((await store.getScan(scanId))?.status, 'finished');
});
