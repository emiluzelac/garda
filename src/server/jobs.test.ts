import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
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
    await jobs.close(0);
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
  const scanId = jobs.openAgentScan('agt-one');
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
  for (let i = 0; i < 3; i++) jobs.openAgentScan('agt-one');
  assert.throws(
    () => jobs.openAgentScan('agt-one'),
    (err: unknown) => err instanceof LimitError && err.status === 429 && err.message === 'This agent token already has three scans running.'
  );
  // Other tokens have their own three.
  assert.ok(jobs.openAgentScan('agt-two'));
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
