import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { abortReason, ScanRecorder, stage } from '../core/trace.ts';
import type { ScanEvent } from '../core/types.ts';
import { createServer, type GardaServer, type ServerConfig } from './app.ts';
import { newScanId } from './jobs.ts';

const PASSCODE = 'correct horse battery';

async function tempDir(t: { after: (fn: () => Promise<void>) => void }): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'garda-app-test-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  return dir;
}

function config(dataDir: string, overrides: Partial<ServerConfig> = {}): ServerConfig {
  return {
    dataDir,
    clientDir: null,
    agentFile: null,
    publicUrl: null,
    envPasscode: PASSCODE,
    githubToken: 'ghp_not_a_real_token',
    trustProxy: false,
    log: () => {},
    ...overrides,
  };
}

/** Starts Garda on a free loopback port; returns it with its base address. */
async function start(cfg: ServerConfig): Promise<{ garda: GardaServer; base: string }> {
  const garda = await createServer(cfg);
  await new Promise<void>((resolve) => garda.server.listen(0, '127.0.0.1', resolve));
  return { garda, base: `http://127.0.0.1:${(garda.server.address() as AddressInfo).port}` };
}

async function post(base: string, pathname: string, body: unknown, headers: Record<string, string> = {}): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await fetch(`${base}${pathname}`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

async function signIn(base: string, passcode = PASSCODE): Promise<string> {
  const res = await fetch(`${base}/api/session/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ passcode }) });
  assert.equal(res.status, 200);
  return (res.headers.get('set-cookie') ?? '').split(';')[0];
}

async function session(base: string, cookie?: string): Promise<Record<string, unknown>> {
  return (await (await fetch(`${base}/api/session`, { headers: cookie ? { cookie } : {} })).json()) as Record<string, unknown>;
}

/** The first events of an agent scan: begin, then one step still running. */
function agentEvents(): ScanEvent[] {
  const events: ScanEvent[] = [];
  const rec = new ScanRecorder({
    id: 'agent-local-test',
    sourceType: 'agent',
    sourceTarget: 'build-01',
    ranOn: 'agent',
    stages: [stage(0, 'Scope', 'This machine')],
    title: 'build-01',
    onEvent: (e) => events.push(e),
  });
  rec.step({ parent: null, stage: 0, kind: 'scope', label: 'build-01' });
  return events;
}

test('a GARDA_PASSCODE shorter than the minimum stops the server from starting', async (t) => {
  const dir = await tempDir(t);
  await assert.rejects(createServer(config(dir, { envPasscode: 'too short' })), { message: 'GARDA_PASSCODE must be 10 to 200 characters long.' });
  await assert.rejects(createServer(config(dir, { envPasscode: 'x'.repeat(201) })), { message: 'GARDA_PASSCODE must be 10 to 200 characters long.' });
});

test('/api/session does not say whether a GitHub token is set', async (t) => {
  const { garda, base } = await start(config(await tempDir(t)));
  t.after(() => garda.close());
  assert.deepEqual(await session(base), { signedIn: false, setup: 'environment', version: '1.0.0' });
  assert.deepEqual(await session(base, await signIn(base)), { signedIn: true, setup: 'environment', version: '1.0.0' });
});

test('sessions under GARDA_PASSCODE survive a restart and end when the passcode changes', async (t) => {
  const dir = await tempDir(t);
  const first = await start(config(dir));
  const cookie = await signIn(first.base);
  await first.garda.close();

  const same = await start(config(dir));
  assert.equal((await session(same.base, cookie)).signedIn, true);
  await same.garda.close();

  const changed = await start(config(dir, { envPasscode: 'a brand new passcode' }));
  t.after(() => changed.garda.close());
  assert.equal((await session(changed.base, cookie)).signedIn, false);
  assert.equal((await session(changed.base, await signIn(changed.base, 'a brand new passcode'))).signedIn, true);
});

test('limits answer 4xx with their reason instead of a server error', async (t) => {
  const { garda, base } = await start(config(await tempDir(t)));
  t.after(() => garda.close());
  const { token } = await garda.store.createAgentToken('build', 'linux');
  const auth = { Authorization: `Bearer ${token}` };
  for (let i = 0; i < 3; i++) assert.equal((await post(base, '/api/agent/scans', { hostname: 'build-01' }, auth)).status, 201);
  assert.deepEqual(await post(base, '/api/agent/scans', { hostname: 'build-01' }, auth), { status: 429, body: { error: 'This agent token already has three scans running.' } });

  for (let i = 1; i < 50; i++) await garda.store.createAgentToken(`machine ${i}`, 'linux');
  const cookie = await signIn(base);
  assert.deepEqual(await post(base, '/api/agents', { label: 'one too many' }, { cookie }), {
    status: 409,
    body: { error: 'There are 50 agent tokens already. Revoke one first.' },
  });
});

test('Stop on a machine scan closes it and the agent is told at its next upload', async (t) => {
  const { garda, base } = await start(config(await tempDir(t)));
  t.after(() => garda.close());
  const { token } = await garda.store.createAgentToken('build', 'linux');
  const auth = { Authorization: `Bearer ${token}` };
  const scanId = String((await post(base, '/api/agent/scans', { hostname: 'build-01' }, auth)).body.scanId);
  assert.deepEqual(await post(base, `/api/agent/scans/${scanId}/events`, { events: agentEvents() }, auth), { status: 200, body: { ok: true } });

  const cookie = await signIn(base);
  assert.deepEqual(await post(base, `/api/scans/${scanId}/cancel`, {}, { cookie }), { status: 200, body: { canceled: true } });
  assert.deepEqual(await post(base, `/api/agent/scans/${scanId}/events`, { events: [] }, auth), { status: 410, body: { error: 'This scan was stopped in Garda.' } });

  let saved: { status?: string; error?: string } | undefined;
  for (let i = 0; i < 50 && !saved; i++) {
    const res = await fetch(`${base}/api/scans/${scanId}`, { headers: { cookie } });
    if (res.status === 200) saved = ((await res.json()) as { scan: typeof saved }).scan;
    else await new Promise((r) => setTimeout(r, 10));
  }
  assert.equal(saved?.status, 'failed');
  assert.equal(saved?.error, 'Canceled.');
});

test('shutdown saves the running scans before it resolves', async (t) => {
  const { garda } = await start(config(await tempDir(t)));
  const id = newScanId('dns');
  await garda.jobs.start(id, async ({ onEvent, signal }) => {
    const rec = new ScanRecorder({ id, sourceType: 'dns', sourceTarget: 'example.test', ranOn: 'server', stages: [stage(0, 'Scope', '')], title: 'example.test', onEvent, signal });
    rec.step({ parent: null, stage: 0, kind: 'scope', label: 'example.test' });
    await new Promise((resolve) => rec.signal.addEventListener('abort', resolve, { once: true }));
    await new Promise((r) => setTimeout(r, 50));
    return rec.fail(abortReason(rec.signal));
  });
  await garda.close();
  const saved = await garda.store.getScan(id);
  assert.equal(saved?.status, 'failed');
  assert.equal(saved?.error, 'The server is shutting down.');
});

test('while shutting down, new scans are refused with 503', async (t) => {
  const { garda, base } = await start(config(await tempDir(t)));
  t.after(() => garda.close());
  const cookie = await signIn(base);
  const { token } = await garda.store.createAgentToken('build', 'linux');
  await garda.jobs.close(0);
  const refused = { status: 503, body: { error: 'Garda is shutting down. Try again in a moment.' } };
  assert.deepEqual(await post(base, '/api/scans', { type: 'dns', domain: 'example.test' }, { cookie }), refused);
  assert.deepEqual(await post(base, '/api/agent/scans', { hostname: 'build-01' }, { Authorization: `Bearer ${token}` }), refused);
});

test("an agent's upload while the server shuts down is told so, and stops", async (t) => {
  const { garda, base } = await start(config(await tempDir(t)));
  t.after(() => garda.close());
  const { token } = await garda.store.createAgentToken('build', 'linux');
  const auth = { Authorization: `Bearer ${token}` };
  const scanId = String((await post(base, '/api/agent/scans', { hostname: 'build-01' }, auth)).body.scanId);
  assert.equal((await post(base, `/api/agent/scans/${scanId}/events`, { events: agentEvents() }, auth)).status, 200);
  await garda.jobs.close(0);
  assert.deepEqual(await post(base, `/api/agent/scans/${scanId}/events`, { events: [] }, auth), {
    status: 410,
    body: { error: 'Garda is shutting down. The scan was saved with what reached it.' },
  });
});

test('a scan that has just finished stays in the list while its record is written', async (t) => {
  const { garda, base } = await start(config(await tempDir(t)));
  t.after(() => garda.close());
  const cookie = await signIn(base);
  let release = () => {};
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const save = garda.store.saveScan.bind(garda.store);
  garda.store.saveScan = async (scan) => {
    await gate;
    return save(scan);
  };
  const id = newScanId('dns');
  await garda.jobs.start(id, async ({ onEvent, signal }) => {
    const rec = new ScanRecorder({ id, sourceType: 'dns', sourceTarget: 'example.test', ranOn: 'server', stages: [stage(0, 'Scope', '')], title: 'example.test', onEvent, signal });
    rec.end(rec.step({ parent: null, stage: 0, kind: 'scope', label: 'example.test' }), 'ok');
    return rec.finish();
  });
  for (let i = 0; i < 50 && !garda.jobs.savingNow().length; i++) await new Promise((r) => setTimeout(r, 5));
  assert.equal(garda.jobs.savingNow().length, 1, 'the record is being written');
  const listed = async () => (await (await fetch(`${base}/api/scans`, { headers: { cookie } })).json()) as { scans: { id: string; status: string }[]; running: string[] };
  const during = await listed();
  assert.deepEqual(during.running, []);
  assert.deepEqual(
    during.scans.map((s) => [s.id, s.status]),
    [[id, 'finished']]
  );
  release();
  for (let i = 0; i < 50 && garda.jobs.savingNow().length; i++) await new Promise((r) => setTimeout(r, 5));
  assert.deepEqual(
    (await listed()).scans.map((s) => s.id),
    [id],
    'listed once after it is written'
  );
});

test('first setup names both passcode limits when a passcode is too short or too long', async (t) => {
  const { garda, base } = await start(config(await tempDir(t), { envPasscode: null }));
  t.after(() => garda.close());
  const refused = { status: 400, body: { error: 'Choose a passcode of 10 to 200 characters.' } };
  assert.deepEqual(await post(base, '/api/session/setup', { setupCode: garda.setupCode, passcode: 'too short' }), refused);
  assert.deepEqual(await post(base, '/api/session/setup', { setupCode: garda.setupCode, passcode: 'x'.repeat(201) }), refused);
  assert.equal((await post(base, '/api/session/setup', { setupCode: garda.setupCode, passcode: 'x'.repeat(200) })).status, 200);
});

test('a successful first setup does not count against the shared sign-in limit', async (t) => {
  const { garda, base } = await start(config(await tempDir(t), { envPasscode: null, trustProxy: true }));
  t.after(() => garda.close());
  // 99 failed attempts, each from its own address, leave one before the shared limit of 100.
  for (let i = 0; i < 99; i++) {
    assert.equal((await post(base, '/api/session/setup', { setupCode: 'WRONG-CODE', passcode: PASSCODE }, { 'X-Forwarded-For': `10.0.${i >> 8}.${i & 255}` })).status, 401);
  }
  assert.equal((await post(base, '/api/session/setup', { setupCode: garda.setupCode, passcode: PASSCODE }, { 'X-Forwarded-For': '10.1.0.1' })).status, 200);
  assert.equal((await post(base, '/api/session/login', { passcode: PASSCODE }, { 'X-Forwarded-For': '10.1.0.2' })).status, 200);
});

test('a refused agent scan leaves the token as it was: no last-seen change, no agents-changed', async (t) => {
  const { garda, base } = await start(config(await tempDir(t)));
  t.after(() => garda.close());
  const { token } = await garda.store.createAgentToken('build', 'linux');
  const auth = { Authorization: `Bearer ${token}` };
  let changed = 0;
  garda.jobs.subscribe((m) => {
    if (m.type === 'agents-changed') changed += 1;
  });
  for (let i = 0; i < 3; i++) assert.equal((await post(base, '/api/agent/scans', { hostname: 'build-01' }, auth)).status, 201);
  assert.equal(changed, 3);
  const [before] = await garda.store.listAgentTokens();
  assert.equal(before.lastHostname, 'build-01');

  await new Promise((r) => setTimeout(r, 5));
  assert.equal((await post(base, '/api/agent/scans', { hostname: 'other-host' }, auth)).status, 429);
  const [after] = await garda.store.listAgentTokens();
  assert.equal(after.lastHostname, 'build-01');
  assert.equal(after.lastSeenIso, before.lastSeenIso);
  assert.equal(changed, 3);
});

test('with GARDA_ALLOWED_HOSTS, Website and Domain scans of other sites are refused before they start', async (t) => {
  const before = process.env.GARDA_ALLOWED_HOSTS;
  process.env.GARDA_ALLOWED_HOSTS = 'example.com';
  t.after(() => {
    if (before === undefined) delete process.env.GARDA_ALLOWED_HOSTS;
    else process.env.GARDA_ALLOWED_HOSTS = before;
  });
  const { garda, base } = await start(config(await tempDir(t)));
  t.after(() => garda.close());
  const cookie = await signIn(base);
  const refused = (host: string) => ({ status: 400, body: { error: `This server scans only example.com and their subdomains. ${host} is not one of them.` } });
  assert.deepEqual(await post(base, '/api/scans', { type: 'web', url: 'https://example.org/' }, { cookie }), refused('example.org'));
  assert.deepEqual(await post(base, '/api/scans', { type: 'dns', domain: 'example.org' }, { cookie }), refused('example.org'));
  assert.deepEqual(await post(base, '/api/scans', { type: 'dns', domain: 'https://notexample.com/' }, { cookie }), refused('notexample.com'));
  const list = (await (await fetch(`${base}/api/scans`, { headers: { cookie } })).json()) as { scans: unknown[] };
  assert.deepEqual(list.scans, [], 'nothing started');
});

test('a finding is accepted with a reason, counted apart in the scan list, and reopened', async (t) => {
  const { garda, base } = await start(config(await tempDir(t)));
  t.after(() => garda.close());
  const cookie = await signIn(base);
  const events: ScanEvent[] = [];
  const rec = new ScanRecorder({
    id: 'agent-accept-test',
    sourceType: 'agent',
    sourceTarget: 'build-01',
    ranOn: 'agent',
    stages: [stage(0, 'Scope', '')],
    title: 'build-01',
    onEvent: (e) => events.push(e),
  });
  const step = rec.step({ parent: null, stage: 0, kind: 'host', label: 'Disks' });
  rec.finding(step, {
    title: 'No disk encryption found',
    severity: 'low',
    category: 'Disk',
    description: '',
    evidence: '',
    remediation: '',
    target: 'build-01',
    confidence: 'confirmed',
  });
  rec.end(step, 'finding');
  const record = { ...rec.finish(), id: 'agent-accept1234' };
  await garda.store.saveScan(record);
  const findingId = record.findings[0].id;
  const headers = { cookie };
  const del = async (body: unknown) => {
    const res = await fetch(`${base}/api/accepted`, { method: 'DELETE', headers: { 'Content-Type': 'application/json', cookie }, body: JSON.stringify(body) });
    return { status: res.status, body: (await res.json()) as Record<string, unknown> };
  };
  const listed = async () => (await (await fetch(`${base}/api/scans`, { headers })).json()) as { scans: { findingCounts: { low: number }; acceptedCounts?: { low: number } }[] };

  assert.equal((await post(base, '/api/accepted', { scanId: record.id, findingId, reason: 'A reason.' })).status, 401, 'signed out');
  assert.equal((await post(base, '/api/accepted', { scanId: 'agent-nope1234', findingId, reason: 'A reason.' }, headers)).status, 404);
  assert.equal((await post(base, '/api/accepted', { scanId: record.id, findingId: 'nope', reason: 'A reason.' }, headers)).status, 404);
  assert.equal((await post(base, '/api/accepted', { scanId: record.id, findingId, reason: ' ' }, headers)).status, 400);
  assert.equal((await post(base, '/api/accepted', { scanId: record.id, findingId, reason: 'A reason.' }, { ...headers, origin: 'https://elsewhere.example' })).status, 403);

  const done = await post(base, '/api/accepted', { scanId: record.id, findingId, reason: 'Nothing sensitive is kept on this machine.' }, headers);
  assert.equal(done.status, 201);
  const accepted = done.body.accepted as { key: string; reason: string; severity: string };
  assert.equal(accepted.reason, 'Nothing sensitive is kept on this machine.');
  assert.equal(accepted.severity, 'low');
  const list = (await (await fetch(`${base}/api/accepted`, { headers })).json()) as { accepted: { key: string }[] };
  assert.deepEqual(
    list.accepted.map((a) => a.key),
    [accepted.key]
  );
  const scans = (await listed()).scans;
  assert.equal(scans[0].findingCounts.low, 1, 'still found');
  assert.equal(scans[0].acceptedCounts?.low, 1, 'and accepted');

  assert.deepEqual((await del({ key: accepted.key })).body, { reopened: true });
  assert.deepEqual((await del({ key: accepted.key })).body, { reopened: false });
  assert.equal((await listed()).scans[0].acceptedCounts?.low, 0);
});
