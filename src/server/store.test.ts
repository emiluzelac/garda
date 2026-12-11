import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { isScanId, LimitError, pruneOrder, sha256, Store } from './store.ts';
import type { ScanRecord } from '../core/types.ts';

/** A fresh, initialized store in its own temporary directory, removed when the test ends. */
async function freshStore(t: { after: (fn: () => Promise<void>) => void }): Promise<Store> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'garda-store-test-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const store = new Store(dir);
  await store.init();
  return store;
}

function scan(id: string, startedAt: string, overrides: Partial<ScanRecord> = {}): ScanRecord {
  return {
    schema: 2,
    id,
    title: `Scan ${id}`,
    subtitle: '',
    description: '',
    sourceType: 'dependencies',
    sourceTarget: 'package-lock.json',
    ranOn: 'server',
    startedAt,
    durationMs: 12,
    status: 'finished',
    stages: [{ code: '00', label: 'Scope', description: '' }],
    steps: [{ id: 's1', parentId: null, stage: 0, kind: 'scope', label: 'File', startMs: 0, endMs: 12, status: 'finding' }],
    findings: [
      {
        id: 'f1',
        stepId: 's1',
        atMs: 5,
        title: 'Advisory',
        severity: 'high',
        category: 'Dependencies',
        description: '',
        evidence: '',
        remediation: '',
        target: 'left-pad',
        confidence: 'confirmed',
      },
    ],
    checks: [{ id: 'c1', stepId: 's1', atMs: 5, name: 'left-pad', category: 'Dependencies', target: 'left-pad', status: 'failed', findingId: 'f1' }],
    ...overrides,
  };
}

test('isScanId and sha256', () => {
  assert.equal(isScanId('dep-abcd1234'), true);
  assert.equal(isScanId('web-2026-01-01-xyz'), true);
  for (const bad of ['', 'dep', 'dep-abc', 'DEP-abcd1234', '../dep-abcd1234', 'dep-abcd1234/..', 'dep-abcd1234.json', 'd-abcd1234']) assert.equal(isScanId(bad), false, bad);
  assert.equal(sha256('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('init creates a private scans directory and an empty index', async (t) => {
  const store = await freshStore(t);
  const stat = await fs.stat(path.join(store.dataDir, 'scans'));
  assert.ok(stat.isDirectory());
  assert.equal(stat.mode & 0o077, 0);
  assert.deepEqual(await store.listScans(), []);
  const ws = await store.getWorkspace();
  assert.deepEqual(ws, { passcodeHash: null, sessionGeneration: 1, agentTokens: [] });
});

test('save, list, get and delete scans', async (t) => {
  const store = await freshStore(t);
  const older = scan('dep-older001', '2026-01-01T00:00:00.000Z');
  const newer = scan('dep-newer001', '2026-02-01T00:00:00.000Z', { status: 'failed', findings: [], checks: [] });
  const summary = await store.saveScan(older);
  assert.deepEqual(summary.findingCounts, { critical: 0, high: 1, medium: 0, low: 0 });
  assert.deepEqual(summary.checkCounts, { passed: 0, failed: 1, 'not-checked': 0 });
  await store.saveScan(newer);

  const list = await store.listScans();
  assert.deepEqual(
    list.map((s) => s.id),
    ['dep-newer001', 'dep-older001']
  ); // newest first
  assert.equal(Object.hasOwn(list[0], 'hasInventory'), false);
  assert.deepEqual(await store.getScan('dep-older001'), older);

  // Saving the same id again replaces it instead of listing it twice.
  await store.saveScan({ ...older, title: 'Renamed' });
  const again = await store.listScans();
  assert.equal(again.length, 2);
  assert.equal(again.find((s) => s.id === 'dep-older001')?.title, 'Renamed');

  assert.equal(await store.deleteScan('dep-older001'), true);
  assert.equal(await store.deleteScan('dep-older001'), false);
  assert.equal(await store.deleteScan('dep-missing1'), false);
  assert.equal(await store.getScan('dep-older001'), null);
  assert.deepEqual(
    (await store.listScans()).map((s) => s.id),
    ['dep-newer001']
  );
});

test('scan files are written privately and invalid ids never reach the file system', async (t) => {
  const store = await freshStore(t);
  await store.saveScan(scan('dep-mode0001', '2026-01-01T00:00:00.000Z'));
  const stat = await fs.stat(path.join(store.dataDir, 'scans', 'dep-mode0001.json'));
  assert.equal(stat.mode & 0o077, 0);

  await assert.rejects(store.saveScan(scan('../../escape', '2026-01-01T00:00:00.000Z')), /Invalid scan id/);
  assert.equal(await store.getScan('../workspace'), null);
  assert.equal(await store.getScan('dep-abcd1234/../../index'), null);
  // A failed write must not block the ones after it.
  await store.saveScan(scan('dep-after001', '2026-01-02T00:00:00.000Z'));
  assert.equal((await store.listScans()).length, 2);
});

test('concurrent saves are serialized and none is lost', async (t) => {
  const store = await freshStore(t);
  const ids = Array.from({ length: 20 }, (_, i) => `dep-conc${String(i).padStart(4, '0')}`);
  await Promise.all(ids.map((id, i) => store.saveScan(scan(id, new Date(Date.UTC(2026, 0, 1, 0, i)).toISOString()))));
  const list = await store.listScans();
  assert.equal(list.length, 20);
  assert.deepEqual(list.map((s) => s.id).sort(), [...ids].sort());
});

test('past the limit the oldest scans are removed, but never the one just saved', async (t) => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'garda-store-test-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const store = new Store(dir, 3);
  await store.init();
  for (let i = 1; i <= 4; i++) await store.saveScan(scan(`dep-keep000${i}`, `2026-01-0${i}T00:00:00.000Z`));
  assert.deepEqual(
    (await store.listScans()).map((s) => s.id),
    ['dep-keep0004', 'dep-keep0003', 'dep-keep0002']
  );
  assert.equal(await store.getScan('dep-keep0001'), null);

  // An imported scan older than all the others stays; the oldest of the others goes instead.
  await store.saveScan(scan('dep-import01', '2025-06-01T00:00:00.000Z'));
  assert.deepEqual(
    (await store.listScans()).map((s) => s.id),
    ['dep-keep0004', 'dep-keep0003', 'dep-import01']
  );
  assert.ok(await store.getScan('dep-import01'));
  assert.equal(await store.getScan('dep-keep0002'), null);
});

const dns = (id: string, startedAt: string, domain: string) => scan(id, startedAt, { sourceType: 'dns', sourceTarget: domain, title: domain });

test('past the limit, an earlier run of something scanned twice goes before the only scan of anything', async (t) => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'garda-store-test-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const store = new Store(dir, 3);
  await store.init();
  await store.saveScan(dns('dns-only0001', '2026-01-01T00:00:00.000Z', 'example.org'));
  await store.saveScan(scan('dep-run00001', '2026-01-02T00:00:00.000Z'));
  await store.saveScan(scan('dep-run00002', '2026-01-03T00:00:00.000Z'));
  await store.saveScan(dns('dns-new00001', '2026-01-04T00:00:00.000Z', 'example.net'));
  assert.deepEqual(
    (await store.listScans()).map((s) => s.id),
    ['dns-new00001', 'dep-run00002', 'dns-only0001'],
    'the oldest scan stays: it is the only one of example.org'
  );
  assert.equal(await store.getScan('dep-run00001'), null);
});

test('past the limit, age counts from arrival, so a scan imported last is not the next to go', async (t) => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'garda-store-test-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const store = new Store(dir, 3);
  await store.init();
  await store.saveScan(dns('dns-first001', '2026-01-02T00:00:00.000Z', 'a.example'));
  await store.saveScan(dns('dns-second01', '2026-01-03T00:00:00.000Z', 'b.example'));
  await store.saveScan(dns('dns-third001', '2026-01-04T00:00:00.000Z', 'c.example'));
  await store.saveScan(dns('dns-import01', '2025-06-01T00:00:00.000Z', 'd.example'));
  await store.saveScan(dns('dns-fifth001', '2026-01-05T00:00:00.000Z', 'e.example'));
  assert.deepEqual(
    (await store.listScans()).map((s) => s.id),
    ['dns-fifth001', 'dns-third001', 'dns-import01'],
    'the first two to arrive went; the import, which ran earliest, arrived after them'
  );
});

test('pruneOrder takes earlier runs first, then the first to arrive, and never the scan just saved', () => {
  const e = (id: string, startedAt: string, target: string, savedAt?: string) => ({
    id,
    title: target,
    sourceType: 'dns' as const,
    sourceTarget: target,
    ranOn: 'server' as const,
    startedAt,
    durationMs: 1,
    status: 'finished' as const,
    findingCounts: { critical: 0, high: 0, medium: 0, low: 0 },
    checkCounts: { passed: 0, failed: 0, 'not-checked': 0 },
    hasInventory: false,
    savedAt,
  });
  const entries = [
    e('dns-a-old001', '2026-01-01T00:00:00.000Z', 'A.example', '2026-02-01T00:00:00.000Z'),
    e('dns-a-new001', '2026-01-05T00:00:00.000Z', 'a.example', '2026-01-10T00:00:00.000Z'),
    e('dns-b-only01', '2026-01-02T00:00:00.000Z', 'b.example'),
    e('dns-c-only01', '2026-01-03T00:00:00.000Z', 'c.example', '2026-03-01T00:00:00.000Z'),
  ];
  assert.deepEqual(pruneOrder(entries, 4, 'dns-c-only01'), [], 'nothing over the limit');
  assert.deepEqual(pruneOrder(entries, 3, 'dns-c-only01'), ['dns-a-old001'], 'an earlier run of a.example (same address in any case) goes first');
  assert.deepEqual(pruneOrder(entries, 2, 'dns-c-only01'), ['dns-a-old001', 'dns-b-only01'], 'then the first to arrive; an index without savedAt counts from the start');
  assert.deepEqual(pruneOrder(entries, 1, 'dns-b-only01'), ['dns-a-old001', 'dns-a-new001', 'dns-c-only01']);
});

test('a missing index is rebuilt from the scan files, skipping unreadable ones', async (t) => {
  const store = await freshStore(t);
  await store.saveScan(scan('dep-keep0001', '2026-01-01T00:00:00.000Z'));
  await store.saveScan(scan('dep-keep0002', '2026-03-01T00:00:00.000Z'));
  await fs.writeFile(path.join(store.dataDir, 'scans', 'dep-junk0001.json'), '{not json');
  await fs.writeFile(path.join(store.dataDir, 'scans', 'dep-junk0002.json'), JSON.stringify({ schema: 1 }));
  await fs.writeFile(path.join(store.dataDir, 'scans', 'notes.txt'), 'ignored');
  await fs.rm(path.join(store.dataDir, 'index.json'));

  const reopened = new Store(store.dataDir);
  await reopened.init();
  assert.deepEqual(
    (await reopened.listScans()).map((s) => s.id),
    ['dep-keep0002', 'dep-keep0001']
  );
  const index = JSON.parse(await fs.readFile(path.join(store.dataDir, 'index.json'), 'utf8'));
  assert.equal(index.length, 2);
});

test('inventory() collects package versions from finished scans that recorded them', async (t) => {
  const store = await freshStore(t);
  const left = { ecosystem: 'npm', name: 'left-pad', version: '1.3.0', basis: 'exact' as const };
  const req = { ecosystem: 'PyPI', name: 'requests', version: '2.31.0', basis: 'lowest' as const };
  await store.saveScan(scan('dep-inv00001', '2026-01-01T00:00:00.000Z', { inventory: [left] }));
  await store.saveScan(scan('dep-inv00002', '2026-01-02T00:00:00.000Z', { inventory: [req] }));
  await store.saveScan(scan('dep-inv00003', '2026-01-03T00:00:00.000Z', { inventory: [left], status: 'failed' }));
  await store.saveScan(scan('dep-inv00004', '2026-01-04T00:00:00.000Z'));
  assert.deepEqual(await store.inventory(), [req, left]);
  assert.deepEqual(await store.inventory(1), [req]);
});

test('sessionKey is made once, kept private, and reused', async (t) => {
  const store = await freshStore(t);
  const key = await store.sessionKey();
  assert.equal(key.length, 32);
  assert.deepEqual(await store.sessionKey(), key);
  assert.deepEqual(await new Store(store.dataDir).sessionKey(), key);
  const file = path.join(store.dataDir, 'session.key');
  assert.equal((await fs.stat(file)).mode & 0o077, 0);

  // A damaged key file is replaced rather than trusted.
  await fs.writeFile(file, 'not-a-key');
  const replaced = await new Store(store.dataDir).sessionKey();
  assert.equal(replaced.length, 32);
  assert.notDeepEqual(replaced, key);
});

test('setPasscodeHash stores the hash and bumps the session generation', async (t) => {
  const store = await freshStore(t);
  assert.equal(await store.setPasscodeHash('scrypt$1$a$b'), 2);
  assert.equal(await store.setPasscodeHash('scrypt$1$c$d'), 3);
  const reopened = new Store(store.dataDir);
  await reopened.init();
  const ws = await reopened.getWorkspace();
  assert.equal(ws.passcodeHash, 'scrypt$1$c$d');
  assert.equal(ws.sessionGeneration, 3);
});

test('agent tokens: create, authenticate, record last use, and revoke', async (t) => {
  const store = await freshStore(t);
  const { token, summary } = await store.createAgentToken('  Build server  ', 'linux');
  assert.match(token, /^garda_[A-Za-z0-9_-]{32}$/);
  assert.match(summary.id, /^agt-[0-9a-f]{12}$/);
  assert.equal(summary.label, 'Build server');
  assert.equal(summary.platform, 'linux');
  assert.equal(summary.prefix, token.slice(0, 10));
  assert.equal(summary.lastSeenIso, null);
  assert.equal(summary.lastHostname, null);
  assert.ok(!Number.isNaN(Date.parse(summary.createdAtIso)));

  // Without a hostname the token is checked but nothing is recorded.
  assert.deepEqual(await store.authenticateAgent(token), summary);

  const seen = await store.authenticateAgent(token, 'build-01.example.com');
  assert.equal(seen?.id, summary.id);
  assert.equal(seen?.lastHostname, 'build-01.example.com');
  assert.ok(seen?.lastSeenIso);
  assert.equal(Object.hasOwn(seen ?? {}, 'tokenHash'), false);

  const listed = await store.listAgentTokens();
  assert.equal(listed.length, 1);
  assert.equal(listed[0].lastHostname, 'build-01.example.com');
  assert.equal(Object.hasOwn(listed[0], 'tokenHash'), false);

  assert.equal(await store.revokeAgentToken(summary.id), true);
  assert.equal(await store.revokeAgentToken(summary.id), false);
  assert.equal(await store.authenticateAgent(token), null);
  assert.deepEqual(await store.listAgentTokens(), []);
});

test('agent tokens are stored only as hashes and survive a restart', async (t) => {
  const store = await freshStore(t);
  const { token } = await store.createAgentToken('', 'any');
  const file = await fs.readFile(path.join(store.dataDir, 'workspace.json'), 'utf8');
  assert.equal(file.includes(token), false);
  assert.equal(file.includes(sha256(token)), true);
  assert.equal((await fs.stat(path.join(store.dataDir, 'workspace.json'))).mode & 0o077, 0);

  const reopened = new Store(store.dataDir);
  await reopened.init();
  const who = await reopened.authenticateAgent(token);
  assert.equal(who?.label, 'This machine'); // the default for an empty label
});

test('authenticateAgent refuses malformed and unknown tokens', async (t) => {
  const store = await freshStore(t);
  const { token } = await store.createAgentToken('a', 'macos');
  for (const bad of [undefined, '', token.slice(6), `Garda_${token.slice(6)}`, `${token}!`, 'garda_short', `garda_${'A'.repeat(65)}`, `garda_${'A'.repeat(32)}`]) {
    assert.equal(await store.authenticateAgent(bad, 'host'), null, String(bad));
  }
  // A hostname is capped when it is recorded.
  const who = await store.authenticateAgent(token, 'h'.repeat(500));
  assert.equal(who?.lastHostname?.length, 128);
});

test('labels are capped, newest tokens come first, and there are at most 50', async (t) => {
  const store = await freshStore(t);
  const first = await store.createAgentToken('x'.repeat(100), 'windows');
  assert.equal(first.summary.label.length, 64);
  for (let i = 1; i < 50; i++) await store.createAgentToken(`machine ${i}`, 'linux');
  const listed = await store.listAgentTokens();
  assert.equal(listed.length, 50);
  assert.equal(listed[0].label, 'machine 49');
  assert.equal(listed[49].id, first.summary.id);
  await assert.rejects(
    store.createAgentToken('one too many', 'linux'),
    (err: unknown) => err instanceof LimitError && err.status === 409 && err.message === 'There are 50 agent tokens already. Revoke one first.'
  );
  await store.revokeAgentToken(first.summary.id);
  await store.createAgentToken('room again', 'linux');
  assert.equal((await store.listAgentTokens()).length, 50);
});

test('a damaged workspace file starts a fresh workspace instead of crashing', async (t) => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'garda-store-test-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  await fs.writeFile(path.join(dir, 'workspace.json'), '{"passcodeHash": 42, "sessionGeneration": "7", "agentTokens": "none"}');
  const store = new Store(dir);
  await store.init();
  assert.deepEqual(await store.getWorkspace(), { passcodeHash: null, sessionGeneration: 1, agentTokens: [] });
});

test('an accepted finding is kept with its reason, counted in every scan of the same thing, and survives a restart', async (t) => {
  const store = await freshStore(t);
  const first = scan('dep-aaaa1111', '2026-12-10T10:00:00.000Z');
  await store.saveScan(first);
  assert.deepEqual((await store.listScans())[0].acceptedCounts, { critical: 0, high: 0, medium: 0, low: 0 });

  const { accepted, changed } = await store.acceptFinding(first, 'f1', '  Not reachable\nfrom outside. ');
  assert.equal(accepted.reason, 'Not reachable from outside.');
  assert.deepEqual(
    changed.map((s) => [s.id, s.acceptedCounts?.high]),
    [['dep-aaaa1111', 1]]
  );

  // The next scan of the same file finds it again, under another id: accepted from the start.
  const next = scan('dep-bbbb2222', '2026-12-11T10:00:00.000Z');
  next.findings[0].id = 'f-again';
  assert.equal((await store.saveScan(next)).acceptedCounts?.high, 1);
  // The same finding grown worse is open again.
  const worse = scan('dep-cccc3333', '2026-12-12T10:00:00.000Z');
  worse.findings[0].severity = 'critical';
  assert.deepEqual((await store.saveScan(worse)).acceptedCounts, { critical: 0, high: 0, medium: 0, low: 0 });

  const reopened = new Store(store.dataDir);
  await reopened.init();
  assert.equal((await reopened.listAccepted()).length, 1);
  assert.equal((await fs.stat(path.join(store.dataDir, 'accepted.json'))).mode & 0o777, 0o600);

  const back = await reopened.reopenFinding(accepted.key);
  assert.equal(back.reopened, true);
  assert.deepEqual(back.changed.map((s) => s.id).sort(), ['dep-aaaa1111', 'dep-bbbb2222']);
  assert.deepEqual(await reopened.listAccepted(), []);
  assert.equal((await reopened.reopenFinding(accepted.key)).reopened, false);
});

test('accepting needs a real finding and a reason', async (t) => {
  const store = await freshStore(t);
  const record = scan('dep-aaaa1111', '2026-12-10T10:00:00.000Z');
  await store.saveScan(record);
  await assert.rejects(store.acceptFinding(record, 'nope', 'A reason.'), LimitError);
  await assert.rejects(store.acceptFinding(record, 'f1', ' x '), LimitError);
  assert.deepEqual(await store.listAccepted(), []);
});
