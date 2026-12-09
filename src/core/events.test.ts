import test from 'node:test';
import assert from 'node:assert/strict';
import { applyScanEvent, LIMITS, sanitizeScanEvent, sanitizeScanRecord, ScanValidationError } from './events.ts';
import { ScanRecorder, stage } from './trace.ts';
import type { ScanEvent, ScanRecord } from './types.ts';

const STAGES = [stage(0, 'Scope', 'The target'), stage(1, 'Fetch', 'Requests'), stage(2, 'Check', 'Checks')];

const FINDING = {
  title: 'Outdated package',
  severity: 'high' as const,
  category: 'Dependencies',
  description: 'left-pad 1.0.0 has a known advisory.',
  evidence: 'left-pad@1.0.0',
  remediation: 'Upgrade left-pad.',
  target: 'left-pad',
};

/** Records a small scan with a hand-moved clock and returns every event it emitted. */
function recordScan() {
  let t = 0;
  const events: ScanEvent[] = [];
  const rec = new ScanRecorder({
    id: 'dep-events01',
    sourceType: 'dependencies',
    sourceTarget: 'package-lock.json',
    ranOn: 'browser',
    stages: STAGES,
    title: 'package-lock.json',
    now: () => t,
    wallClock: () => new Date('2026-03-04T05:06:07.000Z'),
    onEvent: (e) => events.push(e),
  });
  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: 'File' });
  t = 2;
  rec.end(root, 'ok');
  const query = rec.step({ parent: root, stage: 1, kind: 'api', label: 'OSV query' });
  t = 15;
  const parse = rec.step({ parent: root, stage: 1, kind: 'parse', label: 'Parse' });
  t = 20;
  rec.end(parse, 'ok');
  rec.finding(query, FINDING); // on a still-running step
  t = 31.5;
  rec.end(query, 'ok'); // closes as "finding"
  rec.finding(parse, { ...FINDING, severity: 'low', confidence: 'likely' }); // on a closed step
  rec.check({ parent: query, name: 'left-pad advisories', category: 'Dependencies', target: 'left-pad', status: 'failed', finding: FINDING });
  rec.check({ parent: query, name: 'lodash advisories', category: 'Dependencies', target: 'lodash', status: 'passed' });
  return { rec, events };
}

test("folding the recorder's events with applyScanEvent rebuilds the record it holds", () => {
  const { rec, events } = recordScan();
  let live: ScanRecord | null = null;
  for (const e of events) live = applyScanEvent(live, e);
  assert.deepEqual(live, rec.snapshot());
});

test('the end event replaces the live record with the closed one', () => {
  const { rec, events } = recordScan();
  rec.step({ parent: null, stage: 1, kind: 'http', label: 'left open' });
  const done = rec.finish();
  let live: ScanRecord | null = null;
  for (const e of events) live = applyScanEvent(live, e);
  assert.deepEqual(live, done);
  assert.equal(live?.status, 'finished');
  assert.equal(live?.steps.at(-1)?.status, 'skipped');
});

test('applyScanEvent is pure: the previous record is never mutated', () => {
  const { events } = recordScan();
  let live: ScanRecord | null = null;
  const history: Array<{ ref: ScanRecord | null; copy: unknown }> = [];
  for (const e of events) {
    live = applyScanEvent(live, e);
    history.push({ ref: live, copy: structuredClone(live) });
  }
  for (const h of history) assert.deepEqual(h.ref, h.copy);
});

test('applyScanEvent ignores events before begin and duplicate findings and checks', () => {
  const { events } = recordScan();
  const step = events.find((e) => e.type === 'step');
  const finding = events.find((e) => e.type === 'finding');
  const check = events.find((e) => e.type === 'check');
  assert.ok(step && finding && check);
  assert.equal(applyScanEvent(null, step), null);
  assert.equal(applyScanEvent(null, finding), null);
  assert.equal(applyScanEvent(null, check), null);

  let live: ScanRecord | null = null;
  for (const e of events) live = applyScanEvent(live, e);
  assert.equal(applyScanEvent(live, finding), live);
  assert.equal(applyScanEvent(live, check), live);
  assert.equal(applyScanEvent(live, { type: 'nonsense' } as unknown as ScanEvent), live);
});

test('a step event replaces the step in place and stretches the duration', () => {
  const { events } = recordScan();
  let live: ScanRecord | null = null;
  for (const e of events) live = applyScanEvent(live, e);
  assert.ok(live);
  const moved = applyScanEvent(live, { type: 'step', step: { ...live.steps[0], label: 'Renamed', endMs: 999 } });
  assert.ok(moved);
  assert.equal(moved.steps.length, live.steps.length);
  assert.equal(moved.steps[0].label, 'Renamed');
  assert.equal(moved.durationMs, 999);
  assert.equal(live.steps[0].label, 'File');
});

// ---------------------------------------------------------------------------------------------
// sanitizeScanRecord
// ---------------------------------------------------------------------------------------------

function validRaw(): Record<string, unknown> {
  return {
    schema: 2,
    id: 'dep-abcd1234',
    title: 'package-lock.json',
    subtitle: 'npm lockfile',
    description: '',
    sourceType: 'dependencies',
    sourceTarget: 'package-lock.json',
    ranOn: 'browser',
    startedAt: '2026-03-04T05:06:07.000Z',
    durationMs: 50,
    status: 'finished',
    stages: [
      { code: '00', label: 'Scope', description: 'The file' },
      { code: '01', label: 'Query', description: 'OSV' },
    ],
    steps: [
      { id: 's1', parentId: null, stage: 0, kind: 'scope', label: 'File', startMs: 0, endMs: 1, status: 'ok' },
      { id: 's2', parentId: 's1', stage: 1, kind: 'api', label: 'OSV', startMs: 1, endMs: 40, status: 'finding' },
    ],
    findings: [
      {
        id: 'f1',
        stepId: 's2',
        atMs: 30,
        title: 'Advisory',
        severity: 'high',
        category: 'Dependencies',
        description: 'd',
        evidence: 'e',
        remediation: 'r',
        target: 'left-pad',
        referenceId: 'GHSA-xxxx-xxxx-xxxx',
        referenceUrl: 'https://example.com/advisory',
        cvss: { version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', score: 9.8 },
        confidence: 'confirmed',
      },
    ],
    checks: [{ id: 'c1', stepId: 's2', atMs: 40, name: 'left-pad', category: 'Dependencies', target: 'left-pad', status: 'failed', findingId: 'f1' }],
    inventory: [{ ecosystem: 'npm', name: 'left-pad', version: '1.0.0', basis: 'exact' }],
  };
}

/** Records are stored and sent as JSON, where a key holding undefined does not exist. */
const asJson = (value: unknown) => JSON.parse(JSON.stringify(value));

test('a well-formed record passes through unchanged', () => {
  const raw = validRaw();
  assert.deepEqual(asJson(sanitizeScanRecord(raw)), raw);
});

test('a record the recorder produced survives sanitizing as is', () => {
  const { rec } = recordScan();
  const done = rec.finish();
  assert.deepEqual(asJson(sanitizeScanRecord(asJson(done))), asJson(done));
});

test('values that are not scan records are refused', () => {
  for (const bad of [null, undefined, 42, 'scan', [], true]) {
    assert.throws(() => sanitizeScanRecord(bad), ScanValidationError);
  }
  assert.throws(() => sanitizeScanRecord({ ...validRaw(), schema: 1 }), /schema 2/);
  assert.throws(() => sanitizeScanRecord({ ...validRaw(), schema: '2' }), /schema 2/);
  assert.throws(() => sanitizeScanRecord({ ...validRaw(), steps: 'nope' }), /no steps/);
  assert.throws(() => sanitizeScanRecord({ ...validRaw(), stages: {} }), /no steps/);
  assert.throws(() => sanitizeScanRecord({ ...validRaw(), stages: [] }), /no stages/);
});

test('scan ids must match the id pattern unless the caller forces one', () => {
  for (const id of ['', 'x', 'DEP-abcd1234', 'dep-ab', '../../etc/passwd', 'dep-abcd1234/../x', 42, null]) {
    assert.throws(() => sanitizeScanRecord({ ...validRaw(), id }), /no valid id/, `id ${String(id)}`);
  }
  assert.equal(sanitizeScanRecord({ ...validRaw(), id: 'nope' }, { id: 'agent-forced01' }).id, 'agent-forced01');
});

test('forced identity overrides the claimed source type and runner', () => {
  const clean = sanitizeScanRecord({ ...validRaw(), sourceType: 'web', ranOn: 'server' }, { sourceType: 'agent', ranOn: 'agent' });
  assert.equal(clean.sourceType, 'agent');
  assert.equal(clean.ranOn, 'agent');
});

test('unknown enums fall back to safe values', () => {
  const raw = validRaw();
  raw.sourceType = 'ftp';
  raw.ranOn = 'mainframe';
  raw.status = 'exploded';
  (raw.steps as Array<Record<string, unknown>>)[1].kind = 'rce';
  (raw.steps as Array<Record<string, unknown>>)[1].status = 'pwned';
  (raw.findings as Array<Record<string, unknown>>)[0].severity = 'catastrophic';
  (raw.findings as Array<Record<string, unknown>>)[0].confidence = 'certain';
  (raw.checks as Array<Record<string, unknown>>)[0].status = 'maybe';
  const clean = sanitizeScanRecord(raw);
  assert.equal(clean.sourceType, 'dependencies');
  assert.equal(clean.ranOn, 'browser');
  assert.equal(clean.status, 'failed');
  assert.equal(clean.steps[1].kind, 'host');
  assert.equal(clean.steps[1].status, 'skipped');
  assert.equal(clean.findings[0].severity, 'medium');
  assert.equal(clean.findings[0].confidence, 'confirmed');
  assert.equal(clean.checks[0].status, 'not-checked');
});

test('wrong types become defaults instead of leaking through', () => {
  const raw = validRaw();
  raw.title = { toString: 'evil' };
  raw.subtitle = 12;
  raw.durationMs = 'long';
  raw.startedAt = 'yesterday';
  const steps = raw.steps as Array<Record<string, unknown>>;
  steps[1].label = ['a'];
  steps[1].stage = '1';
  steps[1].startMs = 'soon';
  steps[1].endMs = -5;
  const clean = sanitizeScanRecord(raw);
  assert.equal(clean.title, 'Untitled scan');
  assert.equal(clean.subtitle, '');
  assert.equal(clean.steps[1].label, 'Step');
  assert.equal(clean.steps[1].stage, 0);
  assert.equal(clean.steps[1].startMs, 0);
  assert.equal(clean.steps[1].endMs, 0);
  // An unreadable start time becomes "now"; it must still be a valid ISO date.
  assert.ok(!Number.isNaN(Date.parse(clean.startedAt)));
  assert.equal(clean.durationMs, 1); // the latest step end
});

test('every string is capped and stripped of control characters', () => {
  const huge = 'A'.repeat(1_000_000);
  const raw = validRaw();
  raw.title = huge;
  raw.description = huge;
  raw.error = huge;
  const step = (raw.steps as Array<Record<string, unknown>>)[1];
  step.label = huge;
  step.detail = huge;
  const finding = (raw.findings as Array<Record<string, unknown>>)[0];
  finding.title = 'Bad\u0000title\u0007 with\ttab\nand newline\u001b[31m\u007f';
  finding.evidence = huge;
  const clean = sanitizeScanRecord(raw);
  assert.equal(clean.title.length, 200);
  assert.equal(clean.description.length, 1000);
  assert.equal(clean.error?.length, 500);
  assert.equal(clean.steps[1].label.length, 300);
  assert.equal(clean.steps[1].detail?.length, 1000);
  assert.equal(clean.findings[0].evidence.length, 2000);
  assert.equal(clean.findings[0].title, 'Badtitle with\ttab\nand newline[31m');
});

test('only http and https reference links survive', () => {
  const linkOf = (referenceUrl: unknown) => {
    const raw = validRaw();
    (raw.findings as Array<Record<string, unknown>>)[0].referenceUrl = referenceUrl;
    return sanitizeScanRecord(raw).findings[0].referenceUrl;
  };
  assert.equal(linkOf('https://example.com/a?b=c'), 'https://example.com/a?b=c');
  assert.equal(linkOf('http://example.com'), 'http://example.com/');
  assert.equal(linkOf('javascript:alert(1)'), undefined);
  assert.equal(linkOf('JaVaScRiPt:alert(1)'), undefined);
  assert.equal(linkOf(' javascript:alert(1)'), undefined);
  assert.equal(linkOf('java\u0000script:alert(1)'), undefined);
  assert.equal(linkOf('data:text/html,<script>alert(1)</script>'), undefined);
  assert.equal(linkOf('vbscript:msgbox(1)'), undefined);
  assert.equal(linkOf('file:///etc/passwd'), undefined);
  assert.equal(linkOf('//example.com/x'), undefined);
  assert.equal(linkOf('not a url'), undefined);
  assert.equal(linkOf(42), undefined);
});

test('CVSS ratings need a score from 0 to 10 and a vector', () => {
  const cvssOf = (cvss: unknown) => {
    const raw = validRaw();
    (raw.findings as Array<Record<string, unknown>>)[0].cvss = cvss;
    return sanitizeScanRecord(raw).findings[0].cvss;
  };
  assert.equal(cvssOf({ version: '3.1', vector: 'CVSS:3.1/AV:N', score: 11 }), undefined);
  assert.equal(cvssOf({ version: '3.1', vector: 'CVSS:3.1/AV:N', score: -1 }), undefined);
  assert.equal(cvssOf({ version: '3.1', vector: 'CVSS:3.1/AV:N', score: '9.8' }), undefined);
  assert.equal(cvssOf({ version: '3.1', vector: '', score: 5 }), undefined);
  assert.equal(cvssOf('9.8'), undefined);
  assert.deepEqual(cvssOf({ version: '2.0', vector: 'AV:N', score: 5 }), { version: '3.1', vector: 'AV:N', score: 5 });
  assert.deepEqual(cvssOf({ version: '4.0', vector: 'CVSS:4.0/AV:N', score: 0 }), { version: '4.0', vector: 'CVSS:4.0/AV:N', score: 0 });
});

test('steps, findings and checks with bad ids or dangling references are dropped', () => {
  const raw = validRaw();
  raw.steps = [
    { id: 's1', stage: 0, kind: 'scope', label: 'ok', startMs: 0, endMs: 1, status: 'ok' },
    { id: 's1', stage: 0, kind: 'scope', label: 'duplicate', startMs: 0, endMs: 1, status: 'ok' },
    { id: 'x2', stage: 0, kind: 'http', label: 'wrong prefix', startMs: 0, endMs: 1, status: 'ok' },
    { id: 's12345678', stage: 0, kind: 'http', label: 'too many digits', startMs: 0, endMs: 1, status: 'ok' },
    { id: '__proto__', stage: 0, kind: 'http', label: 'hostile', startMs: 0, endMs: 1, status: 'ok' },
    { id: 's3', parentId: 's4', stage: 1, kind: 'http', label: 'parent comes later', startMs: 2, endMs: 3, status: 'ok' },
    { id: 's4', parentId: 's1', stage: 1, kind: 'http', label: 'child of s1', startMs: 2, endMs: 3, status: 'ok' },
    { id: 's5', parentId: 'nowhere', stage: 1, kind: 'http', label: 'bad parent', startMs: 2, endMs: 3, status: 'ok' },
    null,
    'step',
  ];
  raw.findings = [
    { id: 'f1', stepId: 's4', atMs: 3, title: 'kept' },
    { id: 'f1', stepId: 's4', atMs: 3, title: 'duplicate' },
    { id: 'f2', stepId: 's99', atMs: 3, title: 'unknown step' },
    { id: 'finding-3', stepId: 's4', atMs: 3, title: 'bad id' },
  ];
  raw.checks = [
    { id: 'c1', stepId: 's4', atMs: 3, name: 'kept', status: 'failed', findingId: 'f1' },
    { id: 'c2', stepId: 's4', atMs: 3, name: 'missing finding', status: 'failed', findingId: 'f2' },
    { id: 'c3', stepId: 's77', atMs: 3, name: 'unknown step', status: 'passed' },
    { id: 'c1', stepId: 's4', atMs: 3, name: 'duplicate', status: 'passed' },
  ];
  const clean = sanitizeScanRecord(raw);
  assert.deepEqual(
    clean.steps.map((s) => [s.id, s.parentId, s.label]),
    [
      ['s1', null, 'ok'],
      ['s3', null, 'parent comes later'],
      ['s4', 's1', 'child of s1'],
      ['s5', null, 'bad parent'],
    ]
  );
  assert.deepEqual(
    clean.findings.map((f) => f.title),
    ['kept']
  );
  assert.deepEqual(
    clean.checks.map((c) => [c.id, c.findingId]),
    [
      ['c1', 'f1'],
      ['c2', undefined],
    ]
  );
});

test('sanitized objects carry only known keys, so extra or hostile keys never reach the app', () => {
  const raw = JSON.parse(
    '{"schema":2,"id":"dep-abcd1234","status":"finished","__proto__":{"admin":true},"stages":[{"code":"00","label":"S","description":"","onclick":"x"}],' +
      '"steps":[{"id":"s1","stage":0,"kind":"scope","label":"x","startMs":0,"endMs":0,"status":"ok","__proto__":{"polluted":1},"html":"<img src=x onerror=alert(1)>"}],"findings":[],"checks":[]}'
  );
  const clean = sanitizeScanRecord(raw);
  assert.deepEqual(Object.keys(clean.stages[0]).sort(), ['code', 'description', 'label']);
  assert.deepEqual(Object.keys(clean.steps[0]).sort(), ['detail', 'endMs', 'id', 'kind', 'label', 'parentId', 'stage', 'startMs', 'status', 'target']);
  assert.equal(Object.getPrototypeOf(clean.steps[0]), Object.prototype);
  assert.equal((clean as unknown as Record<string, unknown>).admin, undefined);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});

test('times are clamped: never negative, never past an hour, and an end never precedes its start', () => {
  const raw = validRaw();
  raw.steps = [
    { id: 's1', stage: 0, kind: 'scope', label: 'a', startMs: -10, endMs: Number.NaN, status: 'ok' },
    { id: 's2', stage: 0, kind: 'http', label: 'b', startMs: 50, endMs: 20, status: 'ok' },
    { id: 's3', stage: 0, kind: 'http', label: 'c', startMs: 1e12, endMs: Infinity, status: 'ok' },
    { id: 's4', stage: 0, kind: 'http', label: 'd', startMs: 1.23456, endMs: 2.34567, status: 'ok' },
  ];
  raw.durationMs = 1e15;
  const clean = sanitizeScanRecord(raw);
  const [a, b, c, d] = clean.steps;
  assert.deepEqual([a.startMs, a.endMs], [0, 0]);
  assert.deepEqual([b.startMs, b.endMs], [50, 50]);
  assert.deepEqual([c.startMs, c.endMs], [3_600_000, 3_600_000]);
  assert.deepEqual([d.startMs, d.endMs], [1.23, 2.35]);
  assert.equal(clean.durationMs, 3_600_000);
});

test('stage indexes are clamped to the stages that exist', () => {
  const raw = validRaw();
  (raw.steps as Array<Record<string, unknown>>)[0].stage = -3;
  (raw.steps as Array<Record<string, unknown>>)[1].stage = 99;
  const clean = sanitizeScanRecord(raw);
  assert.equal(clean.steps[0].stage, 0);
  assert.equal(clean.steps[1].stage, 1);
});

test('a finished scan has no running steps; a running scan keeps them open', () => {
  const raw = validRaw();
  raw.steps = [
    { id: 's1', stage: 0, kind: 'scope', label: 'a', startMs: 5, endMs: null, status: 'running' },
    { id: 's2', stage: 0, kind: 'http', label: 'b', startMs: 6, status: 'ok' },
    { id: 's3', stage: 0, kind: 'http', label: 'c', startMs: 7, endMs: 9, status: 'running' },
  ];
  raw.findings = [];
  raw.checks = [];
  const finished = sanitizeScanRecord(raw);
  assert.deepEqual(
    finished.steps.map((s) => [s.endMs, s.status]),
    [
      [5, 'skipped'],
      [6, 'ok'],
      [9, 'skipped'],
    ]
  );
  const running = sanitizeScanRecord({ ...raw, status: 'running' });
  assert.deepEqual(
    running.steps.map((s) => [s.endMs, s.status]),
    [
      [null, 'running'],
      [null, 'ok'],
      [9, 'running'],
    ]
  );
});

test('lists are capped at their limits', () => {
  const raw = validRaw();
  raw.stages = Array.from({ length: 40 }, (_, i) => ({ code: String(i), label: `L${i}`, description: '' }));
  raw.steps = Array.from({ length: LIMITS.steps + 50 }, (_, i) => ({ id: `s${i + 1}`, stage: 0, kind: 'http', label: 'x', startMs: 0, endMs: 0, status: 'ok' }));
  raw.findings = Array.from({ length: LIMITS.findings + 50 }, (_, i) => ({ id: `f${i + 1}`, stepId: 's1', atMs: 0, title: 'x' }));
  raw.checks = [];
  raw.inventory = Array.from({ length: LIMITS.inventory + 50 }, (_, i) => ({ ecosystem: 'npm', name: `pkg-${i}`, version: '1.0.0' }));
  const clean = sanitizeScanRecord(raw);
  assert.equal(clean.stages.length, LIMITS.stages);
  assert.equal(clean.steps.length, LIMITS.steps);
  assert.equal(clean.findings.length, LIMITS.findings);
  assert.equal(clean.inventory?.length, LIMITS.inventory);
});

test('inventory entries need a known ecosystem, a name and a version', () => {
  const raw = validRaw();
  raw.inventory = [
    { ecosystem: 'npm', name: 'left-pad', version: '1.0.0', basis: 'newest' },
    { ecosystem: 'PyPI', name: 'requests', version: '2.31.0', basis: 'guess' },
    { ecosystem: 'cpan', name: 'Moose', version: '2.0' },
    { ecosystem: 'npm', name: '', version: '1.0.0' },
    { ecosystem: 'npm', name: 'x', version: 7 },
    null,
  ];
  assert.deepEqual(sanitizeScanRecord(raw).inventory, [
    { ecosystem: 'npm', name: 'left-pad', version: '1.0.0', basis: 'newest' },
    { ecosystem: 'PyPI', name: 'requests', version: '2.31.0', basis: 'exact' },
  ]);
  assert.equal(sanitizeScanRecord({ ...validRaw(), inventory: 'all of them' }).inventory, undefined);
});

test('startedAt is normalized to ISO 8601', () => {
  assert.equal(sanitizeScanRecord({ ...validRaw(), startedAt: '2026-03-04T00:00:00+02:00' }).startedAt, '2026-03-03T22:00:00.000Z');
});

// ---------------------------------------------------------------------------------------------
// sanitizeScanEvent
// ---------------------------------------------------------------------------------------------

test('sanitizeScanEvent accepts each event type and rejects everything else', () => {
  const forced = { id: 'agent-host0001', sourceType: 'agent' as const, ranOn: 'agent' as const };
  const begin = sanitizeScanEvent({ type: 'begin', scan: { ...validRaw(), id: 'claimed-id01' } }, 2, forced);
  assert.ok(begin?.type === 'begin');
  assert.equal(begin.scan.id, 'agent-host0001');
  assert.equal(begin.scan.sourceType, 'agent');

  const step = sanitizeScanEvent({ type: 'step', step: { id: 's9', stage: 7, kind: 'http', label: 'x', startMs: 3, endMs: null, status: 'running' } }, 2, forced);
  assert.ok(step?.type === 'step');
  assert.equal(step.step.stage, 1);
  assert.equal(step.step.status, 'running'); // live steps may still be running

  assert.ok(sanitizeScanEvent({ type: 'finding', finding: { id: 'f1', stepId: 's1', title: 'x' } }, 2, forced)?.type === 'finding');
  assert.ok(sanitizeScanEvent({ type: 'check', check: { id: 'c1', stepId: 's1', name: 'x' } }, 2, forced)?.type === 'check');

  assert.equal(sanitizeScanEvent({ type: 'end', scan: { schema: 1 } }, 2, forced), null);
  assert.equal(sanitizeScanEvent({ type: 'step', step: { id: 'bad' } }, 2, forced), null);
  assert.equal(sanitizeScanEvent({ type: 'finding', finding: { id: 'f1' } }, 2, forced), null);
  assert.equal(sanitizeScanEvent({ type: 'check', check: null }, 2, forced), null);
  assert.equal(sanitizeScanEvent({ type: 'shell', cmd: 'rm -rf /' }, 2, forced), null);
  assert.equal(sanitizeScanEvent(null, 2, forced), null);
  assert.equal(sanitizeScanEvent('begin', 2, forced), null);
});
