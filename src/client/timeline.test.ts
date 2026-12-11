import test from 'node:test';
import assert from 'node:assert/strict';
import type { Check, Finding, ScanRecord, Severity, Step } from '../core/types.ts';
import {
  activityAt,
  computeLayout,
  defaultSpeed,
  findingsAt,
  formatClock,
  formatMs,
  KIND_LABEL,
  snapshotAt,
  SPEEDS,
  speedLabel,
  stepStatusAt,
  trackTicks,
  worstSeverity,
} from './timeline.ts';

function step(id: string, parentId: string | null, stage: number, kind: Step['kind'], startMs: number, endMs: number | null, status: Step['status'] = 'ok'): Step {
  return { id, parentId, stage, kind, label: `step ${id}`, startMs, endMs, status };
}

function finding(id: string, stepId: string, atMs: number, severity: Severity): Finding {
  return {
    id,
    stepId,
    atMs,
    title: `finding ${id}`,
    severity,
    category: 'Headers',
    description: '',
    evidence: '',
    remediation: '',
    target: 'example.com',
    confidence: 'confirmed',
  };
}

function check(id: string, stepId: string, atMs: number, status: Check['status'], findingId?: string): Check {
  return { id, stepId, atMs, name: `check ${id}`, category: 'Headers', target: 'example.com', status, findingId };
}

/**
 * A small scan, by hand:
 *
 *   lane 0  s1 scope    0–0
 *   lane 1  s2 http    10–50   s3 dns 20–80 (finding)   s6 api 90–… (still running)
 *   lane 2  s4 check   50      s7 check 50 (skipped)    s5 check 80 (finding)
 *
 * s2, s3 and s6 are children of s1; s4 and s7 of s2; s5 of s3.
 */
function sampleScan(): ScanRecord {
  return {
    schema: 2,
    id: 'web-timeline1',
    title: 'example.com',
    subtitle: '',
    description: '',
    sourceType: 'web',
    sourceTarget: 'https://example.com',
    ranOn: 'server',
    startedAt: '2026-01-01T00:00:00.000Z',
    durationMs: 100,
    status: 'running',
    stages: [
      { code: '00', label: 'Scope', description: '' },
      { code: '01', label: 'Fetch', description: '' },
      { code: '02', label: 'Check', description: '' },
    ],
    steps: [
      step('s1', null, 0, 'scope', 0, 0),
      step('s2', 's1', 1, 'http', 10, 50),
      step('s3', 's1', 1, 'dns', 20, 80, 'finding'),
      step('s4', 's2', 2, 'check', 50, 50),
      step('s5', 's3', 2, 'check', 80, 80, 'finding'),
      step('s6', 's1', 1, 'api', 90, null, 'running'),
      step('s7', 's2', 2, 'check', 50, 50, 'skipped'),
    ],
    findings: [finding('f1', 's5', 80, 'high'), finding('f2', 's3', 60, 'low'), finding('f3', 's3', 70, 'critical')],
    checks: [check('c1', 's4', 50, 'passed'), check('c2', 's5', 80, 'failed', 'f1'), check('c3', 's7', 50, 'not-checked')],
  };
}

test('snapshotAt(0): only the zero-length scope step has happened', () => {
  const snap = snapshotAt(sampleScan(), 0);
  assert.equal(snap.playheadMs, 0);
  assert.deepEqual(snap.lanes, [
    { total: 1, done: 1, running: 0 },
    { total: 3, done: 0, running: 0 },
    { total: 3, done: 0, running: 0 },
  ]);
  assert.equal(snap.done, 1);
  assert.equal(snap.running, 0);
  assert.deepEqual(snap.work, { total: 3, done: 0, running: 0 }); // scope and checks are not work
  assert.deepEqual(snap.findings, []);
  assert.deepEqual(snap.checks, { passed: 0, failed: 0, notChecked: 0, total: 3 });
  assert.deepEqual(snap.severity, { critical: 0, high: 0, medium: 0, low: 0 });
  assert.deepEqual(snap.activity, []);
});

test('snapshotAt(30): two requests in flight', () => {
  const snap = snapshotAt(sampleScan(), 30);
  assert.deepEqual(snap.lanes[1], { total: 3, done: 0, running: 2 });
  assert.equal(snap.running, 2);
  assert.equal(snap.done, 1);
  assert.deepEqual(snap.work, { total: 3, done: 0, running: 2 });
});

test('snapshotAt(60): a finding appears only once its time has come', () => {
  const snap = snapshotAt(sampleScan(), 60);
  assert.deepEqual(snap.lanes, [
    { total: 1, done: 1, running: 0 },
    { total: 3, done: 1, running: 1 },
    { total: 3, done: 2, running: 0 },
  ]);
  assert.equal(snap.done, 4);
  assert.equal(snap.running, 1);
  assert.deepEqual(snap.work, { total: 3, done: 1, running: 1 });
  assert.deepEqual(
    snap.findings.map((f) => f.id),
    ['f2']
  );
  assert.deepEqual(snap.severity, { critical: 0, high: 0, medium: 0, low: 1 });
  assert.deepEqual(snap.checks, { passed: 1, failed: 0, notChecked: 1, total: 3 });

  const before = snapshotAt(sampleScan(), 59.99);
  assert.deepEqual(before.findings, []);
});

test('snapshotAt(100): findings worst first, a step without an end is still running', () => {
  const snap = snapshotAt(sampleScan(), 100);
  assert.equal(snap.done, 6);
  assert.equal(snap.running, 1);
  assert.deepEqual(snap.work, { total: 3, done: 2, running: 1 });
  assert.deepEqual(
    snap.findings.map((f) => f.id),
    ['f3', 'f1', 'f2']
  );
  assert.deepEqual(snap.severity, { critical: 1, high: 1, medium: 0, low: 1 });
  assert.deepEqual(snap.checks, { passed: 1, failed: 1, notChecked: 1, total: 3 });
});

test('snapshotAt counts are consistent at every playhead', () => {
  const scan = sampleScan();
  for (let t = -10; t <= 120; t += 5) {
    const snap = snapshotAt(scan, t);
    const laneDone = snap.lanes.reduce((n, l) => n + l.done, 0);
    const laneRunning = snap.lanes.reduce((n, l) => n + l.running, 0);
    assert.equal(laneDone, snap.done, `done at ${t}`);
    assert.equal(laneRunning, snap.running, `running at ${t}`);
    assert.ok(snap.work.done + snap.work.running <= snap.work.total);
    assert.equal(
      snap.findings.every((f) => f.atMs <= t),
      true
    );
  }
});

test('equal-severity findings list the newest first', () => {
  const scan = sampleScan();
  scan.findings = [finding('fa', 's3', 30, 'medium'), finding('fb', 's3', 40, 'medium')];
  assert.deepEqual(
    snapshotAt(scan, 100).findings.map((f) => f.id),
    ['fb', 'fa']
  );
});

test('a step on a stage that does not exist is counted in the last lane', () => {
  const scan = sampleScan();
  scan.steps.push(step('s8', 's1', 9, 'http', 5, 6));
  const snap = snapshotAt(scan, 10);
  assert.equal(snap.lanes[2].total, 4);
  assert.equal(snap.lanes[2].done, 1);
});

test('activityAt: starts, ends and findings up to the playhead, newest first, no scope or checks', () => {
  assert.deepEqual(
    activityAt(sampleScan(), 60, 40).map((a) => a.key),
    ['f2', 's2-e', 's3-s', 's2-s']
  );
  const all = activityAt(sampleScan(), 100, 40);
  assert.deepEqual(
    all.map((a) => a.key),
    ['s6-s', 'f1', 's3-e', 'f3', 'f2', 's2-e', 's3-s', 's2-s']
  );
  const end = all.find((a) => a.key === 's3-e');
  assert.deepEqual(end, { key: 's3-e', atMs: 80, kind: 'end', stepId: 's3', text: 'step s3', status: 'finding' });
  const f = all.find((a) => a.key === 'f1');
  assert.deepEqual(f, { key: 'f1', atMs: 80, kind: 'finding', stepId: 's5', text: 'finding f1', severity: 'high' });
});

test('activityAt honors its limit and skips the end of a zero-length step', () => {
  assert.deepEqual(
    activityAt(sampleScan(), 100, 3).map((a) => a.key),
    ['s6-s', 'f1', 's3-e']
  );
  const scan = sampleScan();
  scan.steps.push(step('s9', 's1', 1, 'http', 95, 95));
  assert.deepEqual(
    activityAt(scan, 100, 1).map((a) => a.key),
    ['s9-s']
  );
  assert.deepEqual(activityAt(sampleScan(), -1, 40), []);
});

test('computeLayout builds the tree, one node per step, children by start time', () => {
  const scan = sampleScan();
  const layout = computeLayout(scan);
  assert.equal(layout.lanes, 3);
  assert.equal(layout.nodes.length, scan.steps.length);
  assert.deepEqual([...layout.byId.keys()].sort(), ['s1', 's2', 's3', 's4', 's5', 's6', 's7']);
  assert.deepEqual(layout.children.get('s1'), ['s2', 's3', 's6']);
  assert.deepEqual(layout.children.get('s2'), ['s4', 's7']);
  assert.deepEqual(layout.children.get('s3'), ['s5']);
  assert.equal(layout.children.has('s4'), false);
});

test('computeLayout: lanes top to bottom, the tree left to right, everything on the canvas', () => {
  const layout = computeLayout(sampleScan());
  const x = (id: string) => layout.byId.get(id)!.x;
  const y = (id: string) => layout.byId.get(id)!.y;
  assert.equal(x('s1'), 0.5); // the root sits over the middle of the whole tree
  assert.equal(y('s1'), 0.5 / 3);
  for (const id of ['s2', 's3', 's6']) assert.equal(y(id), 1.5 / 3, id);
  for (const id of ['s4', 's5', 's7']) assert.equal(y(id), 2.5 / 3, id);
  // Depth-first order across: s2's subtree, then s3's, then s6.
  assert.ok(x('s2') < x('s3') && x('s3') < x('s6'));
  assert.ok(x('s4') < x('s7') && x('s7') < x('s5'));
  for (const node of layout.nodes) {
    assert.ok(node.x >= 0.03 && node.x <= 0.97, `${node.step.id} x=${node.x}`);
    assert.ok(node.y > 0 && node.y < 1, `${node.step.id} y=${node.y}`);
  }
});

test('computeLayout attaches findings (worst first) and checks to their steps', () => {
  const layout = computeLayout(sampleScan());
  assert.deepEqual(
    layout.byId.get('s3')!.findings.map((f) => f.id),
    ['f3', 'f2']
  );
  assert.deepEqual(
    layout.byId.get('s5')!.findings.map((f) => f.id),
    ['f1']
  );
  assert.deepEqual(layout.byId.get('s2')!.findings, []);
  assert.equal(layout.byId.get('s4')!.check?.id, 'c1');
  assert.equal(layout.byId.get('s7')!.check?.status, 'not-checked');
  assert.equal(layout.byId.get('s1')!.check, null);
});

test('computeLayout is deterministic and treats an unknown parent as a root', () => {
  const scan = sampleScan();
  scan.steps.push(step('s8', 's404', 1, 'http', 95, 99));
  const a = computeLayout(scan).nodes.map((n) => [n.step.id, n.x, n.y]);
  const b = computeLayout(structuredClone(scan)).nodes.map((n) => [n.step.id, n.x, n.y]);
  assert.deepEqual(a, b);
  const layout = computeLayout(scan);
  assert.ok(layout.byId.has('s8'));
  assert.equal(layout.children.has('s404'), false);
});

test('computeLayout spreads a crowded lane into a band that stays inside the lane', () => {
  const scan = sampleScan();
  scan.stages = scan.stages.slice(0, 2);
  scan.steps = [step('s1', null, 0, 'scope', 0, 0), ...Array.from({ length: 40 }, (_, i) => step(`s${i + 2}`, 's1', 1, 'check', i, i))];
  scan.findings = [];
  scan.checks = [];
  const layout = computeLayout(scan);
  const lane = layout.nodes.filter((n) => n.step.stage === 1);
  assert.equal(lane.length, 40);
  for (const n of lane) assert.ok(n.y > 0.5 && n.y < 1, `${n.step.id} y=${n.y}`);
  assert.ok(new Set(lane.map((n) => n.y)).size > 1, 'crowded nodes should not share one line');
});

test('worstSeverity picks the worst, or null for none', () => {
  assert.equal(worstSeverity([]), null);
  assert.equal(worstSeverity([finding('a', 's1', 0, 'low'), finding('b', 's1', 0, 'high'), finding('c', 's1', 0, 'medium')]), 'high');
  assert.equal(worstSeverity([finding('a', 's1', 0, 'low'), finding('b', 's1', 0, 'critical')]), 'critical');
});

test('defaultSpeed aims for a replay of about twelve seconds, never faster than real time', () => {
  assert.equal(defaultSpeed(12_000), 1);
  assert.equal(defaultSpeed(120_000), 1);
  assert.equal(defaultSpeed(3_000), 0.25);
  assert.equal(defaultSpeed(1_200), 0.1);
  assert.equal(defaultSpeed(300), 0.025);
  assert.equal(defaultSpeed(50), 0.01);
  assert.equal(defaultSpeed(0), 1);
  for (const s of SPEEDS) assert.ok(s > 0 && s <= 1);
});

test('speedLabel names each speed', () => {
  assert.deepEqual(SPEEDS.map(speedLabel), ['Real time', '1/4 speed', '1/10 speed', '1/40 speed', '1/100 speed']);
});

test('formatMs: milliseconds, seconds, then minutes', () => {
  assert.equal(formatMs(0), '0 ms');
  assert.equal(formatMs(-1), '0 ms');
  assert.equal(formatMs(Number.NaN), '0 ms');
  assert.equal(formatMs(Number.POSITIVE_INFINITY), '0 ms');
  assert.equal(formatMs(12.4), '12 ms');
  assert.equal(formatMs(999.4), '999 ms');
  assert.equal(formatMs(1234), '1.23 s');
  assert.equal(formatMs(12_345), '12.3 s');
  assert.equal(formatMs(60_000), '1 min 00 s');
  assert.equal(formatMs(61_000), '1 min 01 s');
  assert.equal(formatMs(119_400), '1 min 59 s');
  assert.equal(formatMs(119_600), '2 min 00 s'); // never "1 min 60 s"
  assert.equal(formatMs(3_600_000), '60 min 00 s');
});

test('formatClock: seconds with milliseconds, minutes after a minute', () => {
  assert.equal(formatClock(0), '0.000');
  assert.equal(formatClock(-5), '0.000');
  assert.equal(formatClock(1234), '1.234');
  assert.equal(formatClock(59_999), '59.999');
  assert.equal(formatClock(59_999.6), '1:00.000');
  assert.equal(formatClock(61_500), '1:01.500');
  assert.equal(formatClock(119_999.6), '2:00.000'); // never "1:60.000"
  assert.equal(formatClock(600_000), '10:00.000');
});

test('findingsAt: only the findings the replay has reached', () => {
  const scan = sampleScan();
  const onS3 = scan.findings.filter((f) => f.stepId === 's3');
  assert.deepEqual(findingsAt(onS3, 59), []);
  assert.deepEqual(
    findingsAt(onS3, 65).map((f) => f.id),
    ['f2']
  );
  assert.deepEqual(
    findingsAt(onS3, 70).map((f) => f.id),
    ['f2', 'f3']
  );
});

test('stepStatusAt: in flight until the step ends, then how it ended', () => {
  const scan = sampleScan();
  const at = (id: string, ms: number) =>
    stepStatusAt(
      scan.steps.find((s) => s.id === id)!,
      scan.findings,
      ms
    );
  assert.equal(at('s2', 30), 'running');
  assert.equal(at('s2', 50), 'ok');
  assert.equal(at('s3', 75), 'running'); // its findings are reached, but it has not ended
  assert.equal(at('s3', 80), 'finding');
  assert.equal(at('s6', 1_000), 'running'); // never ended
  assert.equal(at('s7', 50), 'skipped');
  assert.equal(at('s5', 80), 'finding');
});

test('stepStatusAt: a step a later finding marked reads OK until that finding', () => {
  const late = step('s8', 's1', 1, 'http', 10, 30, 'finding');
  const findings = [finding('f9', 's8', 40, 'medium')];
  assert.equal(stepStatusAt(late, findings, 35), 'ok');
  assert.equal(stepStatusAt(late, findings, 40), 'finding');
});

test('KIND_LABEL names every step kind', () => {
  assert.deepEqual(Object.keys(KIND_LABEL).sort(), ['api', 'check', 'dns', 'host', 'http', 'parse', 'scope', 'tls']);
});

test('trackTicks: findings at the same spot share one mark with the worst severity and the earliest time', () => {
  const many = Array.from({ length: 300 }, (_, i) => finding(`m${i}`, 's1', 6200 + (i % 3), i === 150 ? 'critical' : 'low'));
  const ticks = trackTicks([finding('a', 's1', 100, 'medium'), ...many, finding('z', 's1', 10_700, 'high')], 10_700);
  assert.equal(ticks.length, 3);
  assert.deepEqual(
    ticks.map((t) => [t.severity, t.count]),
    [
      ['medium', 1],
      ['critical', 300],
      ['high', 1],
    ]
  );
  assert.equal(ticks[1].atMs, 6200);
  assert.equal(ticks[2].left, 100);
  assert.ok(ticks[0].left > 0 && ticks[0].left < 2);
});

test('trackTicks: a scan with no duration puts everything at the start, and never past the end', () => {
  assert.deepEqual(trackTicks([finding('a', 's1', 5, 'low')], 0), [{ left: 0, severity: 'low', atMs: 5, count: 1 }]);
  assert.equal(trackTicks([finding('a', 's1', 900, 'low')], 100)[0].left, 100);
  assert.deepEqual(trackTicks([], 100), []);
});
