import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { abortReason, errorMessage, type RecorderOptions, ScanRecorder, stage } from './trace.ts';
import type { ScanEvent, Step } from './types.ts';

const STAGES = [stage(0, 'Scope', 'The target'), stage(1, 'Fetch', 'Requests'), stage(2, 'Check', 'Checks')];

/** A clock the test moves by hand, so every duration is exact. */
function fakeClock(start = 1000) {
  let t = start;
  return {
    now: () => t,
    advance: (ms: number) => {
      t += ms;
    },
  };
}

function makeRecorder(overrides: Partial<RecorderOptions> = {}) {
  const clock = fakeClock();
  const events: ScanEvent[] = [];
  const rec = new ScanRecorder({
    id: 'web-test1234',
    sourceType: 'web',
    sourceTarget: 'https://example.com',
    ranOn: 'server',
    stages: STAGES,
    title: 'example.com',
    now: clock.now,
    wallClock: () => new Date('2026-01-02T03:04:05.000Z'),
    onEvent: (e) => events.push(e),
    ...overrides,
  });
  return { rec, clock, events };
}

const FINDING = {
  title: 'Missing header',
  severity: 'medium' as const,
  category: 'Headers',
  description: 'The response has no Content-Security-Policy header.',
  evidence: 'content-security-policy: (absent)',
  remediation: 'Send a Content-Security-Policy header.',
  target: 'https://example.com',
};

test('stage() pads the lane code to two digits', () => {
  assert.deepEqual(stage(3, 'Fetch', 'Requests'), { code: '03', label: 'Fetch', description: 'Requests' });
  assert.equal(stage(12, 'x', 'y').code, '12');
});

test('the constructor emits a begin event with an empty running record', () => {
  const { events } = makeRecorder();
  assert.equal(events.length, 1);
  const first = events[0];
  assert.equal(first.type, 'begin');
  if (first.type !== 'begin') return;
  assert.equal(first.scan.schema, 2);
  assert.equal(first.scan.status, 'running');
  assert.equal(first.scan.startedAt, '2026-01-02T03:04:05.000Z');
  assert.equal(first.scan.durationMs, 0);
  assert.deepEqual(first.scan.steps, []);
  assert.equal(first.scan.subtitle, '');
  assert.equal(first.scan.description, '');
});

test('step timing comes from the clock: start and end are measured, durations exact', () => {
  const { rec, clock } = makeRecorder();
  clock.advance(10);
  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: 'Target' });
  clock.advance(5);
  const fetch = rec.step({ parent: root, stage: 1, kind: 'http', label: 'GET /' });
  clock.advance(120.456);
  rec.end(fetch, 'ok');
  rec.end(root, 'ok');

  assert.equal(root.startMs, 10);
  assert.equal(fetch.startMs, 15);
  assert.equal(fetch.endMs, 135.46); // rounded to hundredths of a millisecond
  assert.equal(fetch.parentId, root.id);
  assert.equal(root.parentId, null);
  assert.equal(fetch.status, 'ok');
});

test('ids are sequential per kind and times never run backwards', () => {
  const { rec, clock } = makeRecorder();
  const steps: Step[] = [];
  for (let i = 0; i < 5; i++) {
    clock.advance(i * 3);
    steps.push(rec.step({ parent: null, stage: 1, kind: 'dns', label: `lookup ${i}` }));
  }
  for (const s of [...steps].reverse()) {
    clock.advance(1);
    rec.end(s, 'ok');
  }
  assert.deepEqual(
    steps.map((s) => s.id),
    ['s1', 's2', 's3', 's4', 's5']
  );
  for (let i = 1; i < steps.length; i++) assert.ok(steps[i].startMs >= steps[i - 1].startMs);
  for (const s of steps) assert.ok((s.endMs as number) >= s.startMs);
});

test('a clock that jumps backwards never yields a negative elapsed time', () => {
  let t = 500;
  const rec = new ScanRecorder({ id: 'web-back0001', sourceType: 'web', sourceTarget: 'x', ranOn: 'server', stages: STAGES, title: 'x', now: () => t });
  t = 100;
  assert.equal(rec.elapsed(), 0);
  assert.equal(rec.step({ parent: null, stage: 0, kind: 'scope', label: 'x' }).startMs, 0);
  rec.finish();
});

test('with the real clock, a step spans the time its work actually took', async () => {
  const rec = new ScanRecorder({ id: 'web-real0001', sourceType: 'web', sourceTarget: 'x', ranOn: 'server', stages: STAGES, title: 'x' });
  const result = await rec.run({ parent: null, stage: 1, kind: 'http', label: 'wait' }, () => new Promise<string>((resolve) => setTimeout(() => resolve('done'), 25)));
  assert.equal(result, 'done');
  const [step] = rec.snapshot().steps;
  assert.ok(step.endMs !== null);
  // Timers never fire early by more than a millisecond of rounding; allow a little slack.
  assert.ok(step.endMs - step.startMs >= 20, `step lasted ${step.endMs - step.startMs} ms`);
  const done = rec.finish();
  assert.ok(done.durationMs >= step.endMs);
});

test('checks are zero-duration steps on the last stage by default, and statuses map to step statuses', () => {
  const { rec, clock } = makeRecorder();
  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: 'Target' });
  clock.advance(42);
  const passed = rec.check({ parent: root, name: 'HSTS', category: 'Transport', target: 'example.com', status: 'passed' });
  const skipped = rec.check({ parent: root, name: 'CAA', category: 'DNS', target: 'example.com', status: 'not-checked', note: 'No answer.', stage: 1 });
  const failedNoFinding = rec.check({ parent: root, name: 'Robots', category: 'Misc', target: 'example.com', status: 'failed', note: 'Unreadable.' });
  const failedWithFinding = rec.check({ parent: root, name: 'CSP', category: 'Headers', target: 'example.com', status: 'failed', finding: FINDING });

  const snap = rec.snapshot();
  const stepOf = (id: string) => snap.steps.find((s) => s.id === id) as Step;
  for (const c of [passed, skipped, failedNoFinding, failedWithFinding]) {
    const s = stepOf(c.stepId);
    assert.equal(s.kind, 'check');
    assert.equal(s.startMs, 42);
    assert.equal(s.endMs, 42);
    assert.equal(c.atMs, 42);
    assert.equal(s.parentId, root.id);
  }
  assert.equal(stepOf(passed.stepId).stage, 2);
  assert.equal(stepOf(skipped.stepId).stage, 1);
  assert.equal(stepOf(passed.stepId).status, 'ok');
  assert.equal(stepOf(skipped.stepId).status, 'skipped');
  assert.equal(stepOf(skipped.stepId).detail, 'No answer.');
  assert.equal(stepOf(failedNoFinding.stepId).status, 'error');
  assert.equal(stepOf(failedWithFinding.stepId).status, 'finding');

  assert.equal(failedNoFinding.findingId, undefined);
  assert.equal(snap.findings.length, 1);
  const f = snap.findings[0];
  assert.equal(failedWithFinding.findingId, f.id);
  assert.equal(f.stepId, failedWithFinding.stepId);
  assert.equal(f.atMs, 42);
  assert.equal(f.confidence, 'confirmed');
});

test('a passed check never records a finding, even when one is supplied', () => {
  const { rec } = makeRecorder();
  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: 'Target' });
  const c = rec.check({ parent: root, name: 'HSTS', category: 'Transport', target: 'x', status: 'passed', finding: FINDING });
  assert.equal(c.findingId, undefined);
  assert.equal(rec.snapshot().findings.length, 0);
});

test('events are emitted in the order the work happened', () => {
  const { rec, clock, events } = makeRecorder();
  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: 'Target' });
  clock.advance(1);
  const fetch = rec.step({ parent: root, stage: 1, kind: 'http', label: 'GET /' });
  clock.advance(1);
  rec.finding(fetch, { ...FINDING, confidence: 'likely' });
  clock.advance(1);
  rec.end(fetch, 'ok');
  rec.check({ parent: fetch, name: 'CSP', category: 'Headers', target: 'x', status: 'failed', finding: FINDING });
  rec.end(root, 'ok');
  rec.finish();

  assert.deepEqual(
    events.map((e) => {
      if (e.type === 'step') return `step:${e.step.id}:${e.step.status}`;
      if (e.type === 'finding') return `finding:${e.finding.id}`;
      if (e.type === 'check') return `check:${e.check.id}`;
      return e.type;
    }),
    ['begin', 'step:s1:running', 'step:s2:running', 'finding:f1', 'step:s2:finding', 'step:s3:finding', 'finding:f2', 'check:c1', 'step:s1:ok', 'end']
  );
  const firstFinding = events[3];
  assert.ok(firstFinding.type === 'finding' && firstFinding.finding.confidence === 'likely');
});

test('a finding on a step that already closed flips it to "finding" and re-emits it', () => {
  const { rec, events } = makeRecorder();
  const s = rec.step({ parent: null, stage: 1, kind: 'http', label: 'GET /' });
  rec.end(s, 'ok');
  const before = events.length;
  rec.finding(s, FINDING);
  assert.equal(s.status, 'finding');
  const tail = events.slice(before).map((e) => e.type);
  assert.deepEqual(tail, ['finding', 'step']);
  // A second finding does not re-emit the step.
  const again = events.length;
  rec.finding(s, FINDING);
  assert.deepEqual(
    events.slice(again).map((e) => e.type),
    ['finding']
  );
});

test('a step closed with error keeps "error" even if it had a finding', () => {
  const { rec } = makeRecorder();
  const s = rec.step({ parent: null, stage: 1, kind: 'http', label: 'GET /' });
  rec.finding(s, FINDING);
  rec.end(s, 'error');
  assert.equal(s.status, 'error');
});

test('end() is idempotent and applies a label/detail patch', () => {
  const { rec, clock, events } = makeRecorder();
  const s = rec.step({ parent: null, stage: 1, kind: 'http', label: 'GET /' });
  clock.advance(7);
  rec.end(s, 'ok', { label: 'GET / → 200', detail: '' });
  assert.equal(s.label, 'GET / → 200');
  assert.equal(s.detail, '');
  const count = events.length;
  clock.advance(100);
  rec.end(s, 'error', { label: 'ignored' });
  assert.equal(s.endMs, 7);
  assert.equal(s.status, 'ok');
  assert.equal(s.label, 'GET / → 200');
  assert.equal(events.length, count);
});

test('run() closes its step ok, with statusOf, or as error and rethrows', async () => {
  const { rec, clock } = makeRecorder();
  const value = await rec.run({ parent: null, stage: 1, kind: 'api', label: 'ok' }, async () => {
    clock.advance(3);
    return 7;
  });
  assert.equal(value, 7);
  await rec.run(
    { parent: null, stage: 1, kind: 'api', label: 'skip' },
    async () => 0,
    (n) => (n === 0 ? 'skipped' : 'ok')
  );
  await assert.rejects(
    rec.run({ parent: null, stage: 1, kind: 'api', label: 'boom' }, async () => {
      throw new Error('upstream said 503');
    }),
    /upstream said 503/
  );
  const [ok, skip, boom] = rec.snapshot().steps;
  assert.equal(ok.status, 'ok');
  assert.equal(ok.endMs! - ok.startMs, 3);
  assert.equal(skip.status, 'skipped');
  assert.equal(boom.status, 'error');
  assert.equal(boom.detail, 'upstream said 503');
});

test('track() closes an opened step when its promise settles', async () => {
  const { rec } = makeRecorder();
  const a = rec.step({ parent: null, stage: 1, kind: 'http', label: 'a' });
  const b = rec.step({ parent: null, stage: 1, kind: 'http', label: 'b' });
  assert.equal(await rec.track(a, Promise.resolve('x'), () => 'finding'), 'x');
  await assert.rejects(rec.track(b, Promise.reject('plain string failure')), (err) => err === 'plain string failure');
  assert.equal(a.status, 'finding');
  assert.equal(b.status, 'error');
  assert.equal(b.detail, 'plain string failure');
});

test('finish() closes open steps as skipped, records the duration, and freezes the scan', () => {
  const { rec, clock, events } = makeRecorder();
  const open = rec.step({ parent: null, stage: 1, kind: 'http', label: 'never closed' });
  clock.advance(250);
  const done = rec.finish();
  assert.equal(done.status, 'finished');
  assert.equal(done.durationMs, 250);
  assert.equal(done.error, undefined);
  assert.equal(done.steps[0].status, 'skipped');
  assert.equal(done.steps[0].endMs, 250);
  assert.equal(open.status, 'skipped');

  const end = events[events.length - 1];
  assert.equal(end.type, 'end');
  assert.throws(() => rec.step({ parent: null, stage: 1, kind: 'http', label: 'late' }), /already ended/);
  assert.throws(() => rec.check({ parent: open, name: 'late', category: 'x', target: 'x', status: 'passed' }), /already ended/);

  // Closing again changes nothing and emits nothing.
  const count = events.length;
  clock.advance(1000);
  const again = rec.fail(new Error('too late'));
  assert.equal(again.status, 'finished');
  assert.equal(again.durationMs, done.durationMs);
  assert.equal(events.length, count);
});

test('fail() keeps what was recorded, closes open steps as error, and stores the reason', () => {
  const { rec, clock } = makeRecorder();
  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: 'Target' });
  rec.end(root, 'ok');
  rec.step({ parent: root, stage: 1, kind: 'tls', label: 'handshake' });
  clock.advance(9);
  const failed = rec.fail(new Error('connection reset'));
  assert.equal(failed.status, 'failed');
  assert.equal(failed.error, 'connection reset');
  assert.deepEqual(
    failed.steps.map((s) => s.status),
    ['ok', 'error']
  );
  assert.equal(failed.steps[1].endMs, 9);
  assert.equal(failed.steps[1].detail, 'connection reset', 'a step cut short says why');
  assert.equal(failed.steps[0].detail ?? '', '', 'a finished step keeps its own detail');
});

test('snapshot() returns copies the caller cannot use to change the recorder', () => {
  const { rec } = makeRecorder();
  rec.step({ parent: null, stage: 0, kind: 'scope', label: 'Target' });
  const snap = rec.snapshot();
  snap.steps[0].label = 'tampered';
  snap.steps.push({ ...snap.steps[0], id: 's99' });
  snap.stages.pop();
  const fresh = rec.snapshot();
  assert.equal(fresh.steps.length, 1);
  assert.equal(fresh.steps[0].label, 'Target');
  assert.equal(fresh.stages.length, 3);
});

test('an emitted step is a copy: later changes to the step do not rewrite past events', () => {
  const { rec, events } = makeRecorder();
  const s = rec.step({ parent: null, stage: 1, kind: 'http', label: 'GET /' });
  rec.end(s, 'ok');
  const opened = events[1];
  assert.ok(opened.type === 'step');
  assert.equal(opened.step.status, 'running');
  assert.equal(opened.step.endMs, null);
});

test('a listener that throws never changes the scan', () => {
  const { rec } = makeRecorder({
    onEvent: () => {
      throw new Error('listener bug');
    },
  });
  const s = rec.step({ parent: null, stage: 0, kind: 'scope', label: 'Target' });
  rec.end(s, 'ok');
  const done = rec.finish();
  assert.equal(done.status, 'finished');
  assert.equal(done.steps.length, 1);
});

test('setMeta() updates the descriptive fields only', () => {
  const { rec } = makeRecorder();
  rec.setMeta({ title: 'New title', subtitle: 'sub', sourceTarget: 'https://example.com/a' });
  const snap = rec.snapshot();
  assert.equal(snap.title, 'New title');
  assert.equal(snap.subtitle, 'sub');
  assert.equal(snap.sourceTarget, 'https://example.com/a');
  assert.equal(snap.id, 'web-test1234');
});

test('an outside abort signal aborts the recorder and blocks new steps with its reason', () => {
  const outside = new AbortController();
  const { rec } = makeRecorder({ signal: outside.signal });
  assert.equal(rec.signal.aborted, false);
  outside.abort('The visitor cancelled.');
  assert.equal(rec.signal.aborted, true);
  assert.throws(() => rec.step({ parent: null, stage: 0, kind: 'scope', label: 'x' }), /The visitor cancelled\./);
  assert.equal(rec.fail(abortReason(rec.signal)).error, 'The visitor cancelled.');
});

test('a signal that is already aborted aborts the recorder at once', () => {
  const outside = new AbortController();
  outside.abort(new Error('gone'));
  const { rec } = makeRecorder({ signal: outside.signal });
  assert.equal(rec.signal.aborted, true);
  assert.throws(() => rec.step({ parent: null, stage: 0, kind: 'scope', label: 'x' }), /gone/);
  rec.finish();
});

test('the deadline aborts the scan with a time-limit reason, and finishing clears it', (t) => {
  mock.timers.enable({ apis: ['setTimeout'] });
  t.after(() => mock.timers.reset());
  const { rec } = makeRecorder({ deadlineMs: 5000 });
  mock.timers.tick(4999);
  assert.equal(rec.signal.aborted, false);
  mock.timers.tick(1);
  assert.equal(rec.signal.aborted, true);
  assert.throws(() => rec.step({ parent: null, stage: 0, kind: 'scope', label: 'x' }), /stopped at its 5 s time limit/);
  rec.fail(abortReason(rec.signal));

  const { rec: quick } = makeRecorder({ deadlineMs: 5000 });
  quick.finish();
  mock.timers.tick(10_000);
  assert.equal(quick.signal.aborted, false);
});

test('errorMessage and abortReason turn anything thrown into text', () => {
  assert.equal(errorMessage(new Error('a')), 'a');
  assert.equal(errorMessage('b'), 'b');
  assert.equal(errorMessage({ message: 'c' }), 'Unknown error');
  assert.equal(errorMessage(undefined), 'Unknown error');

  const withError = new AbortController();
  const err = new Error('x');
  withError.abort(err);
  assert.equal(abortReason(withError.signal), err);
  const withString = new AbortController();
  withString.abort('why');
  assert.equal(abortReason(withString.signal).message, 'why');
  const withNumber = new AbortController();
  withNumber.abort(42);
  assert.equal(abortReason(withNumber.signal).message, 'The scan was canceled.');
});
