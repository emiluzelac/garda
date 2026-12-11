import test from 'node:test';
import assert from 'node:assert/strict';
import { acceptedCounts, acceptedIn, cleanReason, findingKey, makeAccepted, MAX_REASON, sanitizeAccepted } from './accepted.ts';
import type { Finding, ScanRecord } from './types.ts';

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 'f1',
    stepId: 's1',
    atMs: 5,
    title: 'No disk encryption found',
    severity: 'low',
    category: 'Disk',
    description: '',
    evidence: '',
    remediation: '',
    target: 'build-01',
    confidence: 'confirmed',
    ...overrides,
  };
}

function machine(findings: Finding[], host = 'build-01'): Pick<ScanRecord, 'sourceType' | 'sourceTarget' | 'title' | 'findings'> {
  return { sourceType: 'agent', sourceTarget: host, title: host, findings };
}

test('the same finding in a later scan of the same machine has the same key, whatever its id', () => {
  const first = machine([finding({ id: 'f1' })]);
  const later = machine([finding({ id: 'f-other', atMs: 900, evidence: 'read again' })]);
  assert.equal(findingKey(first, first.findings[0]), findingKey(later, later.findings[0]));
});

test('another machine, target, title or reference is another finding', () => {
  const base = findingKey(machine([]), finding());
  assert.notEqual(findingKey(machine([], 'build-02'), finding()), base);
  assert.notEqual(findingKey(machine([]), finding({ target: '/dev/sdb' })), base);
  assert.notEqual(findingKey(machine([]), finding({ title: 'Firewall is off' })), base);
  assert.notEqual(findingKey(machine([]), finding({ referenceId: 'CVE-2026-0001' })), base);
});

test('an accepted finding stays accepted in the next scan and reopens when its severity changes', () => {
  const first = machine([finding()]);
  const accepted = [makeAccepted(first, first.findings[0], 'No patient data on this box.', new Date('2026-12-11T09:00:00Z'))];
  assert.equal(accepted[0].acceptedAt, '2026-12-11T09:00:00.000Z');

  const next = machine([finding({ id: 'f9' }), finding({ id: 'f10', title: 'Firewall is off', severity: 'high' })]);
  assert.deepEqual([...acceptedIn(next, accepted).keys()], ['f9']);
  assert.deepEqual(acceptedCounts(next, accepted), { critical: 0, high: 0, medium: 0, low: 1 });

  const worse = machine([finding({ id: 'f11', severity: 'medium' })]);
  assert.equal(acceptedIn(worse, accepted).size, 0);

  const elsewhere = machine([finding()], 'build-02');
  assert.equal(acceptedIn(elsewhere, accepted).size, 0);
});

test('a reason is one run of text, at least three characters, at most the limit', () => {
  assert.equal(cleanReason('  No patient\n data   here. '), 'No patient data here.');
  assert.equal(cleanReason('ok'), null);
  assert.equal(cleanReason('   '), null);
  assert.equal(cleanReason(42), null);
  assert.equal(cleanReason('x'.repeat(MAX_REASON + 50))?.length, MAX_REASON);
});

test('a stored list drops what is not a whole decision, and a second decision about the same finding', () => {
  const scan = machine([finding()]);
  const good = makeAccepted(scan, scan.findings[0], 'Accepted for now.');
  const list = sanitizeAccepted([
    good,
    { ...good },
    { ...good, key: 'other', severity: 'severe' },
    { ...good, key: 'other-2', reason: '' },
    { ...good, key: 'other-3', acceptedAt: 'yesterday' },
    null,
    'text',
  ]);
  assert.deepEqual(list, [good]);
  assert.deepEqual(sanitizeAccepted({ not: 'a list' }), []);
});
