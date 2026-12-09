import test from 'node:test';
import assert from 'node:assert/strict';
import { rateAdvisory, scoreCvssVector, severityFromLabel, severityFromScore } from './severity.ts';

const V31_CRITICAL = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
const V30_CRITICAL = 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
const V31_MEDIUM = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N';
const V40_CRITICAL = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N';

test('severityFromScore follows the CVSS qualitative bands at their edges', () => {
  const cases: Array<[number, string]> = [
    [10, 'critical'],
    [9.0, 'critical'],
    [8.9, 'high'],
    [7.0, 'high'],
    [6.9, 'medium'],
    [4.0, 'medium'],
    [3.9, 'low'],
    [0.1, 'low'],
    [0, 'low'],
  ];
  for (const [score, severity] of cases) assert.equal(severityFromScore(score), severity, String(score));
});

test('scoreCvssVector scores v3.0, v3.1 and v4.0 vectors with the specification formula', () => {
  assert.deepEqual(scoreCvssVector(V31_CRITICAL), { version: '3.1', vector: V31_CRITICAL, score: 9.8 });
  assert.deepEqual(scoreCvssVector(V30_CRITICAL), { version: '3.0', vector: V30_CRITICAL, score: 9.8 });
  assert.deepEqual(scoreCvssVector(V31_MEDIUM), { version: '3.1', vector: V31_MEDIUM, score: 6.1 });
  assert.deepEqual(scoreCvssVector(V40_CRITICAL), { version: '4.0', vector: V40_CRITICAL, score: 9.3 });
  assert.equal(scoreCvssVector(`  ${V31_CRITICAL}  `)?.vector, V31_CRITICAL);
});

test('scoreCvssVector returns null for anything that is not a valid vector', () => {
  for (const bad of ['', 'AV:N/AC:L/Au:N/C:P/I:P/A:P', 'CVSS:2.0/AV:N', 'CVSS:3.1/AV:X/AC:L', 'CVSS:3.1/', 'CVSS:4.0/AV:N', 'garbage']) {
    assert.equal(scoreCvssVector(bad), null, bad);
  }
});

test('severityFromLabel knows the words advisory databases use', () => {
  assert.equal(severityFromLabel('CRITICAL'), 'critical');
  assert.equal(severityFromLabel(' high '), 'high');
  assert.equal(severityFromLabel('Moderate'), 'medium');
  assert.equal(severityFromLabel('medium'), 'medium');
  assert.equal(severityFromLabel('low'), 'low');
  assert.equal(severityFromLabel('unknown'), null);
  assert.equal(severityFromLabel(''), null);
  assert.equal(severityFromLabel(null), null);
  assert.equal(severityFromLabel(undefined), null);
});

test('rateAdvisory prefers the database label and still reports the newest CVSS vector', () => {
  const rated = rateAdvisory({
    label: 'MODERATE',
    vectors: [
      { type: 'CVSS_V3', score: V31_CRITICAL },
      { type: 'CVSS_V4', score: V40_CRITICAL },
    ],
  });
  assert.equal(rated.severity, 'medium');
  assert.equal(rated.cvss?.version, '4.0');
  assert.equal(rated.basis, 'rated moderate by the advisory database');
});

test('rateAdvisory falls back to the newest valid vector, then a numeric score, then medium', () => {
  const fromVector = rateAdvisory({ vectors: [{ score: 'not a vector' }, { score: V31_MEDIUM }, { score: V30_CRITICAL }] });
  assert.equal(fromVector.cvss?.version, '3.1');
  assert.equal(fromVector.severity, 'medium');
  assert.equal(fromVector.basis, 'CVSS 3.1 base score 6.1');

  const fromNumber = rateAdvisory({ label: 'unrated', numericScore: 7.5 });
  assert.deepEqual(fromNumber, { severity: 'high', basis: 'CVSS score 7.5' });

  for (const numericScore of [0, -1, Number.NaN, Number.POSITIVE_INFINITY, null, undefined]) {
    const fallback = rateAdvisory({ numericScore });
    assert.equal(fallback.severity, 'medium');
    assert.match(fallback.basis, /no severity published/);
  }
  assert.equal(rateAdvisory({ vectors: [{ type: 'CVSS_V3' }] }).severity, 'medium');
});
