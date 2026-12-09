import test from 'node:test';
import assert from 'node:assert/strict';
import {
  comparePep440,
  DEPS_DEV_SYSTEM,
  ECOSYSTEMS,
  parseCargoSpec,
  parseNpmSpec,
  parsePep440,
  parsePep440Specifier,
  parsePypiSpec,
  pypiBounds,
  rangeBounds,
  satisfiesPep440,
  semverBounds,
} from './versions.ts';

test('every ecosystem except Packagist has a deps.dev system name', () => {
  for (const e of ECOSYSTEMS) {
    if (e === 'Packagist') assert.equal(DEPS_DEV_SYSTEM[e], undefined);
    else assert.equal(typeof DEPS_DEV_SYSTEM[e], 'string', e);
  }
});

test('parseNpmSpec: exact versions, with or without = and v', () => {
  for (const raw of ['1.2.3', '=1.2.3', '==1.2.3', 'v1.2.3', ' 1.2.3 ']) {
    assert.deepEqual(parseNpmSpec(raw), { kind: 'exact', version: '1.2.3', raw }, raw);
  }
  assert.deepEqual(parseNpmSpec('1.0.0-beta.2'), { kind: 'exact', version: '1.0.0-beta.2', raw: '1.0.0-beta.2' });
});

test('parseNpmSpec: ranges npm understands', () => {
  for (const raw of ['^4.17.21', '~1.2.3', '>=1.0.0 <2.0.0', '1.x', '1.2', '1.0.0 - 2.0.0', '^1.0.0 || ^2.0.0']) {
    assert.deepEqual(parseNpmSpec(raw), { kind: 'range', raw }, raw);
  }
});

test('parseNpmSpec: nothing checkable for tags, wildcards and non-registry sources', () => {
  for (const raw of ['', '*', 'latest', 'x']) {
    const spec = parseNpmSpec(raw);
    assert.equal(spec.kind, 'unknown', raw);
    assert.match(spec.kind === 'unknown' ? spec.reason : '', /does not name a version/);
  }
  for (const raw of [
    'workspace:*',
    'file:../local',
    'link:../x',
    'portal:../x',
    'git+https://example.com/x.git',
    'github:acme/x',
    'https://example.com/x.tgz',
    'npm:other@1.0.0',
    'acme/x',
  ]) {
    const spec = parseNpmSpec(raw);
    assert.ok(spec.kind === 'unknown' && spec.reason === 'not installed from the npm registry', raw);
  }
  const nonsense = parseNpmSpec('next-major-please');
  assert.ok(nonsense.kind === 'unknown' && /not a version or range/.test(nonsense.reason));
});

test('parseCargoSpec: a bare version is a caret range; "=" pins one version', () => {
  assert.deepEqual(parseCargoSpec('1.2'), { kind: 'range', raw: '^1.2' });
  assert.deepEqual(parseCargoSpec('0.5.1'), { kind: 'range', raw: '^0.5.1' });
  assert.deepEqual(parseCargoSpec('=1.36.0'), { kind: 'exact', version: '1.36.0', raw: '=1.36.0' });
  assert.deepEqual(parseCargoSpec('= 1.2'), { kind: 'exact', version: '1.2.0', raw: '= 1.2' });
  assert.deepEqual(parseCargoSpec('~1.2'), { kind: 'range', raw: '~1.2' });
  assert.deepEqual(parseCargoSpec('>=1.0, <2.0'), { kind: 'range', raw: '>=1.0  <2.0' });
  assert.equal(parseCargoSpec('').kind, 'unknown');
  assert.equal(parseCargoSpec('*').kind, 'unknown');
  assert.equal(parseCargoSpec('not-a-version').kind, 'unknown');
});

test('parseCargoSpec: a wildcard keeps its own bounds instead of widening to the next major', () => {
  const spec = parseCargoSpec('1.2.*');
  assert.equal(spec.kind, 'range');
  const published = ['1.1.9', '1.2.0', '1.2.9', '1.9.0', '2.0.0'];
  assert.deepEqual(semverBounds(spec.raw, published), { lowest: '1.2.0', newest: '1.2.9' });
  assert.deepEqual(semverBounds(parseCargoSpec('1.*').raw, published), { lowest: '1.1.9', newest: '1.9.0' });
});

test('semverBounds picks the ends of a range from published versions, ignoring junk and prereleases', () => {
  const published = ['1.0.0', '1.4.2', '1.9.9', '2.0.0-rc.1', '2.0.0', 'garbage', '0.9.0'];
  assert.deepEqual(semverBounds('^1.0.0', published), { lowest: '1.0.0', newest: '1.9.9' });
  assert.deepEqual(semverBounds('>=3', published), { lowest: null, newest: null });
  assert.deepEqual(semverBounds('^1.0.0', []), { lowest: null, newest: null });
});

test('parsePep440 reads epochs, releases, pre, post, dev and local labels', () => {
  assert.deepEqual(parsePep440('1.2.3'), { epoch: 0, release: [1, 2, 3], pre: null, post: null, dev: null });
  assert.deepEqual(parsePep440('2!1.0'), { epoch: 2, release: [1, 0], pre: null, post: null, dev: null });
  assert.equal(parsePep440('1.0a1')?.pre, 1);
  assert.equal(parsePep440('1.0b2')?.pre, 1_000_002);
  assert.equal(parsePep440('1.0rc3')?.pre, 2_000_003);
  assert.equal(parsePep440('1.0c3')?.pre, 2_000_003);
  assert.equal(parsePep440('1.0.preview1')?.pre, 2_000_001);
  assert.equal(parsePep440('1.0.post2')?.post, 2);
  assert.equal(parsePep440('1.0-3')?.post, 3);
  assert.equal(parsePep440('1.0.post')?.post, 0);
  assert.equal(parsePep440('1.0.dev4')?.dev, 4);
  assert.deepEqual(parsePep440('v1.0+ubuntu.1')?.release, [1, 0]);
  assert.equal(parsePep440('1.0.0-SNAPSHOT'), null);
  assert.equal(parsePep440('not.a.version'), null);
});

test('comparePep440 orders dev < pre < final < post, and pads releases with zeros', () => {
  const ordered = ['0.9', '1.0.dev1', '1.0a1.dev1', '1.0a1', '1.0a2', '1.0b1', '1.0rc1', '1.0', '1.0.post1.dev1', '1.0.post1', '1.0.1', '1.1', '2.0', '1!0.1'];
  for (let i = 0; i < ordered.length; i++) {
    for (let j = 0; j < ordered.length; j++) {
      const c = Math.sign(comparePep440(ordered[i], ordered[j]));
      assert.equal(c, Math.sign(i - j), `${ordered[i]} vs ${ordered[j]}`);
    }
  }
  assert.equal(comparePep440('1.0', '1.0.0'), 0);
  assert.equal(comparePep440('1.0rc1', '1.0c1'), 0);
  assert.equal(comparePep440('1.0-1', '1.0.post1'), 0);
  assert.equal(comparePep440('1.10', '1.9') > 0, true);
});

test('parsePep440Specifier splits clauses and refuses anything else', () => {
  assert.deepEqual(parsePep440Specifier('>=2.0, <3'), [
    { op: '>=', version: '2.0' },
    { op: '<', version: '3' },
  ]);
  assert.deepEqual(parsePep440Specifier('~=1.4.2'), [{ op: '~=', version: '1.4.2' }]);
  assert.deepEqual(parsePep440Specifier('==1.4.*'), [{ op: '==', version: '1.4.*' }]);
  assert.equal(parsePep440Specifier('>>1'), null);
  assert.equal(parsePep440Specifier('1.0'), null);
  assert.equal(parsePep440Specifier('>=1.0; rm -rf /'), null);
});

test('satisfiesPep440 implements ==, !=, ordered comparisons, ~= and prefix matches', () => {
  const ok = (version: string, spec: string) => satisfiesPep440(version, parsePep440Specifier(spec)!);
  assert.equal(ok('1.4.5', '~=1.4.2'), true);
  assert.equal(ok('1.4.1', '~=1.4.2'), false);
  assert.equal(ok('1.5.0', '~=1.4.2'), false);
  assert.equal(ok('2.9', '~=2.2'), true);
  assert.equal(ok('3.0', '~=2.2'), false);
  assert.equal(ok('1.4', '==1.4.*'), true);
  assert.equal(ok('1.4.7', '==1.4.*'), true);
  assert.equal(ok('1.40', '==1.4.*'), false);
  assert.equal(ok('1.4.7', '!=1.4.*'), false);
  assert.equal(ok('1.5', '!=1.4.*'), true);
  assert.equal(ok('2.5', '>=2.0,<3'), true);
  assert.equal(ok('3.0', '>=2.0,<3'), false);
  assert.equal(ok('2.0', '>2.0'), false);
  assert.equal(ok('2.0', '<=2.0'), true);
  assert.equal(ok('2.0.0', '==2.0'), true);
  assert.equal(ok('2.0', '!=2.0'), false);
  assert.equal(ok('2.0', '===2.0'), true);
});

test('parsePypiSpec: one == pin is exact, anything else readable is a range', () => {
  assert.deepEqual(parsePypiSpec('==2.31.0'), { kind: 'exact', version: '2.31.0', raw: '==2.31.0' });
  assert.deepEqual(parsePypiSpec('===1.0'), { kind: 'exact', version: '1.0', raw: '===1.0' });
  assert.deepEqual(parsePypiSpec('==1.4.*'), { kind: 'range', raw: '==1.4.*' });
  assert.deepEqual(parsePypiSpec(' >=2.0,<3 '), { kind: 'range', raw: '>=2.0,<3' });
  assert.deepEqual(parsePypiSpec('==1.0,!=1.0.1'), { kind: 'range', raw: '==1.0,!=1.0.1' });
  assert.equal(parsePypiSpec('').kind, 'unknown');
  assert.equal(parsePypiSpec('latest').kind, 'unknown');
});

test('pypiBounds chooses stable published versions inside the specifier', () => {
  const published = ['1.9', '2.0', '2.1rc1', '2.4.1', '2.9.dev3', '3.0', 'nonsense'];
  assert.deepEqual(pypiBounds('>=2.0,<3', published), { lowest: '2.0', newest: '2.4.1' });
  assert.deepEqual(pypiBounds('>=5', published), { lowest: null, newest: null });
  assert.deepEqual(pypiBounds('garbage', published), { lowest: null, newest: null });
});

test('rangeBounds sends PyPI to PEP 440 and everything else to semver', () => {
  assert.deepEqual(rangeBounds('PyPI', '~=1.4', ['1.3', '1.4', '1.9', '2.0']), { lowest: '1.4', newest: '1.9' });
  assert.deepEqual(rangeBounds('npm', '~1.4.0', ['1.3.0', '1.4.0', '1.4.9', '1.5.0']), { lowest: '1.4.0', newest: '1.4.9' });
  assert.deepEqual(rangeBounds('crates.io', '^0.5', ['0.4.0', '0.5.0', '0.5.3', '0.6.0']), { lowest: '0.5.0', newest: '0.5.3' });
});
