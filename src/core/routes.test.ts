import assert from 'node:assert/strict';
import { test } from 'node:test';
import { describeAddress, downloadName, isAppPath, requestFromAddress, resolveAddress, scanAddress, scanPath } from './routes.ts';
import type { ScanSummary } from './types.ts';

function summary(over: Partial<ScanSummary>): ScanSummary {
  return {
    id: over.id ?? 'x',
    title: 'lodash@4.17.20',
    sourceType: 'package',
    sourceTarget: 'npm/lodash',
    ranOn: 'browser',
    startedAt: '2026-12-08T22:00:00.000Z',
    durationMs: 400,
    status: 'finished',
    findingCounts: { critical: 0, high: 0, medium: 0, low: 0 },
    checkCounts: { passed: 0, failed: 0, 'not-checked': 0 },
    ...over,
  };
}

test('every scan type has a readable address with no id in it', () => {
  assert.equal(scanPath(summary({})), '/npm/lodash@4.17.20');
  assert.equal(scanPath(summary({ sourceTarget: 'npm/@emiluzelac/icona', title: '@emiluzelac/icona@0.2.0' })), '/npm/@emiluzelac/icona@0.2.0');
  assert.equal(scanPath(summary({ sourceTarget: 'npm/icona', title: 'icona' })), '/npm/icona');
  assert.equal(scanPath(summary({ sourceTarget: 'crates.io/serde', title: 'serde@1.0.230' })), '/crates/serde@1.0.230');
  assert.equal(scanPath(summary({ sourceTarget: 'Go/github.com/gorilla/websocket', title: 'github.com/gorilla/websocket@v1.5.3' })), '/go/github.com/gorilla/websocket@v1.5.3');
  assert.equal(
    scanPath(summary({ sourceTarget: 'Maven/com.fasterxml.jackson.core:jackson-databind', title: 'com.fasterxml.jackson.core:jackson-databind@2.17.0' })),
    '/maven/com.fasterxml.jackson.core:jackson-databind@2.17.0'
  );
  assert.equal(scanPath(summary({ sourceType: 'github', sourceTarget: 'expressjs/cors', title: 'expressjs/cors' })), '/github/expressjs/cors');
  assert.equal(scanPath(summary({ sourceType: 'dns', sourceTarget: 'Example.com', title: 'example.com' })), '/dns/example.com');
  assert.equal(scanPath(summary({ sourceType: 'web', sourceTarget: 'https://example.com/', title: 'example.com' })), '/web/example.com');
  assert.equal(scanPath(summary({ sourceType: 'web', sourceTarget: 'https://example.com:8443/login/', title: 'example.com' })), '/web/example.com:8443/login');
  assert.equal(scanPath(summary({ sourceType: 'dependencies', sourceTarget: 'package-lock.json', title: 'package-lock.json' })), '/lockfile/package-lock.json');
  assert.equal(scanPath(summary({ sourceType: 'advisories', sourceTarget: 'all ecosystems', title: 'Newest advisories' })), '/advisories');
  assert.equal(scanPath(summary({ sourceType: 'advisories', sourceTarget: 'PyPI', title: 'PyPI advisories' })), '/advisories/pypi');
  assert.equal(scanPath(summary({ sourceType: 'agent', sourceTarget: 'build-box', title: 'build-box' })), '/machine/build-box');
});

test('characters that do not belong in a path are encoded', () => {
  assert.equal(scanPath(summary({ sourceType: 'dependencies', sourceTarget: 'my lock?.json', title: 'x' })), '/lockfile/my%20lock%3F.json');
});

test('the newest scan of a thing owns the bare address; earlier ones carry their run number', () => {
  const a = summary({ id: 'a', startedAt: '2026-12-01T00:00:00Z' });
  const b = summary({ id: 'b', startedAt: '2026-12-05T00:00:00Z' });
  const c = summary({ id: 'c', startedAt: '2026-12-08T00:00:00Z' });
  const other = summary({ id: 'o', sourceTarget: 'npm/express', title: 'express@5.1.0' });
  const all = [c, other, a, b];
  assert.equal(scanAddress(c, all), '/npm/lodash@4.17.20');
  assert.equal(scanAddress(a, all), '/npm/lodash@4.17.20?run=1');
  assert.equal(scanAddress(b, all), '/npm/lodash@4.17.20?run=2');
  assert.equal(scanAddress(other, all), '/npm/express@5.1.0');
  assert.equal(resolveAddress('/npm/lodash@4.17.20', '', all)?.id, 'c');
  assert.equal(resolveAddress('/npm/lodash@4.17.20', '?run=1', all)?.id, 'a');
  assert.equal(resolveAddress('/npm/lodash@4.17.20/', '?run=2', all)?.id, 'b');
  assert.equal(resolveAddress('/npm/lodash@4.17.20', '?run=9', all), null);
  assert.equal(resolveAddress('/npm/LODASH@4.17.20', '', all)?.id, 'c', 'names compare without case');
  assert.equal(resolveAddress('/npm/lodash%404.17.20', '', all)?.id, 'c', 'an encoded @ is the same address');
  assert.equal(resolveAddress('/npm/react', '', all), null);
  assert.equal(resolveAddress('/', '', all), null);
});

test('a scan not yet in the list still gets its address', () => {
  const fresh = summary({ id: 'new', startedAt: '2026-12-09T00:00:00Z' });
  assert.equal(scanAddress(fresh, [summary({ id: 'old' })]), '/npm/lodash@4.17.20');
});

test('only scan addresses are app pages', () => {
  for (const p of ['/', '/npm/express', '/github/a/b', '/dns/example.com', '/lockfile/package-lock.json', '/advisories', '/machine/x', '/crates/serde'])
    assert.equal(isAppPath(p), true, p);
  for (const p of ['/favicon.ico', '/assets/index.js', '/api/health', '/robots.txt', '/fonts/a.woff2', '/wp-admin']) assert.equal(isAppPath(p), false, p);
});

test('an address opened where no scan of it exists can ask for one', () => {
  assert.deepEqual(requestFromAddress('/npm/@emiluzelac/icona'), { type: 'package', ecosystem: 'npm', name: '@emiluzelac/icona' });
  assert.deepEqual(requestFromAddress('/npm/@emiluzelac/icona@0.2.0'), { type: 'package', ecosystem: 'npm', name: '@emiluzelac/icona', version: '0.2.0' });
  assert.deepEqual(requestFromAddress('/npm/lodash%404.17.20'), { type: 'package', ecosystem: 'npm', name: 'lodash', version: '4.17.20' });
  assert.deepEqual(requestFromAddress('/pypi/requests@2.32.3'), { type: 'package', ecosystem: 'PyPI', name: 'requests', version: '2.32.3' });
  assert.deepEqual(requestFromAddress('/github/expressjs/cors'), { type: 'github', repository: 'expressjs/cors' });
  assert.deepEqual(requestFromAddress('/dns/example.com/'), { type: 'dns', domain: 'example.com' });
  assert.deepEqual(requestFromAddress('/web/example.com/login'), { type: 'web', url: 'https://example.com/login' });
  assert.deepEqual(requestFromAddress('/advisories'), { type: 'advisories' });
  assert.deepEqual(requestFromAddress('/advisories/crates'), { type: 'advisories', ecosystem: 'crates.io' });
  assert.equal(requestFromAddress('/lockfile/package-lock.json'), null);
  assert.equal(requestFromAddress('/machine/build-box'), null);
  assert.equal(requestFromAddress('/github/only-owner'), null);
  assert.equal(requestFromAddress('/npm'), null);
  assert.equal(describeAddress('/npm/@emiluzelac/icona'), 'the npm package @emiluzelac/icona');
  assert.equal(describeAddress('/github/expressjs/cors'), 'the repository expressjs/cors');
  assert.equal(describeAddress('/nothing/here'), null);
});

test('a download is named for what was scanned and when, in local time', () => {
  const d = new Date('2026-12-08T22:00:00.000Z');
  const two = (n: number) => String(n).padStart(2, '0');
  const local = `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}-${two(d.getHours())}-${two(d.getMinutes())}`;
  assert.equal(downloadName(summary({ sourceTarget: 'npm/@emiluzelac/icona', title: '@emiluzelac/icona@0.2.0' })), `garda-npm-emiluzelac-icona-0.2.0-${local}.json`);
  assert.equal(downloadName(summary({ sourceType: 'github', sourceTarget: 'expressjs/cors', title: 'expressjs/cors' })), `garda-github-expressjs-cors-${local}.json`);
});

test('the static host sends the app for every scan address, and the page may reach every search host', async () => {
  const { readFileSync } = await import('node:fs');
  const { ROUTE_PREFIXES } = await import('./routes.ts');
  const { SEARCH_HOSTS } = await import('./packageSearch.ts');
  const cfg = JSON.parse(readFileSync(new URL('../../vercel.json', import.meta.url), 'utf8')) as {
    rewrites: { source: string; destination: string }[];
    headers: { headers: { key: string; value: string }[] }[];
  };
  for (const r of cfg.rewrites) {
    assert.equal(r.destination, '/index.html');
    const listed = /\(([^)]+)\)/.exec(r.source)?.[1].split('|') ?? [];
    assert.deepEqual([...listed].sort(), [...ROUTE_PREFIXES].sort(), r.source);
  }
  const csp = cfg.headers.flatMap((h) => h.headers).find((h) => h.key === 'Content-Security-Policy')?.value ?? '';
  const connect = /connect-src ([^;]+)/.exec(csp)?.[1].split(' ') ?? [];
  for (const host of SEARCH_HOSTS) assert.ok(connect.includes(host), host);
});
