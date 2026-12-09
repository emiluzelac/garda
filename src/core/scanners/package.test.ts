import test, { type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { scanPackage } from './package.ts';

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

/** Answers OSV.dev's query endpoint: `affecting` when a version is asked about, `history` otherwise. */
function stubOsv(t: TestContext, affecting: unknown[], history: unknown[]): void {
  t.mock.method(globalThis, 'fetch', async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    if (url !== 'https://api.osv.dev/v1/query') throw new Error(`Unexpected request: ${url}`);
    const body = JSON.parse(String(init?.body)) as { version?: string };
    return json({ vulns: body.version ? affecting : history });
  });
}

/** A made-up advisory whose ranges name these fixed versions, in this order. */
function vuln(id: string, fixed: string[]) {
  return {
    id,
    summary: `Made-up advisory ${id}`,
    published: '2026-12-01T00:00:00Z',
    affected: [{ package: { ecosystem: 'npm', name: 'made-up-pkg' }, ranges: [{ type: 'SEMVER', events: fixed.flatMap((f) => [{ introduced: '0' }, { fixed: f }]) }] }],
  };
}

test('fixed versions are named lowest first, whatever order the advisory lists them in', async (t) => {
  stubOsv(t, [vuln('GHSA-aaaa-aaaa-aaaa', ['3.1.0', '1.0.10', '2.0.3', '1.0.9'])], [vuln('GHSA-bbbb-bbbb-bbbb', ['10.0.0', '9.2.0'])]);
  const scan = await scanPackage({ ecosystem: 'npm', name: 'made-up-pkg', version: '1.0.0', ranOn: 'server' });
  assert.equal(scan.status, 'finished', scan.error);
  assert.equal(scan.findings[0]?.remediation, 'Upgrade made-up-pkg to 1.0.9 or 1.0.10 or 2.0.3 or later.');
  assert.equal(scan.checks.find((c) => c.name === 'GHSA-bbbb-bbbb-bbbb does not affect 1.0.0')?.note, 'Fixed in 9.2.0, 10.0.0.');
});
