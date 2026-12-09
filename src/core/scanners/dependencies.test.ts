import test, { type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { scanDependencyFile } from './dependencies.ts';

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

/** Answers every request from `route`; a request it does not know fails the test. */
function stubFetch(t: TestContext, route: (url: string) => Response | undefined): void {
  t.mock.method(globalThis, 'fetch', async (input: string | URL) => {
    const url = String(input);
    const res = route(url);
    if (!res) throw new Error(`Unexpected request: ${url}`);
    return res;
  });
}

const LOCK = JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/made-up-pkg': { version: '1.0.0' } } });
const BATCH = { results: [{ vulns: [{ id: 'GHSA-zzzz-zzzz-zzzz' }] }] };

test('when the advisory details cannot be fetched, the finding says so instead of inventing them', async (t) => {
  stubFetch(t, (url) => {
    if (url === 'https://api.osv.dev/v1/querybatch') return json(BATCH);
    if (url === 'https://api.osv.dev/v1/vulns/GHSA-zzzz-zzzz-zzzz') return json({ message: 'Internal error' }, 500);
    return undefined;
  });
  const { scan } = await scanDependencyFile({ filename: 'package-lock.json', content: LOCK, ranOn: 'server' });
  assert.equal(scan.status, 'finished', scan.error);
  const finding = scan.findings[0];
  assert.equal(finding?.severity, 'medium');
  assert.equal(
    finding?.evidence,
    "made-up-pkg@1.0.0 (package-lock.json) matched GHSA-zzzz-zzzz-zzzz on OSV.dev. Severity: the advisory's details could not be fetched from OSV.dev, so it is shown as medium."
  );
  assert.equal(finding?.remediation, 'Garda could not fetch the details of GHSA-zzzz-zzzz-zzzz, so its fixed versions are unknown. Read the advisory for them.');
});

test('with the advisory details, the finding carries their severity and fixed version', async (t) => {
  stubFetch(t, (url) => {
    if (url === 'https://api.osv.dev/v1/querybatch') return json(BATCH);
    if (url === 'https://api.osv.dev/v1/vulns/GHSA-zzzz-zzzz-zzzz') {
      return json({
        id: 'GHSA-zzzz-zzzz-zzzz',
        summary: 'Made-up flaw',
        database_specific: { severity: 'HIGH' },
        affected: [{ package: { ecosystem: 'npm', name: 'made-up-pkg' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.1' }] }] }],
      });
    }
    return undefined;
  });
  const { scan } = await scanDependencyFile({ filename: 'package-lock.json', content: LOCK, ranOn: 'server' });
  const finding = scan.findings[0];
  assert.equal(finding?.severity, 'high');
  assert.equal(finding?.evidence, 'made-up-pkg@1.0.0 (package-lock.json) matched GHSA-zzzz-zzzz-zzzz on OSV.dev. Severity: rated high by the advisory database.');
  assert.equal(finding?.remediation, 'Upgrade made-up-pkg to 1.0.1 or later.');
});
