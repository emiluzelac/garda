import test, { type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import type { InventoryEntry } from '../types.ts';
import { inGitHubRange, scanAdvisoryFeed } from './advisories.ts';

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

/** Answers every request from `route`; a request it does not know fails the test. */
function stubFetch(t: TestContext, route: (url: string, body: unknown) => Response | undefined): string[] {
  const urls: string[] = [];
  t.mock.method(globalThis, 'fetch', async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    urls.push(url);
    const res = route(url, typeof init?.body === 'string' ? JSON.parse(init.body) : undefined);
    if (!res) throw new Error(`Unexpected request: ${url}`);
    return res;
  });
  return urls;
}

function advisory(id: string, vulnerabilities: Array<{ ecosystem: string; name: string; patched?: string }>) {
  return {
    ghsa_id: id,
    cve_id: null,
    summary: `Made-up advisory ${id}`,
    description: null,
    severity: 'high',
    html_url: `https://github.com/advisories/${id}`,
    published_at: '2026-12-01T00:00:00Z',
    vulnerabilities: vulnerabilities.map((v) => ({
      package: { ecosystem: v.ecosystem, name: v.name },
      vulnerable_version_range: '< 9.0.0',
      first_patched_version: v.patched ?? null,
    })),
  };
}

const FEED = [
  advisory('GHSA-aaaa-aaaa-aaaa', [{ ecosystem: 'npm', name: 'made-up-new' }]),
  advisory('GHSA-bbbb-bbbb-bbbb', [{ ecosystem: 'npm', name: 'made-up-safe' }]),
  advisory('GHSA-cccc-cccc-cccc', [
    { ecosystem: 'pip', name: 'made-up-shared', patched: '9.9.9' },
    { ecosystem: 'npm', name: 'made-up-shared', patched: '1.0.1' },
  ]),
  advisory('GHSA-dddd-dddd-dddd', [{ ecosystem: 'npm', name: 'made-up-flaky' }]),
  advisory('GHSA-eeee-eeee-eeee', [{ ecosystem: 'npm', name: 'made-up-unused' }]),
];

const INVENTORY: InventoryEntry[] = [
  { ecosystem: 'npm', name: 'made-up-new', version: '1.0.0', basis: 'exact' },
  { ecosystem: 'npm', name: 'made-up-safe', version: '2.0.0', basis: 'exact' },
  { ecosystem: 'npm', name: 'made-up-shared', version: '1.0.0', basis: 'exact' },
  { ecosystem: 'npm', name: 'made-up-flaky', version: '1.0.0', basis: 'exact' },
];

function routes(url: string, body: unknown): Response | undefined {
  if (url.startsWith('https://api.github.com/advisories?')) return json(FEED);
  if (url === 'https://api.osv.dev/v1/querybatch') {
    const queries = (body as { queries: Array<{ package: { name: string } }> }).queries;
    return json({ results: queries.map((q) => (q.package.name === 'made-up-shared' ? { vulns: [{ id: 'GHSA-cccc-cccc-cccc' }] } : {})) });
  }
  if (url === 'https://api.osv.dev/v1/vulns/GHSA-aaaa-aaaa-aaaa') return json({ code: 5, message: 'Bug not found.' }, 404);
  if (url === 'https://api.osv.dev/v1/vulns/GHSA-bbbb-bbbb-bbbb') return json({ id: 'GHSA-bbbb-bbbb-bbbb' });
  if (url === 'https://api.osv.dev/v1/vulns/GHSA-dddd-dddd-dddd') return json({ message: 'Internal error' }, 500);
  return undefined;
}

test('an advisory OSV.dev has no record of yet is not checked, never a pass', async (t) => {
  stubFetch(t, routes);
  const scan = await scanAdvisoryFeed({ inventory: INVENTORY, ranOn: 'server' });
  assert.equal(scan.status, 'finished', scan.error);
  const check = scan.checks.find((c) => c.name.startsWith('GHSA-aaaa-aaaa-aaaa'));
  assert.equal(check?.status, 'not-checked');
  assert.equal(check?.name, 'GHSA-aaaa-aaaa-aaaa: not checked');
  assert.equal(check?.note, 'You use made-up-new, but OSV.dev has no record of this advisory yet, so your versions could not be matched against it.');
  const step = scan.steps.find((s) => s.label === 'Advisory GHSA-aaaa-aaaa-aaaa');
  assert.equal(step?.target, 'api.osv.dev/v1/vulns/GHSA-aaaa-aaaa-aaaa');
  assert.equal(step?.status, 'skipped');
});

test('an advisory OSV.dev knows that matches none of your versions passes', async (t) => {
  stubFetch(t, routes);
  const scan = await scanAdvisoryFeed({ inventory: INVENTORY, ranOn: 'server' });
  const check = scan.checks.find((c) => c.name.startsWith('GHSA-bbbb-bbbb-bbbb'));
  assert.equal(check?.status, 'passed');
  assert.equal(check?.note, 'You use made-up-safe, but not an affected version.');
});

test('when OSV.dev cannot be asked about an advisory, it is not checked', async (t) => {
  stubFetch(t, routes);
  const scan = await scanAdvisoryFeed({ inventory: INVENTORY, ranOn: 'server' });
  const check = scan.checks.find((c) => c.name.startsWith('GHSA-dddd-dddd-dddd'));
  assert.equal(check?.status, 'not-checked');
  assert.equal(check?.note, 'You use made-up-flaky, but Garda could not ask OSV.dev about this advisory, so your versions could not be matched against it.');
  assert.equal(scan.steps.find((s) => s.label === 'Advisory GHSA-dddd-dddd-dddd')?.status, 'error');
});

test('advisories for packages you do not use, or that matched, are not looked up again', async (t) => {
  const urls = stubFetch(t, routes);
  const scan = await scanAdvisoryFeed({ inventory: INVENTORY, ranOn: 'server' });
  assert.ok(!urls.some((u) => u.endsWith('GHSA-eeee-eeee-eeee') || u.endsWith('GHSA-cccc-cccc-cccc')));
  const unused = scan.checks.find((c) => c.name.startsWith('GHSA-eeee-eeee-eeee'));
  assert.equal(unused?.status, 'passed');
  assert.equal(unused?.name, 'GHSA-eeee-eeee-eeee does not affect your packages');
});

test('the patched version comes from the entry for your package in its own ecosystem', async (t) => {
  stubFetch(t, routes);
  const scan = await scanAdvisoryFeed({ inventory: INVENTORY, ranOn: 'server' });
  const finding = scan.findings.find((f) => f.referenceId === 'GHSA-cccc-cccc-cccc');
  assert.equal(finding?.remediation, 'Upgrade made-up-shared to 1.0.1 or later.');
});

/** One advisory that lists `name` once per version branch, each with its own fix. */
function branchedFeed(ecosystem: string, name: string, branches: Array<{ range: string; patched: string | null }>) {
  return [
    {
      ...advisory('GHSA-ffff-ffff-ffff', []),
      vulnerabilities: branches.map((b) => ({ package: { ecosystem, name }, vulnerable_version_range: b.range, first_patched_version: b.patched })),
    },
  ];
}

function branchedRoutes(feed: unknown) {
  return (url: string, body: unknown): Response | undefined => {
    if (url.startsWith('https://api.github.com/advisories?')) return json(feed);
    if (url === 'https://api.osv.dev/v1/querybatch') {
      const queries = (body as { queries: unknown[] }).queries;
      return json({ results: queries.map(() => ({ vulns: [{ id: 'GHSA-ffff-ffff-ffff' }] })) });
    }
    return undefined;
  };
}

test('an advisory that lists a package once per branch gives one check and one finding per version', async (t) => {
  stubFetch(
    t,
    branchedRoutes(
      branchedFeed('npm', 'made-up-branches', [
        { range: '>= 1.0.0, < 1.0.1', patched: '1.0.1' },
        { range: '>= 2.0.0, < 2.0.3', patched: '2.0.3' },
      ])
    )
  );
  const inventory: InventoryEntry[] = [
    { ecosystem: 'npm', name: 'made-up-branches', version: '2.0.0', basis: 'exact' },
    { ecosystem: 'npm', name: 'made-up-branches', version: '1.0.0', basis: 'exact' },
  ];
  const scan = await scanAdvisoryFeed({ inventory, ranOn: 'server' });
  assert.equal(scan.status, 'finished', scan.error);
  assert.deepEqual(scan.checks.map((c) => c.name).sort(), ['GHSA-ffff-ffff-ffff affects made-up-branches@1.0.0', 'GHSA-ffff-ffff-ffff affects made-up-branches@2.0.0']);
  assert.equal(scan.findings.length, 2);
  // Each version is told the fix on its own branch, not the first one the advisory lists.
  const fix = (version: string) => scan.findings.find((f) => f.target === `made-up-branches@${version}`)?.remediation;
  assert.equal(fix('2.0.0'), 'Upgrade made-up-branches to 2.0.3 or later.');
  assert.equal(fix('1.0.0'), 'Upgrade made-up-branches to 1.0.1 or later.');
});

test("when Garda cannot tell which branch a version is in, the fix is unknown rather than another branch's", async (t) => {
  stubFetch(
    t,
    branchedRoutes(
      branchedFeed('rubygems', 'made-up-gem', [
        { range: '< 1.0.1', patched: '1.0.1' },
        { range: '>= 2.0.0, < 2.0.3', patched: '2.0.3' },
      ])
    )
  );
  const scan = await scanAdvisoryFeed({ inventory: [{ ecosystem: 'RubyGems', name: 'made-up-gem', version: '2.0.0.beta1', basis: 'exact' }], ranOn: 'server' });
  assert.equal(scan.status, 'finished', scan.error);
  assert.equal(scan.findings.length, 1);
  assert.equal(
    scan.findings[0].remediation,
    "Garda could not tell which of the advisory's version ranges made-up-gem@2.0.0.beta1 is in, so its fixed version is unknown. Read the advisory for it."
  );
});

test('a branch with no fix yet says so', async (t) => {
  stubFetch(
    t,
    branchedRoutes(
      branchedFeed('npm', 'made-up-branches', [
        { range: '< 1.0.1', patched: '1.0.1' },
        { range: '>= 2.0.0', patched: null },
      ])
    )
  );
  const scan = await scanAdvisoryFeed({ inventory: [{ ecosystem: 'npm', name: 'made-up-branches', version: '2.1.0', basis: 'exact' }], ranOn: 'server' });
  assert.equal(scan.findings[0]?.remediation, 'No patched version is published yet; read the advisory for workarounds.');
});

test('GitHub advisory ranges are read in each ecosystem', () => {
  assert.equal(inGitHubRange('npm', '2.0.0', '>= 2.0.0, < 2.0.3'), true);
  assert.equal(inGitHubRange('npm', '2.0.3', '>= 2.0.0, < 2.0.3'), false);
  assert.equal(inGitHubRange('npm', '1.0.0-beta.1', '< 1.0.0'), true);
  assert.equal(inGitHubRange('Go', 'v0.16.0', '< 0.17.0'), true);
  assert.equal(inGitHubRange('crates.io', '0.3.2', '= 0.3.2'), true);
  assert.equal(inGitHubRange('PyPI', '2.0rc1', '>= 2.0a1, < 2.0'), true);
  assert.equal(inGitHubRange('PyPI', '2.0', '>= 2.0a1, < 2.0'), false);
  assert.equal(inGitHubRange('Maven', '2.13.4.2', '>= 2.13.0, < 2.13.4.2'), false);
  assert.equal(inGitHubRange('Maven', '2.13.4.1', '>= 2.13.0, < 2.13.4.2'), true);
  assert.equal(inGitHubRange('NuGet', '5.0.0', '!= 5.0.0'), false);
  // A clause it cannot read leaves the answer open, unless another clause already rules the version out.
  assert.equal(inGitHubRange('Maven', '1.0.0.RELEASE', '< 1.0.1'), null);
  assert.equal(inGitHubRange('npm', '3.0.0', 'between 1 and 2, < 2.0.0'), false);
  assert.equal(inGitHubRange('npm', '1.5.0', 'between 1 and 2, < 2.0.0'), null);
  assert.equal(inGitHubRange('npm', '1.0.0', ''), null);
});
