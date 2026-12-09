import test, { type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { scanGitHubRepository } from './github.ts';

interface Call {
  url: string;
  headers: Record<string, string>;
}

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

/** Answers every request from `route`; a request it does not know fails the test. */
function stubFetch(t: TestContext, route: (url: string, call: Call) => Response | undefined): Call[] {
  const calls: Call[] = [];
  t.mock.method(globalThis, 'fetch', async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    const call = { url, headers: (init?.headers ?? {}) as Record<string, string> };
    calls.push(call);
    const res = route(url, call);
    if (!res) throw new Error(`Unexpected request: ${url}`);
    return res;
  });
  return calls;
}

const REPO = {
  full_name: 'acme/made-up-widgets',
  description: null,
  default_branch: 'main',
  archived: false,
  html_url: 'https://github.com/acme/made-up-widgets',
  license: { spdx_id: 'MIT' },
};
const LOCK = JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/left-pad': { version: '1.3.0' } } });

function repoRoutes(fileRoute: (url: string, call: Call) => Response | undefined) {
  return (url: string, call: Call): Response | undefined => {
    if (url === 'https://api.github.com/repos/acme/made-up-widgets') return json(REPO);
    if (url === 'https://api.github.com/repos/acme/made-up-widgets/contents') return json([{ name: 'package-lock.json', path: 'package-lock.json', type: 'file' }]);
    if (url === 'https://api.github.com/repos/acme/made-up-widgets/contents/.github') return json([{ name: 'dependabot.yml', path: '.github/dependabot.yml', type: 'file' }]);
    if (url === 'https://api.osv.dev/v1/querybatch') return json({ results: [{}] });
    return fileRoute(url, call);
  };
}

test('with a token, the dependency file is read through the contents API with the token', async (t) => {
  const calls = stubFetch(
    t,
    repoRoutes((url, call) => {
      if (url !== 'https://api.github.com/repos/acme/made-up-widgets/contents/package-lock.json?ref=main') return undefined;
      // A private repository answers only to the token.
      return call.headers.Authorization === 'Bearer made-up-token' ? new Response(LOCK) : json({ message: 'Not Found' }, 404);
    })
  );
  const scan = await scanGitHubRepository({ repository: 'acme/made-up-widgets', ranOn: 'server', token: 'made-up-token' });
  assert.equal(scan.status, 'finished', scan.error);
  const fileCall = calls.find((c) => c.url.includes('/contents/package-lock.json'));
  assert.equal(fileCall?.headers.Accept, 'application/vnd.github.raw+json');
  assert.ok(!calls.some((c) => c.url.includes('raw.githubusercontent.com')));
  const read = scan.steps.find((s) => s.label === 'Read package-lock.json');
  assert.equal(read?.target, 'api.github.com/repos/acme/made-up-widgets/contents/package-lock.json');
  assert.ok(scan.checks.some((c) => c.name === 'left-pad@1.3.0: no known advisories' && c.status === 'passed'));
});

test('without a token, the dependency file comes from the raw host with no Authorization header', async (t) => {
  const calls = stubFetch(
    t,
    repoRoutes((url) => (url === 'https://raw.githubusercontent.com/acme/made-up-widgets/main/package-lock.json' ? new Response(LOCK) : undefined))
  );
  const scan = await scanGitHubRepository({ repository: 'acme/made-up-widgets', ranOn: 'browser' });
  assert.equal(scan.status, 'finished', scan.error);
  assert.ok(calls.every((c) => !c.headers.Authorization));
  assert.ok(scan.checks.some((c) => c.name === 'left-pad@1.3.0: no known advisories'));
});

test('a dependency file GitHub does not serve reads as not found, not as an empty file', async (t) => {
  stubFetch(
    t,
    repoRoutes((url) => (url === 'https://raw.githubusercontent.com/acme/made-up-widgets/main/package-lock.json' ? new Response('404: Not Found', { status: 404 }) : undefined))
  );
  const scan = await scanGitHubRepository({ repository: 'acme/made-up-widgets', ranOn: 'server' });
  assert.equal(scan.status, 'finished', scan.error);
  const read = scan.steps.find((s) => s.label === 'Read package-lock.json');
  assert.equal(read?.status, 'error');
  assert.equal(read?.detail, 'GitHub did not find package-lock.json on main.');
  assert.ok(!scan.steps.some((s) => s.label === 'Parse package-lock.json'));
  assert.ok(!scan.steps.some((s) => s.detail === 'The file is empty.'));
});

test('a refused GitHub request is explained by whether a token is in use', async (t) => {
  stubFetch(t, (url) => (url.startsWith('https://api.github.com/') ? json({ message: 'API rate limit exceeded' }, 403) : undefined));
  const anonymous = await scanGitHubRepository({ repository: 'acme/made-up-widgets', ranOn: 'server' });
  assert.equal(anonymous.status, 'failed');
  assert.match(anonymous.error ?? '', /limit for unauthenticated use is 60 requests an hour per address/);
  const withToken = await scanGitHubRepository({ repository: 'acme/made-up-widgets', ranOn: 'server', token: 'made-up-token' });
  assert.equal(withToken.status, 'failed');
  assert.equal(
    withToken.error,
    "GitHub refused the request made with GITHUB_TOKEN: the token may have used up its hourly limit, or it may not be allowed to read this repository. Try again later, or check the token's access."
  );
});

test('the missing SECURITY.md fix asks for the file, which is what passes the check', async (t) => {
  stubFetch(
    t,
    repoRoutes((url) => (url === 'https://raw.githubusercontent.com/acme/made-up-widgets/main/package-lock.json' ? new Response(LOCK) : undefined))
  );
  const scan = await scanGitHubRepository({ repository: 'acme/made-up-widgets', ranOn: 'server' });
  const policy = scan.findings.find((f) => f.category === 'Disclosure policy');
  assert.match(policy?.remediation ?? '', /^Add SECURITY\.md that names a private way to report a vulnerability/);
});

test('a docs folder that cannot be listed leaves SECURITY.md not checked, never a finding', async (t) => {
  stubFetch(t, (url) => {
    if (url === 'https://api.github.com/repos/acme/made-up-widgets') return json(REPO);
    if (url === 'https://api.github.com/repos/acme/made-up-widgets/contents') return json([{ name: 'docs', path: 'docs', type: 'dir' }]);
    if (url === 'https://api.github.com/repos/acme/made-up-widgets/contents/.github') return json([]);
    if (url === 'https://api.github.com/repos/acme/made-up-widgets/contents/docs') return json({ message: 'API rate limit exceeded' }, 403);
    return undefined;
  });
  const scan = await scanGitHubRepository({ repository: 'acme/made-up-widgets', ranOn: 'server' });
  assert.equal(scan.status, 'finished', scan.error);
  assert.ok(!scan.findings.some((f) => f.category === 'Disclosure policy'));
  const check = scan.checks.find((c) => c.category === 'Disclosure policy');
  assert.equal(check?.name, 'SECURITY.md: not checked');
  assert.equal(check?.status, 'not-checked');
  assert.equal(
    check?.note,
    'There is none in the repository root or .github/, and the docs folder could not be read. GitHub refused the request: its limit for unauthenticated use is 60 requests an hour per address. Try again later, or set GITHUB_TOKEN on a self-hosted server.'
  );
  const docs = scan.steps.find((s) => s.label === 'The docs folder');
  assert.equal(docs?.status, 'error');
  assert.match(docs?.detail ?? '', /^GitHub refused the request/);
});

test('a docs folder that lists no SECURITY.md is still a finding', async (t) => {
  stubFetch(t, (url) => {
    if (url === 'https://api.github.com/repos/acme/made-up-widgets') return json(REPO);
    if (url === 'https://api.github.com/repos/acme/made-up-widgets/contents') return json([{ name: 'docs', path: 'docs', type: 'dir' }]);
    if (url === 'https://api.github.com/repos/acme/made-up-widgets/contents/.github') return json([]);
    if (url === 'https://api.github.com/repos/acme/made-up-widgets/contents/docs') return json([{ name: 'index.md', path: 'docs/index.md', type: 'file' }]);
    return undefined;
  });
  const scan = await scanGitHubRepository({ repository: 'acme/made-up-widgets', ranOn: 'server' });
  assert.equal(scan.checks.find((c) => c.category === 'Disclosure policy')?.name, 'No SECURITY.md');
  assert.ok(scan.findings.some((f) => f.category === 'Disclosure policy'));
  assert.equal(scan.steps.find((s) => s.label === 'The docs folder')?.status, 'ok');
});
