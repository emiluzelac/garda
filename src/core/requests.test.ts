import test from 'node:test';
import assert from 'node:assert/strict';
import { MAX_UPLOAD_BYTES, parseScanRequest, sourceTypeOf } from './requests.ts';
import { ScanInputError } from './scanners/dependencies.ts';

const rejects = (raw: unknown, message: RegExp) =>
  assert.throws(
    () => parseScanRequest(raw),
    (err: unknown) => err instanceof ScanInputError && message.test(err.message),
    JSON.stringify(raw)?.slice(0, 80)
  );

test('accepts every scan type in its plain form', () => {
  assert.deepEqual(parseScanRequest({ type: 'web', url: 'https://example.com' }), { type: 'web', url: 'https://example.com' });
  assert.deepEqual(parseScanRequest({ type: 'dependencies', filename: 'package.json', content: '{}' }), { type: 'dependencies', filename: 'package.json', content: '{}' });
  assert.deepEqual(parseScanRequest({ type: 'package', ecosystem: 'npm', name: 'lodash', version: '4.17.21' }), {
    type: 'package',
    ecosystem: 'npm',
    name: 'lodash',
    version: '4.17.21',
  });
  assert.deepEqual(parseScanRequest({ type: 'github', repository: 'acme/widgets' }), { type: 'github', repository: 'acme/widgets' });
  assert.deepEqual(parseScanRequest({ type: 'dns', domain: 'example.com' }), { type: 'dns', domain: 'example.com' });
  assert.deepEqual(parseScanRequest({ type: 'advisories', ecosystem: 'PyPI' }), { type: 'advisories', ecosystem: 'PyPI' });
});

test('optional fields become undefined when missing, null or empty', () => {
  assert.equal((parseScanRequest({ type: 'package', ecosystem: 'npm', name: 'lodash' }) as { version?: string }).version, undefined);
  assert.equal((parseScanRequest({ type: 'package', ecosystem: 'npm', name: 'lodash', version: '' }) as { version?: string }).version, undefined);
  assert.equal((parseScanRequest({ type: 'package', ecosystem: 'npm', name: 'lodash', version: null }) as { version?: string }).version, undefined);
  assert.deepEqual(parseScanRequest({ type: 'advisories' }), { type: 'advisories', ecosystem: undefined });
});

test('GitHub repositories and domains are normalized', () => {
  assert.deepEqual(parseScanRequest({ type: 'github', repository: 'https://github.com/acme/widgets.git/' }), { type: 'github', repository: 'acme/widgets' });
  assert.deepEqual(parseScanRequest({ type: 'github', repository: ' https://www.github.com/acme/widgets/tree/main ' }), { type: 'github', repository: 'acme/widgets' });
  assert.deepEqual(parseScanRequest({ type: 'dns', domain: 'HTTPS://Example.COM:443/path?q=1' }), { type: 'dns', domain: 'example.com' });
  assert.deepEqual(parseScanRequest({ type: 'dns', domain: 'mail.example.com.' }), { type: 'dns', domain: 'mail.example.com' });
});

test('rejects requests that are not objects or name no known type', () => {
  for (const raw of [null, undefined, 'web', 42, true]) rejects(raw, /Send a scan request/);
  rejects({}, /Unknown scan type/);
  rejects([], /Unknown scan type/);
  rejects({ type: 'shell', cmd: 'id' }, /Unknown scan type/);
  rejects({ type: 'WEB', url: 'https://example.com' }, /Unknown scan type/);
});

test('rejects missing required fields and fields of the wrong type, in plain sentences', () => {
  const said = (raw: unknown, message: string) =>
    assert.throws(
      () => parseScanRequest(raw),
      (err: unknown) => err instanceof ScanInputError && err.message === message,
      message
    );
  said({ type: 'web' }, 'Enter a URL.');
  said({ type: 'web', url: '' }, 'Enter a URL.');
  said({ type: 'web', url: ['https://example.com'] }, 'The URL must be text.');
  said({ type: 'dependencies', content: '{}' }, 'Enter a file name.');
  said({ type: 'dependencies', filename: 'package.json' }, 'The file is empty.');
  said({ type: 'dependencies', filename: 'package.json', content: { a: 1 } }, 'The file must be text.');
  said({ type: 'package', name: 'lodash' }, 'Choose an ecosystem.');
  said({ type: 'package', ecosystem: 'npm' }, 'Enter a package name.');
  said({ type: 'package', ecosystem: 'npm', name: 'lodash', version: 4 }, 'The version must be text.');
  said({ type: 'advisories', ecosystem: 7 }, 'The ecosystem must be text.');
  said({ type: 'github' }, 'Enter a GitHub repository.');
  said({ type: 'dns' }, 'Enter a domain.');
  said({ type: 'dns', domain: 12 }, 'The domain must be text.');
});

test('rejects over-long fields, naming the field', () => {
  rejects({ type: 'web', url: `https://example.com/${'a'.repeat(2048)}` }, /^The URL is too long\.$/);
  rejects({ type: 'dependencies', filename: `${'a'.repeat(200)}.json`, content: '{}' }, /^The file name is too long\.$/);
  rejects({ type: 'package', ecosystem: 'x'.repeat(21), name: 'lodash' }, /^The ecosystem is too long\.$/);
  rejects({ type: 'package', ecosystem: 'npm', name: 'n'.repeat(215) }, /^The package name is too long\.$/);
  rejects({ type: 'package', ecosystem: 'npm', name: 'lodash', version: '1'.repeat(101) }, /^The version is too long\.$/);
  rejects({ type: 'github', repository: 'a'.repeat(301) }, /^The repository is too long\.$/);
  rejects({ type: 'dns', domain: 'a'.repeat(301) }, /^The domain is too long\.$/);
  rejects({ type: 'advisories', ecosystem: 'y'.repeat(21) }, /^The ecosystem is too long\.$/);
});

test('the upload limit is exactly MAX_UPLOAD_BYTES characters', () => {
  const atLimit = parseScanRequest({ type: 'dependencies', filename: 'package-lock.json', content: 'x'.repeat(MAX_UPLOAD_BYTES) });
  assert.equal(atLimit.type === 'dependencies' && atLimit.content.length, MAX_UPLOAD_BYTES);
  rejects({ type: 'dependencies', filename: 'package-lock.json', content: 'x'.repeat(MAX_UPLOAD_BYTES + 1) }, /^The file is too large\.$/);
});

test('fields at their maximum length are accepted', () => {
  assert.equal((parseScanRequest({ type: 'package', ecosystem: 'npm', name: 'n'.repeat(214) }) as { name: string }).name.length, 214);
  assert.equal((parseScanRequest({ type: 'web', url: 'u'.repeat(2048) }) as { url: string }).url.length, 2048);
});

test('GitHub repositories and domains that do not parse are refused', () => {
  for (const repository of ['acme', 'acme/', '/widgets', 'ac me/widgets', 'acme/widgets?x', 'https://gitlab.com/acme/widgets', `${'o'.repeat(40)}/widgets`]) {
    rejects({ type: 'github', repository }, /owner\/name/);
  }
  for (const domain of ['localhost', 'exa mple.com', '-bad.example.com', 'example.123', '192.168.1.1', '.com', `${'a'.repeat(64)}.com`]) {
    rejects({ type: 'dns', domain }, /Enter a domain name/);
  }
});

test('sourceTypeOf maps each request to its scan source', () => {
  assert.equal(sourceTypeOf({ type: 'web', url: 'https://example.com' }), 'web');
  assert.equal(sourceTypeOf({ type: 'advisories' }), 'advisories');
});
