import test from 'node:test';
import assert from 'node:assert/strict';
import dns from 'node:dns/promises';
import { allowedHosts, allowedPorts, hostAllowed, isPrivateOrReservedIp, normalizeAndValidateTargetUrl, resolveSafeTargetUrl, TargetRejectedError } from './ssrfGuard.ts';

const PRIVATE_MESSAGE = /Private, loopback and metadata addresses cannot be scanned\./;

/** Runs `fn` with an environment variable set (or unset), restoring the old value afterwards. */
function withEnv<T>(name: string, value: string | undefined, fn: () => T): T {
  const before = process.env[name];
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
  try {
    return fn();
  } finally {
    if (before === undefined) delete process.env[name];
    else process.env[name] = before;
  }
}

const withAllowedPorts = <T>(value: string | undefined, fn: () => T): T => withEnv('GARDA_ALLOWED_PORTS', value, fn);
const withAllowedHosts = <T>(value: string | undefined, fn: () => T): T => withEnv('GARDA_ALLOWED_HOSTS', value, fn);

test('isPrivateOrReservedIp blocks loopback, private, link-local, metadata, and invalid IPs', () => {
  assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('10.20.30.40'), true);
  assert.equal(isPrivateOrReservedIp('172.16.0.1'), true);
  assert.equal(isPrivateOrReservedIp('172.31.255.254'), true);
  assert.equal(isPrivateOrReservedIp('192.168.1.10'), true);
  assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
  assert.equal(isPrivateOrReservedIp('::1'), true);
  assert.equal(isPrivateOrReservedIp('fe80::1'), true);
  assert.equal(isPrivateOrReservedIp('fc00::1'), true);
  assert.equal(isPrivateOrReservedIp('::ffff:127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('not-an-ip'), true);
});

test('isPrivateOrReservedIp permits public IPv4 and IPv6 addresses', () => {
  assert.equal(isPrivateOrReservedIp('1.1.1.1'), false);
  assert.equal(isPrivateOrReservedIp('8.8.8.8'), false);
  assert.equal(isPrivateOrReservedIp('172.32.0.1'), false);
  assert.equal(isPrivateOrReservedIp('2606:4700:4700::1111'), false);
});

test('isPrivateOrReservedIp covers every reserved IPv4 range at both edges', () => {
  const blocked = [
    '0.0.0.0',
    '0.255.255.255',
    '10.0.0.0',
    '10.255.255.255',
    '100.64.0.0', // carrier-grade NAT
    '100.127.255.255',
    '127.255.255.255',
    '169.254.0.1',
    '169.254.255.255',
    '172.16.0.0',
    '192.0.0.8',
    '192.0.2.1', // documentation
    '192.88.99.1',
    '192.168.0.0',
    '192.168.255.255',
    '198.18.0.1', // benchmarking
    '198.19.255.255',
    '198.51.100.7',
    '203.0.113.9',
    '224.0.0.1', // multicast
    '239.255.255.250',
    '240.0.0.1', // reserved
    '255.255.255.255',
  ];
  for (const ip of blocked) assert.equal(isPrivateOrReservedIp(ip), true, ip);
  const allowed = [
    '9.255.255.255',
    '11.0.0.0',
    '100.63.255.255',
    '100.128.0.0',
    '126.255.255.255',
    '128.0.0.0',
    '169.253.255.255',
    '169.255.0.0',
    '172.15.255.255',
    '192.167.255.255',
    '192.169.0.0',
    '198.17.255.255',
    '198.20.0.0',
    '223.255.255.255',
    '93.184.216.34',
  ];
  for (const ip of allowed) assert.equal(isPrivateOrReservedIp(ip), false, ip);
});

test('isPrivateOrReservedIp: IPv6 loopback, unspecified, ULA, link-local, multicast and documentation', () => {
  const blocked = [
    '::',
    '::1',
    '0:0:0:0:0:0:0:1',
    '[::1]',
    'fc00::',
    'fd12:3456:789a::1', // unique local
    'fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
    'fe80::1',
    'fe80::1%eth0', // zone ids are ignored
    'febf::1', // the end of fe80::/10
    'ff02::1',
    'ff05::1:3',
    '2001:db8::1',
    '2001:0:4136:e378:8000:63bf:3fff:fdd2', // Teredo
    '100::1', // discard
    'FE80::ABCD', // case does not matter
  ];
  for (const ip of blocked) assert.equal(isPrivateOrReservedIp(ip), true, ip);
  // 2001:db9:: sits just past the documentation prefix.
  for (const ip of ['2001:4860:4860::8888', '2a00:1450:4001:80b::200e', '2606:4700::6810:84e5', '2001:db9::1']) {
    assert.equal(isPrivateOrReservedIp(ip), false, ip);
  }
});

test('isPrivateOrReservedIp looks inside IPv6 addresses that embed an IPv4 address', () => {
  assert.equal(isPrivateOrReservedIp('::ffff:10.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('::ffff:a00:1'), true); // the same address written in hex
  assert.equal(isPrivateOrReservedIp('::ffff:169.254.169.254'), true);
  assert.equal(isPrivateOrReservedIp('::ffff:8.8.8.8'), false);
  assert.equal(isPrivateOrReservedIp('::127.0.0.1'), true); // deprecated IPv4-compatible form
  assert.equal(isPrivateOrReservedIp('64:ff9b::7f00:1'), true); // NAT64 of 127.0.0.1
  assert.equal(isPrivateOrReservedIp('64:ff9b::808:808'), false); // NAT64 of 8.8.8.8
  assert.equal(isPrivateOrReservedIp('2002:c0a8:0101::1'), true); // 6to4 of 192.168.1.1
  assert.equal(isPrivateOrReservedIp('2002:0808:0808::1'), false); // 6to4 of 8.8.8.8
});

test('isPrivateOrReservedIp treats anything unparseable as blocked', () => {
  for (const bad of ['', ' ', '1.2.3', '256.1.1.1', '1.2.3.4.5', '01.2.3.4x', '::g', '1::2::3', 'example.com', '127.0.0.1/8']) {
    assert.equal(isPrivateOrReservedIp(bad), true, JSON.stringify(bad));
  }
});

test('normalizeAndValidateTargetUrl validates scheme, credentials, and localhost/private hosts', () => {
  const valid = normalizeAndValidateTargetUrl('example.com/health');
  assert.equal(valid.protocol, 'https:');
  assert.equal(valid.hostname, 'example.com');

  assert.throws(() => normalizeAndValidateTargetUrl('ftp://example.com'), /Only http:\/\/ and https:\/\//);
  assert.throws(() => normalizeAndValidateTargetUrl('https://user:pass@example.com'), /credentials/);
  // Port 3000 is refused before the host is looked at; without a port, localhost is refused by name.
  assert.throws(() => normalizeAndValidateTargetUrl('http://localhost:3000'), /Port 3000 is not allowed/);
  assert.throws(() => normalizeAndValidateTargetUrl('http://localhost'), /Local and internal hostnames cannot be scanned/);
  assert.throws(() => normalizeAndValidateTargetUrl('http://127.0.0.1'), PRIVATE_MESSAGE);
  assert.throws(() => normalizeAndValidateTargetUrl('http://169.254.169.254/latest/meta-data/'), PRIVATE_MESSAGE);
});

test('normalizeAndValidateTargetUrl refuses private addresses however they are written', () => {
  for (const url of [
    'http://10.0.0.1/',
    'http://192.168.1.1:8080/admin',
    'http://[::1]/',
    'http://[fd00::1]/',
    'http://[fe80::1]/',
    'http://[::ffff:127.0.0.1]/', // the URL parser rewrites this as [::ffff:7f00:1]
    'http://[::ffff:169.254.169.254]/',
    'http://2130706433/', // 127.0.0.1 as one decimal number
    'http://0x7f.0.0.1/', // hex octet
    'http://0177.0.0.1/', // octal octet
    'http://127.1/', // short form
    'http://0/',
    'http://100.100.100.200/', // carrier-grade NAT, also a cloud metadata address
  ]) {
    assert.throws(() => normalizeAndValidateTargetUrl(url), PRIVATE_MESSAGE, url);
  }
});

test('normalizeAndValidateTargetUrl refuses local and single-label names', () => {
  for (const url of ['http://LOCALHOST/', 'http://app.localhost/', 'http://printer.local/', 'http://metadata.google.internal/', 'http://router.home.arpa/']) {
    assert.throws(() => normalizeAndValidateTargetUrl(url), /Local and internal hostnames/, url);
  }
  assert.throws(() => normalizeAndValidateTargetUrl('http://intranet/'), /fully qualified hostname/);
});

test('normalizeAndValidateTargetUrl reads a trailing dot as the same name', () => {
  for (const url of ['http://localhost./', 'http://metadata.google.internal./', 'http://printer.local../']) {
    assert.throws(() => normalizeAndValidateTargetUrl(url), /Local and internal hostnames/, url);
  }
  assert.throws(() => normalizeAndValidateTargetUrl('http://intranet./'), /fully qualified hostname/);
  assert.equal(normalizeAndValidateTargetUrl('https://example.com./').hostname, 'example.com.');
});

test('normalizeAndValidateTargetUrl refuses empty, over-long, malformed and non-web URLs', () => {
  assert.throws(() => normalizeAndValidateTargetUrl('   '), /Enter a URL to scan/);
  assert.throws(() => normalizeAndValidateTargetUrl(`https://example.com/${'a'.repeat(2040)}`), /too long/);
  assert.throws(() => normalizeAndValidateTargetUrl('http://'), /Enter a valid/);
  assert.throws(() => normalizeAndValidateTargetUrl('https://exa mple.com'), /Enter a valid/);
  for (const url of ['javascript:alert(1)', 'file:///etc/passwd', 'gopher://example.com/', 'data:text/html,hi', 'ws://example.com/']) {
    assert.throws(() => normalizeAndValidateTargetUrl(url), /Only http:\/\/ and https:\/\//, url);
  }
  assert.throws(() => normalizeAndValidateTargetUrl('https://user@example.com'), /credentials/);
  assert.throws(() => normalizeAndValidateTargetUrl('https://:secret@example.com'), /credentials/);
  assert.throws(() => normalizeAndValidateTargetUrl('http://127.0.0.1'), TargetRejectedError);
});

test('only web ports are allowed by default', () => {
  withAllowedPorts(undefined, () => {
    assert.deepEqual(allowedPorts(), [80, 443, 8080, 8443]);
    for (const url of ['http://example.com', 'https://example.com', 'http://example.com:443', 'https://example.com:80', 'http://example.com:8080', 'https://example.com:8443']) {
      assert.equal(normalizeAndValidateTargetUrl(url).hostname, 'example.com', url);
    }
    for (const port of [22, 25, 3000, 6379, 9200, 65535]) {
      assert.throws(() => normalizeAndValidateTargetUrl(`https://example.com:${port}/`), new RegExp(`Port ${port} is not allowed`), String(port));
    }
  });
});

test('GARDA_ALLOWED_PORTS adds valid ports and ignores junk', () => {
  withAllowedPorts(' 3000, 9000 ,abc,0,70000,-1,1.5,443', () => {
    assert.deepEqual(allowedPorts(), [80, 443, 8080, 8443, 3000, 9000]);
    assert.equal(normalizeAndValidateTargetUrl('https://example.com:3000').port, '3000');
    assert.throws(() => normalizeAndValidateTargetUrl('https://example.com:9001'), /Port 9001 is not allowed/);
    // An allowed port never makes a private host scannable.
    assert.throws(() => normalizeAndValidateTargetUrl('http://127.0.0.1:3000'), PRIVATE_MESSAGE);
  });
});

test('resolveSafeTargetUrl returns IP literals without a DNS lookup', async (t) => {
  const lookup = t.mock.method(dns, 'lookup', async () => {
    throw new Error('DNS must not be used for an IP literal');
  });
  const v4 = await resolveSafeTargetUrl('https://93.184.216.34/');
  assert.deepEqual([v4.hostname, v4.resolvedIp, v4.family, v4.addresses], ['93.184.216.34', '93.184.216.34', 4, ['93.184.216.34']]);
  const v6 = await resolveSafeTargetUrl('https://[2606:4700:4700::1111]/');
  assert.deepEqual([v6.hostname, v6.resolvedIp, v6.family], ['2606:4700:4700::1111', '2606:4700:4700::1111', 6]);
  assert.equal(lookup.mock.callCount(), 0);
});

test('resolveSafeTargetUrl refuses a name if ANY address it resolves to is private', async (t) => {
  t.mock.method(dns, 'lookup', async () => [
    { address: '93.184.216.34', family: 4 },
    { address: '10.0.0.5', family: 4 },
  ]);
  await assert.rejects(resolveSafeTargetUrl('https://example.com/'), /example\.com resolves to a private or internal address/);
});

test('resolveSafeTargetUrl refuses names that resolve to metadata or IPv6 loopback', async (t) => {
  const answers = [[{ address: '169.254.169.254', family: 4 }], [{ address: '::1', family: 6 }], [{ address: '::ffff:192.168.0.1', family: 6 }]];
  let call = 0;
  t.mock.method(dns, 'lookup', async () => answers[call++]);
  for (let i = 0; i < answers.length; i++) {
    await assert.rejects(resolveSafeTargetUrl('https://example.com/'), TargetRejectedError);
  }
});

test('resolveSafeTargetUrl prefers an IPv4 address and lists every address', async (t) => {
  const lookup = t.mock.method(dns, 'lookup', async () => [
    { address: '2606:2800:220:1:248:1893:25c8:1946', family: 6 },
    { address: '93.184.216.34', family: 4 },
  ]);
  const target = await resolveSafeTargetUrl('https://www.example.com/path');
  assert.equal(target.hostname, 'www.example.com');
  assert.equal(target.resolvedIp, '93.184.216.34');
  assert.equal(target.family, 4);
  assert.deepEqual(target.addresses, ['2606:2800:220:1:248:1893:25c8:1946', '93.184.216.34']);
  assert.equal(target.url.pathname, '/path');
  assert.deepEqual(lookup.mock.calls[0].arguments, ['www.example.com', { all: true, verbatim: true }]);
});

test('resolveSafeTargetUrl reports names that do not resolve', async (t) => {
  const noAnswer: Array<{ address: string; family: number }> = [];
  let fail = true;
  t.mock.method(dns, 'lookup', async () => {
    if (fail) throw Object.assign(new Error('getaddrinfo ENOTFOUND'), { code: 'ENOTFOUND' });
    return noAnswer;
  });
  await assert.rejects(resolveSafeTargetUrl('https://nonexistent.example.com/'), /does not resolve/);
  fail = false;
  await assert.rejects(resolveSafeTargetUrl('https://nonexistent.example.com/'), /does not resolve/);
});

test('resolveSafeTargetUrl checks the URL before any lookup', async (t) => {
  const lookup = t.mock.method(dns, 'lookup', async () => [{ address: '93.184.216.34', family: 4 }]);
  await assert.rejects(resolveSafeTargetUrl('http://localhost/'), /Local and internal hostnames/);
  await assert.rejects(resolveSafeTargetUrl('http://[::1]/'), PRIVATE_MESSAGE);
  assert.equal(lookup.mock.callCount(), 0);
});

test('without GARDA_ALLOWED_HOSTS every public site stays open', () => {
  for (const value of [undefined, '', ' , ']) {
    withAllowedHosts(value, () => {
      assert.equal(allowedHosts(), null);
      assert.equal(hostAllowed('anything.example.org'), true);
      assert.equal(normalizeAndValidateTargetUrl('https://anything.example.org/').hostname, 'anything.example.org');
      assert.equal(normalizeAndValidateTargetUrl('https://93.184.216.34/').hostname, '93.184.216.34');
    });
  }
});

test('GARDA_ALLOWED_HOSTS lets scans reach the listed domains and their subdomains, nothing else', () => {
  withAllowedHosts(' Example.com, *.other.example.org , https://third.test/path,example.com.', () => {
    assert.deepEqual(allowedHosts(), ['example.com', 'other.example.org', 'third.test']);
    for (const host of ['example.com', 'www.example.com', 'a.b.example.com', 'EXAMPLE.COM.', 'other.example.org', 'mail.third.test']) {
      assert.equal(hostAllowed(host), true, host);
    }
    for (const host of ['notexample.com', 'example.com.evil.test', 'example.org', 'example.org.', 'third.test.example.net', '93.184.216.34', '[2606:4700::1111]']) {
      assert.equal(hostAllowed(host), false, host);
    }
    assert.equal(normalizeAndValidateTargetUrl('https://www.example.com/path').hostname, 'www.example.com');
    const refused = /^This server scans only example\.com, other\.example\.org, third\.test and their subdomains\. (\S+) is not one of them\.$/;
    assert.throws(
      () => normalizeAndValidateTargetUrl('https://example.net/'),
      (err: Error) => err instanceof TargetRejectedError && refused.exec(err.message)?.[1] === 'example.net'
    );
    assert.throws(
      () => normalizeAndValidateTargetUrl('https://Example.NET./'),
      (err: Error) => refused.exec(err.message)?.[1] === 'example.net'
    );
    assert.throws(
      () => normalizeAndValidateTargetUrl('https://93.184.216.34/'),
      (err: Error) => refused.exec(err.message)?.[1] === '93.184.216.34'
    );
    // The address guard's own refusals still come first and keep their words.
    assert.throws(() => normalizeAndValidateTargetUrl('http://127.0.0.1'), PRIVATE_MESSAGE);
    assert.throws(() => normalizeAndValidateTargetUrl('http://localhost'), /Local and internal hostnames/);
  });
});

test('a GARDA_ALLOWED_HOSTS entry that is not a domain name is an error, never skipped', () => {
  for (const entry of ['not a domain', '10.0.0.1', 'example', '*']) {
    withAllowedHosts(`example.com, ${entry}`, () => {
      assert.throws(() => allowedHosts(), { message: `GARDA_ALLOWED_HOSTS lists "${entry}", which is not a domain name.` }, entry);
    });
  }
});

test('resolveSafeTargetUrl refuses a site off GARDA_ALLOWED_HOSTS before any lookup', async (t) => {
  const before = process.env.GARDA_ALLOWED_HOSTS;
  process.env.GARDA_ALLOWED_HOSTS = 'example.com';
  t.after(() => {
    if (before === undefined) delete process.env.GARDA_ALLOWED_HOSTS;
    else process.env.GARDA_ALLOWED_HOSTS = before;
  });
  const lookup = t.mock.method(dns, 'lookup', async () => [{ address: '93.184.216.34', family: 4 }]);
  await assert.rejects(resolveSafeTargetUrl('https://example.org/'), /example\.org is not one of them/);
  assert.equal(lookup.mock.callCount(), 0);
  assert.equal((await resolveSafeTargetUrl('https://www.example.com/')).resolvedIp, '93.184.216.34');
  await assert.rejects(resolveSafeTargetUrl('https://example.org/'), /example\.org is not one of them/, 'still set after the lookup');
  assert.equal(lookup.mock.callCount(), 1);
});
