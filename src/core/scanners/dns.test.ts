import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { ScanRecord } from '../types.ts';
import { DKIM_SELECTORS, dkimKeyBits, type DohAnswer, type DohResponse, type Resolver, scanDomain, spfTerms } from './dns.ts';

const TYPE: Record<string, number> = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, DS: 43, DNSKEY: 48, TLSA: 52, CAA: 257 };

/** A 2048-bit and a 1024-bit RSA public key, as DKIM records carry them (base64 SubjectPublicKeyInfo). */
const KEY_2048 = `MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA${'A'.repeat(348)}IDAQAB`;
const KEY_1024 = `MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC${'A'.repeat(172)}IDAQAB`;

interface Zone {
  [nameAndType: string]: DohResponse | string[] | { delay: number; answer: DohResponse | string[] };
}

/** A resolver over a fixed zone: "name TYPE" → records (strings) or a full response. Anything else does not exist. */
function zone(records: Zone): Resolver {
  return async (name, type, { checkingDisabled }) => {
    let entry = records[`${name} ${type}${checkingDisabled ? ' cd' : ''}`];
    let delay = 1;
    if (entry && !Array.isArray(entry) && 'delay' in entry) {
      delay = entry.delay;
      entry = entry.answer;
    }
    await new Promise((r) => setTimeout(r, delay));
    if (!entry) return { Status: 3 };
    if (!Array.isArray(entry)) return entry;
    return { Status: 0, AD: true, Answer: entry.map((data): DohAnswer => ({ name, type: TYPE[type], data })) };
  };
}

/** A domain with good mail and DNS posture, to change one thing at a time. */
function healthy(): Zone {
  return {
    'example.com A': ['93.184.215.14'],
    'example.com MX': ['10 mx1.mail.example.net.', '20 mx2.mail.example.net.'],
    'example.com TXT': ['v=spf1 include:_spf.mail.example.net -all'],
    '_spf.mail.example.net TXT': ['v=spf1 ip4:192.0.2.0/24 include:_spf2.mail.example.net -all'],
    '_spf2.mail.example.net TXT': ['v=spf1 ip4:198.51.100.0/24 -all'],
    'example.com NS': ['a.ns.example.org.', 'b.ns.example.org.'],
    'a.ns.example.org A': ['192.0.2.53'],
    'b.ns.example.org A': ['198.51.100.53'],
    'example.com CAA': ['0 issue "letsencrypt.org"'],
    'example.com DS': ['2371 13 2 3F2D'],
    'example.com DNSKEY': ['257 3 13 mdss'],
    '_dmarc.example.com TXT': ['v=DMARC1; p=reject; rua=mailto:dmarc@example.com'],
    '_mta-sts.example.com TXT': ['v=STSv1; id=20261208'],
    '_smtp._tls.example.com TXT': ['v=TLSRPTv1; rua=mailto:tls@example.com'],
    'google._domainkey.example.com TXT': [`v=DKIM1; k=rsa; p=${KEY_2048}`],
    'mx1.mail.example.net A': ['192.0.2.25'],
    'mx2.mail.example.net A': ['192.0.2.26'],
  };
}

async function scan(records: Zone, domain = 'example.com'): Promise<ScanRecord> {
  return scanDomain({ domain, ranOn: 'browser', resolve: zone(records) });
}

const titles = (s: ScanRecord) => s.findings.map((f) => f.title);
const checkNamed = (s: ScanRecord, pattern: RegExp) => s.checks.find((c) => pattern.test(c.name));

test('spfTerms counts what a receiver must look up, and a redirect only without all', () => {
  assert.deepEqual(spfTerms('v=spf1 include:_spf.google.com mx a:mail.example.com ip4:192.0.2.1 ~all', 'example.com'), {
    terms: [
      { kind: 'include', target: '_spf.google.com' },
      { kind: 'mx', target: 'example.com' },
      { kind: 'a', target: 'mail.example.com' },
    ],
    all: '~',
  });
  assert.deepEqual(spfTerms('v=spf1 redirect=_spf.icloud.com', 'icloud.com'), { terms: [{ kind: 'redirect', target: '_spf.icloud.com' }], all: null });
  assert.deepEqual(spfTerms('v=spf1 -all redirect=x.example', 'example.com').terms, []);
  assert.deepEqual(spfTerms('v=spf1 exists:%{i}._spf.example.com -all', 'example.com').terms, [{ kind: 'exists', target: null }]);
});

test('dkimKeyBits reads the key size from the public key', () => {
  assert.deepEqual(dkimKeyBits(`v=DKIM1; k=rsa; p=${KEY_2048}`), { kind: 'rsa', bits: 2048, revoked: false });
  assert.deepEqual(dkimKeyBits(`v=DKIM1; p=${KEY_1024}`), { kind: 'rsa', bits: 1024, revoked: false });
  assert.deepEqual(dkimKeyBits('v=DKIM1; k=rsa; p='), { kind: 'rsa', bits: null, revoked: true });
  assert.deepEqual(dkimKeyBits('v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo='), { kind: 'ed25519', bits: null, revoked: false });
});

test('a healthy domain passes every check, and the trace follows what the records point to', async () => {
  const s = await scan(healthy());
  assert.equal(s.status, 'finished', s.error);
  assert.deepEqual(titles(s), []);
  assert.equal(s.checks.filter((c) => c.status === 'failed').length, 0);
  for (const name of [
    /^SPF ends in -all$/,
    /^SPF needs 2 of its 10/,
    /^DMARC enforces p=reject/,
    /^DMARC reports go to/,
    /^DKIM key at google \(2048-bit/,
    /^All 2 mail servers resolve/,
    /MTA-STS/,
    /TLS-RPT/,
    /2 name servers/,
    /^CAA limits/,
    /^DNSSEC is signed and validates/,
  ])
    assert.ok(checkNamed(s, name), `missing check ${name}`);
  // Includes are followed one lane further each time, and mail servers get their DANE lookup.
  const label = (l: string) => s.steps.find((x) => x.label === l);
  assert.equal(label('TXT _spf.mail.example.net')?.stage, 2);
  assert.equal(label('TXT _spf2.mail.example.net')?.stage, 3);
  assert.equal(label('TLSA _25._tcp.mx1.mail.example.net')?.stage, 3);
  assert.equal(s.steps.filter((x) => x.label.endsWith('._domainkey.example.com')).length, DKIM_SELECTORS.length);
});

test('each check is made when its own answers arrive, not when the slowest lookup ends', async () => {
  const records = healthy();
  records['_spf2.mail.example.net TXT'] = { delay: 120, answer: ['v=spf1 ip4:198.51.100.0/24 -all'] };
  const s = await scan(records);
  const caa = checkNamed(s, /^CAA limits/);
  const spfCount = checkNamed(s, /^SPF needs/);
  assert.ok(caa && spfCount);
  assert.ok(caa.atMs + 60 < spfCount.atMs, `CAA at ${caa.atMs} ms should come well before the SPF count at ${spfCount.atMs} ms`);
});

test('SPF past ten lookups, a broken include and ptr are findings', async () => {
  const records = healthy();
  const includes = Array.from({ length: 11 }, (_, i) => `include:s${i}.example.net`).join(' ');
  records['example.com TXT'] = [`v=spf1 ${includes} ptr -all`];
  for (let i = 0; i < 10; i++) records[`s${i}.example.net TXT`] = ['v=spf1 ip4:192.0.2.1 -all'];
  const s = await scan(records);
  assert.ok(titles(s).some((t) => /needs 12 DNS lookups; receivers stop at 10/.test(t)));
  assert.ok(titles(s).some((t) => /includes a name with no usable SPF record/.test(t)));
  assert.ok(titles(s).some((t) => /uses ptr/.test(t)));
});

test('DMARC: monitoring only, no reports, and reports to a domain that never agreed', async () => {
  const records = healthy();
  records['_dmarc.example.com TXT'] = ['v=DMARC1; p=none;'];
  let s = await scan(records);
  assert.ok(titles(s).includes("example.com's DMARC policy only monitors"));
  assert.ok(titles(s).some((t) => /asks for no reports/.test(t)));

  records['_dmarc.example.com TXT'] = ['v=DMARC1; p=quarantine; rua=mailto:a@reports.example.org,mailto:b@example.com'];
  s = await scan(records);
  assert.ok(titles(s).some((t) => /dropped: reports.example.org has not agreed/.test(t)));
  records['example.com._report._dmarc.reports.example.org TXT'] = ['v=DMARC1'];
  s = await scan(records);
  assert.deepEqual(titles(s), []);
});

test('a subdomain inherits DMARC and CAA from its parent', async () => {
  const records = healthy();
  records['www.example.com A'] = ['93.184.215.14'];
  const s = await scan(records, 'www.example.com');
  assert.ok(checkNamed(s, /^DMARC enforces p=reject \(from example.com\)/));
  assert.ok(checkNamed(s, /^CAA limits certificate issuers \(from example.com\)/));
});

test('a 1024-bit DKIM key is a finding; no key at the common selectors is not checked', async () => {
  const records = healthy();
  records['google._domainkey.example.com TXT'] = [`v=DKIM1; k=rsa; p=${KEY_1024}`];
  let s = await scan(records);
  assert.ok(titles(s).some((t) => /DKIM key at selector google is only about 1024 bits/.test(t)));
  delete records['google._domainkey.example.com TXT'];
  s = await scan(records);
  assert.equal(checkNamed(s, /^DKIM$/)?.status, 'not-checked');
});

test('mail servers with no address, an MX alias, and no encrypted delivery', async () => {
  const records = healthy();
  delete records['mx2.mail.example.net A'];
  records['mx1.mail.example.net A'] = {
    Status: 0,
    Answer: [
      { name: 'mx1.mail.example.net', type: TYPE.CNAME, data: 'real.example.net.' },
      { name: 'real.example.net', type: TYPE.A, data: '192.0.2.25' },
    ],
  };
  delete records['_mta-sts.example.com TXT'];
  const s = await scan(records);
  assert.ok(titles(s).some((t) => /^mx2.mail.example.net has no address/.test(t)));
  assert.equal(s.findings.find((f) => /has no address/.test(f.title))?.severity, 'medium');
  assert.ok(titles(s).some((t) => /MX record points at an alias/.test(t)));
  assert.ok(titles(s).some((t) => /does not require encrypted mail delivery/.test(t)));
  // With no MTA-STS or DANE, TLS-RPT does not apply.
  assert.equal(checkNamed(s, /TLS-RPT/), undefined);
});

test('one name server is a finding', async () => {
  const records = healthy();
  records['example.com NS'] = ['a.ns.example.org.'];
  const s = await scan(records);
  assert.ok(titles(s).includes('example.com has only one name server'));
});

test('DNSSEC: broken signatures, keys without a DS, and unsigned', async () => {
  const broken = healthy();
  broken['example.com A'] = { Status: 2 };
  broken['example.com TXT'] = { Status: 2 };
  broken['example.com A cd'] = ['93.184.215.14'];
  let s = await scan(broken);
  assert.equal(s.findings.find((f) => /signatures do not validate/.test(f.title))?.severity, 'high');

  const unlinked = healthy();
  delete unlinked['example.com DS'];
  for (const k of Object.keys(unlinked)) {
    const v = unlinked[k];
    if (Array.isArray(v)) unlinked[k] = { Status: 0, AD: false, Answer: v.map((data) => ({ name: k.split(' ')[0], type: TYPE[k.split(' ')[1]], data })) };
  }
  s = await scan(unlinked);
  assert.ok(titles(s).some((t) => /publishes DNSSEC keys, but the registrar has no DS record/.test(t)));

  delete unlinked['example.com DNSKEY'];
  s = await scan(unlinked);
  assert.ok(titles(s).includes('example.com is not signed with DNSSEC'));
});

test('a domain that does not exist fails the scan', async () => {
  const s = await scan({}, 'nothing-here.example');
  assert.equal(s.status, 'failed');
  assert.match(s.error ?? '', /does not exist/);
});

/** Collects unhandled rejections while a test runs. */
function unhandledRejections(t: { after: (fn: () => void) => void }): unknown[] {
  const seen: unknown[] = [];
  const listener = (reason: unknown) => seen.push(reason);
  process.on('unhandledRejection', listener);
  t.after(() => process.off('unhandledRejection', listener));
  return seen;
}

test('a scan stopped while its lookups are in flight ends as canceled, and no lookup is left rejecting unhandled', async (t) => {
  const unhandled = unhandledRejections(t);
  // Every answer waits until the scan is stopped, then fails the way fetch does.
  const stalled: Resolver = (_name, _type, { signal }) => new Promise((_resolve, reject) => signal.addEventListener('abort', () => reject(signal.reason), { once: true }));
  const controller = new AbortController();
  const running = scanDomain({ domain: 'example.com', ranOn: 'server', signal: controller.signal, resolve: stalled });
  await new Promise((r) => setTimeout(r, 10));
  controller.abort(new Error('Canceled.'));
  const s = await running;
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(s.status, 'failed');
  assert.equal(s.error, 'Canceled.');
  assert.ok(s.steps.length > 10);
  assert.ok(s.steps.every((step) => step.status !== 'running'));
  assert.deepEqual(unhandled, []);
});

test('a scan stopped once its checks have started leaves no lookup rejecting unhandled', async (t) => {
  const unhandled = unhandledRejections(t);
  const answered = zone(healthy());
  const controller = new AbortController();
  // A, MX and TXT answer, so the checks start; every other lookup waits until the scan is stopped,
  // including the TLS-RPT one no check has asked for yet.
  const resolve: Resolver = (name, type, options) =>
    name === 'example.com' && ['A', 'MX', 'TXT'].includes(type)
      ? answered(name, type, options)
      : new Promise((_resolve, reject) => options.signal.addEventListener('abort', () => reject(options.signal.reason), { once: true }));
  const running = scanDomain({ domain: 'example.com', ranOn: 'server', signal: controller.signal, resolve });
  await new Promise((r) => setTimeout(r, 30));
  controller.abort(new Error('Canceled.'));
  const s = await running;
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(s.status, 'failed');
  assert.equal(s.error, 'Canceled.');
  assert.deepEqual(unhandled, []);
});
