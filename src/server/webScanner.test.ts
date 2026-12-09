import test, { type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import type { Check, ScanEvent, ScanRecord, Step } from '../core/types.ts';
import { isLocalTlsRefusal, runWebTargetAudit, serverRefusedLegacy } from './webScanner.ts';

// The fake DNS answers with public addresses, so the SSRF guard lets them through; every connection
// to them is then sent to a throwaway server on 127.0.0.1. Nothing leaves this machine.
const HOSTS: Record<string, string> = {
  'example.com': '93.184.216.34',
  'other.example.org': '93.184.216.36',
  'internal.example.net': '10.0.0.7',
};

interface Route {
  status: number;
  headers?: Record<string, string>;
  body?: string;
  /** Never answers; the scan's `onHang` hook runs when the request arrives. */
  hang?: boolean;
}
type Routes = (host: string, path: string, scheme: 'http' | 'https') => Route | undefined;

function selfSignedCertificate(): { key: string; cert: string } | null {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'garda-web-test-'));
  try {
    const key = path.join(dir, 'key.pem');
    const cert = path.join(dir, 'cert.pem');
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:prime256v1',
        '-nodes',
        '-days',
        '30',
        '-subj',
        '/CN=example.com',
        '-addext',
        'subjectAltName=DNS:example.com,DNS:other.example.org',
        '-keyout',
        key,
        '-out',
        cert,
      ],
      { stdio: 'ignore' }
    );
    return { key: fs.readFileSync(key, 'utf8'), cert: fs.readFileSync(cert, 'utf8') };
  } catch {
    return null;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const CERT = selfSignedCertificate();
const withServers = CERT ? {} : { skip: 'The openssl command is needed to make a test certificate.' };

const SECURITY_TXT = 'Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z\n';

/** A site with good answers everywhere; `extra` overrides single paths. */
function site(extra: Routes = () => undefined): Routes {
  return (host, p, scheme) => {
    const own = extra(host, p, scheme);
    if (own) return own;
    if (scheme === 'http') return { status: 301, headers: { Location: `https://${host}${p}` } };
    if (p === '/.well-known/security.txt') return { status: 200, headers: { 'Content-Type': 'text/plain' }, body: SECURITY_TXT };
    if (p === '/') return { status: 200, headers: { 'Content-Type': 'text/html' }, body: '<!doctype html><title>ok</title>' };
    return { status: 404, body: 'Not found' };
  };
}

interface Scan {
  record: ScanRecord;
  events: ScanEvent[];
  /** Every request the servers received, as "scheme host path". */
  hits: string[];
}

async function scan(t: TestContext, url: string, routes: Routes, options: { refuseLegacyLocally?: boolean; signal?: AbortSignal; onHang?: () => void } = {}): Promise<Scan> {
  assert.ok(CERT);
  const hits: string[] = [];
  const handler = (scheme: 'http' | 'https') => (req: http.IncomingMessage, res: http.ServerResponse) => {
    const host = (req.headers.host ?? '').replace(/:\d+$/, '');
    hits.push(`${scheme} ${host} ${req.url}`);
    const route = routes(host, req.url ?? '/', scheme) ?? { status: 404 };
    if (route.hang) return options.onHang?.();
    res.writeHead(route.status, route.headers);
    res.end(route.body ?? '');
  };
  const httpsServer = https.createServer({ key: CERT.key, cert: CERT.cert }, handler('https'));
  const httpServer = http.createServer(handler('http'));
  await Promise.all([httpsServer, httpServer].map((s) => new Promise<void>((resolve) => s.listen(0, '127.0.0.1', resolve))));
  t.after(() => {
    https.globalAgent.destroy();
    http.globalAgent.destroy();
    for (const s of [httpsServer, httpServer]) {
      s.closeAllConnections();
      s.close();
    }
  });
  const ports = { https: (httpsServer.address() as AddressInfo).port, http: (httpServer.address() as AddressInfo).port };
  const local = (o: { host?: string | null; port?: number | string | null }) => {
    if (!Object.values(HOSTS).includes(String(o.host))) throw new Error(`The test refused a connection to ${o.host}.`);
    const port = Number(o.port);
    return { host: '127.0.0.1', port: port === 443 || port === 8443 ? ports.https : ports.http };
  };

  t.mock.method(dns, 'lookup', async (name: string) => {
    const address = HOSTS[name];
    if (!address) throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${name}`), { code: 'ENOTFOUND' });
    return [{ address, family: 4 }];
  });
  const realConnect: (o: tls.ConnectionOptions, cb?: () => void) => tls.TLSSocket = tls.connect.bind(tls);
  t.mock.method(tls, 'connect', (o: tls.ConnectionOptions, cb?: () => void) => {
    // Turning TLS 1.0 and 1.1 off in OpenSSL is what a build or a system policy without them looks like.
    const legacyOff = options.refuseLegacyLocally && o.maxVersion === 'TLSv1.1' ? { secureOptions: crypto.constants.SSL_OP_NO_TLSv1 | crypto.constants.SSL_OP_NO_TLSv1_1 } : {};
    return realConnect({ ...o, ...local(o), ...legacyOff }, cb);
  });
  const realRequest: (o: http.RequestOptions, cb?: (res: http.IncomingMessage) => void) => http.ClientRequest = http.request.bind(http);
  t.mock.method(http, 'request', (o: http.RequestOptions, cb?: (res: http.IncomingMessage) => void) => realRequest({ ...o, ...local(o) }, cb));

  const events: ScanEvent[] = [];
  const record = await runWebTargetAudit({ url, onEvent: (e) => events.push(e), signal: options.signal });
  return { record, events, hits };
}

function check(record: ScanRecord, name: string | RegExp): Check {
  const found = record.checks.find((c) => (typeof name === 'string' ? c.name === name : name.test(c.name)));
  assert.ok(found, `no check named ${name}; checks: ${record.checks.map((c) => c.name).join(' | ')}`);
  return found;
}

function stepOf(record: ScanRecord, id: string): Step {
  const found = record.steps.find((s) => s.id === id);
  assert.ok(found, `no step ${id}`);
  return found;
}

function step(record: ScanRecord, label: string): Step {
  const found = record.steps.find((s) => s.label === label);
  assert.ok(found, `no step labeled ${label}; steps: ${record.steps.map((s) => s.label).join(' | ')}`);
  return found;
}

/** A replay is built from the events, so the last event of each closed step must read like the saved step. */
function assertReplayMatchesLive({ record, events }: Scan): void {
  const last = new Map<string, Step>();
  for (const e of events) if (e.type === 'step' && e.step.endMs !== null) last.set(e.step.id, e.step);
  for (const s of record.steps) {
    const seen = last.get(s.id);
    if (!seen) continue;
    assert.equal(seen.label, s.label, `label of ${s.id}`);
    assert.equal(seen.detail, s.detail, `detail of ${s.id} (${s.label})`);
  }
}

test('isLocalTlsRefusal tells this machine refusing from the server refusing', () => {
  const err = (code: string, message: string) => Object.assign(new Error(message), { code });
  assert.equal(isLocalTlsRefusal(err('ERR_SSL_NO_PROTOCOLS_AVAILABLE', 'error:0A0000BF:SSL routines:tls_setup_handshake:no protocols available')), true);
  assert.equal(isLocalTlsRefusal(err('ERR_SSL_NO_CIPHERS_AVAILABLE', 'error:0A0000B5:SSL routines:ssl_cipher_list_to_bytes:no ciphers available')), true);
  assert.equal(isLocalTlsRefusal(err('EPROTO', 'write EPROTO error:1417A0C1:SSL routines:no protocols available')), true);
  assert.equal(isLocalTlsRefusal(err('ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION', 'error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version')), false);
  assert.equal(isLocalTlsRefusal(err('ERR_SSL_UNSUPPORTED_PROTOCOL', 'error:0A000102:SSL routines:ssl_choose_client_version:unsupported protocol')), false);
  assert.equal(isLocalTlsRefusal(err('ECONNRESET', 'Client network socket disconnected before secure TLS connection was established')), false);
});

test('TLS checks name the port the site is served on, and a replay reads like the live scan', withServers, async (t) => {
  const s = await scan(t, 'https://example.com:8443/', site());
  assert.equal(s.record.status, 'finished');
  const tlsChecks = s.record.checks.filter((c) => c.category.startsWith('TLS'));
  assert.ok(tlsChecks.length >= 4);
  for (const c of tlsChecks) assert.equal(c.target, 'example.com:8443', c.name);
  // The first handshake offers TLS 1.2 and 1.3 only.
  assert.equal(check(s.record, /^Negotiated TLSv1\.[23] /).status, 'passed');
  // The local server refuses TLS 1.0 and 1.1 itself, so this is a real pass.
  assert.equal(check(s.record, 'Refuses TLS 1.0 and 1.1').status, 'passed');
  assert.equal(step(s.record, 'Resolve example.com').detail, '93.184.216.34');
  assert.equal(step(s.record, 'GET https://example.com:8443/').detail, 'HTTP 200');
  assertReplayMatchesLive(s);
});

test('when this machine will not offer TLS 1.0 and 1.1, that check is not checked, never passed', withServers, async (t) => {
  const s = await scan(t, 'https://example.com/', site(), { refuseLegacyLocally: true });
  const note = "Garda's TLS library on this server will not offer TLS 1.0 or 1.1, so it cannot test them.";
  const legacy = check(s.record, 'TLS 1.0 and 1.1');
  assert.equal(legacy.status, 'not-checked');
  assert.equal(legacy.note, note);
  assert.equal(legacy.target, 'example.com:443');
  assert.equal(
    s.record.checks.some((c) => c.name === 'Refuses TLS 1.0 and 1.1'),
    false
  );
  const legacyStep = step(s.record, 'Handshake limited to TLS 1.0 and 1.1');
  assert.equal(legacyStep.status, 'skipped');
  assert.equal(legacyStep.detail, note);
  // The modern handshake is unaffected.
  assert.equal(check(s.record, /^Negotiated TLSv1\.[23] /).status, 'passed');
  assertReplayMatchesLive(s);
});

test('security.txt without a redirect keeps its wording', withServers, async (t) => {
  const s = await scan(
    t,
    'https://example.com/',
    site((_h, p) => (p === '/.well-known/security.txt' ? { status: 404 } : undefined))
  );
  const c = check(s.record, 'No security.txt');
  assert.equal(c.status, 'failed');
  assert.equal(s.record.findings.find((f) => f.id === c.findingId)?.evidence, 'GET /.well-known/security.txt returned HTTP 404.');
  assert.equal(step(s.record, 'GET /.well-known/security.txt').detail, 'HTTP 404');
  assertReplayMatchesLive(s);
});

test('security.txt behind a redirect on the same host is found, and the hop is its own step', withServers, async (t) => {
  const s = await scan(
    t,
    'https://example.com/',
    site((_h, p, scheme) => {
      if (scheme !== 'https') return undefined;
      if (p === '/.well-known/security.txt') return { status: 301, headers: { Location: '/security.txt' } };
      if (p === '/security.txt') return { status: 200, body: SECURITY_TXT };
      return undefined;
    })
  );
  const c = check(s.record, 'security.txt names a security contact');
  assert.equal(c.status, 'passed');
  assert.equal(c.note, 'Served from https://example.com/security.txt after 1 redirect.');
  assert.equal(c.target, 'https://example.com/.well-known/security.txt');
  const first = step(s.record, 'GET /.well-known/security.txt');
  assert.equal(first.detail, 'HTTP 301');
  const hop = step(s.record, 'GET https://example.com/security.txt');
  assert.equal(hop.parentId, first.id);
  assert.equal(hop.detail, 'HTTP 200, redirect 1');
  assert.equal(stepOf(s.record, c.stepId).parentId, hop.id);
  assertReplayMatchesLive(s);
});

test('a security.txt redirect to another host is resolved and checked like the page', withServers, async (t) => {
  const s = await scan(
    t,
    'https://example.com/',
    site((host, p) =>
      host === 'example.com' && p === '/.well-known/security.txt' ? { status: 302, headers: { Location: 'https://other.example.org/.well-known/security.txt' } } : undefined
    )
  );
  const c = check(s.record, 'security.txt names a security contact');
  assert.equal(c.note, 'Served from https://other.example.org/.well-known/security.txt after 1 redirect.');
  assert.equal(step(s.record, 'Resolve other.example.org').detail, '93.184.216.36');
  assert.ok(s.hits.includes('https other.example.org /.well-known/security.txt'));
  assertReplayMatchesLive(s);
});

test('a security.txt redirect to a private address is refused and not checked', withServers, async (t) => {
  const toPrivate = await scan(
    t,
    'https://example.com/',
    site((_h, p) => (p === '/.well-known/security.txt' ? { status: 302, headers: { Location: 'https://internal.example.net/.well-known/security.txt' } } : undefined))
  );
  const c = check(toPrivate.record, 'security.txt');
  assert.equal(c.status, 'not-checked');
  assert.equal(c.note, 'internal.example.net resolves to a private or internal address, which cannot be scanned.');
  const resolve = step(toPrivate.record, 'Resolve internal.example.net');
  assert.equal(resolve.status, 'error');
  assert.equal(stepOf(toPrivate.record, c.stepId).parentId, resolve.id);
  assert.equal(
    toPrivate.hits.some((h) => h.includes('internal.example.net')),
    false
  );
  assertReplayMatchesLive(toPrivate);
});

/** Sets GARDA_ALLOWED_HOSTS for the rest of the test. */
function allowOnly(t: TestContext, hosts: string): void {
  const before = process.env.GARDA_ALLOWED_HOSTS;
  process.env.GARDA_ALLOWED_HOSTS = hosts;
  t.after(() => {
    if (before === undefined) delete process.env.GARDA_ALLOWED_HOSTS;
    else process.env.GARDA_ALLOWED_HOSTS = before;
  });
}

const OFF_THE_LIST = 'This server scans only example.com and their subdomains. other.example.org is not one of them.';

test('with GARDA_ALLOWED_HOSTS, a redirect to a site off the list ends the scan before anything reaches it', withServers, async (t) => {
  allowOnly(t, 'example.com');
  const s = await scan(
    t,
    'https://example.com/',
    site((host, p, scheme) => (host === 'example.com' && scheme === 'https' && p === '/' ? { status: 301, headers: { Location: 'https://other.example.org/' } } : undefined))
  );
  assert.equal(s.record.status, 'failed');
  assert.equal(s.record.error, OFF_THE_LIST);
  const resolve = step(s.record, 'Resolve other.example.org');
  assert.equal(resolve.status, 'error');
  assert.equal(resolve.detail, OFF_THE_LIST);
  assert.equal(
    s.hits.some((h) => h.includes('other.example.org')),
    false
  );
  assertReplayMatchesLive(s);
});

test('with GARDA_ALLOWED_HOSTS, a security.txt redirect off the list is not followed and not checked', withServers, async (t) => {
  allowOnly(t, 'example.com');
  const s = await scan(
    t,
    'https://example.com/',
    site((host, p) =>
      host === 'example.com' && p === '/.well-known/security.txt' ? { status: 302, headers: { Location: 'https://other.example.org/.well-known/security.txt' } } : undefined
    )
  );
  assert.equal(s.record.status, 'finished');
  const c = check(s.record, 'security.txt');
  assert.equal(c.status, 'not-checked');
  assert.equal(c.note, OFF_THE_LIST);
  assert.equal(
    s.hits.some((h) => h.includes('other.example.org')),
    false
  );
});

test('a security.txt redirect to a port outside the allowed list is refused and not checked', withServers, async (t) => {
  const s = await scan(
    t,
    'https://example.com/',
    site((_h, p) => (p === '/.well-known/security.txt' ? { status: 302, headers: { Location: 'https://example.com:22/security.txt' } } : undefined))
  );
  const c = check(s.record, 'security.txt');
  assert.equal(c.status, 'not-checked');
  assert.match(c.note ?? '', /^Port 22 is not allowed\./);
});

test('a security.txt redirect to plain HTTP is not followed', withServers, async (t) => {
  const s = await scan(
    t,
    'https://example.com/',
    site((_h, p, scheme) =>
      scheme === 'https' && p === '/.well-known/security.txt' ? { status: 301, headers: { Location: 'http://example.com/.well-known/security.txt' } } : undefined
    )
  );
  const c = check(s.record, 'No security.txt');
  assert.equal(c.status, 'failed');
  assert.equal(
    s.record.findings.find((f) => f.id === c.findingId)?.evidence,
    'GET /.well-known/security.txt returned an HTTP 301 redirect to http://example.com/.well-known/security.txt. RFC 9116 requires HTTPS for security.txt, so Garda did not follow it.'
  );
  assert.equal(s.hits.includes('http example.com /.well-known/security.txt'), false);
  assertReplayMatchesLive(s);
});

test('security.txt redirects stop after three hops', withServers, async (t) => {
  const s = await scan(
    t,
    'https://example.com/',
    site((_h, p) => {
      if (p === '/.well-known/security.txt') return { status: 302, headers: { Location: '/hop-1' } };
      const n = /^\/hop-(\d+)$/.exec(p)?.[1];
      return n ? { status: 302, headers: { Location: `/hop-${Number(n) + 1}` } } : undefined;
    })
  );
  const c = check(s.record, 'security.txt');
  assert.equal(c.status, 'not-checked');
  assert.equal(c.note, 'It was still redirecting after 3 redirects, the most Garda follows.');
  assert.deepEqual(
    s.hits.filter((h) => /security\.txt|hop-/.test(h)),
    ['https example.com /.well-known/security.txt', 'https example.com /hop-1', 'https example.com /hop-2', 'https example.com /hop-3']
  );
  assertReplayMatchesLive(s);
});

test('a TLS 1.0/1.1 handshake that times out is not a refusal', () => {
  assert.equal(serverRefusedLegacy('The TLS handshake did not finish within 8 s.'), false);
  assert.equal(serverRefusedLegacy('example.com refused that TLS version.'), true);
  assert.equal(serverRefusedLegacy('write EPROTO alert protocol version'), true);
  assert.equal(serverRefusedLegacy('The server closed the connection during the handshake.'), true);
  // What a handshake failure alert is renamed to: the server refused every legacy handshake offered.
  assert.equal(serverRefusedLegacy('The server and this scanner share no cipher.'), true);
});

test('a scan stopped during its first request fails with the reason it was stopped', withServers, async (t) => {
  const controller = new AbortController();
  const s = await scan(
    t,
    'https://example.com/',
    site((_host, p, scheme) => (scheme === 'https' && p === '/' ? { status: 200, hang: true } : undefined)),
    { signal: controller.signal, onHang: () => controller.abort(new Error('Canceled.')) }
  );
  assert.equal(s.record.status, 'failed');
  assert.equal(s.record.error, 'Canceled.');
  const get = s.record.steps.find((st) => st.label === 'GET https://example.com/');
  assert.equal(get?.status, 'error');
  assert.equal(get?.detail, 'Canceled.');
});

test('a scan stopped while it follows a redirect fails with the reason it was stopped', withServers, async (t) => {
  const controller = new AbortController();
  const s = await scan(
    t,
    'https://example.com/',
    site((_host, p, scheme) =>
      scheme !== 'https' ? undefined : p === '/' ? { status: 301, headers: { Location: '/next' } } : p === '/next' ? { status: 200, hang: true } : undefined
    ),
    { signal: controller.signal, onHang: () => controller.abort(new Error('The server is shutting down.')) }
  );
  assert.equal(s.record.status, 'failed');
  assert.equal(s.record.error, 'The server is shutting down.');
  assert.ok(!s.record.error?.includes('aborted'));
});
