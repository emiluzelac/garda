import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { ScanRecorder, stage } from '../core/trace.ts';
import type { ScanEvent, ScanRecord, Severity, Step } from '../core/types.ts';
import { normalizeAndValidateTargetUrl, resolveSafeTargetUrl, type SafeResolvedTarget } from './ssrfGuard.ts';

export const WEB_STAGES = [
  stage(0, 'Scope', 'The URL under test'),
  stage(1, 'Resolve', 'DNS, with every address checked against private ranges'),
  stage(2, 'Connect', 'HTTP requests and TLS handshakes'),
  stage(3, 'Check', 'Transport, header, cookie and disclosure checks'),
];

const USER_AGENT = 'Garda/1.0 (self-hosted security scanner)';
const BODY_LIMIT = 32 * 1024;

interface Probe {
  statusCode: number;
  headers: http.IncomingHttpHeaders;
  body: string;
}

interface TlsResult {
  protocol: string | null;
  cipher: string | null;
  chainError: string | null;
  identityError: string | null;
  subject: string | null;
  issuer: string | null;
  validTo: string | null;
  daysLeft: number | null;
}

function request(target: SafeResolvedTarget, signal: AbortSignal, opts: { path?: string; headers?: Record<string, string>; method?: string } = {}): Promise<Probe> {
  const isHttps = target.url.protocol === 'https:';
  const port = Number(target.url.port || (isHttps ? 443 : 80));
  return new Promise((resolve, reject) => {
    const req = (isHttps ? https : http).request(
      {
        host: target.resolvedIp,
        family: target.family,
        port,
        path: opts.path ?? `${target.url.pathname || '/'}${target.url.search}`,
        method: opts.method ?? 'GET',
        servername: isHttps && !net.isIP(target.hostname) ? target.hostname : undefined,
        // Certificate trust and protocol versions are judged by the TLS steps; here the scanner
        // only reads headers, so it accepts whatever the server offers.
        rejectUnauthorized: false,
        minVersion: 'TLSv1',
        ciphers: 'DEFAULT:@SECLEVEL=0',
        headers: {
          Host: target.url.host,
          'User-Agent': USER_AGENT,
          Accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
          ...opts.headers,
        },
        timeout: 8000,
        signal,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          if (total < BODY_LIMIT) {
            chunks.push(chunk);
            total += chunk.length;
          } else {
            res.destroy();
          }
        });
        const done = () => resolve({ statusCode: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString('utf8').slice(0, BODY_LIMIT) });
        res.on('end', done);
        res.on('close', done);
      }
    );
    req.on('timeout', () => req.destroy(new Error('No answer within 8 s.')));
    req.on('error', (err) => reject(new Error(friendlyNetError(err))));
    req.end();
  });
}

function handshake(target: SafeResolvedTarget, signal: AbortSignal, versions?: { min: tls.SecureVersion; max: tls.SecureVersion }): Promise<TlsResult> {
  const port = Number(target.url.port || 443);
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: target.resolvedIp,
      port,
      servername: net.isIP(target.hostname) ? undefined : target.hostname,
      rejectUnauthorized: false,
      ...(versions ? { minVersion: versions.min, maxVersion: versions.max, ciphers: 'DEFAULT:@SECLEVEL=0' } : {}),
    });
    const abort = () => socket.destroy(new Error('Canceled.'));
    signal.addEventListener('abort', abort, { once: true });
    socket.setTimeout(8000, () => socket.destroy(new Error('The TLS handshake did not finish within 8 s.')));
    socket.once('secureConnect', () => {
      const cert = socket.getPeerCertificate(false);
      const validTo = cert?.valid_to ?? null;
      const expires = validTo ? Date.parse(validTo) : Number.NaN;
      const identity = cert && Object.keys(cert).length ? tls.checkServerIdentity(target.hostname, cert) : new Error('No certificate.');
      const first = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? null;
      resolve({
        protocol: socket.getProtocol(),
        cipher: socket.getCipher()?.name ?? null,
        // A name mismatch is reported by the identity check below, not as a chain problem.
        chainError: socket.authorized || String(socket.authorizationError) === 'ERR_TLS_CERT_ALTNAME_INVALID' ? null : String(socket.authorizationError ?? 'untrusted'),
        identityError: identity ? identity.message : null,
        subject: first(cert?.subject?.CN),
        issuer: first(cert?.issuer?.O) ?? first(cert?.issuer?.CN),
        validTo,
        daysLeft: Number.isFinite(expires) ? Math.floor((expires - Date.now()) / 86_400_000) : null,
      });
      signal.removeEventListener('abort', abort);
      socket.end();
    });
    socket.once('error', (err) => {
      signal.removeEventListener('abort', abort);
      reject(new Error(friendlyNetError(err)));
    });
  });
}

function friendlyNetError(err: NodeJS.ErrnoException): string {
  switch (err.code) {
    case 'ECONNREFUSED':
      return 'Connection refused.';
    case 'ECONNRESET':
      return 'The server closed the connection.';
    case 'EHOSTUNREACH':
    case 'ENETUNREACH':
      return 'The address is not reachable from this server.';
    case 'ETIMEDOUT':
      return 'The connection timed out.';
    case 'ERR_SSL_UNSUPPORTED_PROTOCOL':
    case 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION':
    case 'ERR_SSL_WRONG_VERSION_NUMBER':
      return 'The server refused that TLS version.';
    default:
      if (err.code === 'EPROTO' && /unsupported protocol|wrong version number|protocol version/i.test(err.message)) return 'The server refused that TLS version.';
      if (err.code === 'EPROTO' && /alert handshake failure|no shared cipher/i.test(err.message)) return 'The server and this scanner share no cipher.';
      return err.message || 'Network error.';
  }
}

function header(headers: http.IncomingHttpHeaders, name: string): string | null {
  const v = headers[name.toLowerCase()];
  if (v === undefined) return null;
  return Array.isArray(v) ? v.join(', ') : v;
}

const CHAIN_ERRORS: Record<string, { title: string; severity: Severity; text: string }> = {
  CERT_HAS_EXPIRED: { title: 'has expired', severity: 'high', text: 'Browsers refuse the connection with a full-page warning.' },
  CERT_NOT_YET_VALID: { title: 'is not valid yet', severity: 'high', text: 'Browsers refuse the connection with a full-page warning.' },
  DEPTH_ZERO_SELF_SIGNED_CERT: {
    title: 'is self-signed',
    severity: 'high',
    text: "No public authority vouches for it, so browsers refuse it and visitors cannot tell it from an attacker's.",
  },
  SELF_SIGNED_CERT_IN_CHAIN: { title: 'chains to an untrusted root', severity: 'high', text: 'Browsers refuse the connection.' },
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: {
    title: 'is served without its intermediate certificate',
    severity: 'medium',
    text: 'Some browsers recover by fetching the intermediate themselves; many other clients fail.',
  },
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: {
    title: 'is served without its intermediate certificate',
    severity: 'medium',
    text: 'Some browsers recover by fetching the intermediate themselves; many other clients fail.',
  },
  CERT_REVOKED: { title: 'has been revoked', severity: 'critical', text: 'Its authority has withdrawn it.' },
};

/** Parses Set-Cookie into a name and lower-cased attribute names and values. */
export function parseSetCookie(raw: string): { name: string; attrs: Map<string, string> } {
  const parts = raw.split(';');
  const name = (parts[0] ?? '').split('=')[0]?.trim() || 'cookie';
  const attrs = new Map<string, string>();
  for (const part of parts.slice(1)) {
    const [k, ...v] = part.split('=');
    if (!k?.trim()) continue;
    attrs.set(k.trim().toLowerCase(), v.join('=').trim().toLowerCase());
  }
  return { name, attrs };
}

export interface WebScanInput {
  url: string;
  id?: string;
  onEvent?: (event: ScanEvent) => void;
  signal?: AbortSignal;
}

/**
 * Audits one public URL from the server: DNS (every address checked against private ranges),
 * redirects, the TLS certificate and protocols, the security headers, cookies, CORS and
 * security.txt. Requests connect to the checked address only.
 */
export async function runWebTargetAudit(input: WebScanInput): Promise<ScanRecord> {
  const rec = new ScanRecorder({
    id: input.id ?? `web-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    sourceType: 'web',
    sourceTarget: input.url,
    ranOn: 'server',
    stages: WEB_STAGES,
    title: input.url,
    subtitle: 'Web and TLS',
    onEvent: input.onEvent,
    signal: input.signal,
    deadlineMs: 45_000,
  });
  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: input.url });

  try {
    // DNS, then up to four redirects, each hop checked again before it is followed.
    let resolveStep = rec.step({ parent: root, stage: 1, kind: 'dns', label: 'Resolve the host' });
    let target = await rec.track(resolveStep, resolveSafeTargetUrl(input.url));
    resolveStep.detail = target.addresses.join(', ');
    resolveStep.label = `Resolve ${target.hostname}`;
    rec.setMeta({ title: target.url.host, sourceTarget: target.url.href });

    let getStep = rec.step({ parent: resolveStep, stage: 2, kind: 'http', label: `GET ${target.url.href}`, target: target.url.href });
    let page = await rec.track(getStep, request(target, rec.signal));
    getStep.detail = `HTTP ${page.statusCode}`;
    const chain: string[] = [target.url.href];
    for (let hop = 0; hop < 4 && page.statusCode >= 300 && page.statusCode < 400 && header(page.headers, 'location'); hop++) {
      const next = new URL(header(page.headers, 'location') as string, target.url);
      if (next.hostname !== target.url.hostname) {
        resolveStep = rec.step({ parent: getStep, stage: 1, kind: 'dns', label: `Resolve ${next.hostname}` });
        target = await rec.track(resolveStep, resolveSafeTargetUrl(next.href));
        resolveStep.detail = target.addresses.join(', ');
      } else {
        // Same host, same checked addresses; the new URL's scheme and port are checked again.
        target = { ...target, url: normalizeAndValidateTargetUrl(next.href) };
      }
      getStep = rec.step({ parent: getStep, stage: 2, kind: 'http', label: `GET ${next.href}`, target: next.href, detail: `Redirect ${hop + 1}` });
      page = await rec.track(getStep, request(target, rec.signal));
      getStep.detail = `HTTP ${page.statusCode}, redirect ${hop + 1}`;
      chain.push(next.href);
    }
    const host = target.hostname;
    const isHttps = target.url.protocol === 'https:';
    rec.setMeta({
      title: target.url.host,
      sourceTarget: target.url.href,
      subtitle: `Web and TLS · HTTP ${page.statusCode}${chain.length > 1 ? ` after ${chain.length - 1} redirect${chain.length > 2 ? 's' : ''}` : ''}`,
    });

    // Everything else runs in parallel against the final address. The page's own headers are
    // already here, so their checks come first; each probe's checks follow as soon as its own
    // answer arrives, so findings appear along the way instead of all at the end.
    const tlsStep = isHttps ? rec.step({ parent: resolveStep, stage: 2, kind: 'tls', label: `TLS handshake with ${host}` }) : null;
    const legacyStep = isHttps ? rec.step({ parent: resolveStep, stage: 2, kind: 'tls', label: 'Handshake limited to TLS 1.0 and 1.1' }) : null;
    const port80Step = isHttps ? rec.step({ parent: root, stage: 2, kind: 'http', label: `GET http://${target.url.hostname}/`, target: `http://${target.url.hostname}/` }) : null;
    const secTxtStep = rec.step({ parent: resolveStep, stage: 2, kind: 'http', label: 'GET /.well-known/security.txt' });
    const corsStep = rec.step({ parent: resolveStep, stage: 2, kind: 'http', label: 'GET with an untrusted Origin', detail: 'Origin: https://garda-cors-check.invalid' });

    const settle = <T>(p: Promise<T>) =>
      p.then(
        (v) => ({ ok: true as const, v }),
        (e: Error) => ({ ok: false as const, e })
      );

    // The legacy handshake and port 80 can fail on purpose (refused is the good answer), so those
    // steps are closed by their checks rather than marked as errors here.
    const tlsP = tlsStep ? settle(rec.track(tlsStep, handshake(target, rec.signal))) : null;
    const legacyP = legacyStep ? settle(handshake(target, rec.signal, { min: 'TLSv1', max: 'TLSv1.1' })) : null;
    const port80P = port80Step ? settle(resolveSafeTargetUrl(`http://${target.url.hostname}/`).then((t) => request(t, rec.signal))) : null;
    const secTxtP = settle(rec.track(secTxtStep, request(target, rec.signal, { path: '/.well-known/security.txt', headers: { Accept: 'text/plain' } })));
    const corsP = settle(rec.track(corsStep, request(target, rec.signal, { headers: { Origin: 'https://garda-cors-check.invalid' } })));
    const alive = () => {
      if (rec.signal.aborted) throw rec.signal.reason;
    };

    const h = page.headers;

    // Transport
    if (!isHttps) {
      rec.check({
        parent: getStep,
        name: 'Served over plain HTTP',
        category: 'Transport security',
        target: target.url.href,
        status: 'failed',
        finding: {
          title: `${host} is served over plain HTTP`,
          severity: 'high',
          category: 'Transport security',
          description: 'Without HTTPS anyone on the network path can read and change the page and anything sent to it.',
          evidence: `The final URL after ${chain.length - 1} redirect(s) is ${target.url.href}.`,
          remediation: 'Serve the site over HTTPS with a publicly trusted certificate and redirect every HTTP request to it.',
          target: target.url.href,
        },
      });
    }

    // Headers on the final page
    if (isHttps) {
      const hsts = header(h, 'strict-transport-security');
      const maxAge = hsts ? Number(/max-age\s*=\s*"?(\d+)/i.exec(hsts)?.[1] ?? 0) : 0;
      rec.check({
        parent: getStep,
        name: !hsts ? 'No Strict-Transport-Security header' : maxAge < 15_552_000 ? `HSTS max-age is short (${maxAge} s)` : `HSTS max-age ${maxAge} s`,
        category: 'Security headers',
        target: target.url.href,
        status: hsts && maxAge >= 15_552_000 ? 'passed' : 'failed',
        note: hsts ?? undefined,
        finding:
          hsts && maxAge >= 15_552_000
            ? undefined
            : {
                title: hsts ? `${host}'s HSTS policy lasts only ${Math.round(maxAge / 86400)} days` : `${host} sends no Strict-Transport-Security header`,
                severity: hsts ? 'low' : 'medium',
                category: 'Security headers',
                description: 'HSTS tells browsers to use HTTPS for this host from then on, so a network attacker cannot downgrade a later visit to HTTP.',
                evidence: hsts ? `Strict-Transport-Security: ${hsts}` : `HTTP ${page.statusCode} from ${target.url.href} had no Strict-Transport-Security header.`,
                remediation: 'Send "Strict-Transport-Security: max-age=31536000; includeSubDomains" on every HTTPS response.',
                target: target.url.href,
              },
      });
    }

    const csp = header(h, 'content-security-policy');
    const cspReportOnly = header(h, 'content-security-policy-report-only');
    if (!csp) {
      rec.check({
        parent: getStep,
        name: 'No Content-Security-Policy header',
        category: 'Security headers',
        target: target.url.href,
        status: 'failed',
        finding: {
          title: `${host} sends no Content-Security-Policy`,
          severity: 'medium',
          category: 'Security headers',
          description: 'A Content-Security-Policy limits where scripts may load from, which contains the damage of an injection (XSS) bug.',
          evidence: cspReportOnly
            ? `Only a report-only policy is sent, which enforces nothing: ${cspReportOnly.slice(0, 200)}`
            : 'No Content-Security-Policy header on the final response.',
          remediation: "Start with default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none', then add what the site needs.",
          target: target.url.href,
        },
      });
    } else {
      const weak = cspWeaknesses(csp);
      rec.check({
        parent: getStep,
        name: weak.length ? `Content-Security-Policy allows ${weak.join(', ')}` : 'Content-Security-Policy restricts scripts',
        category: 'Security headers',
        target: target.url.href,
        status: weak.length ? 'failed' : 'passed',
        note: csp.slice(0, 300),
        finding: weak.length
          ? {
              title: `${host}'s Content-Security-Policy allows ${weak.join(', ')}`,
              severity: 'low',
              category: 'Security headers',
              description: 'These sources let an injected script run anyway, so the policy gives little protection against XSS.',
              evidence: csp.slice(0, 400),
              remediation: "Replace 'unsafe-inline' with nonces or hashes, drop 'unsafe-eval', and list hosts instead of wildcards.",
              target: target.url.href,
            }
          : undefined,
      });
    }

    const xfo = header(h, 'x-frame-options');
    const frameAncestors = csp ? /frame-ancestors\s+[^;]+/i.exec(csp)?.[0] : null;
    const framed = Boolean(frameAncestors) || /^(deny|sameorigin)$/i.test(xfo?.trim() ?? '');
    rec.check({
      parent: getStep,
      name: framed ? `Framing is limited (${frameAncestors ?? `X-Frame-Options: ${xfo}`})` : 'Any site may frame this page',
      category: 'Security headers',
      target: target.url.href,
      status: framed ? 'passed' : 'failed',
      finding: framed
        ? undefined
        : {
            title: `Any site can embed ${host} in a frame`,
            severity: 'medium',
            category: 'Security headers',
            description: 'Another site can load this page invisibly and trick visitors into clicking on it (clickjacking).',
            evidence: `Neither X-Frame-Options nor a CSP frame-ancestors directive was sent${xfo ? ` (X-Frame-Options: ${xfo} is not a valid value)` : ''}.`,
            remediation: "Send Content-Security-Policy: frame-ancestors 'none' (or 'self'), and X-Frame-Options: DENY for older browsers.",
            target: target.url.href,
          },
    });

    const nosniff = /^nosniff$/i.test(header(h, 'x-content-type-options')?.trim() ?? '');
    rec.check({
      parent: getStep,
      name: nosniff ? 'X-Content-Type-Options: nosniff' : 'No X-Content-Type-Options: nosniff',
      category: 'Security headers',
      target: target.url.href,
      status: nosniff ? 'passed' : 'failed',
      finding: nosniff
        ? undefined
        : {
            title: `${host} lets browsers guess content types`,
            severity: 'low',
            category: 'Security headers',
            description: 'Without nosniff a browser may treat an uploaded or user-supplied file as script or style.',
            evidence: `X-Content-Type-Options: ${header(h, 'x-content-type-options') ?? 'not sent'}.`,
            remediation: 'Send X-Content-Type-Options: nosniff on every response.',
            target: target.url.href,
          },
    });

    const referrer = header(h, 'referrer-policy');
    const leaky = referrer && /(^|,)\s*(unsafe-url|no-referrer-when-downgrade)\s*$/i.test(referrer);
    rec.check({
      parent: getStep,
      name: leaky
        ? `Referrer-Policy ${referrer} sends full URLs to other sites`
        : referrer
          ? `Referrer-Policy: ${referrer}`
          : 'Referrer-Policy not set (browsers default to strict-origin-when-cross-origin)',
      category: 'Security headers',
      target: target.url.href,
      status: leaky ? 'failed' : 'passed',
      finding: leaky
        ? {
            title: `${host} sends full page URLs to other sites`,
            severity: 'low',
            category: 'Security headers',
            description: 'Paths and query strings, which can hold tokens or personal data, reach every site this page links to or loads from.',
            evidence: `Referrer-Policy: ${referrer}`,
            remediation: 'Use strict-origin-when-cross-origin or stricter.',
            target: target.url.href,
          }
        : undefined,
    });

    // Cookies
    const setCookie = h['set-cookie'] ?? [];
    for (const raw of setCookie.slice(0, 12)) {
      const { name, attrs } = parseSetCookie(raw);
      const missing: string[] = [];
      let severity: Severity = 'low';
      if (isHttps && !attrs.has('secure')) {
        missing.push('Secure');
        severity = 'medium';
      }
      if (!attrs.has('httponly')) missing.push('HttpOnly');
      const sameSite = attrs.get('samesite');
      if (!sameSite) missing.push('SameSite');
      if (sameSite === 'none' && !attrs.has('secure')) {
        missing.push('Secure (required with SameSite=None)');
        severity = 'medium';
      }
      rec.check({
        parent: getStep,
        name: missing.length ? `Cookie ${name} lacks ${missing.join(', ')}` : `Cookie ${name} is Secure, HttpOnly and SameSite`,
        category: 'Cookies',
        target: target.url.href,
        status: missing.length ? 'failed' : 'passed',
        finding: missing.length
          ? {
              title: `Cookie ${name} lacks ${missing.join(', ')}`,
              severity,
              category: 'Cookies',
              description: 'Secure keeps a cookie off plain HTTP, HttpOnly keeps it from scripts, and SameSite keeps other sites from sending it with forged requests.',
              evidence: `Set-Cookie: ${name}=…; ${[...attrs.keys()].join('; ') || '(no attributes)'}`,
              remediation: `Add ${missing.join('; ')} to the ${name} cookie, unless a script genuinely has to read it.`,
              target: target.url.href,
            }
          : undefined,
      });
    }

    // Disclosure
    const poweredBy = header(h, 'x-powered-by');
    const server = header(h, 'server');
    const versioned = server && /\d+\.\d+/.test(server) ? server : null;
    const disclosed = [poweredBy && `X-Powered-By: ${poweredBy}`, versioned && `Server: ${versioned}`].filter(Boolean) as string[];
    rec.check({
      parent: getStep,
      name: disclosed.length ? `Discloses software versions (${disclosed.join(', ')})` : 'No software versions disclosed',
      category: 'Information disclosure',
      target: target.url.href,
      status: disclosed.length ? 'failed' : 'passed',
      finding: disclosed.length
        ? {
            title: `${host} names its software in response headers`,
            severity: 'low',
            category: 'Information disclosure',
            description: 'Version numbers tell an attacker which known vulnerabilities to try first.',
            evidence: disclosed.join('; '),
            remediation: 'Remove X-Powered-By and the version from the Server header.',
            target: target.url.href,
          }
        : undefined,
    });

    await Promise.all([
      (async () => {
        if (!tlsStep || !tlsP) return;
        const tlsRes = await tlsP;
        alive();
        // Only a failed modern handshake needs the legacy answer, to tell "offers only TLS 1.0 and 1.1" apart.
        const legacyRes = !tlsRes.ok && legacyP ? await legacyP : null;
        alive();
        if (tlsStep && tlsRes) {
          if (!tlsRes.ok && legacyRes?.ok) {
            rec.check({
              parent: tlsStep,
              name: `Offers only ${legacyRes.v.protocol}`,
              category: 'TLS protocol',
              target: `${host}:443`,
              status: 'failed',
              finding: {
                title: `${host} offers only ${legacyRes.v.protocol}`,
                severity: 'high',
                category: 'TLS protocol',
                description: 'Current browsers refuse TLS 1.0 and 1.1, so most visitors cannot open the site at all, and the protocol has known weaknesses.',
                evidence: `A modern handshake failed (${tlsRes.e.message}); one limited to TLS 1.0 and 1.1 completed with ${legacyRes.v.protocol} (${legacyRes.v.cipher}).`,
                remediation: 'Enable TLS 1.2 and 1.3 and turn off older versions.',
                target: `${host}:443`,
              },
            });
          } else if (!tlsRes.ok) {
            rec.check({ parent: tlsStep, name: 'Certificate', category: 'TLS certificate', target: `${host}:443`, status: 'not-checked', note: tlsRes.e.message });
          } else {
            const t = tlsRes.v;
            const chainProblem = t.chainError
              ? (CHAIN_ERRORS[t.chainError] ?? { title: `is not trusted (${t.chainError})`, severity: 'high' as Severity, text: 'Browsers refuse the connection.' })
              : null;
            if (chainProblem) {
              rec.check({
                parent: tlsStep,
                name: `Certificate ${chainProblem.title}`,
                category: 'TLS certificate',
                target: `${host}:443`,
                status: 'failed',
                finding: {
                  title: `${host}'s certificate ${chainProblem.title}`,
                  severity: chainProblem.severity,
                  category: 'TLS certificate',
                  description: chainProblem.text,
                  evidence: `OpenSSL: ${t.chainError}. Subject ${t.subject ?? 'unknown'}, issuer ${t.issuer ?? 'unknown'}, valid to ${t.validTo ?? 'unknown'}.`,
                  remediation: 'Install a certificate from a public authority for this name, served with its full intermediate chain, and automate renewal.',
                  target: `${host}:443`,
                },
              });
            } else {
              rec.check({
                parent: tlsStep,
                name: `Certificate is trusted (issued by ${t.issuer ?? 'a public authority'})`,
                category: 'TLS certificate',
                target: `${host}:443`,
                status: 'passed',
              });
            }
            if (t.identityError) {
              rec.check({
                parent: tlsStep,
                name: 'Certificate does not match the host name',
                category: 'TLS certificate',
                target: `${host}:443`,
                status: 'failed',
                finding: {
                  title: `${host}'s certificate is for another name`,
                  severity: 'high',
                  category: 'TLS certificate',
                  description: 'Browsers refuse a certificate that does not name the host they connected to.',
                  evidence: t.identityError,
                  remediation: `Issue a certificate whose subject alternative names include ${host}.`,
                  target: `${host}:443`,
                },
              });
            } else {
              rec.check({ parent: tlsStep, name: `Certificate names ${host}`, category: 'TLS certificate', target: `${host}:443`, status: 'passed' });
            }
            if (t.daysLeft !== null && t.daysLeft >= 0 && t.daysLeft <= 14 && !chainProblem) {
              rec.check({
                parent: tlsStep,
                name: `Certificate expires in ${t.daysLeft} days`,
                category: 'TLS certificate',
                target: `${host}:443`,
                status: 'failed',
                finding: {
                  title: `${host}'s certificate expires in ${t.daysLeft} days`,
                  severity: t.daysLeft <= 3 ? 'high' : 'medium',
                  category: 'TLS certificate',
                  description: 'When it expires, browsers block the site until a new certificate is installed.',
                  evidence: `Valid to ${t.validTo}, issued by ${t.issuer ?? 'unknown'}.`,
                  remediation: 'Renew it now and check that automatic renewal works.',
                  target: `${host}:443`,
                },
              });
            } else if (t.daysLeft !== null && t.daysLeft > 14) {
              rec.check({ parent: tlsStep, name: `Certificate valid for ${t.daysLeft} more days`, category: 'TLS certificate', target: `${host}:443`, status: 'passed' });
            }
            const modern = t.protocol === 'TLSv1.3' || t.protocol === 'TLSv1.2';
            rec.check({
              parent: tlsStep,
              name: modern ? `Negotiated ${t.protocol} (${t.cipher})` : `Negotiated ${t.protocol ?? 'an unknown protocol'}`,
              category: 'TLS protocol',
              target: `${host}:443`,
              status: modern ? 'passed' : 'failed',
              finding: modern
                ? undefined
                : {
                    title: `${host} negotiates ${t.protocol} by default`,
                    severity: 'high',
                    category: 'TLS protocol',
                    description: 'TLS 1.0 and 1.1 have known weaknesses and are refused by current browsers.',
                    evidence: `A modern client was given ${t.protocol} with ${t.cipher}.`,
                    remediation: 'Enable TLS 1.2 and 1.3 and turn off older versions.',
                    target: `${host}:443`,
                  },
            });
          }
        }
      })(),
      (async () => {
        if (!legacyStep || !legacyP) return;
        const legacyRes = await legacyP;
        alive();
        // A legacy handshake that completed where the modern one failed is reported by the TLS check.
        const tlsRes = legacyRes.ok && tlsP ? await tlsP : null;
        alive();
        if (legacyStep && legacyRes) {
          if (legacyRes.ok && tlsRes && !tlsRes.ok) {
            // Already reported above as "offers only".
            rec.end(legacyStep, 'ok', { detail: `Completed with ${legacyRes.v.protocol}` });
          } else if (legacyRes.ok) {
            rec.end(legacyStep, 'ok', { detail: `Completed with ${legacyRes.v.protocol}` });
            rec.check({
              parent: legacyStep,
              name: `Still accepts ${legacyRes.v.protocol}`,
              category: 'TLS protocol',
              target: `${host}:443`,
              status: 'failed',
              finding: {
                title: `${host} still accepts ${legacyRes.v.protocol}`,
                severity: 'medium',
                category: 'TLS protocol',
                description: 'Old clients, or an attacker forcing a downgrade, can still connect with a protocol version that has known weaknesses.',
                evidence: `A handshake limited to TLS 1.0 and 1.1 completed with ${legacyRes.v.protocol} (${legacyRes.v.cipher}).`,
                remediation: 'Set the minimum TLS version to 1.2.',
                target: `${host}:443`,
              },
            });
          } else if (/refused that TLS version|alert|handshake|closed the connection|no protocols|unsupported/i.test(legacyRes.e.message)) {
            rec.end(legacyStep, 'ok', { detail: `Refused: ${legacyRes.e.message}` });
            rec.check({ parent: legacyStep, name: 'Refuses TLS 1.0 and 1.1', category: 'TLS protocol', target: `${host}:443`, status: 'passed' });
          } else {
            rec.end(legacyStep, 'error', { detail: legacyRes.e.message });
            rec.check({ parent: legacyStep, name: 'TLS 1.0 and 1.1', category: 'TLS protocol', target: `${host}:443`, status: 'not-checked', note: legacyRes.e.message });
          }
        }
      })(),
      (async () => {
        if (!port80Step || !port80P) return;
        const port80Res = await port80P;
        alive();
        if (port80Step && port80Res) {
          if (!port80Res.ok) {
            const closed = /refused|not reachable|timed out|No answer/i.test(port80Res.e.message);
            rec.end(port80Step, closed ? 'ok' : 'error', { detail: port80Res.e.message });
            rec.check({
              parent: port80Step,
              name: closed ? 'Port 80 is closed' : 'Port 80',
              category: 'Transport security',
              target: `http://${host}/`,
              status: closed ? 'passed' : 'not-checked',
              note: port80Res.e.message,
            });
          } else {
            const p = port80Res.v;
            rec.end(port80Step, 'ok', { detail: `HTTP ${p.statusCode}` });
            const location = header(p.headers, 'location');
            const toHttps = p.statusCode >= 300 && p.statusCode < 400 && Boolean(location?.startsWith('https://'));
            rec.check({
              parent: port80Step,
              name: toHttps ? `Port 80 redirects to HTTPS (${p.statusCode})` : `Port 80 answers HTTP ${p.statusCode} without moving to HTTPS`,
              category: 'Transport security',
              target: `http://${host}/`,
              status: toHttps ? 'passed' : 'failed',
              finding: toHttps
                ? undefined
                : {
                    title: `http://${host}/ does not redirect to HTTPS`,
                    severity: 'medium',
                    category: 'Transport security',
                    description: 'Visitors who type the address or follow an old http:// link stay on an unencrypted connection, unless HSTS already told their browser otherwise.',
                    evidence: `GET http://${host}/ returned HTTP ${p.statusCode}${location ? ` with Location: ${location}` : ''}.`,
                    remediation: 'Answer every request on port 80 with a 301 or 308 redirect to the same path over https://.',
                    target: `http://${host}/`,
                  },
            });
          }
        }
      })(),
      (async () => {
        const corsRes = await corsP;
        alive();
        // CORS
        if (corsRes.ok) {
          const acao = header(corsRes.v.headers, 'access-control-allow-origin');
          const acac = header(corsRes.v.headers, 'access-control-allow-credentials');
          const reflects = acao === 'https://garda-cors-check.invalid';
          const withCredentials = reflects && acac?.trim().toLowerCase() === 'true';
          rec.check({
            parent: corsStep,
            name: withCredentials ? 'Reflects any Origin and allows credentials' : reflects ? 'Reflects any Origin, without credentials' : 'Does not trust an unknown Origin',
            category: 'CORS',
            target: target.url.href,
            status: withCredentials ? 'failed' : 'passed',
            note: reflects && !withCredentials ? 'Other sites can read public responses only.' : undefined,
            finding: withCredentials
              ? {
                  title: `${host} lets any website read responses with the visitor's cookies`,
                  severity: 'high',
                  category: 'CORS',
                  description: 'The server echoes whatever Origin it is sent and allows credentials, so any site a visitor opens can read their signed-in data from this host.',
                  evidence: `Origin: https://garda-cors-check.invalid received Access-Control-Allow-Origin: ${acao} and Access-Control-Allow-Credentials: ${acac}.`,
                  remediation: 'Compare the Origin against an explicit list of your own origins and never echo an unknown one.',
                  target: target.url.href,
                }
              : undefined,
          });
        } else {
          rec.check({ parent: corsStep, name: 'CORS', category: 'CORS', target: target.url.href, status: 'not-checked', note: corsRes.e.message });
        }
      })(),
      (async () => {
        const secTxtRes = await secTxtP;
        alive();
        // security.txt
        if (secTxtRes.ok) {
          const body = secTxtRes.v.body;
          const ok = secTxtRes.v.statusCode === 200 && /^contact:/im.test(body) && !/<html/i.test(body);
          const expires = /^expires:\s*(.+)$/im.exec(body)?.[1]?.trim();
          const expired = ok && expires ? Date.parse(expires) < Date.now() : false;
          rec.check({
            parent: secTxtStep,
            name: !ok ? 'No security.txt' : expired ? `security.txt expired on ${expires}` : 'security.txt names a security contact',
            category: 'Disclosure policy',
            target: `${target.url.origin}/.well-known/security.txt`,
            status: ok && !expired ? 'passed' : 'failed',
            finding:
              ok && !expired
                ? undefined
                : {
                    title: expired ? `${host}'s security.txt has expired` : `${host} publishes no security.txt`,
                    severity: 'low',
                    category: 'Disclosure policy',
                    description: 'security.txt (RFC 9116) tells people who find a vulnerability where to report it.',
                    evidence: expired
                      ? `Expires: ${expires}`
                      : `GET /.well-known/security.txt returned HTTP ${secTxtRes.v.statusCode}${secTxtRes.v.statusCode === 200 ? ' without a Contact line' : ''}.`,
                    remediation: 'Publish /.well-known/security.txt with Contact and Expires lines.',
                    target: `${target.url.origin}/.well-known/security.txt`,
                    referenceUrl: 'https://www.rfc-editor.org/rfc/rfc9116',
                  },
          });
        } else {
          rec.check({
            parent: secTxtStep,
            name: 'security.txt',
            category: 'Disclosure policy',
            target: `${target.url.origin}/.well-known/security.txt`,
            status: 'not-checked',
            note: secTxtRes.e.message,
          });
        }
      })(),
    ]);
    alive();

    rec.setMeta({ description: `Scanned ${target.url.href} at ${target.addresses.join(', ')} from this server.` });
    rec.end(root, 'ok');
    return rec.finish();
  } catch (err) {
    return rec.fail(err);
  }
}

export function cspWeaknesses(csp: string): string[] {
  const directives = new Map<string, string>();
  for (const part of csp.split(';')) {
    const [name, ...values] = part.trim().split(/\s+/);
    if (name) directives.set(name.toLowerCase(), values.join(' ').toLowerCase());
  }
  const script = directives.get('script-src') ?? directives.get('default-src');
  if (script === undefined) return ['scripts from anywhere (no script-src or default-src)'];
  const out: string[] = [];
  const hasNonceOrHash = /'nonce-|'sha(256|384|512)-|'strict-dynamic'/.test(script);
  if (script.includes("'unsafe-inline'") && !hasNonceOrHash) out.push("'unsafe-inline'");
  if (script.includes("'unsafe-eval'")) out.push("'unsafe-eval'");
  if (/(^|\s)(\*|https?:|data:)(\s|$)/.test(script)) out.push('scripts from any host');
  return out;
}
