import { fetchJson } from '../http.ts';
import { ScanRecorder, stage } from '../trace.ts';
import type { RanOn, ScanEvent, ScanRecord, Step } from '../types.ts';
import { ScanInputError } from './dependencies.ts';

export const DNS_STAGES = [
  stage(0, 'Scope', 'The domain'),
  stage(1, 'Query', 'The domain’s own records, over DNS-over-HTTPS (dns.google)'),
  stage(2, 'Follow', 'Names those records point to: SPF includes, mail and name servers, report addresses, parent domains'),
  stage(3, 'Nested', 'One level further: includes inside includes, and each mail server’s DANE record'),
  stage(4, 'Check', 'Mail, transport, certificate and DNS integrity checks'),
];

export interface DohAnswer {
  name: string;
  type: number;
  TTL?: number;
  data: string;
}

export interface DohResponse {
  /** 0 = an answer (possibly empty), 2 = the resolver failed, 3 = the name does not exist. */
  Status: number;
  AD?: boolean;
  Answer?: DohAnswer[];
}

/** Answers one DNS question. The default asks dns.google over HTTPS; tests pass their own. */
export type Resolver = (name: string, type: string, options: { signal: AbortSignal; checkingDisabled?: boolean }) => Promise<DohResponse>;

const TYPE_NUMBERS: Record<string, number> = { A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28, DS: 43, DNSKEY: 48, TLSA: 52, CAA: 257 };

/**
 * DKIM keys live under selectors only the sender knows. These are the ones the big mail services
 * use, so finding none here does not mean there are none.
 */
export const DKIM_SELECTORS = ['google', 'selector1', 'selector2', 'sig1', 'k1', 'k2', 's1', 's2', 'default', 'dkim', 'mail', 'zmail', 'protonmail', 'fm1', 'resend', 'mandrill'];

/** RFC 7208 §4.6.4: evaluating SPF may cause at most ten DNS lookups. */
export const SPF_LOOKUP_LIMIT = 10;
/** How many SPF records Garda follows before it stops; a record that needs more has failed long before. */
const SPF_FOLLOW_LIMIT = 24;
const MAX_MAIL_SERVERS = 5;
const MAX_NAME_SERVERS = 6;

export interface DnsScanInput {
  domain: string;
  ranOn: RanOn;
  id?: string;
  onEvent?: (event: ScanEvent) => void;
  signal?: AbortSignal;
  resolve?: Resolver;
}

export function normalizeDomain(input: string): string {
  const domain = input
    .trim()
    .toLowerCase()
    .replace(/^[a-z]+:\/\//, '')
    .split(/[/?#]/)[0]
    .replace(/:\d+$/, '')
    .replace(/\.$/, '');
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(domain)) {
    throw new ScanInputError('Enter a domain name, for example example.com.');
  }
  return domain;
}

const dnsGoogle: Resolver = async (name, type, { signal, checkingDisabled }) =>
  (await fetchJson<DohResponse>(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}&do=1${checkingDisabled ? '&cd=1' : ''}`, {
    signal,
    timeoutMs: 8_000,
  })) ?? {
    Status: 2,
  };

/** Joins TXT strings the way resolvers return them: quoted chunks of one record. */
function txt(answer: DohAnswer): string {
  return answer.data.replace(/^"|"$/g, '').replace(/"\s*"/g, '');
}

const host = (data: string) => data.trim().replace(/\.$/, '').toLowerCase();

/** The SPF terms that make the receiver look something up (RFC 7208 §4.6.4). */
interface SpfTerm {
  kind: 'include' | 'redirect' | 'a' | 'mx' | 'ptr' | 'exists';
  /** The domain it names, when Garda can follow it (no macros). */
  target: string | null;
}

export function spfTerms(record: string, domain: string): { terms: SpfTerm[]; all: string | null } {
  const terms: SpfTerm[] = [];
  let all: string | null = null;
  let redirect: SpfTerm | null = null;
  for (const raw of record.split(/\s+/).slice(1)) {
    if (!raw) continue;
    const m = /^([+?~-]?)(include|a|mx|ptr|exists|all)(?:[:]([^/\s]+))?(?:\/\d+(?:\/\/\d+)?)?$/i.exec(raw);
    if (m) {
      const kind = m[2].toLowerCase();
      if (kind === 'all') {
        all = m[1] || '+';
        continue;
      }
      const spec = m[3] ?? (kind === 'a' || kind === 'mx' || kind === 'ptr' ? domain : null);
      terms.push({ kind: kind as SpfTerm['kind'], target: spec && !spec.includes('%') ? spec.toLowerCase().replace(/\.$/, '') : null });
      continue;
    }
    const r = /^redirect=(.+)$/i.exec(raw);
    if (r) redirect = { kind: 'redirect', target: r[1].includes('%') ? null : r[1].toLowerCase().replace(/\.$/, '') };
  }
  // A redirect only applies when the record has no all mechanism.
  if (redirect && all === null) terms.push(redirect);
  return { terms, all };
}

/** The approximate size of a DKIM RSA key from its base64 public key, in bits. */
export function dkimKeyBits(record: string): { kind: string; bits: number | null; revoked: boolean } {
  const tags = Object.fromEntries(
    record
      .split(';')
      .map((p) => p.trim().split('='))
      .filter((kv) => kv.length >= 2)
      .map(([k, ...v]) => [k.trim().toLowerCase(), v.join('=').replace(/\s+/g, '')])
  );
  const kind = (tags.k || 'rsa').toLowerCase();
  const p = tags.p ?? '';
  if (!p) return { kind, bits: null, revoked: true };
  if (kind !== 'rsa') return { kind, bits: null, revoked: false };
  const bytes = Math.floor((p.length * 3) / 4) - (p.endsWith('==') ? 2 : p.endsWith('=') ? 1 : 0);
  // A SubjectPublicKeyInfo carries about 38 bytes besides the modulus.
  return { kind, bits: Math.max(0, Math.round(((bytes - 38) * 8) / 512) * 512), revoked: false };
}

function dmarcTags(record: string): Record<string, string> {
  return Object.fromEntries(
    record
      .split(';')
      .map((p) => p.trim().split('='))
      .filter((kv) => kv.length >= 2)
      .map(([k, ...v]) => [k.trim().toLowerCase(), v.join('=').trim()])
  );
}

/**
 * Reads a domain's mail authentication, mail transport, certificate issuance and DNS integrity
 * from public DNS. Every lookup is a step, including the ones the first answers lead to (SPF
 * includes, mail and name servers, report addresses, parent domains), and each check is made the
 * moment the answers it needs are in.
 */
export async function scanDomain(input: DnsScanInput): Promise<ScanRecord> {
  const domain = normalizeDomain(input.domain);
  const resolve = input.resolve ?? dnsGoogle;
  const rec = new ScanRecorder({
    id: input.id ?? `dns-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    sourceType: 'dns',
    sourceTarget: domain,
    ranOn: input.ranOn,
    stages: DNS_STAGES,
    title: domain,
    subtitle: 'DNS posture',
    description: `Mail authentication (SPF, DKIM, DMARC), mail transport (MTA-STS, DANE, TLS-RPT), certificate issuance (CAA), name servers and DNSSEC for ${domain}, read from public DNS.`,
    onEvent: input.onEvent,
    signal: input.signal,
    deadlineMs: 45_000,
  });
  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: domain });

  interface Lookup {
    step: Step;
    result: Promise<DohResponse>;
  }
  /** One DNS question as a step. A failed lookup is recorded and answered as Status 2; only stopping the scan throws. */
  const lookup = (name: string, type: string, parent: Step = root, options: { checkingDisabled?: boolean; note?: string } = {}): Lookup => {
    const stageIndex = parent === root ? 1 : Math.min(parent.stage + 1, 3);
    const step = rec.step({
      parent,
      stage: stageIndex,
      kind: 'dns',
      label: `${type} ${name}${options.checkingDisabled ? ' (unvalidated)' : ''}`,
      detail: options.note,
      target: `dns.google/resolve?name=${name}&type=${type}${options.checkingDisabled ? '&cd=1' : ''}`,
    });
    const result = rec
      .track(step, resolve(name, type, { signal: rec.signal, checkingDisabled: options.checkingDisabled }), (r) => (r.Status === 0 ? 'ok' : r.Status === 3 ? 'skipped' : 'error'))
      .catch((err: unknown): DohResponse => {
        if (rec.signal.aborted) throw err;
        return { Status: 2 };
      });
    // Many answers are read only after others, and a stopped scan never reads them. Their
    // rejection must not go unhandled: in Node that ends the process. Whoever reads one still sees it.
    result.catch(() => undefined);
    return { step, result };
  };
  const answers = (r: DohResponse, type: string) => (r.Answer ?? []).filter((a) => a.type === TYPE_NUMBERS[type]);
  const txts = (r: DohResponse) => answers(r, 'TXT').map(txt);

  try {
    // Every question about the domain itself goes out at once.
    const q = {
      a: lookup(domain, 'A'),
      aaaa: lookup(domain, 'AAAA'),
      mx: lookup(domain, 'MX'),
      txt: lookup(domain, 'TXT'),
      ns: lookup(domain, 'NS'),
      caa: lookup(domain, 'CAA'),
      ds: lookup(domain, 'DS'),
      dnskey: lookup(domain, 'DNSKEY'),
      dmarc: lookup(`_dmarc.${domain}`, 'TXT'),
      mtaSts: lookup(`_mta-sts.${domain}`, 'TXT'),
      tlsRpt: lookup(`_smtp._tls.${domain}`, 'TXT'),
    };
    const dkim = DKIM_SELECTORS.map((selector) => ({ selector, ...lookup(`${selector}._domainkey.${domain}`, 'TXT') }));

    const [a, mx, txtRes] = await Promise.all([q.a.result, q.mx.result, q.txt.result]);
    if (a.Status === 3 && mx.Status === 3 && txtRes.Status === 3) throw new Error(`${domain} does not exist in public DNS.`);
    const mxRecords = answers(mx, 'MX');
    const nullMx = mxRecords.length === 1 && /^0\s+\.$/.test(mxRecords[0].data.trim());
    const receivesMail = mxRecords.length > 0 && !nullMx;
    const mailHosts = receivesMail
      ? mxRecords
          .map((r) => r.data.trim().split(/\s+/))
          .sort((x, y) => Number(x[0]) - Number(y[0]))
          .map((parts) => host(parts[1] ?? ''))
          .filter(Boolean)
          .slice(0, MAX_MAIL_SERVERS)
      : [];
    q.aaaa.result.then(
      (aaaa) => rec.setMeta({ subtitle: `DNS · ${answers(a, 'A').length} A · ${answers(aaaa, 'AAAA').length} AAAA · ${receivesMail ? `${mxRecords.length} MX` : 'no mail'}` }),
      () => undefined
    );

    const tasks: Promise<unknown>[] = [];

    /* ---------------------------------------------------------------- SPF */
    tasks.push(
      (async () => {
        const spf = txts(txtRes).filter((t) => /^v=spf1(\s|$)/i.test(t));
        if (txtRes.Status === 2) {
          rec.check({ parent: q.txt.step, name: 'SPF', category: 'Mail authentication', target: domain, status: 'not-checked', note: `The TXT lookup for ${domain} failed.` });
          return;
        }
        if (spf.length === 0) {
          rec.check({
            parent: q.txt.step,
            name: 'No SPF record',
            category: 'Mail authentication',
            target: domain,
            status: 'failed',
            finding: {
              title: `${domain} publishes no SPF record`,
              severity: receivesMail ? 'medium' : 'low',
              category: 'Mail authentication',
              description: 'SPF lists the servers allowed to send mail for the domain. Without it, receivers cannot reject mail forged with this domain as the sender.',
              evidence: `None of the ${answers(txtRes, 'TXT').length} TXT records at ${domain} starts with v=spf1.`,
              remediation: receivesMail
                ? 'Publish a TXT record listing your senders, ending in -all.'
                : 'This domain sends no mail: publish "v=spf1 -all" so receivers reject anything claiming to come from it.',
              target: domain,
            },
          });
          return;
        }
        if (spf.length > 1) {
          rec.check({
            parent: q.txt.step,
            name: 'More than one SPF record',
            category: 'Mail authentication',
            target: domain,
            status: 'failed',
            finding: {
              title: `${domain} publishes ${spf.length} SPF records, so SPF fails everywhere`,
              severity: 'medium',
              category: 'Mail authentication',
              description: 'RFC 7208 allows one SPF record. With two or more, receivers return a permanent error and SPF protects nothing.',
              evidence: spf.join(' | '),
              remediation: 'Merge the records into one.',
              target: domain,
            },
          });
          return;
        }
        const record = spf[0];
        const top = spfTerms(record, domain);
        const qualifier = top.all;
        const redirects = top.terms.some((t) => t.kind === 'redirect');
        if (qualifier === '+') {
          rec.check({
            parent: q.txt.step,
            name: 'SPF allows every server on the internet (+all)',
            category: 'Mail authentication',
            target: domain,
            status: 'failed',
            finding: {
              title: `${domain}'s SPF record authorizes every server (+all)`,
              severity: 'high',
              category: 'Mail authentication',
              description: 'An SPF record ending in +all tells receivers that any server may send mail for the domain.',
              evidence: record,
              remediation: 'End the record with -all (or ~all while you check your senders).',
              target: domain,
            },
          });
        } else if ((!qualifier && !redirects) || qualifier === '?') {
          rec.check({
            parent: q.txt.step,
            name: qualifier === '?' ? 'SPF ends in ?all (no policy)' : 'SPF has no all mechanism',
            category: 'Mail authentication',
            target: domain,
            status: 'failed',
            finding: {
              title: `${domain}'s SPF record does not say what to do with other senders`,
              severity: 'low',
              category: 'Mail authentication',
              description: 'Without -all or ~all, receivers treat mail from unlisted servers as neutral.',
              evidence: record,
              remediation: 'End the record with -all (or ~all while you check your senders).',
              target: domain,
            },
          });
        } else {
          rec.check({
            parent: q.txt.step,
            name: qualifier ? `SPF ends in ${qualifier}all` : 'SPF hands its policy to another record (redirect)',
            category: 'Mail authentication',
            target: domain,
            status: 'passed',
            note: record,
          });
        }

        // Follow every include and redirect, counting what a receiver would have to look up.
        let count = 0;
        let followed = 0;
        const broken: string[] = [];
        const ptr: string[] = [];
        const macros: string[] = [];
        const seen = new Set<string>([domain]);
        const walk = async (terms: SpfTerm[], parent: Step): Promise<void> => {
          const next: Array<Promise<void>> = [];
          for (const term of terms) {
            count += 1;
            if (term.kind === 'ptr') ptr.push(term.target ?? domain);
            if ((term.kind === 'include' || term.kind === 'redirect') && term.target === null) macros.push(term.kind);
            if ((term.kind !== 'include' && term.kind !== 'redirect') || !term.target || seen.has(term.target) || followed >= SPF_FOLLOW_LIMIT) continue;
            seen.add(term.target);
            followed += 1;
            const target = term.target;
            const step = lookup(target, 'TXT', parent, { note: `${term.kind === 'include' ? 'include' : 'redirect'}:${target} in the SPF record` });
            next.push(
              step.result.then(async (r) => {
                const found = txts(r).filter((t) => /^v=spf1(\s|$)/i.test(t));
                if (found.length !== 1) {
                  broken.push(`${target} (${found.length === 0 ? (r.Status === 2 ? 'the lookup failed' : 'no SPF record') : `${found.length} SPF records`})`);
                  return;
                }
                await walk(spfTerms(found[0], target).terms, step.step);
              })
            );
          }
          await Promise.all(next);
        };
        await walk(top.terms, q.txt.step);

        if (count === 0) return;
        rec.check({
          parent: q.txt.step,
          name: count > SPF_LOOKUP_LIMIT ? `SPF needs ${count} DNS lookups, over the limit of ${SPF_LOOKUP_LIMIT}` : `SPF needs ${count} of its ${SPF_LOOKUP_LIMIT} DNS lookups`,
          category: 'Mail authentication',
          target: domain,
          status: count > SPF_LOOKUP_LIMIT ? 'failed' : 'passed',
          note: `${followed} included or redirected records followed${macros.length ? `; ${macros.length} use macros Garda cannot expand` : ''}.`,
          finding:
            count > SPF_LOOKUP_LIMIT
              ? {
                  title: `${domain}'s SPF record needs ${count} DNS lookups; receivers stop at ${SPF_LOOKUP_LIMIT}, so SPF fails`,
                  severity: 'medium',
                  category: 'Mail authentication',
                  description:
                    'RFC 7208 lets a receiver make at most ten DNS lookups while it evaluates SPF (each include, a, mx, ptr, exists and redirect counts, including those inside included records). Past ten the result is a permanent error, and mail fails SPF as if the record were missing.',
                  evidence: `${count} lookup terms across ${record} and the ${followed} records it includes.`,
                  remediation:
                    'Remove senders you no longer use, replace includes with ip4/ip6 ranges where the provider allows it, or move some senders to a subdomain with its own SPF record.',
                  target: domain,
                  referenceUrl: 'https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4',
                }
              : undefined,
        });
        if (broken.length) {
          rec.check({
            parent: q.txt.step,
            name: 'An SPF include has no usable record',
            category: 'Mail authentication',
            target: domain,
            status: 'failed',
            finding: {
              title: `${domain}'s SPF record includes ${broken.length === 1 ? 'a name' : 'names'} with no usable SPF record, so SPF fails`,
              severity: 'medium',
              category: 'Mail authentication',
              description:
                'An include or redirect must point at exactly one SPF record. When it points at none, receivers return a permanent error and the whole record stops protecting the domain.',
              evidence: broken.join('; '),
              remediation: 'Remove the include, or correct the name to the one your provider documents.',
              target: domain,
            },
          });
        }
        if (ptr.length) {
          rec.check({
            parent: q.txt.step,
            name: 'SPF uses the ptr mechanism',
            category: 'Mail authentication',
            target: domain,
            status: 'failed',
            finding: {
              title: `${domain}'s SPF record uses ptr, which RFC 7208 says not to use`,
              severity: 'low',
              category: 'Mail authentication',
              description: 'ptr is slow and unreliable, and many receivers skip it, so the senders it was meant to allow may fail SPF.',
              evidence: record,
              remediation: 'Replace ptr with the ip4/ip6 ranges or include of the servers that send your mail.',
              target: domain,
              referenceUrl: 'https://www.rfc-editor.org/rfc/rfc7208#section-5.5',
            },
          });
        }
      })()
    );

    /* ---------------------------------------------------------------- DMARC */
    tasks.push(
      (async () => {
        const first = await q.dmarc.result;
        let dmarcRecord = txts(first).find((t) => /^v=DMARC1/i.test(t));
        let dmarcStep = q.dmarc.step;
        let dmarcFrom = domain;
        // The organizational domain's policy covers subdomains, so look up the tree.
        if (!dmarcRecord) {
          const labels = domain.split('.');
          for (let i = 1; i < labels.length - 1 && !dmarcRecord; i++) {
            const parentName = labels.slice(i).join('.');
            const up = lookup(`_dmarc.${parentName}`, 'TXT', q.dmarc.step, { note: 'Subdomains inherit the parent domain’s DMARC policy.' });
            dmarcRecord = txts(await up.result).find((t) => /^v=DMARC1/i.test(t));
            if (dmarcRecord) {
              dmarcStep = up.step;
              dmarcFrom = parentName;
            }
          }
        }
        if (!dmarcRecord) {
          rec.check({
            parent: dmarcStep,
            name: 'No DMARC policy',
            category: 'Mail authentication',
            target: `_dmarc.${domain}`,
            status: 'failed',
            finding: {
              title: `${domain} has no DMARC policy`,
              severity: 'medium',
              category: 'Mail authentication',
              description: 'DMARC tells receivers what to do with mail that fails SPF and DKIM. Without it, forged mail using this domain is usually delivered.',
              evidence: `No v=DMARC1 TXT record at _dmarc.${domain} or any parent domain.`,
              remediation: `Publish "v=DMARC1; p=none; rua=mailto:<your address>" at _dmarc.${domain}, read the reports, then move to p=quarantine or p=reject.`,
              target: `_dmarc.${domain}`,
            },
          });
          return;
        }
        const tags = dmarcTags(dmarcRecord);
        const policy = (dmarcFrom === domain ? tags.p : (tags.sp ?? tags.p))?.toLowerCase();
        const inherited = dmarcFrom !== domain ? `Inherited from _dmarc.${dmarcFrom}: ` : '';
        if (policy === 'none' || !policy) {
          rec.check({
            parent: dmarcStep,
            name: 'DMARC policy only monitors (p=none)',
            category: 'Mail authentication',
            target: `_dmarc.${dmarcFrom}`,
            status: 'failed',
            finding: {
              title: `${domain}'s DMARC policy only monitors`,
              severity: 'low',
              category: 'Mail authentication',
              description: 'With p=none, receivers send reports but still deliver mail that fails authentication.',
              evidence: `${inherited}${dmarcRecord}`,
              remediation: 'Once the reports show your own mail passes, change the policy to p=quarantine and then p=reject.',
              target: `_dmarc.${dmarcFrom}`,
            },
          });
        } else {
          rec.check({
            parent: dmarcStep,
            name: `DMARC enforces p=${policy}${dmarcFrom !== domain ? ` (from ${dmarcFrom})` : ''}`,
            category: 'Mail authentication',
            target: `_dmarc.${dmarcFrom}`,
            status: 'passed',
            note: dmarcRecord,
          });
        }

        // Aggregate reports: where they go, and whether an outside address agreed to take them.
        const rua = (tags.rua ?? '')
          .split(',')
          .map((u) => /^mailto:([^!\s]+)/i.exec(u.trim())?.[1]?.toLowerCase())
          .filter((x): x is string => Boolean(x));
        if (rua.length === 0) {
          rec.check({
            parent: dmarcStep,
            name: 'DMARC asks for no reports',
            category: 'Mail authentication',
            target: `_dmarc.${dmarcFrom}`,
            status: 'failed',
            finding: {
              title: `${domain}'s DMARC record asks for no reports, so forged mail goes unseen`,
              severity: 'low',
              category: 'Mail authentication',
              description:
                'Aggregate reports (rua) are how a domain owner learns who sends mail in its name, which senders fail, and when to tighten the policy. Without an address, receivers send nothing.',
              evidence: `${inherited}${dmarcRecord}`,
              remediation: `Add rua=mailto:<an address you read> to the record at _dmarc.${dmarcFrom}.`,
              target: `_dmarc.${dmarcFrom}`,
            },
          });
          return;
        }
        const outside = [...new Set(rua.map((addr) => addr.split('@')[1]).filter((d): d is string => Boolean(d) && d !== dmarcFrom && !d.endsWith(`.${dmarcFrom}`)))];
        const refused: string[] = [];
        await Promise.all(
          outside.slice(0, 4).map(async (dest) => {
            const auth = lookup(`${dmarcFrom}._report._dmarc.${dest}`, 'TXT', dmarcStep, { note: `Has ${dest} agreed to receive ${dmarcFrom}'s reports? (RFC 7489 §7.1)` });
            const r = await auth.result;
            if (r.Status !== 2 && !txts(r).some((t) => /^v=DMARC1/i.test(t))) refused.push(dest);
          })
        );
        rec.check({
          parent: dmarcStep,
          name: refused.length ? 'An outside report address has not agreed to take the reports' : `DMARC reports go to ${rua.length === 1 ? rua[0] : `${rua.length} addresses`}`,
          category: 'Mail authentication',
          target: `_dmarc.${dmarcFrom}`,
          status: refused.length ? 'failed' : 'passed',
          note: refused.length ? undefined : rua.join(', '),
          finding: refused.length
            ? {
                title: `DMARC reports for ${domain} are dropped: ${refused.join(', ')} has not agreed to receive them`,
                severity: 'low',
                category: 'Mail authentication',
                description:
                  'When the report address is on another domain, that domain must publish a TXT record agreeing to receive this domain’s reports. Receivers check, and without it they send nothing.',
                evidence: refused.map((d) => `No v=DMARC1 record at ${dmarcFrom}._report._dmarc.${d}.`).join(' '),
                remediation: `Ask the report provider to authorize ${dmarcFrom}, or publish "v=DMARC1" at ${dmarcFrom}._report._dmarc.<their domain> if you run it.`,
                target: `_dmarc.${dmarcFrom}`,
                referenceUrl: 'https://www.rfc-editor.org/rfc/rfc7489#section-7.1',
              }
            : undefined,
        });
      })()
    );

    /* ---------------------------------------------------------------- DKIM */
    tasks.push(
      (async () => {
        const results = await Promise.all(dkim.map(async (d) => ({ ...d, r: await d.result })));
        const keys = results.flatMap((d) => {
          const record = txts(d.r).find((t) => /(^|;)\s*(v=DKIM1|p=)/i.test(t));
          return record ? [{ ...d, record, key: dkimKeyBits(record) }] : [];
        });
        const live = keys.filter((k) => !k.key.revoked);
        if (live.length === 0) {
          rec.check({
            parent: root,
            name: 'DKIM',
            category: 'Mail authentication',
            target: domain,
            status: 'not-checked',
            note: `No DKIM key at the ${DKIM_SELECTORS.length} selectors the big mail services use. Keys live under selectors only the sender knows, so there may be others.`,
          });
          return;
        }
        for (const k of live) {
          const weak = k.key.bits !== null && k.key.bits < 2048;
          rec.check({
            parent: k.step,
            name: weak ? `DKIM key at ${k.selector} is about ${k.key.bits} bits` : `DKIM key at ${k.selector}${k.key.bits ? ` (${k.key.bits}-bit RSA)` : ` (${k.key.kind})`}`,
            category: 'Mail authentication',
            target: `${k.selector}._domainkey.${domain}`,
            status: weak ? 'failed' : 'passed',
            note: weak ? undefined : 'A key is published for this selector.',
            finding: weak
              ? {
                  title: `${domain}'s DKIM key at selector ${k.selector} is only about ${k.key.bits} bits`,
                  severity: 'low',
                  category: 'Mail authentication',
                  description:
                    'RSA keys shorter than 2048 bits are below current guidance (RFC 8301 requires at least 1024, and recommends 2048); 1024-bit keys have been factored by well-funded attackers in research settings.',
                  evidence: `The public key at ${k.selector}._domainkey.${domain} decodes to about ${k.key.bits} bits.`,
                  remediation: 'Generate a 2048-bit key with your mail provider, publish it under a new selector, switch signing to it, then remove the old one.',
                  target: `${k.selector}._domainkey.${domain}`,
                  referenceUrl: 'https://www.rfc-editor.org/rfc/rfc8301',
                }
              : undefined,
          });
        }
      })()
    );

    /* ---------------------------------------------------------------- mail servers, MTA-STS, DANE, TLS-RPT */
    tasks.push(
      (async () => {
        if (!receivesMail) return;
        const servers = await Promise.all(
          mailHosts.map(async (mailHost) => {
            const v4 = lookup(mailHost, 'A', q.mx.step, { note: 'A mail server named in the MX records.' });
            const v6 = lookup(mailHost, 'AAAA', q.mx.step, { note: 'A mail server named in the MX records.' });
            const tlsa = lookup(`_25._tcp.${mailHost}`, 'TLSA', v4.step, { note: 'DANE: a certificate pin for mail delivered to this server.' });
            const [r4, r6, rt] = await Promise.all([v4.result, v6.result, tlsa.result]);
            const addresses = answers(r4, 'A').length + answers(r6, 'AAAA').length;
            const alias = (r4.Answer ?? []).some((x) => x.type === TYPE_NUMBERS.CNAME);
            return { mailHost, step: v4.step, addresses, failed: r4.Status === 2 && r6.Status === 2, alias, dane: answers(rt, 'TLSA').length > 0 && Boolean(rt.AD) };
          })
        );
        const dead = servers.filter((s) => s.addresses === 0 && !s.failed);
        rec.check({
          parent: q.mx.step,
          name: dead.length
            ? `${dead.length} mail server${dead.length > 1 ? 's have' : ' has'} no address`
            : servers.length === 1
              ? `The mail server resolves`
              : `All ${servers.length} mail servers resolve`,
          category: 'Mail transport',
          target: domain,
          status: dead.length ? 'failed' : 'passed',
          note: dead.length ? undefined : servers.map((s) => s.mailHost).join(', '),
          finding: dead.length
            ? {
                title: `${dead.map((s) => s.mailHost).join(', ')} ${dead.length > 1 ? 'have' : 'has'} no address, so mail sent there bounces`,
                severity: dead.length === servers.length ? 'high' : 'medium',
                category: 'Mail transport',
                description:
                  'An MX record names a server that has no A or AAAA record. Senders that pick it cannot deliver; when every MX is like this, the domain receives no mail.',
                evidence: dead.map((s) => `${s.mailHost}: no A or AAAA record.`).join(' '),
                remediation: 'Correct or remove the MX record.',
                target: domain,
              }
            : undefined,
        });
        const aliased = servers.filter((s) => s.alias);
        if (aliased.length) {
          rec.check({
            parent: q.mx.step,
            name: 'An MX record points at an alias (CNAME)',
            category: 'Mail transport',
            target: domain,
            status: 'failed',
            finding: {
              title: `${domain}'s MX record points at an alias, which RFC 2181 forbids`,
              severity: 'low',
              category: 'Mail transport',
              description: 'Some senders refuse to deliver to an MX target that is a CNAME, and others handle it inconsistently.',
              evidence: aliased.map((s) => `${s.mailHost} is a CNAME.`).join(' '),
              remediation: 'Point the MX record at the server’s real name.',
              target: domain,
              referenceUrl: 'https://www.rfc-editor.org/rfc/rfc2181#section-10.3',
            },
          });
        }

        const sts = txts(await q.mtaSts.result).find((t) => /^v=STSv1/i.test(t));
        const daneAll = servers.length > 0 && servers.every((s) => s.dane);
        const protectedBy = [sts ? 'MTA-STS' : null, daneAll ? 'DANE' : null].filter(Boolean).join(' and ');
        rec.check({
          parent: sts ? q.mtaSts.step : q.mx.step,
          name: protectedBy ? `Encrypted delivery is required (${protectedBy})` : 'Nothing requires encrypted delivery',
          category: 'Mail transport',
          target: domain,
          status: protectedBy ? 'passed' : 'failed',
          note: sts ?? (daneAll ? 'Every mail server publishes a validated TLSA record.' : undefined),
          finding: protectedBy
            ? undefined
            : {
                title: `${domain} does not require encrypted mail delivery (no MTA-STS or DANE)`,
                severity: 'low',
                category: 'Mail transport',
                description: 'Without MTA-STS or DANE, a network attacker can strip STARTTLS and read or change mail in transit to this domain.',
                evidence: `No v=STSv1 TXT record at _mta-sts.${domain}, and ${servers.some((s) => s.dane) ? 'not every' : 'no'} mail server publishes a validated TLSA record at _25._tcp.<server>.`,
                remediation:
                  'Publish an MTA-STS policy (a TXT record plus https://mta-sts.<domain>/.well-known/mta-sts.txt), starting in testing mode, or DANE TLSA records if your DNS is signed.',
                target: `_mta-sts.${domain}`,
                referenceUrl: 'https://www.rfc-editor.org/rfc/rfc8461',
              },
        });
        if (protectedBy) {
          const report = txts(await q.tlsRpt.result).find((t) => /^v=TLSRPTv1/i.test(t));
          rec.check({
            parent: q.tlsRpt.step,
            name: report ? 'Failed encrypted deliveries are reported (TLS-RPT)' : 'No TLS-RPT address',
            category: 'Mail transport',
            target: `_smtp._tls.${domain}`,
            status: report ? 'passed' : 'failed',
            note: report,
            finding: report
              ? undefined
              : {
                  title: `${domain} gets no reports when encrypted delivery fails (no TLS-RPT)`,
                  severity: 'low',
                  category: 'Mail transport',
                  description: `With ${protectedBy} in force, senders refuse to deliver when encryption fails. TLS-RPT is how they tell you; without it, mail can stop arriving and nobody hears why.`,
                  evidence: `No v=TLSRPTv1 TXT record at _smtp._tls.${domain}.`,
                  remediation: `Publish "v=TLSRPTv1; rua=mailto:<an address you read>" at _smtp._tls.${domain}.`,
                  target: `_smtp._tls.${domain}`,
                  referenceUrl: 'https://www.rfc-editor.org/rfc/rfc8460',
                },
          });
        }
      })()
    );

    /* ---------------------------------------------------------------- name servers */
    tasks.push(
      (async () => {
        const ns = await q.ns.result;
        const servers = answers(ns, 'NS').map((r) => host(r.data));
        // A subdomain that is not its own zone has no NS records; its parent zone answers for it.
        if (ns.Status !== 0 || servers.length === 0) return;
        const resolved = await Promise.all(
          servers.slice(0, MAX_NAME_SERVERS).map(async (server) => {
            const l = lookup(server, 'A', q.ns.step, { note: 'A name server for the domain.' });
            const r = await l.result;
            return { server, ok: r.Status === 2 || answers(r, 'A').length > 0 };
          })
        );
        const dead = resolved.filter((s) => !s.ok);
        rec.check({
          parent: q.ns.step,
          name:
            servers.length < 2
              ? 'Only one name server'
              : dead.length
                ? `${dead.length} name server${dead.length > 1 ? 's have' : ' has'} no address`
                : `${servers.length} name servers, all resolve`,
          category: 'DNS integrity',
          target: domain,
          status: servers.length < 2 || dead.length ? 'failed' : 'passed',
          note: servers.join(', '),
          finding:
            servers.length < 2
              ? {
                  title: `${domain} has only one name server`,
                  severity: 'medium',
                  category: 'DNS integrity',
                  description: 'If that one server is down or unreachable, the whole domain disappears: website, mail and everything else. RFC 1034 requires at least two.',
                  evidence: `NS: ${servers.join(', ')}`,
                  remediation: 'Add a second name server, ideally on another network; most DNS hosts give you several.',
                  target: domain,
                }
              : dead.length
                ? {
                    title: `${dead.map((s) => s.server).join(', ')} ${dead.length > 1 ? 'have' : 'has'} no address, so lookups sent there fail`,
                    severity: 'medium',
                    category: 'DNS integrity',
                    description: 'A name server listed for the domain cannot be found. Resolvers that try it waste time or fail, which slows or breaks every lookup.',
                    evidence: dead.map((s) => `${s.server}: no A record.`).join(' '),
                    remediation: 'Remove the server from the NS records at your registrar and DNS host, or fix its address.',
                    target: domain,
                  }
                : undefined,
        });
      })()
    );

    /* ---------------------------------------------------------------- CAA */
    tasks.push(
      (async () => {
        let caaRecords = answers(await q.caa.result, 'CAA');
        let caaStep = q.caa.step;
        let caaFrom = domain;
        // CAA is inherited from the closest ancestor that has any.
        if (caaRecords.length === 0) {
          const labels = domain.split('.');
          for (let i = 1; i < labels.length - 1 && caaRecords.length === 0; i++) {
            const parentName = labels.slice(i).join('.');
            const up = lookup(parentName, 'CAA', q.caa.step, { note: 'CAA is inherited from the closest parent domain that has any.' });
            caaRecords = answers(await up.result, 'CAA');
            if (caaRecords.length) {
              caaStep = up.step;
              caaFrom = parentName;
            }
          }
        }
        rec.check({
          parent: caaStep,
          name: caaRecords.length ? `CAA limits certificate issuers${caaFrom !== domain ? ` (from ${caaFrom})` : ''}` : 'No CAA records',
          category: 'Certificate issuance',
          target: domain,
          status: caaRecords.length ? 'passed' : 'failed',
          note: caaRecords.length ? caaRecords.map((r) => r.data).join(' | ') : undefined,
          finding: caaRecords.length
            ? undefined
            : {
                title: `Any certificate authority may issue certificates for ${domain}`,
                severity: 'low',
                category: 'Certificate issuance',
                description:
                  'CAA records name the certificate authorities allowed to issue for a domain. Without them, a mistake or compromise at any authority can produce a valid certificate for it.',
                evidence: `No CAA records at ${domain} or its parent domains.`,
                remediation: 'Publish CAA "issue" records for the authorities you use, for example 0 issue "letsencrypt.org".',
                target: domain,
              },
        });
      })()
    );

    /* ---------------------------------------------------------------- DNSSEC */
    tasks.push(
      (async () => {
        const [ds, dnskey, aaaa] = await Promise.all([q.ds.result, q.dnskey.result, q.aaaa.result]);
        const dsCount = answers(ds, 'DS').length;
        const keyCount = answers(dnskey, 'DNSKEY').length;
        const validated = Boolean(a.AD || txtRes.AD || mx.AD || aaaa.AD || dnskey.AD);
        // A validating resolver answers SERVFAIL when signatures do not check out. Asking again
        // with checking disabled tells a broken signature from a broken server.
        if (dsCount > 0 && a.Status === 2 && txtRes.Status === 2) {
          const unchecked = lookup(domain, 'A', q.ds.step, {
            checkingDisabled: true,
            note: 'The same question without DNSSEC validation, to see whether validation is what fails.',
          });
          const r = await unchecked.result;
          if (r.Status === 0) {
            rec.check({
              parent: unchecked.step,
              name: 'DNSSEC is broken: answers fail validation',
              category: 'DNS integrity',
              target: domain,
              status: 'failed',
              finding: {
                title: `${domain}'s DNSSEC signatures do not validate, so validating resolvers cannot reach it`,
                severity: 'high',
                category: 'DNS integrity',
                description:
                  'The parent zone publishes a DS record, so resolvers expect signed answers, but the answers fail validation. Google, Cloudflare, Quad9 and most ISP resolvers then answer SERVFAIL: for their users the domain does not exist.',
                evidence: `dns.google answers SERVFAIL for ${domain}, and answers normally with checking disabled. ${dsCount} DS record${dsCount > 1 ? 's' : ''} at the parent.`,
                remediation:
                  'Re-sign the zone at your DNS host, or if you changed hosts, replace the DS record at your registrar with the new key’s (or remove it to turn DNSSEC off while you fix it).',
                target: domain,
              },
            });
            return;
          }
        }
        const signed = validated || dsCount > 0;
        rec.check({
          parent: dsCount || validated ? q.ds.step : keyCount ? q.dnskey.step : q.ds.step,
          name: signed ? `DNSSEC is signed${validated ? ' and validates' : ''}` : keyCount ? 'DNSSEC keys are published but not linked (no DS)' : 'DNSSEC is not enabled',
          category: 'DNS integrity',
          target: domain,
          status: signed ? 'passed' : 'failed',
          note: signed ? `${dsCount} DS, ${keyCount} DNSKEY records.` : undefined,
          finding: signed
            ? undefined
            : keyCount
              ? {
                  title: `${domain} publishes DNSSEC keys, but the registrar has no DS record, so nothing is validated`,
                  severity: 'low',
                  category: 'DNS integrity',
                  description: 'The zone is signed, but the chain of trust stops at the parent zone. Resolvers treat the answers as unsigned.',
                  evidence: `${keyCount} DNSKEY records at ${domain}, no DS record at the parent.`,
                  remediation: 'Copy the DS record your DNS host shows into your registrar’s DNSSEC settings.',
                  target: domain,
                }
              : {
                  title: `${domain} is not signed with DNSSEC`,
                  severity: 'low',
                  category: 'DNS integrity',
                  description: 'Without DNSSEC, resolvers cannot tell a forged DNS answer from a real one.',
                  evidence: `dns.google did not validate any answer for ${domain}, and there is no DS or DNSKEY record for it.`,
                  remediation: 'Turn on DNSSEC at your DNS host, then publish the DS record at your registrar.',
                  target: domain,
                },
        });
      })()
    );

    await Promise.all(tasks);
    rec.end(root, 'ok');
    return rec.finish();
  } catch (err) {
    return rec.fail(err);
  }
}
