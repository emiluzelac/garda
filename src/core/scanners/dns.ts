import { fetchJson } from '../http.ts';
import { ScanRecorder, stage } from '../trace.ts';
import type { RanOn, ScanEvent, ScanRecord, Step } from '../types.ts';
import { ScanInputError } from './dependencies.ts';

export const DNS_STAGES = [stage(0, 'Scope', 'The domain'), stage(1, 'Query', 'DNS lookups over HTTPS (dns.google)'), stage(2, 'Check', 'Mail and certificate policy checks')];

interface DohAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

interface DohResponse {
  Status: number;
  AD?: boolean;
  Answer?: DohAnswer[];
}

const TYPE_NUMBERS: Record<string, number> = { A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28, DS: 43, CAA: 257 };

export interface DnsScanInput {
  domain: string;
  ranOn: RanOn;
  id?: string;
  onEvent?: (event: ScanEvent) => void;
  signal?: AbortSignal;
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

/** Joins TXT strings the way resolvers return them: quoted chunks of one record. */
function txt(answer: DohAnswer): string {
  return answer.data.replace(/^"|"$/g, '').replace(/"\s*"/g, '');
}

/**
 * Reads a domain's mail-authentication and certificate-issuance policy from public DNS. Every
 * lookup is a step; parent-domain lookups (CAA and DMARC are inherited) are steps too.
 */
export async function scanDomain(input: DnsScanInput): Promise<ScanRecord> {
  const domain = normalizeDomain(input.domain);
  const rec = new ScanRecorder({
    id: input.id ?? `dns-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    sourceType: 'dns',
    sourceTarget: domain,
    ranOn: input.ranOn,
    stages: DNS_STAGES,
    title: domain,
    subtitle: 'DNS posture',
    description: `Mail authentication (SPF, DMARC, MTA-STS), certificate issuance (CAA) and DNSSEC for ${domain}, read from public DNS.`,
    onEvent: input.onEvent,
    signal: input.signal,
    deadlineMs: 45_000,
  });
  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: domain });

  const lookup = (name: string, type: string, parent: Step = root): { step: Step; result: Promise<DohResponse> } => {
    const step = rec.step({ parent, stage: 1, kind: 'dns', label: `${type} ${name}`, target: `dns.google/resolve?name=${name}&type=${type}` });
    const result = rec.track(
      step,
      fetchJson<DohResponse>(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}&do=1`, { signal: rec.signal, timeoutMs: 8_000 }).then(
        (r) => r ?? { Status: 2 }
      ),
      (r) => (r.Status === 0 ? 'ok' : r.Status === 3 ? 'skipped' : 'error')
    );
    return { step, result };
  };
  const answers = (r: DohResponse, type: string) => (r.Answer ?? []).filter((a) => a.type === TYPE_NUMBERS[type]);

  try {
    const q = {
      a: lookup(domain, 'A'),
      aaaa: lookup(domain, 'AAAA'),
      mx: lookup(domain, 'MX'),
      txt: lookup(domain, 'TXT'),
      caa: lookup(domain, 'CAA'),
      dmarc: lookup(`_dmarc.${domain}`, 'TXT'),
      ds: lookup(domain, 'DS'),
      mtaSts: lookup(`_mta-sts.${domain}`, 'TXT'),
    };
    const [a, aaaa, mx, txtRes, caa, dmarc, ds, mtaSts] = await Promise.all([
      q.a.result,
      q.aaaa.result,
      q.mx.result,
      q.txt.result,
      q.caa.result,
      q.dmarc.result,
      q.ds.result,
      q.mtaSts.result,
    ]);
    if (a.Status === 3 && mx.Status === 3 && txtRes.Status === 3) {
      throw new Error(`${domain} does not exist in public DNS.`);
    }
    const mxRecords = answers(mx, 'MX');
    const nullMx = mxRecords.length === 1 && /^0\s+\.$/.test(mxRecords[0].data.trim());
    const receivesMail = mxRecords.length > 0 && !nullMx;
    rec.setMeta({ subtitle: `DNS · ${answers(a, 'A').length} A · ${answers(aaaa, 'AAAA').length} AAAA · ${receivesMail ? `${mxRecords.length} MX` : 'no mail'}` });

    // SPF
    const spf = answers(txtRes, 'TXT')
      .map(txt)
      .filter((t) => /^v=spf1(\s|$)/i.test(t));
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
    } else if (spf.length > 1) {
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
    } else {
      const record = spf[0];
      const all = /(^|\s)([+?~-]?)all(\s|$)/i.exec(record);
      const qualifier = all ? all[2] || '+' : null;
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
      } else if (!qualifier || qualifier === '?') {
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
        rec.check({ parent: q.txt.step, name: `SPF ends in ${qualifier}all`, category: 'Mail authentication', target: domain, status: 'passed', note: record });
      }
    }

    // DMARC: the organizational domain's policy covers subdomains, so look up the tree.
    let dmarcRecord = answers(dmarc, 'TXT')
      .map(txt)
      .find((t) => /^v=DMARC1/i.test(t));
    let dmarcStep = q.dmarc.step;
    let dmarcFrom = domain;
    if (!dmarcRecord) {
      const labels = domain.split('.');
      for (let i = 1; i < labels.length - 1 && !dmarcRecord; i++) {
        const parentName = labels.slice(i).join('.');
        const up = lookup(`_dmarc.${parentName}`, 'TXT', q.dmarc.step);
        const r = await up.result;
        dmarcRecord = answers(r, 'TXT')
          .map(txt)
          .find((t) => /^v=DMARC1/i.test(t));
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
    } else {
      const tags = Object.fromEntries(
        dmarcRecord
          .split(';')
          .map((p) => p.trim().split('='))
          .filter((kv) => kv.length === 2)
          .map(([k, v]) => [k.trim().toLowerCase(), v.trim().toLowerCase()])
      );
      const policy = dmarcFrom === domain ? tags.p : (tags.sp ?? tags.p);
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
            evidence: `${dmarcFrom !== domain ? `Inherited from _dmarc.${dmarcFrom}: ` : ''}${dmarcRecord}`,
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
    }

    rec.check({
      parent: q.txt.step,
      name: 'DKIM',
      category: 'Mail authentication',
      target: domain,
      status: 'not-checked',
      note: 'DKIM keys live under selectors only the sender knows, so DNS alone cannot list them.',
    });

    // MTA-STS only matters for domains that receive mail.
    if (receivesMail) {
      const sts = answers(mtaSts, 'TXT')
        .map(txt)
        .find((t) => /^v=STSv1/i.test(t));
      rec.check({
        parent: q.mtaSts.step,
        name: sts ? 'MTA-STS is published' : 'No MTA-STS policy',
        category: 'Mail transport',
        target: `_mta-sts.${domain}`,
        status: sts ? 'passed' : 'failed',
        note: sts,
        finding: sts
          ? undefined
          : {
              title: `${domain} does not require encrypted mail delivery (no MTA-STS)`,
              severity: 'low',
              category: 'Mail transport',
              description: 'Without MTA-STS, a network attacker can strip STARTTLS and read or change mail in transit to this domain.',
              evidence: `No v=STSv1 TXT record at _mta-sts.${domain}.`,
              remediation: 'Publish an MTA-STS policy (a TXT record plus https://mta-sts.<domain>/.well-known/mta-sts.txt), starting in testing mode.',
              target: `_mta-sts.${domain}`,
              referenceUrl: 'https://www.rfc-editor.org/rfc/rfc8461',
            },
      });
    }

    // CAA is inherited from the closest ancestor that has any.
    let caaRecords = answers(caa, 'CAA');
    let caaStep = q.caa.step;
    let caaFrom = domain;
    if (caaRecords.length === 0) {
      const labels = domain.split('.');
      for (let i = 1; i < labels.length - 1 && caaRecords.length === 0; i++) {
        const parentName = labels.slice(i).join('.');
        const up = lookup(parentName, 'CAA', q.caa.step);
        const r = await up.result;
        caaRecords = answers(r, 'CAA');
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

    // The resolver sets AD when the answer validated; a DS record exists only at a zone's apex.
    const validated = Boolean(a.AD || txtRes.AD || mx.AD);
    const signed = validated || answers(ds, 'DS').length > 0;
    rec.check({
      parent: q.ds.step,
      name: signed ? `DNSSEC is signed${validated ? ' and validates' : ''}` : 'DNSSEC is not enabled',
      category: 'DNS integrity',
      target: domain,
      status: signed ? 'passed' : 'failed',
      finding: signed
        ? undefined
        : {
            title: `${domain} is not signed with DNSSEC`,
            severity: 'low',
            category: 'DNS integrity',
            description: 'Without DNSSEC, resolvers cannot tell a forged DNS answer from a real one.',
            evidence: `dns.google did not validate any answer for ${domain}, and there is no DS record for it.`,
            remediation: 'Turn on DNSSEC at your DNS host, then publish the DS record at your registrar.',
            target: domain,
          },
    });

    rec.end(root, 'ok');
    return rec.finish();
  } catch (err) {
    return rec.fail(err);
  }
}
