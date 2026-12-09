# Domain scan

A domain scan reads how a domain protects its mail, how its certificates may be issued and how
sound its DNS is, all from public DNS. It needs nothing but the name, and it changes nothing.

| Runs in           | Address            | Takes                   | Sends                                     |
| ----------------- | ------------------ | ----------------------- | ----------------------------------------- |
| Browser or server | `/dns/example.com` | Under a second, usually | DNS questions to `dns.google`, over HTTPS |

## Running it

Choose **New scan → Domain** and enter a name such as `example.com`. Garda accepts a pasted
address too: it drops `https://`, any path, port or trailing dot, and lowercases the rest. You
can also open `/dns/example.com` directly. When no scan of that domain is saved where you are,
Garda offers to run one.

A subdomain works the same way (`mail.example.com`). Where a subdomain has no record of its own,
Garda looks at its parent domains, as mail servers and certificate authorities do.

The scan stops with "does not exist in public DNS" when the name answers no address, no mail
server and no text record.

## What Garda looks up

Every DNS question is a step in the trace, in one of five lanes:

| Lane       | What it holds                                                                                                                                                               |
| ---------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Scope**  | The domain                                                                                                                                                                  |
| **Query**  | The domain's own records: A, AAAA, MX, TXT, NS, CAA, DS and DNSKEY, the TXT records at `_dmarc`, `_mta-sts` and `_smtp._tls`, and 16 DKIM selectors                         |
| **Follow** | What those records point to: SPF includes and redirects, each mail server's and name server's address, report addresses on other domains, and parent domains' DMARC and CAA |
| **Nested** | One level further: includes inside includes, and each mail server's DANE record                                                                                             |
| **Check**  | The checks below, each made the moment the answers it needs are in                                                                                                          |

All questions about the domain itself go out at once, and each check waits only for its own
answers. That is why findings appear while the scan is still running, and why the trace's line
moves from one to the next.

Garda asks Google Public DNS over HTTPS and asks it to validate DNSSEC, so what you see is what a
validating resolver sees. Answers can be cached for as long as their time to live, so a record you
changed a minute ago may not show yet.

## Checks

Each check passes, fails with a finding, or is marked not checked with the reason. A finding has a
severity, the evidence Garda saw, and how to fix it. The sections below list every outcome.

### SPF

SPF lists the servers allowed to send mail for the domain. Garda reads the `v=spf1` TXT record,
then follows every `include` and `redirect` the way a receiver would.

| Outcome                                                      | Result                                          |
| ------------------------------------------------------------ | ----------------------------------------------- |
| One record ending in `-all` or `~all`, or a `redirect`       | Passed                                          |
| No SPF record                                                | Medium, or Low when the domain receives no mail |
| More than one SPF record                                     | Medium                                          |
| The record ends in `+all`                                    | High                                            |
| The record ends in `?all`, or has no `all` and no `redirect` | Low                                             |
| Evaluating it takes more than 10 DNS lookups                 | Medium                                          |
| An include or redirect points at no usable SPF record        | Medium                                          |
| The record uses `ptr`                                        | Low                                             |
| The domain's TXT lookup failed                               | Not checked                                     |

**No record.** Receivers cannot reject mail forged with the domain as the sender. Publish one
TXT record that lists your senders and ends in `-all`. Your mail provider documents the include
to use:

```text
example.com.  TXT  "v=spf1 include:<your provider's SPF name> -all"
```

A domain that sends no mail at all should publish `v=spf1 -all`.

**More than one record.** RFC 7208 allows one. With two or more, receivers return a permanent
error and SPF protects nothing. Merge them.

**`+all`.** It tells receivers that any server on the internet may send mail for the domain. End
the record with `-all`, or `~all` while you check your senders.

**`?all` or no `all`.** Receivers treat mail from unlisted servers as neutral. End the record
with `-all` or `~all`.

**Over 10 lookups.** A receiver may make at most ten DNS lookups while it evaluates SPF. Each
`include`, `a`, `mx`, `ptr`, `exists` and `redirect` counts, including those inside included
records. Past ten, SPF fails as if the record were missing. Garda shows the count either way
("SPF needs 7 of its 10 DNS lookups"). To get under the limit, remove senders you no longer use,
replace includes with `ip4` and `ip6` ranges where the provider allows it, or move some senders to
a subdomain with its own record.
([RFC 7208 §4.6.4](https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4))

**An include with no usable record.** An include or redirect must point at exactly one SPF
record. When it points at none, or at two, the whole record fails. Remove the include, or correct
the name to the one your provider documents.

**`ptr`.** It is slow and unreliable, many receivers skip it, and RFC 7208 says not to use it.
Replace it with the `ip4`, `ip6` or `include` of the servers that send your mail.
([RFC 7208 §5.5](https://www.rfc-editor.org/rfc/rfc7208#section-5.5))

> [!NOTE]
> Garda follows up to 24 included records and does not expand SPF macros (`%{i}` and the like).
> A term with a macro still counts toward the limit, and the note on the check says how many
> there were.

### DMARC

DMARC tells receivers what to do with mail that fails SPF and DKIM, and where to send reports.
Garda reads `_dmarc.<domain>`. When a subdomain has none, it reads its parent domains' records
and applies their subdomain policy (`sp=`, or `p=` when there is no `sp=`).

| Outcome                                                        | Result |
| -------------------------------------------------------------- | ------ |
| The policy enforces `p=quarantine` or `p=reject`               | Passed |
| No DMARC record at the domain or any parent                    | Medium |
| The policy only monitors (`p=none`, or no `p`)                 | Low    |
| Reports go to addresses that accept them                       | Passed |
| The record asks for no aggregate reports (no `rua`)            | Low    |
| A report address on another domain has not agreed to take them | Low    |

**No record.** Forged mail using the domain is usually delivered. Start with a policy that only
monitors, read the reports for a few weeks, then move to `p=quarantine` and `p=reject`:

```text
_dmarc.example.com.  TXT  "v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com"
```

**Monitor only.** With `p=none`, receivers report failures but still deliver the mail. Once the
reports show your own mail passes, tighten the policy.

**No reports.** Aggregate reports are how you learn who sends mail in your name and which senders
fail. Add `rua=mailto:<an address you read>`.

**A report address that has not agreed.** When reports go to another domain, that domain must
publish a TXT record at `<your domain>._report._dmarc.<their domain>` agreeing to receive them.
Receivers check, and send nothing without it. Garda checks up to four outside report domains. Ask
the report provider to authorize your domain.
([RFC 7489 §7.1](https://www.rfc-editor.org/rfc/rfc7489#section-7.1))

### DKIM

DKIM keys are published under selectors that only the sender knows, so no scanner can list them
all. Garda tries the 16 selectors the large mail services use: `google`, `selector1`,
`selector2`, `sig1`, `k1`, `k2`, `s1`, `s2`, `default`, `dkim`, `mail`, `zmail`, `protonmail`,
`fm1`, `resend` and `mandrill`.

| Outcome                                      | Result      |
| -------------------------------------------- | ----------- |
| A key of 2048 bits or more, or a non-RSA key | Passed      |
| An RSA key shorter than 2048 bits            | Low         |
| No key at any of the 16 selectors            | Not checked |

Each key found is its own check. A revoked key (an empty `p=`) is skipped. Garda estimates an RSA
key's size from the length of the published key, rounded to the nearest 512 bits.

**A short key.** RFC 8301 requires at least 1024 bits and recommends 2048, and 1024-bit keys have
been broken in research settings. Have your mail provider generate a 2048-bit key, publish it
under a new selector, switch signing to it, then remove the old one.
([RFC 8301](https://www.rfc-editor.org/rfc/rfc8301))

**No key found.** This is not a failure: the domain may sign with a selector Garda does not try.

### Mail servers and encrypted delivery

These checks run when the domain has MX records, and not when its only MX is the "null MX"
(`0 .`) that says the domain takes no mail. Garda looks at the first five mail servers by
preference: each one's IPv4 and IPv6 address, and its DANE record at `_25._tcp.<server>`.

| Outcome                                                                | Result                                    |
| ---------------------------------------------------------------------- | ----------------------------------------- |
| Every mail server has an address                                       | Passed                                    |
| A mail server has no address                                           | Medium, or High when none of them has one |
| An MX record points at an alias (CNAME)                                | Low                                       |
| MTA-STS is published, or every mail server has a validated DANE record | Passed                                    |
| Neither MTA-STS nor DANE requires encrypted delivery                   | Low                                       |
| Failed encrypted deliveries are reported (TLS-RPT)                     | Passed                                    |
| MTA-STS or DANE is in force, but there is no TLS-RPT address           | Low                                       |

**A mail server with no address.** Senders that pick it cannot deliver. When every MX is like
this, the domain receives no mail at all. Correct or remove the MX record.

**An alias.** RFC 2181 forbids an MX that points at a CNAME, and senders handle it
inconsistently. Point the MX at the server's real name.
([RFC 2181 §10.3](https://www.rfc-editor.org/rfc/rfc2181#section-10.3))

**No encrypted delivery required.** Mail servers encrypt with STARTTLS when both sides offer it,
but a network attacker can strip the offer and read or change mail in transit. MTA-STS and DANE
tell senders to refuse delivery without encryption. MTA-STS is a TXT record plus a policy file
served over HTTPS; start in testing mode and change it to `enforce` once the TLS-RPT reports are
clean. DANE is the alternative when your DNS is signed with DNSSEC.
([RFC 8461](https://www.rfc-editor.org/rfc/rfc8461))

```text
_mta-sts.example.com.  TXT  "v=STSv1; id=20261209"
```

And at `https://mta-sts.example.com/.well-known/mta-sts.txt`:

```yaml
version: STSv1
mode: testing
mx: mail.example.com
max_age: 86400
```

Change the `id` whenever you change the policy file, so senders fetch it again.

**No TLS-RPT.** With MTA-STS or DANE in force, senders refuse to deliver when encryption fails.
TLS-RPT is how they tell you. Without it, mail can stop arriving and nobody hears why:

```text
_smtp._tls.example.com.  TXT  "v=TLSRPTv1; rua=mailto:tls-reports@example.com"
```

([RFC 8460](https://www.rfc-editor.org/rfc/rfc8460))

> [!NOTE]
> Garda reads the MTA-STS TXT record but not the policy file, which a browser is not allowed to
> fetch from another site. A DANE record counts only when Google's resolver validated it.

### Name servers

This check runs when the domain is its own DNS zone (it has NS records). Garda looks up the IPv4
address of up to six of its name servers.

| Outcome                               | Result |
| ------------------------------------- | ------ |
| Two or more name servers, all resolve | Passed |
| Only one name server                  | Medium |
| A name server has no address          | Medium |

**One name server.** If it is down or unreachable, the whole domain disappears: website, mail and
everything else. RFC 1034 requires at least two. Add a second, ideally on another network; most
DNS hosts give you several.

**A name server with no address.** Resolvers that try it waste time or fail. Remove it from the
NS records at your registrar and DNS host, or fix its address.

### Certificate issuance (CAA)

CAA records name the certificate authorities allowed to issue certificates for the domain. They
are inherited, so Garda looks at the domain and then its parent domains.

| Outcome                                      | Result |
| -------------------------------------------- | ------ |
| CAA records at the domain or a parent domain | Passed |
| No CAA records anywhere up the tree          | Low    |

**No CAA.** A mistake or a compromise at any certificate authority can produce a valid
certificate for the domain. Publish an `issue` record for each authority you use. Your DNS host
or certificate provider names the value:

```text
example.com.  CAA  0 issue "letsencrypt.org"
example.com.  CAA  0 issue "pki.goog"
```

### DNSSEC

DNSSEC signs DNS answers so resolvers can tell a forged answer from a real one.

| Outcome                                                       | Result |
| ------------------------------------------------------------- | ------ |
| The domain is signed, and answers validate                    | Passed |
| The parent publishes a DS record, but answers fail validation | High   |
| The zone publishes keys, but the parent has no DS record      | Low    |
| The domain is not signed                                      | Low    |

**Answers fail validation.** Garda notices when the parent zone publishes a DS record and Google's
resolver answers "server failure" for the domain. It then asks the same question with validation
turned off. When that answer comes back, the signatures are what fails. Google, Cloudflare, Quad9
and most internet providers' resolvers then answer nothing for the domain: for their users it does
not exist. Re-sign the zone at your DNS host. If you moved DNS hosts, replace the DS record at
your registrar with the new key's, or remove it to turn DNSSEC off while you fix it.

**Keys without a DS record.** The zone is signed, but the chain of trust stops at the parent, so
resolvers treat the answers as unsigned. Copy the DS record your DNS host shows into your
registrar's DNSSEC settings.

**Not signed.** Turn on DNSSEC at your DNS host, then publish the DS record at your registrar.

## Limits

- Garda sees what Google Public DNS answers, including its cache.
- DKIM: only the 16 selectors above.
- SPF: up to 24 included records; macros are counted, not expanded.
- DMARC: up to four report domains outside your own.
- Mail servers: the first five by preference. Name servers: the first six, by IPv4 address.
- MTA-STS: the TXT record only, not the policy file.
- The whole scan stops after 45 seconds.
- A server that sets `GARDA_ALLOWED_HOSTS` scans only the domains on it and their subdomains.

## What leaves your browser or server

The names Garda asks about, and nothing else: the domain, the names its records point to, and the
DKIM, DMARC, MTA-STS and TLS-RPT names under it. They go to `dns.google` over HTTPS, from your
browser when Garda runs in the browser, or from your server when it is self-hosted. No Garda
server is involved in a browser scan.

## Related

- [Reading a scan](../reading-a-scan.md): the trace, its lanes, the replay and the findings.
- [Website scan](website.md): TLS, headers and cookies, which need a server.
- [Security and privacy](../security.md): everything Garda sends, scan type by scan type.
