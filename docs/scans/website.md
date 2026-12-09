# Website scan

A website scan connects to a site from your Garda server and reads what a web page cannot see:
the certificate, the TLS versions the server accepts, the security headers, the cookies, CORS and
security.txt. It needs a self-hosted Garda, and it scans public addresses only.

| Runs in     | Address            | Takes               | Sends                                                         |
| ----------- | ------------------ | ------------------- | ------------------------------------------------------------- |
| Server only | `/web/example.com` | Seconds, at most 45 | GET requests and TLS handshakes to the site, from your server |

## Running it

Choose **New scan → Website**, enter the full address, such as `https://example.com`, and choose
**Start scan**. A path is kept: `https://example.com/login` checks that page. Garda follows up to
four redirects and checks the page it ends on, error pages included.

On a self-hosted Garda you can also open `/web/example.com` directly. When no scan of it is saved
there, Garda offers **Scan it now**, which scans `https://example.com`. A finished scan is saved
under the address it ended on, so a scan of `https://example.com` that redirects to
`https://www.example.com/` is at `/web/www.example.com`.

### Why it needs a server

A web page cannot make these requests. Browsers hide another site's response headers from scripts
unless the site allows it with CORS, never show a script a `Set-Cookie` header, offer no way to see
a certificate or choose a TLS version, and block `http://` requests from an `https://` page. Node.js
on your server has none of these limits. In the browser version of Garda ("In this browser"), the
**Website** tile reads "Needs a Garda server" and cannot be chosen.

### How the server runs it

The address goes to your Garda server, which checks it before anything starts. An address it
refuses never becomes a scan, and the reason shows in the dialog. The scan then runs on the server:
every browser signed in to it can watch the trace live, and the server keeps the scan on its disk
when it ends. A server runs up to four scans at a time, whatever their type (Machine scans, which
run on the machine, do not count); a fifth is refused with "4 scans are already running. Wait for
one to finish."

A scan that is stopped with **Stop**, reaches its time limit or is cut short by the server
shutting down is saved as failed, with what it recorded so far and the reason: "Canceled.", "The
scan stopped at its 45 s time limit." or "The server is shutting down."

### Addresses Garda will not scan

Garda refuses anything that would point a scan at your own network or at a cloud provider's
metadata service:

| You enter                                                                            | Garda answers                                                                                   |
| ------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------- |
| Text that is not an address                                                          | "Enter a valid http:// or https:// URL."                                                        |
| A scheme other than `http://` or `https://`                                          | "Only http:// and https:// targets can be scanned."                                             |
| A user name or password in the address                                               | "URLs with embedded credentials are not allowed."                                               |
| A port other than 80, 443, 8080 and 8443                                             | "Port 3000 is not allowed. Allowed: 80, 443, 8080, 8443 (set GARDA_ALLOWED_PORTS to add more)." |
| `localhost`, or a name ending in `.localhost`, `.local`, `.internal` or `.home.arpa` | "Local and internal hostnames cannot be scanned."                                               |
| A private or reserved IP address                                                     | "Private, loopback and metadata addresses cannot be scanned."                                   |
| A name with no dot, such as `intranet`                                               | "Enter a fully qualified hostname."                                                             |
| An address longer than 2,048 characters                                              | "The URL is too long."                                                                          |
| A site the server's `GARDA_ALLOWED_HOSTS` leaves out                                 | "This server scans only example.com and their subdomains. example.net is not one of them."      |
| A name that does not resolve                                                         | "example.com does not resolve."                                                                 |
| A name with any private or reserved address                                          | "example.com resolves to a private or internal address, which cannot be scanned."               |

The last two are found when the scan resolves the name, so the scan starts and then stops with
that reason. These are the address ranges Garda refuses:

| Family | Refused                                                                                                                                                                                                                                              |
| ------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| IPv4   | `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4` |
| IPv6   | `::`, `::1`, `fc00::/7`, `fe80::/10`, `ff00::/8`, `100::/64`, `2001::/32` (Teredo), `2001:db8::/32`, and any IPv4-mapped (`::ffff:a.b.c.d`), IPv4-compatible, NAT64 (`64:ff9b::`) or 6to4 (`2002::/16`) address whose IPv4 address is refused        |

Garda resolves the name with your server's resolver and refuses it if any one of its
addresses is refused, so a name that mixes a public and a private address cannot slip through.
It then connects only to the address it checked (the IPv4 one when there is one), with the name
in the `Host` header and as the TLS server name, so a name that answers differently a moment later
cannot move the scan. Each redirect to another host is resolved and checked the same way before
Garda follows it, and a redirect to a scheme other than `http://` or `https://`, to a port that is
not allowed or to an address Garda refuses ends the scan. The port 80 request looks the name up
again and checks it the same way.

To scan sites on other ports, list them in `GARDA_ALLOWED_PORTS` on the server, separated by
commas. Ports 80, 443, 8080 and 8443 stay allowed:

```sh
GARDA_ALLOWED_PORTS=3000,9443
```

To keep a server to your own sites, list your domains in `GARDA_ALLOWED_HOSTS`. Every other site
is refused, and a redirect that leaves the list ends the scan: see
[Scanning only your own sites](../self-hosting.md#scanning-only-your-own-sites).

## What Garda looks up

Every request is a step in the trace, in one of four lanes:

| Lane        | What it holds                                                                                                                                                                                                                                         |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Scope**   | The address you entered                                                                                                                                                                                                                               |
| **Resolve** | The host name, with every address checked against the ranges above, and again for each redirect to another host, the page's or security.txt's                                                                                                         |
| **Connect** | `GET` of the address and of each redirect; then, all at once, a TLS handshake, a handshake limited to TLS 1.0 and 1.1, `GET http://<host>/`, `GET /.well-known/security.txt` (and up to three redirects of it) and a `GET` with an untrusted `Origin` |
| **Check**   | The checks below, each made the moment the answer it needs is in                                                                                                                                                                                      |

The header, cookie and software-version checks read the page Garda already has, so they appear
first. The other checks follow as each probe answers. The two TLS handshakes and the port 80
request run only when the final address is `https://`.

Garda reads headers without judging the certificate, so a site with a bad certificate still gets
its header checks. The certificate is judged by the TLS steps.

## Checks

Each check passes, fails with a finding, or is marked not checked with the reason. A finding has a
severity, the evidence Garda saw, and how to fix it. The sections below list every outcome.

### HTTPS and port 80

| Outcome                                                                    | Result      |
| -------------------------------------------------------------------------- | ----------- |
| The final address, after redirects, is plain `http://`                     | High        |
| `http://<host>/` redirects to an `https://` address                        | Passed      |
| Nothing answers on port 80 (refused, unreachable, or no answer within 8 s) | Passed      |
| Port 80 answers without a redirect to `https://`                           | Medium      |
| The port 80 request fails in another way                                   | Not checked |

The port 80 checks run when the final address is `https://`. Garda asks for `http://<host>/` on
the final host, whichever port the site itself uses.

**Plain HTTP.** Anyone on the network path can read and change the page and anything sent to it.
Serve the site over HTTPS with a certificate from a public authority, then redirect HTTP to it.
Caddy does both by default; Let's Encrypt issues certificates at no cost.

**No redirect on port 80.** Visitors who type the address or follow an old `http://` link stay on
an unencrypted connection until HSTS tells their browser otherwise. Answer every request on port 80
with a 301 or 308 to the same path over HTTPS. In nginx:

```nginx
server {
    listen 80;
    server_name example.com;
    return 301 https://$host$request_uri;
}
```

Caddy redirects HTTP to HTTPS for every site it serves over HTTPS, with no configuration. Closing
port 80 also passes.

### Certificate

Garda makes a TLS handshake with the host name as the server name and judges the certificate as
Node.js does on your server, against the certificate authorities it trusts. The TLS checks name
the host and port they tested, such as `example.com:8443`, with an IPv6 address in brackets.

| Outcome                                                                    | Result      |
| -------------------------------------------------------------------------- | ----------- |
| The certificate chains to a trusted authority                              | Passed      |
| It is served without its intermediate certificate                          | Medium      |
| It has expired, or is not valid yet                                        | High        |
| It is self-signed, or chains to an untrusted root                          | High        |
| It is not trusted for another reason                                       | High        |
| It names the host                                                          | Passed      |
| It is for another name                                                     | High        |
| It has more than 14 days left                                              | Passed      |
| It expires in 4 to 14 days                                                 | Medium      |
| It expires in 3 days or fewer                                              | High        |
| The handshake fails, and not because the server offers only TLS 1.0 or 1.1 | Not checked |

The expiry warning appears only when the certificate is otherwise trusted. When the handshake
fails, the check's note says why, for example "The TLS handshake did not finish within 8 s.", or
"Garda's TLS library on this server will not offer the TLS versions this handshake needs." when
your Garda server's own OpenSSL refused to start it.

**No intermediate certificate.** Some browsers recover by fetching the intermediate themselves;
many other clients fail. Serve the full chain. With Let's Encrypt files in nginx, that means
`fullchain.pem`, not `cert.pem`:

```nginx
ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
```

**Expired, not yet valid, self-signed or untrusted.** Browsers refuse the connection with a
full-page warning, and visitors cannot tell the site from an attacker's. Install a certificate from
a public authority for this name, and automate its renewal.

**Another name.** A certificate lists the names it covers in its subject alternative names, and
browsers refuse one that does not list the host they connected to. A certificate for `example.com`
does not cover `www.example.com`. Issue one that includes every name the site answers on.

**Expiring soon.** When it expires, browsers block the site until a new certificate is installed.
Renew it now, then find out why automatic renewal did not. With certbot, this tries a renewal
without saving anything:

```sh
certbot renew --dry-run
```

### TLS versions

Garda makes two handshakes. The first offers TLS 1.2 and 1.3 only, so a first handshake that
completes always passes ("Negotiated TLSv1.3 (…)"). The second is limited to TLS 1.0 and 1.1, with
old ciphers allowed.

| Outcome                                                                                                             | Result      |
| ------------------------------------------------------------------------------------------------------------------- | ----------- |
| The first handshake completes                                                                                       | Passed      |
| The server refuses TLS 1.0 and 1.1: it sends an alert, rejects the version, shares no cipher with Garda or hangs up | Passed      |
| The server still accepts TLS 1.0 or 1.1                                                                             | Medium      |
| The first handshake fails and the limited one completes: the server accepts only TLS 1.0 or 1.1                     | High        |
| The limited handshake does not finish within 8 seconds, or fails in another way                                     | Not checked |
| Your Garda server's TLS library will not offer TLS 1.0 or 1.1                                                       | Not checked |

When the server refuses, the step "Handshake limited to TLS 1.0 and 1.1" gives its answer, such as
"Refused: The server and this scanner share no cipher."

A refusal counts only when it comes from the site. Some OpenSSL builds and system policies will not
offer TLS 1.0 or 1.1 at all; the site is then never asked, the step "Handshake limited to TLS 1.0
and 1.1" is skipped, and the check reads "Garda's TLS library on this server will not offer TLS
1.0 or 1.1, so it cannot test them."

**Still accepts TLS 1.0 or 1.1.** Old clients, or an attacker who forces a downgrade, can still
connect with a protocol version that has known weaknesses. Set the minimum to TLS 1.2. In nginx:

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
```

Caddy accepts only TLS 1.2 and 1.3 unless its configuration says otherwise.

**Only TLS 1.0 or 1.1.** Current browsers refuse both, so most visitors cannot open the site at
all. Turn on TLS 1.2 and 1.3; on old systems that can mean upgrading the server software or its
TLS library.

### HSTS

HSTS tells browsers to use HTTPS for the host from then on, so a network attacker cannot downgrade
a later visit to HTTP. Garda checks it on `https://` pages and reads only `max-age`.

| Outcome                                                                             | Result |
| ----------------------------------------------------------------------------------- | ------ |
| `Strict-Transport-Security` with a `max-age` of 15552000 seconds (180 days) or more | Passed |
| A shorter `max-age`                                                                 | Low    |
| No `Strict-Transport-Security` header                                               | Medium |

**No header, or a short one.** Send it on every HTTPS response:

```text
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

Leave out `includeSubDomains` unless every subdomain serves HTTPS: browsers that saw it refuse
plain HTTP on all of them until `max-age` runs out.
([RFC 6797](https://www.rfc-editor.org/rfc/rfc6797))

### Content-Security-Policy

A Content-Security-Policy limits where scripts may load from, which contains the damage of an
injection (XSS) bug. Garda reads the policy's `script-src`, or `default-src` when there is no
`script-src`.

| Outcome                                                                            | Result |
| ---------------------------------------------------------------------------------- | ------ |
| The policy limits scripts                                                          | Passed |
| No `Content-Security-Policy` header, or only `Content-Security-Policy-Report-Only` | Medium |
| The policy has neither `script-src` nor `default-src`                              | Low    |
| Scripts allow `'unsafe-inline'` with no nonce, hash or `'strict-dynamic'`          | Low    |
| Scripts allow `'unsafe-eval'`                                                      | Low    |
| Scripts allow a bare `*`, `http:`, `https:` or `data:` source                      | Low    |

A policy with several of these weaknesses gets one finding that lists them all.

**No policy.** Start with this one, then add the sources the site needs:

```text
Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'
```

To see what it would block without breaking anything, send it first as
`Content-Security-Policy-Report-Only`. Garda counts a report-only policy as no policy, since it
enforces nothing, so switch to the real header once the site works under it.

**Unsafe sources.** Each of them lets an injected script run anyway. Give every inline script a
nonce (a new random value in each response, listed as `'nonce-…'`) or list its hash, remove
`'unsafe-eval'`, and name hosts instead of wildcards. Browsers ignore `'unsafe-inline'` when a nonce
or hash is present, and so does Garda.

### Framing, content types and referrers

| Outcome                                                                                 | Result |
| --------------------------------------------------------------------------------------- | ------ |
| A `frame-ancestors` directive in the policy, or `X-Frame-Options: DENY` or `SAMEORIGIN` | Passed |
| Neither                                                                                 | Medium |
| `X-Content-Type-Options: nosniff`                                                       | Passed |
| No `X-Content-Type-Options`, or another value                                           | Low    |
| No `Referrer-Policy`, or any value but the two below                                    | Passed |
| `Referrer-Policy` ending in `unsafe-url` or `no-referrer-when-downgrade`                | Low    |

**Framing.** Another site can load the page in an invisible frame and trick visitors into clicking
on it (clickjacking). Send `Content-Security-Policy: frame-ancestors 'none'`, or `'self'` if the
site frames its own pages, and `X-Frame-Options: DENY` for older browsers. Garda counts only `DENY`
and `SAMEORIGIN`; current browsers ignore `ALLOW-FROM`.

**No `nosniff`.** A browser may treat an uploaded or user-supplied file as script or style. Send
`X-Content-Type-Options: nosniff` on every response.

**A leaky referrer policy.** Paths and query strings, which can hold tokens or personal data,
reach every site the page links to or loads from. Browsers default to
`strict-origin-when-cross-origin` when there is no header, which Garda passes. Send that value or a
stricter one, such as `same-origin` or `no-referrer`.

### Setting the headers

The headers above, in one place. In Caddy, inside the site's block:

```caddy
example.com {
	header {
		Strict-Transport-Security "max-age=31536000; includeSubDomains"
		Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
		X-Frame-Options "DENY"
		X-Content-Type-Options "nosniff"
		Referrer-Policy "strict-origin-when-cross-origin"
		-X-Powered-By
		-Server
	}
	# the rest of the site's configuration
}
```

In nginx, inside the `server` block that listens on 443:

```nginx
server_tokens off;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" always;
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
proxy_hide_header X-Powered-By;
```

`always` sends the headers on error pages too. A `location` block with an `add_header` of its own
does not inherit these, so repeat them there.

### Cookies

Garda reads the `Set-Cookie` headers of the final response, up to 12 cookies, with one check
each.

| Outcome                                            | Result |
| -------------------------------------------------- | ------ |
| The cookie has `Secure`, `HttpOnly` and `SameSite` | Passed |
| A cookie on an `https://` site lacks `Secure`      | Medium |
| The cookie has `SameSite=None` without `Secure`    | Medium |
| The cookie lacks `HttpOnly` or `SameSite`          | Low    |

One finding lists everything a cookie lacks, at Medium when `Secure` is among it. On a plain
`http://` site, a cookie without `Secure` is flagged only when it has `SameSite=None`.

**A missing attribute.** `Secure` keeps the cookie off plain HTTP, `HttpOnly` keeps it from
scripts, and `SameSite` keeps other sites from sending it with forged requests. Set all three:

```text
Set-Cookie: session=…; Path=/; Secure; HttpOnly; SameSite=Lax
```

Leave out `HttpOnly` only for a cookie a script genuinely has to read. Use `SameSite=Strict` for a
cookie that never needs to go with a link from another site. `SameSite=None` requires `Secure`.

### CORS

Garda requests the page again with `Origin: https://garda-cors-check.invalid`, an origin that
cannot exist, and reads the CORS headers of the answer.

| Outcome                                                           | Result      |
| ----------------------------------------------------------------- | ----------- |
| The answer does not name that origin                              | Passed      |
| It names it in `Access-Control-Allow-Origin`, without credentials | Passed      |
| It names it and sends `Access-Control-Allow-Credentials: true`    | High        |
| The request fails                                                 | Not checked |

When the origin comes back without credentials, the check notes that other sites can read public
responses only.

**Any origin, with credentials.** The server echoes whatever origin it is sent and allows cookies,
so any site a visitor opens can read their signed-in data from this one. Compare the `Origin`
header with a list of your own origins and answer only those. In nginx (the `map` goes in the
`http` block):

```nginx
map $http_origin $cors_origin {
    default "";
    "https://app.example.com" $http_origin;
}

add_header Access-Control-Allow-Origin $cors_origin always;
add_header Access-Control-Allow-Credentials "true" always;
add_header Vary Origin always;
```

nginx sends no `Access-Control-Allow-Origin` when the value is empty, so an unknown origin gets
nothing to read. Where the application sets CORS itself, give its CORS setting the same list.

### Software versions

| Outcome                                                                              | Result |
| ------------------------------------------------------------------------------------ | ------ |
| No `X-Powered-By`, and no version number in `Server`                                 | Passed |
| An `X-Powered-By` header, or a `Server` header with a version such as `nginx/1.25.3` | Low    |

**Names its software.** Version numbers tell an attacker which known vulnerabilities to try first.
In nginx, `server_tokens off;` leaves `Server: nginx`, which passes. Turn `X-Powered-By` off where it
starts (`expose_php = Off` in PHP, `app.disable('x-powered-by')` in Express), or strip it at the
proxy with `proxy_hide_header X-Powered-By;` in nginx or `-X-Powered-By` in Caddy.

### security.txt

security.txt tells people who find a vulnerability where to report it. Garda asks for
`/.well-known/security.txt` on the final address's origin and follows up to three redirects, to
`https://` addresses only, on the same host or another. Each redirect passes the same address
checks as the page's: another host gets its own Resolve step first.

| Outcome                                                                       | Result      |
| ----------------------------------------------------------------------------- | ----------- |
| It answers 200 with a `Contact:` line, and any `Expires:` date is still ahead | Passed      |
| Its `Expires:` date has passed                                                | Low         |
| Any other status, no `Contact:` line, or an HTML page in its place            | Low         |
| It redirects to an `http://` address                                          | Low         |
| It is still redirecting after three redirects                                 | Not checked |
| A redirect leads to an address Garda will not scan, or a request fails        | Not checked |

The first request is the step "GET /.well-known/security.txt", with the status as its detail
(`HTTP 301`). Each redirect Garda follows is a step of its own, such as
"GET https://example.com/security.txt" with "HTTP 200, redirect 1", and the check hangs from the
last one. A file found after redirects passes with a note, such as "Served from
https://example.com/security.txt after 1 redirect." A file missing after redirects names where
Garda ended, in evidence such as "GET /.well-known/security.txt redirected to
https://example.com/security.txt, which returned HTTP 404."

A redirect to `http://` is not followed, because RFC 9116 requires HTTPS for security.txt, and the
evidence says so ("… returned an HTTP 301 redirect to http://example.com/.well-known/security.txt.
RFC 9116 requires HTTPS for security.txt, so Garda did not follow it."). After three redirects the
check is not checked: "It was still redirecting after 3 redirects, the most Garda follows." A
refused redirect gives the address check's message, a failed request the network's, and a
`Location` that is not an address "It redirects to …, which is not a valid address." When the final
address is `http://`, the first request goes over HTTP too, and a redirect from it to `https://` is
followed. Garda does not look for `/security.txt` at the root unless a redirect leads there.

**No file, or an expired one.** Publish `/.well-known/security.txt` as plain text with at least a
`Contact` and an `Expires` line. RFC 9116 recommends an `Expires` less than a year ahead, so update
it before then:

```text
Contact: mailto:security@example.com
Expires: 2027-06-30T23:00:00.000Z
```

([RFC 9116](https://www.rfc-editor.org/rfc/rfc9116))

**A redirect to `http://`, or too many.** Serve the file at `/.well-known/security.txt` over HTTPS,
or redirect to it in three steps or fewer, each to an `https://` address.

## Limits

- One page: the address you entered, after up to four redirects. Other pages and API routes are
  not visited, and cookies set by a redirect, a later page or a script are not seen.
- Headers only: a policy in an HTML `<meta>` tag is not read. Garda reads at most 32 KB of each
  response.
- Garda does not ask whether the certificate has been revoked.
- Trust is decided by the certificate authorities Node.js trusts on your server.
- Garda connects over IPv4 when the name has an IPv4 address; the site's IPv6 setup is not tested
  separately.
- security.txt: up to three redirects, to `https://` addresses only.
- Public addresses only, on ports 80, 443, 8080 and 8443 unless `GARDA_ALLOWED_PORTS` adds more.
- Only the domains in `GARDA_ALLOWED_HOSTS` and their subdomains, when the server sets it.
- Each request and handshake gives up after 8 seconds without an answer, and the whole scan stops
  after 45 seconds.
- A server runs up to four scans at a time.

## What leaves your browser or server

Your browser sends the address to your Garda server, and nothing else. The server looks up the
host name, and any other host a redirect names, with its own resolver and sends these, none with
cookies or credentials: a `GET` of the address and of each redirect, two TLS handshakes,
`GET http://<host>/`, `GET /.well-known/security.txt` and up to three redirects of it, and one more
`GET` of the address with the header `Origin: https://garda-cors-check.invalid`. Each `GET`
carries `User-Agent: Garda/1.0 (self-hosted security scanner)`; `GARDA_CONTACT` is not added to it.
No other service is involved, and the scan is kept on your server.

## Related

- [Reading a scan](../reading-a-scan.md): the trace, its lanes, the replay and the findings.
- [Self-hosting](../self-hosting.md): running the Garda server this scan needs, and its settings.
- [Domain scan](domain.md): SPF, DMARC, DNSSEC and the rest of a domain's DNS, from any browser.
- [Security and privacy](../security.md): everything Garda sends, scan type by scan type.
