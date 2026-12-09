# Security and privacy

What Garda sends, to whom and from where, scan type by scan type and in each mode; what it keeps;
and how a self-hosted server protects itself, its sessions and the networks it can reach.

## Where requests come from

Garda runs in one of two modes, and the top bar says which.

**In this browser.** The page sends each scan's requests from your browser straight to the public
services the scan uses. Those services see your address and your browser's usual headers. No
Garda server takes part. The browser build's Content-Security-Policy
([`vercel.json`](../vercel.json)) lets the page connect to its own origin and to these hosts only:
`api.osv.dev`, `api.deps.dev`, `api.github.com`, `raw.githubusercontent.com`, `dns.google`,
`registry.npmjs.org`, `crates.io`, `azuresearch-usnc.nuget.org` and `packagist.org`.

**Self-hosted.** The page talks to your server and nothing else (its policy allows only its own
origin). The server makes every outbound request, from its own address, with the User-Agent
`Garda/1.0 (self-hosted security scanner)`. A contact set with `GARDA_CONTACT` is added to that
User-Agent on API requests, not on a Website scan's.

In both modes, Garda sends no telemetry and no analytics. The page loads no script, font or image
from another site. The server makes no request of its own, such as an update check: every request
belongs to a scan or a package-name search someone started.

## What each scan sends

### Website

Self-hosted only: a browser cannot read another site's headers or certificate. The server looks
the host up with its own resolver, checks every address with the
[address guard](#the-address-guard), and then sends:

- `GET` for the URL, and for up to four redirects;
- over HTTPS, a TLS handshake that asks for TLS 1.2 or later, a second handshake limited to TLS
  1.0 and 1.1, and `GET` for `http://<host>/`;
- `GET /.well-known/security.txt`, and for up to three of its redirects, to `https://` addresses
  only;
- `GET` with the header `Origin: https://garda-cors-check.invalid`.

Every request carries `User-Agent: Garda/1.0 (self-hosted security scanner)` and the site's name
in `Host`.

It sends no cookies, passwords or form data, runs none of the page's scripts, and keeps at most
32 KB of each response body. The scan keeps header values as evidence, and cookie names and
attributes, never cookie values. See [Website scan](scans/website.md).

### Lockfile

Package names and versions go to `api.osv.dev`, and for version ranges, package names to
`api.deps.dev`. The file's contents go nowhere else. In the browser, the file never leaves the tab.
Self-hosted, the browser uploads the file to your server, which reads it in memory and does not
keep it; the scan keeps the file's name and the package names and versions.

### Package

The ecosystem, name and version go to `api.osv.dev`. With no version entered, the name also goes
to `api.deps.dev`, to find the version a fresh install gets.

### Repository

The repository's `owner/name` goes to `api.github.com`, for its details and the lists of files in
its root, `.github` and, when needed, `docs`. The dependency file comes from
`raw.githubusercontent.com`, and its packages are then checked as in a lockfile scan. On a server
with `GITHUB_TOKEN`, the dependency file comes from `api.github.com` instead, and the token goes
to `api.github.com` with each request, and nowhere else.

### Domain

The names Garda asks about, and nothing else, go to `dns.google` over HTTPS. See
[Domain scan](scans/domain.md).

### Advisories

One request to `api.github.com` fetches the 30 newest reviewed advisories, for every ecosystem or
one. Your package list is not sent to GitHub. Garda compares the advisories with the package
versions your earlier scans found, and sends to `api.osv.dev` only the versions of packages that
one of those advisories names. When OSV.dev returns no match for an advisory that names a package
you use, Garda asks it for that advisory by id.

### Machine

The agent runs on the machine. It sends package names and versions from the dependency files
under its folder to `api.osv.dev` and `api.deps.dev`, never file contents, with the same
User-Agent as the server (and `GARDA_CONTACT`, when it is set on that machine). It streams the
scan to your server: the machine's host name, operating system and release, the user it ran as,
its listening ports and the processes behind them, its firewall, SSH, disk encryption, update and
other protection settings as the checks found them, the paths of the dependency files, and the
package versions. With `--no-upload --out FILE`, it sends nothing to your server and writes the
scan to the file. See [Machine scan](scans/machine.md).

### Package names as you type

In the Package form, for npm, crates.io, NuGet and Packagist, what you type (from two
characters) goes to that registry's search: `registry.npmjs.org`, `crates.io`,
`azuresearch-usnc.nuget.org` or `packagist.org`. It goes from your browser in the browser build,
and through your server when self-hosted.

### Import

An imported scan is checked and kept. Nothing is sent anywhere, except to your server when
self-hosted.

## What Garda keeps

### In this browser

Scans are kept in the browser's IndexedDB, in a database named `garda` that belongs to the site
you opened Garda on. Nothing else is stored: no cookies and no other browser storage. Anyone who
uses that browser profile can open the scans. They stay until you delete them or clear the site's
data. Where the browser refuses IndexedDB, as some private windows do, a scan stays on the page
only until you leave or reload it.

### On a self-hosted server

The server keeps the [data directory](self-hosting.md): the passcode as a scrypt hash, each
agent token as a SHA-256 hash, the key that signs sessions, and the scans. The scans describe
what was scanned: your sites' headers and certificates, your machines' host names, users, ports
and settings, and the package versions you run. Give the passcode only to people who may see all
of that.

The server keeps no request log. It writes only its start-up lines (with the setup code),
unexpected errors, and the scans it could not save, to its console output.

### Never kept

- The passcode itself. `GARDA_PASSCODE` lives only in the environment you give the server.
- Agent tokens. Each is shown once, when it is made.
- The contents of dependency files, uploaded or read by the agent.
- Cookie values from the sites a Website scan reads.

## The server's protections

### Sign-in and sessions

The server has one passcode and no accounts. Every `/api/` route needs a signed-in session, except:

- `/api/health`, which answers the version;
- `/api/session`, which answers whether you are signed in, whether a passcode is set and where it
  comes from, and the version;
- the sign-in, setup and sign-out routes under `/api/session/`;
- the machine agent's routes, which need an agent token instead.

The app's own files and these docs need no sign-in. They hold no scan data.

A passcode must be 10 to 200 characters long. One chosen in the browser is stored as a scrypt
hash (N = 32768, r = 8, p = 1) with a random 16-byte salt. `GARDA_PASSCODE` is compared in
constant time and never written to disk; the server refuses to start when it is shorter or
longer. The first passcode needs the setup code: 12 characters from a 32-character alphabet,
printed only to the server's log, and made anew at every start until a passcode is set.

A session is a cookie, `garda_session`, holding an expiry seven days after sign-in and a signature
made with HMAC-SHA256 and `session.key`. It is `HttpOnly` and `SameSite=Strict`, and `Secure` when
the request came over HTTPS or `GARDA_PUBLIC_URL` starts with `https://`. The server keeps no list
of sessions, so signing out removes the cookie from that browser but does not cancel a copy of
it. A session ends when it expires, when a passcode is set through the setup step, when
`GARDA_PASSCODE` changes, when you move between `GARDA_PASSCODE` and a saved passcode, or when
`session.key` changes. A restart alone ends none.
[Self-hosting](self-hosting.md) says how to sign everyone out.

### Failed sign-ins

Garda counts failed sign-ins over the last 15 minutes. After 10 from one address, that address
waits. An IPv6 address counts together with the rest of its `/64` network, because one machine
is usually given a whole `/64` and could otherwise try again from billions of addresses. After
1,000 from all addresses together, everyone waits: a backstop against guessing spread over many
addresses. The wait lasts until the oldest of those failures is 15 minutes old. Meanwhile the
server answers with HTTP 429, a `Retry-After` header and "Too many attempts. Try again in 15
minutes.", with the minutes left in place of 15. Failed attempts at the setup step count too. A
successful sign-in or setup clears its address's count and does not count toward the 1,000.

Keeping everyone from signing in takes failures from at least 100 addresses, or IPv6 networks,
every 15 minutes. Browsers already signed in keep working. Behind a
proxy, the per-address count needs `GARDA_TRUST_PROXY=1`; without it, every client has the
proxy's address.

### Requests from other sites

The session cookie is `SameSite=Strict`, so the browser does not send it with requests that start
on another site. A request that changes something (`POST` or `DELETE`) whose `Origin` header
names any address but the server's own or `GARDA_PUBLIC_URL` is refused with "This request came
from another site." The live-update WebSocket, `/api/live`, needs a session cookie and a matching
`Origin` header. The server sends no CORS headers, so another site's page cannot read its
answers.

### Limits

| Limit                                         | Value       |
| --------------------------------------------- | ----------- |
| Sign-in, setup and agent token requests       | 64 KB       |
| A scan request (a lockfile travels inside it) | 12 MB       |
| An import                                     | 24 MB       |
| A batch of events from the agent              | 8 MB        |
| A message from the browser on `/api/live`     | 4,096 bytes |
| Scans running on the server at once           | 4           |
| Machine scans open at once per agent token    | 3           |
| Agent tokens                                  | 50          |
| Scans kept                                    | 1,000       |

Every scan type also has a time limit. A scan that reaches it stops, and keeps the steps and
findings it made.

### The address guard

A Website scan makes your server send requests to an address someone types. The guard
([`src/server/ssrfGuard.ts`](../src/server/ssrfGuard.ts)) keeps those requests off your own
network and off the cloud's internal services. A scan is refused when:

- the URL is not `http://` or `https://`, or carries a user name or password;
- its port is not 80, 443, 8080 or 8443, or one added with `GARDA_ALLOWED_PORTS`;
- the host is `localhost`, ends in `.localhost`, `.local`, `.internal` or `.home.arpa`, or is a
  single name without a dot;
- the host's name does not resolve, or the host or any address its name resolves to is in one
  of the ranges below;
- `GARDA_ALLOWED_HOSTS` is set and the host is not a domain on it or a subdomain of one. See
  [Scanning only your own sites](self-hosting.md#scanning-only-your-own-sites).

| Range                                                                | What it is                                                       |
| -------------------------------------------------------------------- | ---------------------------------------------------------------- |
| `0.0.0.0/8`                                                          | "This network"                                                   |
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`                      | Private networks                                                 |
| `100.64.0.0/10`                                                      | Carrier-grade NAT                                                |
| `127.0.0.0/8`, `::1`                                                 | Loopback                                                         |
| `169.254.0.0/16`, `fe80::/10`                                        | Link-local, including the cloud metadata address 169.254.169.254 |
| `192.0.0.0/24`                                                       | IETF protocol assignments                                        |
| `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32` | Documentation                                                    |
| `192.88.99.0/24`                                                     | 6to4 relays                                                      |
| `198.18.0.0/15`                                                      | Benchmarking                                                     |
| `224.0.0.0/4`, `ff00::/8`                                            | Multicast                                                        |
| `240.0.0.0/4`                                                        | Reserved, including 255.255.255.255                              |
| `::`                                                                 | Unspecified                                                      |
| `fc00::/7`                                                           | Unique local                                                     |
| `2001::/32`                                                          | Teredo                                                           |
| `100::/64`                                                           | Discard                                                          |

An IPv6 address that carries an IPv4 address (IPv4-mapped `::ffff:0:0/96`, the older `::/96`
form, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, and 6to4 `2002::/16`) is judged by the IPv4
address inside it. Anything that does not parse as an address is refused.

Garda resolves the name once and refuses it if any of its addresses is in those ranges, so a
name that mixes a public and a private address cannot slip through. It then connects to the
checked address only, sending the name in the `Host` header and the TLS server name. A DNS answer
that changes between the check and the connection (DNS rebinding) cannot point the scan
elsewhere. Each redirect to another host is resolved and checked again; a redirect on the same
host keeps the checked address and has its scheme and port checked again. The request to
`http://<host>/` and the redirects of the `security.txt` request go through the same check.

No setting lets a scan reach a private or internal address. `GARDA_ALLOWED_PORTS` only adds
ports, and `GARDA_ALLOWED_HOSTS` only takes sites away.

### Security headers

The self-hosted server sends these on every response:

```http
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
```

With the built app (`NODE_ENV=production`), it adds `X-Frame-Options: DENY` and this policy:

```http
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
```

When the request came over HTTPS or `GARDA_PUBLIC_URL` starts with `https://`, it also sends
`Strict-Transport-Security: max-age=31536000`. It does not send `X-Powered-By`.

The browser build on Vercel sends the same `X-Content-Type-Options`, `Referrer-Policy`,
`Cross-Origin-Opener-Policy` and `Permissions-Policy`, and a policy that differs in two places:
`img-src` also allows `blob:`, and `connect-src` lists the public services above. If you host the
browser build yourself, send the policy from [`vercel.json`](../vercel.json).

## The machine agent

The agent is one JavaScript file that you run on a machine you want to check. It works with an
agent token made under **New scan → Machine**.

**The token.** It is shown once. The server keeps its SHA-256 hash, and shows its first 10
characters in the list of machines, with when and from which host it last opened a scan. A token
can do three things: download the agent file, open a machine scan (at most three at a time), and
send events to the scans it opened. It cannot list, read or delete scans, start other scans, or make
tokens. Everything it sends is checked: each text is shortened to a limit, each value must be one
Garda knows, and the scan is always recorded as a machine scan. A leaked token lets someone add
made-up machine scans to your server and nothing else, though enough of them push your oldest
scans out of the 1,000 the server keeps. Revoke it in the same panel and it stops working at
once.

**The direction.** The agent only sends. The server answers with a scan id, an acknowledgment or
a refusal, and never sends the agent a command. When someone stops a machine scan in Garda, the
refusal of the agent's next upload (HTTP 410) is what makes the agent stop.

**The file.** It comes from your server, which writes its own address into the file as it hands
it out, so running it means trusting that server. It has no dependencies, and you can read it
before you run it.

**On the machine.** The agent runs commands directly, without a shell, each with an 8-second
limit, and reads settings files and the dependency files under `--dir`. It writes nothing but the
`--out` file, which it creates readable by its owner only (mode `0600`). It runs with the
permissions of the user who starts it, and the scan records that user, with "(root)" when it is
root. Pass the token in the `GARDA_AGENT_TOKEN` variable rather than `--token`: other users of the
machine can see a command's arguments in the process list. Give the agent an `https://` server
address, so the token does not travel in the clear; setting `GARDA_PUBLIC_URL` puts that address
in the file.

## Reporting a vulnerability

Report a vulnerability in Garda privately, through GitHub: open the **Security** tab of
[emiluzelac/garda](https://github.com/emiluzelac/garda) and choose **Report a vulnerability**.
Please do not open a public issue for it. [SECURITY.md](../SECURITY.md) has the details.

## Related

- [Self-hosting](self-hosting.md): settings, the data directory and the reverse proxy.
- [Machine scan](scans/machine.md): what the agent checks, and its options.
- [Server API](api.md): every route and what it needs.
- [Troubleshooting](troubleshooting.md): what the messages mean and what to do.
