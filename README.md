<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="public/garda-logo.svg" />
    <img src="public/garda-logo-on-light.svg" alt="Garda" width="240" />
  </picture>
</p>

<p align="center">A security scanner that shows its work.</p>

Garda checks websites, dependency files, packages, repositories, domains and machines. You can
replay every scan as a trace: each DNS lookup, request, handshake, command and advisory query
it made, in order and timed, with the finding it led to. A finding is never a bare verdict. Open
it and you see the request that produced it.

Garda keeps no account and sends no telemetry. It holds no vulnerability database of its own:
the advisories come from [OSV.dev](https://osv.dev), [deps.dev](https://deps.dev) and the
[GitHub Advisory Database](https://github.com/advisories) at the moment a scan runs.

## What it scans

| Scan           | What Garda does                                                                                                                                                                                                                                                                                                 | Runs in                              |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------ |
| **Website**    | Resolves the host (refusing private, loopback and metadata addresses), follows redirects, and checks TLS (protocol, chain, name, expiry, legacy versions), HTTPS redirects, HSTS, Content-Security-Policy, framing, MIME sniffing, the referrer policy, cookie flags, CORS with credentials, and `security.txt` | Server                               |
| **Lockfile**   | Reads a dependency file, resolves version ranges through deps.dev, and checks every package version against OSV.dev                                                                                                                                                                                             | Server or browser                    |
| **Package**    | Suggests matching names as you type (npm, crates.io, NuGet, Packagist), lists every advisory on record for one package and marks those that affect a given version                                                                                                                                              | Server or browser                    |
| **Repository** | Finds a public GitHub repository's dependency file, audits it like a lockfile, and checks for a security policy, update automation, a license and archived status                                                                                                                                               | Server or browser                    |
| **Domain**     | Checks SPF, DMARC, MTA-STS, CAA and DNSSEC over DNS-over-HTTPS                                                                                                                                                                                                                                                  | Server or browser                    |
| **Advisories** | Fetches the newest reviewed GitHub advisories and matches them against the packages your earlier scans found                                                                                                                                                                                                    | Server or browser                    |
| **Machine**    | The agent, run on the machine itself: listening ports, firewall, SSH server settings, disk encryption, automatic updates and restarts they wait for, and the dependency files under a folder                                                                                                                    | The machine, streamed to your server |
| **Import**     | Opens a scan saved as JSON, from Garda or the agent's `--out`                                                                                                                                                                                                                                                   | Server or browser                    |

Lockfile scans read `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`,
`bun.lock`, `package.json`, `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `uv.lock`,
`go.mod`, `Cargo.lock`, `Cargo.toml`, `Gemfile.lock`, `composer.lock`, and CycloneDX or SPDX
JSON SBOMs.

## Two ways to run it

**Self-hosted.** A small Node.js server runs every scan type, keeps scans on disk and streams
them live to the browser. One passcode protects it.

**In the browser.** The same app, built as static files. Scans run in the tab and are kept in
its IndexedDB, and nothing goes to a Garda server. A browser cannot read another site's headers
or certificate, so website scans need the server, and so does the machine agent.

## Self-hosting

You need Node.js 20.10 or later, or Docker.

### Docker

```sh
git clone <this repository> garda && cd garda
cp .env.example .env        # optional: set GARDA_PASSCODE, GARDA_PUBLIC_URL, GITHUB_TOKEN
docker compose up -d --build
docker compose logs garda   # shows a one-time setup code if no passcode is set
```

Garda listens on `127.0.0.1:3000`. Put it behind a reverse proxy that terminates TLS, and set
`GARDA_TRUST_PROXY=1` and `GARDA_PUBLIC_URL` to the address people use. Scans live in the
`garda-data` volume.

### Node.js

```sh
npm ci
npm run build
npm start                   # NODE_ENV=production node dist/server.mjs
```

Open `http://localhost:3000`. With no `GARDA_PASSCODE` set, the server prints a one-time setup
code. Enter it in the browser and choose a passcode of 10 characters or more.

### Settings

Every setting is an environment variable. `.env.example` lists them with notes.

| Variable              | Default           | Meaning                                                                                  |
| --------------------- | ----------------- | ---------------------------------------------------------------------------------------- |
| `HOST`, `PORT`        | `0.0.0.0`, `3000` | Where the server listens                                                                 |
| `GARDA_DATA_DIR`      | `./data`          | Where scans, agent tokens and the passcode hash are kept                                 |
| `GARDA_PASSCODE`      |                   | The passcode. Empty means you choose one in the browser on first start                   |
| `GARDA_PUBLIC_URL`    |                   | The address people use; the agent download is built for it                               |
| `GARDA_TRUST_PROXY`   | `0`               | `1` behind your own reverse proxy                                                        |
| `GARDA_ALLOWED_PORTS` |                   | Ports website scans may use beyond 80 and 443, comma-separated                           |
| `GITHUB_TOKEN`        |                   | Optional token with no scopes; raises repository scans from 60 to 5,000 requests an hour |

### Where a website scan can reach

Website scans refuse any address in a private, loopback, link-local, carrier-grade NAT,
multicast or cloud-metadata range. Garda resolves each host once, refuses it if any of its
addresses is not public, and then connects to that checked address only, so a DNS answer that
changes between lookups cannot point a scan into your network. Every redirect is checked the
same way. Garda only reads: it sends `GET` requests and TLS handshakes,
and its User-Agent says what it is.

## The machine agent

Under **New scan → Machine**, make a token for the machine and Garda shows three commands to
run there:

```sh
export GARDA_AGENT_TOKEN=garda_…
curl -fsSL -o garda-agent.mjs -H "Authorization: Bearer $GARDA_AGENT_TOKEN" https://garda.example.com/api/agents/download
node garda-agent.mjs --dir ~/projects
```

The agent is one file with no dependencies beyond Node.js 20.10. It runs read-only commands
and reads settings files (for example `ss`, `lsof`, `nft`, `ufw`, `fdesetup`, `manage-bde` and
`/etc/ssh/sshd_config`), reads the dependency files under `--dir`, and streams the scan to your server as it runs. Only package names and versions
leave the machine, to OSV.dev and deps.dev. File contents never do. Garda stores only a hash of
each token, and you can revoke a token from the same panel.

```text
--dir PATH      Folder whose dependency files to audit (default: the current folder)
--server URL    Your Garda server (default: the one the file came from)
--out FILE      Also save the scan as JSON (Garda can import it)
--no-upload     Run locally only; needs --out
```

## The browser build

```sh
npm run build:demo          # static files in dist/demo
```

Serve `dist/demo` from any static host. `vercel.json` deploys it to Vercel with a
Content-Security-Policy that lets the page reach only the advisory, DNS and package-search
APIs it uses. A static host must answer `index.html` for the scan addresses below; `vercel.json`
does.

## Scan addresses

A scan's address names what was scanned, never an internal id:

| Scan       | Address                                              |
| ---------- | ---------------------------------------------------- |
| Package    | `/npm/@scope/name@1.2.3`, `/pypi/requests@2.32.3`, … |
| Repository | `/github/owner/name`                                 |
| Domain     | `/dns/example.com`                                   |
| Website    | `/web/example.com/path`                              |
| Lockfile   | `/lockfile/package-lock.json`                        |
| Advisories | `/advisories`, `/advisories/npm`                     |
| Machine    | `/machine/hostname`                                  |

When the same thing was scanned more than once, the address alone opens the newest scan and
`?run=1` the oldest. Scans stay where they ran (this browser, or your server), so an address
opened anywhere else offers to run that scan there.

## Development

```sh
npm ci
npm run dev                 # server and client with hot reload on http://localhost:3000
npm test                    # unit tests (node:test)
npm run check               # types, formatting and tests
```

The code is TypeScript throughout. `src/core` holds the scanners and the trace model, shared by
the server, the browser build and the agent. `src/server` holds the HTTP API, storage and the
website scanner. `src/agent` holds the machine agent. `src/client` holds the explorer.

## License

Garda is released under the [MIT License](LICENSE). The icons are
[Solar Icons](https://solar-icons.vercel.app) by 480 Design (CC BY 4.0), used through Icona.
The fonts, Manrope and Martian Mono, are under the SIL Open Font License. See [NOTICE](NOTICE).
