# Self-hosting

Run Garda's server yourself, with Docker or Node.js, behind a reverse proxy that serves HTTPS. One
passcode protects it, and everything it keeps sits in one data directory. This page covers the
settings, sign-in, backups and upgrades.

| Needs                     | Listens on | Keeps data in | Signs in with |
| ------------------------- | ---------- | ------------- | ------------- |
| Docker, or Node.js 22.12+ | Port 3000  | One directory | One passcode  |

## Requirements

- **Docker**, with Docker Compose 2.24 or later. `compose.yaml` marks the `.env` file as optional,
  which older versions of Compose do not understand.
- **Or Node.js 22.12 or later**, the major version in [`.nvmrc`](../.nvmrc) and in the Docker
  image. Node.js 20.19 or later works too: `package.json` asks for `^20.19.0 || >=22.12.0`, the
  versions the build's Vite 8 needs.
- **Outbound internet access.** The server makes every scan's requests itself. See
  [Where to host it](#where-to-host-it).

The server serves plain HTTP. Put it behind a reverse proxy that terminates TLS
([below](#behind-a-reverse-proxy)) before anyone signs in over a network.

## Run it with Docker

```sh
git clone <repository URL> garda
cd garda
cp .env.example .env
docker compose up -d --build
docker compose logs garda
```

There is no published image: `compose.yaml` builds one from the repository and runs it as the
container `garda`. The container:

- publishes port 3000 on the host's loopback address only (`127.0.0.1:3000`), so only a proxy on
  the same machine can reach it;
- keeps its data in the named volume `garda-data`, mounted at `/data`;
- reads `.env` if it exists;
- runs as the image's unprivileged `node` user, with a read-only root file system (`/tmp` is a
  `tmpfs`), every Linux capability dropped and `no-new-privileges` set;
- restarts unless you stop it, and reports its health from `GET /api/health` every 30 seconds,
  on the port in `PORT`.

The last command shows the server's log, with a one-time setup code when no passcode is set. See
[Signing in](#signing-in).

> [!WARNING]
> In Docker, keep `HOST=0.0.0.0` and `PORT=3000` in `.env`, as `.env.example` has them. The
> server must listen on `0.0.0.0` inside the container: with `HOST=127.0.0.1`, the published port
> leads nowhere. The published port decides who can reach it. To use another port on the host,
> change the first number in the `ports` line of `compose.yaml` (for example
> `'127.0.0.1:8080:3000'`). `compose.yaml` sets `GARDA_DATA_DIR` to `/data` itself.

## Run it from source

```sh
git clone <repository URL> garda
cd garda
npm ci
npm run build
npm start
```

`npm run build` builds the app and these docs into `dist/client`, the server into
`dist/server.mjs` and the machine agent into `dist/agent/garda-agent.mjs`. `npm start` runs
`NODE_ENV=production node dist/server.mjs`. Start it from the repository folder: it reads `.env`
from the folder it starts in and, unless you set `GARDA_DATA_DIR`, keeps its data in `./data`
there.

```text
Garda is listening on http://localhost:3000

No passcode is set yet. Open Garda and enter this one-time setup code:
    K7QM-W3XP-HN4R
(It changes every time the server starts, until a passcode is set.)
```

Always start it with `NODE_ENV=production`. Without it, the server starts in development mode,
which needs Vite and the other development dependencies. The `start` script sets the variable the
Unix way; on Windows, set `NODE_ENV=production` in the environment and run
`node dist/server.mjs`.

Once it is built, `npm prune --omit=dev` removes the build tools. The server itself needs only the
four runtime dependencies in `package.json`. Run it under your system's service manager so it
starts at boot and restarts if it stops. It stops on `SIGTERM` or `SIGINT`; see
[Stopping](#stopping).

## Settings

Every setting is an environment variable. Garda reads them from the environment or from a `.env`
file in the folder the server starts in; a variable set in the environment wins over the file.
[`.env.example`](../.env.example) lists them with notes.

| Variable              | Default   | What it does                                                                                                                                                                                                         |
| --------------------- | --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `HOST`                | `0.0.0.0` | The address the server listens on. Use `127.0.0.1` when a proxy on the same machine is the only way in (not in Docker)                                                                                               |
| `PORT`                | `3000`    | The port it listens on                                                                                                                                                                                               |
| `GARDA_DATA_DIR`      | `data`    | The [data directory](#the-data-directory), relative to the folder the server starts in. `/data` in Docker. Created if missing                                                                                        |
| `GARDA_PASSCODE`      | none      | The passcode, 10 to 200 characters. Spaces at either end are removed. When set, it replaces any passcode chosen in the browser, and no setup code is printed                                                         |
| `GARDA_PUBLIC_URL`    | none      | The address people use, such as `https://garda.example.com`. It must start with `http://` or `https://`. See [Behind a reverse proxy](#behind-a-reverse-proxy)                                                       |
| `GARDA_TRUST_PROXY`   | `0`       | `1` makes Garda read the client's address and scheme from the `X-Forwarded-For` and `X-Forwarded-Proto` headers your proxy sets. Any other value leaves this off                                                     |
| `GARDA_ALLOWED_PORTS` | none      | More ports a Website scan may reach, comma-separated. See [Website scan ports](#website-scan-ports)                                                                                                                  |
| `GARDA_ALLOWED_HOSTS` | none      | The only domains Website and Domain scans may reach, each with its subdomains, comma-separated. See [Scanning only your own sites](#scanning-only-your-own-sites)                                                    |
| `GITHUB_TOKEN`        | none      | A GitHub token for Repository and Advisories scans. See [GitHub token](#github-token)                                                                                                                                |
| `GARDA_CONTACT`       | none      | An email address or URL, cut to 120 characters, added to the User-Agent of the server's requests to OSV.dev, deps.dev, GitHub, Google Public DNS and the package registries. Some APIs ask automated clients for one |
| `NODE_ENV`            | none      | `production` serves the built app; anything else starts the development server. `npm start` and the Docker image set it to `production`                                                                              |

With `GARDA_CONTACT=security@example.com`, those requests carry
`User-Agent: Garda/1.0 (self-hosted security scanner; security@example.com)`. A Website scan
always identifies itself as `Garda/1.0 (self-hosted security scanner)`, without the contact. The
machine agent reads `GARDA_CONTACT` from the machine it runs on, for its own requests to OSV.dev
and deps.dev.

The server refuses to start when `GARDA_PASSCODE` is shorter than 10 characters or longer than
200, with "Garda could not start: GARDA_PASSCODE must be 10 to 200 characters long." in its log.

## Signing in

### The first passcode

When no passcode is set, the server makes a setup code at start and prints it to its log (the
example above). Open Garda. The page says **Set up this server**. Enter the setup code, choose a
passcode of 10 to 200 characters, enter it again, and choose **Save and sign in**.

The setup code works once. Until a passcode is set, it changes every time the server starts, so
use the newest one in the log. Only someone who can read the server's log can set the first
passcode.

With `GARDA_PASSCODE` set, there is no setup step: the page says **Sign in** and asks for that
passcode.

### Sessions

Signing in sets a cookie named `garda_session`. It lasts seven days from sign-in, is not extended
by use, survives server restarts, and is `HttpOnly` and `SameSite=Strict`. It is `Secure` when
the request came over HTTPS or `GARDA_PUBLIC_URL` starts with `https://`. The **Sign out** button
at the top right removes it from that browser. [Security and privacy](security.md) describes how
sessions are signed and when they end.

### Changing the passcode

The app has no screen for changing the passcode. Do one of these:

- **Set `GARDA_PASSCODE`** and restart the server. It replaces the saved passcode while it is set.
  This is also the quickest way back in when you have forgotten the passcode. To change it, set
  the new value and restart.
- **Choose a new one in the browser.** Stop the server, set `"passcodeHash"` to `null` in
  `workspace.json` in the data directory, and start it again. It prints a new setup code.

Setting a passcode through the setup step signs out every browser, and so does starting the
server with a different `GARDA_PASSCODE`, or moving between `GARDA_PASSCODE` and a saved
passcode. A restart with the same passcode keeps everyone signed in. To sign every browser out
without changing the passcode, stop the server, delete `session.key` from the data directory, and
start it again. Garda makes a new key, and every older cookie stops working.

## The data directory

Everything the server keeps is in one directory (`GARDA_DATA_DIR`):

| File              | What it holds                                                                                                                                                                                                                            |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `workspace.json`  | The passcode's scrypt hash, a session generation number that changes when the passcode is set, and the machine agent tokens: each one's name, system, first 10 characters, when it was made, its last use and host, and its SHA-256 hash |
| `session.key`     | The key that signs session cookies, made on first start                                                                                                                                                                                  |
| `scans/<id>.json` | One file per scan, in the format [Scan files](scan-files.md) describes                                                                                                                                                                   |
| `index.json`      | The scan list. Garda rebuilds it from `scans/` when it is missing                                                                                                                                                                        |
| `accepted.json`   | The findings someone accepted, each with what it is about, the reason and the time. See [Accepted findings](reading-a-scan.md#accepted-findings)                                                                                         |

Garda creates the directories with mode `0700` and the files with mode `0600`, and replaces a file
by writing a new one and renaming it over the old, so a file is never half-written.

It keeps 1,000 scans. Saving one more deletes one, never the scan being saved:

1. First, an earlier run of something scanned more than once: the scan an address shows, its
   newest run, stays as long as there are earlier runs to delete.
2. Only when nothing has been scanned twice, the latest scan of something.

Within each, the scan that reached the server first goes first. A scan counts from when it reached
the server, not from when it ran, so an old scan you import counts as new. In an index written
before Garda recorded arrivals, a scan counts from when it ran; an index rebuilt from `scans/`
takes each file's last change.

### Backing it up

Stop the server for a copy in which `index.json` and the scan files agree, then copy the whole
directory. With Docker:

```sh
docker compose stop garda
docker run --rm --volumes-from garda -v "$PWD:/backup" alpine tar czf /backup/garda-data.tgz -C /data .
docker compose start garda
```

`--volumes-from garda` lends the throwaway container the volumes of the container named `garda`,
which is the name `compose.yaml` gives it. From source:

```sh
tar czf garda-data.tgz -C data .
```

To restore with Docker, stop the server, empty the volume and unpack the copy into it. The last
step gives the files to the image's `node` user (user id 1000):

```sh
docker compose stop garda
docker run --rm --volumes-from garda -v "$PWD:/backup" alpine sh -c 'rm -rf /data/* && tar xzf /backup/garda-data.tgz -C /data && chown -R 1000:1000 /data'
docker compose start garda
```

A restored directory brings back the passcode, the agent tokens, every scan and the session key,
so browsers stay signed in. If you restore `scans/` alone, delete `index.json` and Garda rebuilds
the list at start.

> [!IMPORTANT]
> Keep backups as private as the server. `session.key` lets whoever holds it make a valid session
> cookie without the passcode, and the scans describe your sites, machines and dependencies.

## Behind a reverse proxy

Put a reverse proxy in front of Garda to serve it over HTTPS, and tell Garda about it in `.env`:

```sh
GARDA_PUBLIC_URL=https://garda.example.com
GARDA_TRUST_PROXY=1
```

When you run from source, also set `HOST=127.0.0.1`, so the proxy is the only way in. In Docker,
`compose.yaml` already publishes the port on `127.0.0.1` only.

The two settings do different jobs:

- `GARDA_PUBLIC_URL` is written into the machine agent you download as the address it reports
  to, it is accepted as the `Origin` of the browser's requests, and when it starts with
  `https://` it marks the session cookie `Secure` and turns on `Strict-Transport-Security`.
- `GARDA_TRUST_PROXY=1` makes Garda take the client's address from `X-Forwarded-For` and the
  scheme from `X-Forwarded-Proto`. The sign-in limits count failed attempts per client address;
  without this setting, every client has the proxy's address. Garda trusts one proxy: the
  address it uses is the one the nearest proxy added. Never set it when clients can reach Garda
  without going through your proxy, because they could then write those headers themselves.

Without them, Garda sees plain HTTP from the proxy, and the browser's requests, which carry
`Origin: https://garda.example.com`, are refused with "This request came from another site."

The proxy must:

- pass the original `Host` header, set `X-Forwarded-For` and `X-Forwarded-Proto`;
- forward WebSocket upgrades on `/api/live`, which carries the live updates. Without it, the top
  bar says **RECONNECTING** and running scans do not move until you reload. Garda pings the
  connection every 30 seconds, so a 60-second read timeout keeps it open;
- accept request bodies up to 24 MB: an import can be that large, a scan request up to 12 MB
  (a lockfile travels inside it), and a batch from the machine agent up to 8 MB;
- serve Garda at the root of its own host name. The app asks for `/api/…` and `/assets/…`, so it
  does not work under a path such as `https://example.com/garda/`.

### Caddy

```caddy
garda.example.com {
	reverse_proxy 127.0.0.1:3000
}
```

Caddy gets the certificate, passes `Host`, sets the `X-Forwarded-*` headers, forwards WebSocket
upgrades and sets no limit on request bodies, so nothing else is needed.

### nginx

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 80;
    server_name garda.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name garda.example.com;

    ssl_certificate     /etc/letsencrypt/live/garda.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/garda.example.com/privkey.pem;

    client_max_body_size 25m;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
    }
}
```

nginx needs each of these: by default it sends its own `Host`, drops the WebSocket upgrade and
refuses bodies over 1 MB.

## GitHub token

Repository and Advisories scans call `api.github.com`. Without a token, GitHub allows 60 requests
an hour from one address. A Repository scan uses three or four of them and reads the dependency
file from `raw.githubusercontent.com`, which does not count; an Advisories scan uses one. With
`GITHUB_TOKEN` set, the server's scans use the token's limit of 5,000 an hour, and a Repository
scan reads the dependency file through `api.github.com` too, with the token.

Create a [personal access token](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens)
with no scopes when you scan public repositories only. A token that can read private repositories
lets the server scan those too: their details, top-level files and dependency versions. Anyone
with the passcode can then scan them and read the results.

The token stays on the server. It is sent to `api.github.com` and nowhere else, and the browser
never sees it or learns whether one is set. Scans that run in the browser never use it.

## Website scan ports

A Website scan reaches ports 80, 443, 8080 and 8443. To allow more, list them:

```sh
GARDA_ALLOWED_PORTS=8000,9443
```

Each entry must be a number from 1 to 65535; anything else is ignored. The default ports stay
allowed. No setting lets a scan reach a private or internal address: see
[Security and privacy](security.md).

## Scanning only your own sites

A Website scan connects to the site it is given, from your server's internet address. To keep a
server from scanning anyone else's site, list your domains:

```sh
GARDA_ALLOWED_HOSTS=example.com,example.org
```

Each domain covers every name under it: `example.com` allows `www.example.com` and
`api.example.com`, and not `notexample.com`. Every other site is refused before a request goes
out, and so is an IP address, which is never on the list. The New scan dialog shows the reason:
"This server scans only example.com, example.org and their subdomains. example.net is not one of
them." A redirect to a site off the list ends the scan at that step, and a `security.txt`
redirect off the list leaves that check not checked.

Domain scans are held to the same list, although they only ask Google Public DNS and never
contact the domain. Lockfile, Package, Repository and Advisories scans are not limited: they call
the public APIs in [Security and privacy](security.md), not your sites.

A leading `*.` is read as the domain itself. An entry that is not a domain name stops the server
from starting, so a typo cannot quietly change the list. When the list is set, the server's log
names it at start.

## Stopping and upgrading

### Stopping

The server stops on `SIGTERM` or `SIGINT` (`docker compose stop` sends the first, Ctrl-C the
second), and is gone within five seconds:

- it takes no new connections, closes idle ones and closes the live updates;
- it stops the scans running on the server and saves each as failed, with the error "The server
  is shutting down." and the steps and findings it made so far. Machine scans still open are saved
  the same way, with what their agents had sent. It waits up to four seconds for those saves;
- a request that arrives meanwhile on an open connection to start a scan, from the app or from a
  machine agent, gets HTTP 503 and "Garda is shutting down. Try again in a moment."; a machine
  agent's upload gets HTTP 410 and "Garda is shutting down. The scan was saved with what reached it.", and the agent stops.

An agent still running when the server stops cannot send the rest of its scan. It finishes on the
machine and then prints "Upload failed: …". Run it again once the server is back.

### Upgrading

With Docker:

```sh
git pull
docker compose up -d --build
```

From source, rebuild and then restart the server:

```sh
git pull
npm ci
npm run build
```

Either way, the data directory carries over, and browsers stay signed in. A scan running when the
server stops, a machine scan included, is saved as failed with what it had so far (see
[Stopping](#stopping)): wait for running scans to finish, or run them again afterward.
Reload any tab that was open before the upgrade.

## Where to host it

A Website scan sends its requests from the server's own address to whatever public site the
person running it names. Those sites see your server's address and the User-Agent
`Garda/1.0 (self-hosted security scanner)`. Host Garda where that is acceptable, and give the
passcode only to people you trust to make your server contact other sites.

- **Outbound access.** The server needs HTTPS to `api.osv.dev`, `api.deps.dev`, `api.github.com`,
  `raw.githubusercontent.com` and `dns.google`, and to `registry.npmjs.org`, `crates.io`,
  `azuresearch-usnc.nuget.org` and `packagist.org` for package names as you type. Website scans
  need the allowed ports on any public address, and the server's own DNS resolver.
- **Inbound access.** Only your proxy needs to reach the server.
- **Your own network is off limits to scans.** The address guard refuses private, loopback,
  link-local and cloud metadata addresses, on every redirect too, `security.txt`'s included. It
  does not refuse the server's own public address: a scan can reach that the way anyone on the
  internet can.
- **Split DNS.** Website scans resolve names with the server's resolver. Where that resolver
  answers your public names with private addresses, as many office networks do, scans of those
  names are refused. Point the server at a public resolver, or host Garda outside that network.
- **IPv4 first.** A Website scan connects over IPv4 when the name has an IPv4 address. A site
  with only IPv6 addresses needs a server with IPv6.

## Related

- [Getting started](getting-started.md): a first scan, in the browser or on your own server.
- [Security and privacy](security.md): what each scan sends, the sign-in rules and the address
  guard.
- [Troubleshooting](troubleshooting.md): messages from the server, the proxy and the agent.
- [Machine scan](scans/machine.md): tokens and the agent that streams to your server.
