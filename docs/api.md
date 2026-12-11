# Server API

A self-hosted Garda server answers a small JSON API under `/api` and pushes live updates over a
WebSocket. The app uses nothing else, so anything it does can be scripted. The browser build has
no server and no API: its scans run in the tab.

| Base                  | Format            | Sign-in                             | Live updates             |
| --------------------- | ----------------- | ----------------------------------- | ------------------------ |
| `/api` on your server | JSON in, JSON out | A session cookie, from the passcode | WebSocket at `/api/live` |

## Signing in

The API uses the same session as the app: a cookie named `garda_session`, which
`POST /api/session/login` sets when the passcode is right. With curl, keep it in a cookie jar:

```sh
curl -sS -c garda-cookies.txt -H 'Content-Type: application/json' \
  -d '{"passcode":"<your passcode>"}' https://garda.example.com/api/session/login
```

```json
{ "signedIn": true }
```

Then send the jar with every request:

```sh
curl -sS -b garda-cookies.txt https://garda.example.com/api/scans
```

A command line lands in your shell history. To keep the passcode out of it, write
`{"passcode":"…"}` to a file only you can read and send it with `--data-binary @login.json`.

- The session lasts seven days. The cookie is `HttpOnly` and `SameSite=Strict`, and `Secure` when
  `GARDA_PUBLIC_URL` starts with `https://`, or when `GARDA_TRUST_PROXY=1` and the proxy's
  `X-Forwarded-Proto` says `https`.
- The server keeps no list of sessions, and sessions survive a restart. Signing out clears the
  cookie where you sign out; a copy of it stays valid until it expires. Changing `GARDA_PASSCODE`
  and restarting ends every session, and so does deleting `session.key` from the data directory
  and restarting.
- A request that changes something (`POST`, `DELETE`) and carries an `Origin` header from another
  site is refused with 403. curl sends no `Origin`, so it is not affected.
- After 10 failed sign-in or setup attempts from one address in 15 minutes, or 1,000 from all
  addresses together, Garda answers 429 (`Too many attempts. Try again in 14 minutes.`, with the
  real number) and a `Retry-After` header in seconds, until the oldest attempt is 15 minutes old.
  An IPv6 address counts together with the rest of its `/64` network. A successful sign-in or
  setup clears its address's count and does not count toward the 1,000. Garda
  reads the address from `X-Forwarded-For` only when `GARDA_TRUST_PROXY=1`. The count is kept in
  memory and resets when the server restarts.

The machine agent does not sign in. It sends its agent token as `Authorization: Bearer garda_…`
to the [routes made for it](#agent-uploads) and to the agent download.

## Requests and errors

Send request bodies as JSON with `Content-Type: application/json`. Without that header the body
is read as empty. A body over its route's limit answers 413: 64 KB for setup, sign-in and making
an agent token, 12 MB for starting a scan, 24 MB for an import, and 8 MB for an agent upload.

Every error is a JSON object with one sentence in it:

```json
{ "error": "Sign in first." }
```

| Status | When                                                                                                                                                                                                      |
| ------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 400    | The request is not valid: the reason, or `The request body is not valid JSON.`                                                                                                                            |
| 401    | `Sign in first.`, a wrong passcode or setup code, or `Unknown or revoked agent token.`                                                                                                                    |
| 403    | `This request came from another site.`                                                                                                                                                                    |
| 404    | `No such endpoint.`, `No scan with that id.`, or `No open scan with that id for this token.`                                                                                                              |
| 409    | `A passcode is already set. Sign in instead.`, or `There are 50 agent tokens already. Revoke one first.`                                                                                                  |
| 410    | `This scan was stopped in Garda.`: an agent's upload to a machine scan someone stopped; `Garda is shutting down. The scan was saved with what reached it.`: an agent's upload while the server shuts down |
| 413    | `That upload is too large.`                                                                                                                                                                               |
| 429    | Too many sign-in attempts, `4 scans are already running. Wait for one to finish.`, or `This agent token already has three scans running.`                                                                 |
| 500    | `Something went wrong on the server.` The server's log has the details.                                                                                                                                   |
| 502    | A package registry did not answer the name search                                                                                                                                                         |
| 503    | `Garda is shutting down. Try again in a moment.`: a scan started, or a machine scan opened, while the server stops                                                                                        |

## Routes

| Method   | Path                           | Sign-in             | What it does                                   |
| -------- | ------------------------------ | ------------------- | ---------------------------------------------- |
| `GET`    | `/api/health`                  | No                  | Says this is a Garda server                    |
| `GET`    | `/api/session`                 | No                  | Whether you are signed in, and the setup state |
| `POST`   | `/api/session/setup`           | No                  | Sets the passcode with the one-time setup code |
| `POST`   | `/api/session/login`           | No                  | Signs in                                       |
| `POST`   | `/api/session/logout`          | No                  | Signs out                                      |
| `GET`    | `/api/scans`                   | Yes                 | Lists saved scans and running ones             |
| `GET`    | `/api/scans/<id>`              | Yes                 | One scan record                                |
| `POST`   | `/api/scans`                   | Yes                 | Starts a scan                                  |
| `POST`   | `/api/scans/import`            | Yes                 | Saves a scan file                              |
| `POST`   | `/api/scans/<id>/cancel`       | Yes                 | Stops a running scan                           |
| `DELETE` | `/api/scans/<id>`              | Yes                 | Deletes a saved scan                           |
| `GET`    | `/api/accepted`                | Yes                 | Lists accepted findings                        |
| `POST`   | `/api/accepted`                | Yes                 | Accepts a finding, with a reason               |
| `DELETE` | `/api/accepted`                | Yes                 | Reopens an accepted finding                    |
| `GET`    | `/api/packages/search`         | Yes                 | Package names as you type                      |
| `GET`    | `/api/inventory`               | Yes                 | How many package versions earlier scans found  |
| `GET`    | `/api/agents`                  | Yes                 | Lists agent tokens                             |
| `POST`   | `/api/agents`                  | Yes                 | Makes an agent token                           |
| `DELETE` | `/api/agents/<id>`             | Yes                 | Revokes an agent token                         |
| `GET`    | `/api/agents/download`         | Yes, or agent token | The machine agent, as one file                 |
| `POST`   | `/api/agent/scans`             | Agent token         | Opens a machine scan                           |
| `POST`   | `/api/agent/scans/<id>/events` | Agent token         | Sends a machine scan's events                  |
| `GET`    | `/api/live`                    | Yes                 | The live updates, as a WebSocket               |

Any other path under `/api` answers 404 with `No such endpoint.`

### Health and session

**`GET /api/health`** answers `{"ok":true,"service":"garda","version":"1.0.0"}`. The app asks it
to tell a Garda server from a static host, and the Docker image's health check calls it.

**`GET /api/session`** says where you stand:

```json
{ "signedIn": false, "setup": "done", "version": "1.0.0" }
```

`setup` is `needed` before a passcode exists, `done` once one was set in the app, and
`environment` when `GARDA_PASSCODE` sets it.

**`POST /api/session/setup`** sets the passcode on a server that has none, with the setup code the
server printed to its log when it started. The code is not case-sensitive.

```json
{ "setupCode": "ABCD-EFGH-JKLM", "passcode": "a passcode of 10 to 200 characters" }
```

It answers like login and sets the cookie. A wrong code answers 401 (`That setup code is not right.
It is printed in the server's log.`), a passcode shorter than 10 or longer than 200 characters
answers 400 (`Choose a passcode of 10 to 200 characters.`), and a server that already has a
passcode answers 409.

**`POST /api/session/login`** takes `{"passcode": "…"}`, answers `{"signedIn": true}` and sets the
cookie. A wrong passcode answers 401 with `That passcode is not right.`, or `No passcode is set
yet.` on a server still waiting for setup.

**`POST /api/session/logout`** clears the cookie and answers `{"signedIn": false}`.

### Scans

**`GET /api/scans`** lists the saved scans, newest first, and the ids of scans still running. A
machine scan is in `running` from the moment its agent opens it. A scan leaves `running` as soon
as it ends, and is in `scans` once its record is written.

```json
{
  "scans": [
    {
      "id": "dns-mxfn9uh8-5f3c9e21",
      "title": "example.com",
      "sourceType": "dns",
      "sourceTarget": "example.com",
      "ranOn": "server",
      "startedAt": "2026-12-09T04:45:10.412Z",
      "durationMs": 611.42,
      "status": "finished",
      "findingCounts": { "critical": 0, "high": 0, "medium": 0, "low": 1 },
      "acceptedCounts": { "critical": 0, "high": 0, "medium": 0, "low": 0 },
      "checkCounts": { "passed": 23, "failed": 1, "not-checked": 1 }
    }
  ],
  "running": ["pkg-mxfnc8o6-0b7d44a9"]
}
```

Each entry holds the scan record's `id`, `title`, `sourceType`, `sourceTarget`, `ranOn`,
`startedAt`, `durationMs` and `status`, described on [Scan files](scan-files.md), with
`findingCounts` by severity and `checkCounts` by status in place of the lists. `acceptedCounts`
says how many of those findings are [accepted](#accepted-findings), so the open ones are
`findingCounts` less `acceptedCounts`; a scan listed while it is still being written has no
`acceptedCounts` yet. A scan that has just ended is listed while its record is being written, as
well as after.

**`GET /api/scans/<id>`** answers `{"scan": <scan record>}`, the same record a download holds. For
a running scan, machine scans included, it is the record so far, with `status` `running`. A scan
that has just ended answers with its final record while that record is being written, so it never
reads as missing in between. An unknown id answers 404.

Until the agent's first upload, a machine scan's record is a placeholder: its `title` is the
machine's host name, its `subtitle` `Machine agent`, and its `description` `The agent opened this
scan and has not sent its first results yet.` The agent's `begin` event replaces it.

To save a scan as a file the app can import (with jq):

```sh
curl -sS -b garda-cookies.txt https://garda.example.com/api/scans/dns-mxfn9uh8-5f3c9e21 | jq .scan > scan.json
```

**`POST /api/scans`** starts a scan and answers 202 with its id as soon as it has begun:

```sh
curl -sS -b garda-cookies.txt -H 'Content-Type: application/json' \
  -d '{"type":"dns","domain":"example.com"}' https://garda.example.com/api/scans
```

```json
{ "id": "dns-mxfn9uh8-5f3c9e21" }
```

The body names the scan type and what to scan:

| `type`         | Other fields                                                                                                                                                                                    |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `web`          | `url`, up to 2,048 characters                                                                                                                                                                   |
| `dependencies` | `filename`, up to 200 characters, and `content`, the file's text, up to 8 MB                                                                                                                    |
| `package`      | `ecosystem` (`npm`, `PyPI`, `Go`, `crates.io`, `RubyGems`, `Packagist`, `Maven`, `NuGet`, in any case), `name`, up to 214 characters, and `version`, up to 100 (optional, except for Packagist) |
| `github`       | `repository`, as `owner/name` or a `github.com` URL, up to 300 characters                                                                                                                       |
| `dns`          | `domain`, a name or a pasted address, up to 300 characters                                                                                                                                      |
| `advisories`   | `ecosystem` (optional): one of the eight. Without it, or with any other value, the scan reads every ecosystem                                                                                   |

A lockfile goes in as text. With jq:

```sh
jq -Rs '{type: "dependencies", filename: "package-lock.json", content: .}' package-lock.json |
  curl -sS -b garda-cookies.txt -H 'Content-Type: application/json' --data-binary @- https://garda.example.com/api/scans
```

Garda checks the request before anything runs, and answers 400 with the reason. A missing or
unknown `type` answers `Unknown scan type.` A field that is missing, too long or not text answers
with its own message:

| Field        | Missing                      | Too long                        | Not text                         |
| ------------ | ---------------------------- | ------------------------------- | -------------------------------- |
| `url`        | `Enter a URL.`               | `The URL is too long.`          | `The URL must be text.`          |
| `filename`   | `Enter a file name.`         | `The file name is too long.`    | `The file name must be text.`    |
| `content`    | `The file is empty.`         | `The file is too large.`        | `The file must be text.`         |
| `ecosystem`  | `Choose an ecosystem.`       | `The ecosystem is too long.`    | `The ecosystem must be text.`    |
| `name`       | `Enter a package name.`      | `The package name is too long.` | `The package name must be text.` |
| `version`    | Optional                     | `The version is too long.`      | `The version must be text.`      |
| `repository` | `Enter a GitHub repository.` | `The repository is too long.`   | `The repository must be text.`   |
| `domain`     | `Enter a domain.`            | `The domain is too long.`       | `The domain must be text.`       |

The ecosystem is optional for an Advisories scan. Then the scan type checks what the field says,
with messages such as `Enter a GitHub repository as owner/name, for example expressjs/express.`
and `Private, loopback and metadata addresses cannot be scanned.` A server that sets
`GARDA_ALLOWED_HOSTS` refuses Website and Domain scans of other sites the same way:
`This server scans only example.com and their subdomains. example.net is not one of them.` A website whose name resolves to
a private address is refused inside the scan instead, which then fails. When four scans are
already running, the server answers 429 with `4 scans are already running. Wait for one to
finish.` Machine scans do not count toward the four.

To follow the scan, listen on the [live updates](#live-updates), or ask for the record until its
`status` is `finished` or `failed`:

```sh
curl -sS -b garda-cookies.txt https://garda.example.com/api/scans/dns-mxfn9uh8-5f3c9e21
```

**`POST /api/scans/import`** saves a scan file, the body being the file itself, up to 24 MB. It
answers 201 with the scan's new id. The file is checked as described on [Scan files](scan-files.md),
and a scan that was still running is refused with 400 (`That scan had not finished.`).

```sh
curl -sS -b garda-cookies.txt -H 'Content-Type: application/json' \
  --data-binary @garda-dns-example.com-2026-12-08-22-45.json https://garda.example.com/api/scans/import
```

```json
{ "id": "dns-mxfo5ruo-77e0f412" }
```

**`POST /api/scans/<id>/cancel`** stops a running scan and answers `{"canceled": true}`. The scan
is saved as `failed`, with the error `Canceled.` and what it recorded so far. For a machine scan,
the steps still running are saved as `skipped`, and the agent learns of it at its next upload
(see [Agent uploads](#agent-uploads)); one stopped before the agent's first upload is saved with no
steps. For an id that is not running, a scan that has already ended included, it answers
`{"canceled": false}`.

**`DELETE /api/scans/<id>`** deletes a saved scan and answers `{"deleted": true}`, or
`{"deleted": false}` when there is no saved scan with that id.

### Accepted findings

A finding someone has read and decided to live with is accepted, with the reason. The decision
belongs to what was scanned, not to one scan: the same finding in an earlier or later scan of the
same machine, site, repository, file or package is accepted too. Two findings are the same when
their category, title, target and reference match, whatever their ids. An accepted finding whose
severity has changed is open again.

**`GET /api/accepted`** lists every accepted finding, the newest decision first:

```json
{
  "accepted": [
    {
      "key": "/machine/build-01\ndisk\nno disk encryption found\nbuild-01\n",
      "address": "/machine/build-01",
      "title": "No disk encryption found",
      "severity": "low",
      "category": "Disk",
      "target": "build-01",
      "reason": "A build machine in a locked room; nothing is kept on it.",
      "acceptedAt": "2026-12-11T09:02:11.530Z"
    }
  ]
}
```

`referenceId` is there when the finding has one.

**`POST /api/accepted`** with `{"scanId": "...", "findingId": "...", "reason": "..."}` accepts one
finding of a saved scan and answers 201 with `{"accepted": {...}}`. The reason is required: 3 to
500 characters, stored as one line. An unknown scan or finding answers 404, a missing or too short
reason 400, and a scan that is still running or being written 409. Accepting the same finding
again replaces the reason and the time. Garda keeps 2,000 accepted findings; one more answers 409.

**`DELETE /api/accepted`** with `{"key": "..."}` reopens it and answers `{"reopened": true}`, or
`{"reopened": false}` when no accepted finding has that key.

Both send `accepted-changed` to the open pages, and a `scan-saved` for every saved scan whose
`acceptedCounts` changed.

### Package search and inventory

**`GET /api/packages/search?ecosystem=npm&q=expr`** answers up to eight package names that match,
for the New scan form:

```json
{
  "packages": [{ "name": "express", "version": "5.2.1", "description": "Fast, unopinionated, minimalist web framework", "downloads": 168000000, "period": "a month" }]
}
```

Only `npm`, `crates.io`, `NuGet` and `Packagist` have a search. Any other ecosystem, or a query
under two characters, answers an empty list. `version`, `description` and `downloads` are `null`
when the registry gives none (Packagist gives no version). `period` says what `downloads` counts:
`a month` on npm, `in 90 days` on crates.io, `in all` on NuGet and Packagist. When the registry
fails or does not answer within 6 seconds, the answer is 502 with its error, such as
`registry.npmjs.org did not answer within 6 s.`

**`GET /api/inventory`** answers `{"versions": 214, "scans": 3}`: how many distinct package
versions the newest 50 finished scans with an inventory hold, and how many scans that is. An
Advisories scan matches against these.

### Agent tokens

**`GET /api/agents`** lists the tokens, newest first:

```json
{
  "tokens": [
    {
      "id": "agt-3f9a1c0b7e24",
      "label": "build-01",
      "platform": "linux",
      "prefix": "garda_Xb9q",
      "createdAtIso": "2026-12-09T04:50:02.118Z",
      "lastSeenIso": "2026-12-09T05:02:41.903Z",
      "lastHostname": "build-01"
    }
  ]
}
```

`lastSeenIso` and `lastHostname` are `null` until an agent first opens a scan with the token, and
are updated each time it does. An open the server refuses (429 or 503) changes neither.

**`POST /api/agents`** makes a token. `label` is up to 64 characters (`This machine` when empty), and
`platform` is `linux`, `macos` or `windows`, or `any` for anything else.

```sh
curl -sS -b garda-cookies.txt -H 'Content-Type: application/json' \
  -d '{"label":"build-01","platform":"linux"}' https://garda.example.com/api/agents
```

It answers 201 with `{"token": "garda_…", "summary": {…}}`. The token is in this answer only: the
server keeps its SHA-256 hash, and lists it afterward by its first ten characters (`prefix`). A
server holds up to 50 tokens; past that, it answers 409 with `There are 50 agent tokens already.
Revoke one first.`

**`DELETE /api/agents/<id>`** revokes a token and answers `{"revoked": true}`, or `false` when no
token has that id.

**`GET /api/agents/download`** answers the machine agent as one JavaScript file,
`garda-agent.mjs`, with this server's address written into it: `GARDA_PUBLIC_URL`, or the address
the request came in on. It takes either a session or an agent token, so the machine itself can
fetch it:

```sh
curl -fsSL -o garda-agent.mjs -H "Authorization: Bearer $GARDA_AGENT_TOKEN" https://garda.example.com/api/agents/download
```

When the request carries no usable host name and `GARDA_PUBLIC_URL` is not set, it answers 400
with `Set GARDA_PUBLIC_URL: this request did not carry a usable host name.`

### Agent uploads

The machine agent uses these two routes, with its token as `Authorization: Bearer garda_…`.
[Machine scan](scans/machine.md) describes the agent itself.

**`POST /api/agent/scans`** opens a machine scan and answers 201 with `{"scanId": "agent-…"}`. The
body carries the machine's `hostname`; the first 128 characters are kept, as the token's
`lastHostname` and as the scan's title until the agent's first upload. The scan is running from
that moment: it is listed in `running`, the app shows it, and it can be stopped. A token may have
three machine scans open at once: a fourth answers 429 with
`This agent token already has three scans running.` While the server shuts down, it answers 503.

**`POST /api/agent/scans/<id>/events`** takes `{"events": [ … ]}`, a batch of the scan's events
in order (`begin`, `step`, `finding`, `check`, `end`, as on [Scan files](scan-files.md)), and
answers `{"ok": true}`. The server reads the first 2,000 events of a batch, checks each one,
drops those it cannot use and those that come before `begin`, and relays the rest to the app.
The `end` event saves the scan, as type `agent`, run by `agent`, under the id the server gave it;
anything after it in the batch is ignored. A scan id that is not open for this token answers 404.
A scan that gets no upload for 10 minutes, counted from its opening or its last upload, is saved
as failed, with the error `The agent stopped reporting.` When the server shuts down, it saves
every open machine scan as failed, with the error `The server is shutting down.`, and answers an
upload that arrives meanwhile with 410 and `Garda is shutting down. The scan was saved with what reached it.`

When someone stops a machine scan in the app, the server saves it at once and answers the
agent's next upload with 410 and `This scan was stopped in Garda.` It gives that answer for 10
minutes, and only to the token that opened the scan; any other token gets 404. The agent stops
when it sees 410.

## Live updates

The app follows scans over a WebSocket at `/api/live`. The server accepts the connection only when
the request carries a valid session cookie and an `Origin` header that is this server's own
address: `GARDA_PUBLIC_URL`, or the scheme and `Host` the request came in on. Otherwise it answers
`401 Unauthorized` and closes.

The server sends JSON text messages and reads nothing from the client; a client message over
4,096 bytes closes the connection. It pings every 30 seconds and drops a client that has not
answered the previous ping.

| `type`             | Fields                          | Sent                                                                                                                      |
| ------------------ | ------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `hello`            | `running`: scan records         | First, with every scan in progress as far as it has got                                                                   |
| `scan-events`      | `scanId`, `events`: scan events | While a scan runs: every 50 ms for a scan on this server; for a machine scan, when its agent opens it and with each batch |
| `scan-saved`       | `summary`: the scan's summary   | When a scan finishes or fails and is saved, when a scan is imported, and when its accepted count changes                  |
| `scan-deleted`     | `scanId`                        | When a scan is deleted                                                                                                    |
| `agents-changed`   | none                            | When a token is made or revoked, or an agent opens a scan                                                                 |
| `accepted-changed` | none                            | When a finding is accepted or reopened                                                                                    |

```json
{
  "type": "scan-events",
  "scanId": "dns-mxfn9uh8-5f3c9e21",
  "events": [
    {
      "type": "step",
      "step": {
        "id": "s5",
        "parentId": "s1",
        "stage": 1,
        "kind": "dns",
        "label": "TXT example.com",
        "target": "dns.google/resolve?name=example.com&type=TXT",
        "startMs": 0.61,
        "endMs": 48.27,
        "status": "ok"
      }
    }
  ]
}
```

To follow one scan, start from its record in `hello` (or from `GET /api/scans/<id>`) and apply its
events in order. A scan that starts after you connect arrives as a `begin` event, which holds its
first record. A machine scan sends two: one with the placeholder record when its agent opens it,
and then the agent's own, which replaces it. A `step` replaces the step with the same id or adds
it, and a `finding` or `check` is added unless its id is already there. The `end` event is not
relayed. When `scan-saved` arrives, fetch the final record with `GET /api/scans/<id>`.

While 8 MB or more is waiting to go to a client, the server drops messages to it. A client that
reconnects gets a fresh `hello`. The app reconnects on its own, after 1 second and then twice as
long each time, up to 32 seconds, and shows **RECONNECTING** in the top bar meanwhile.

To watch the messages from a terminal, run this in a Garda checkout, where the `ws` package is
installed, after signing in with curl as above:

```sh
export GARDA_URL=https://garda.example.com
export GARDA_SESSION="$(awk '$6 == "garda_session" { print $7 }' garda-cookies.txt)"
node --input-type=module -e '
import WebSocket from "ws";
const base = new URL(process.env.GARDA_URL);
const socket = new WebSocket(new URL("/api/live", base.href.replace(/^http/, "ws")), {
  headers: { Origin: base.origin, Cookie: `garda_session=${process.env.GARDA_SESSION}` },
});
socket.on("message", (data) => console.log(data.toString()));
'
```

## Related

- [Scan files](scan-files.md): every field of the scan record and its events.
- [Self-hosting](self-hosting.md): the server's settings, `GARDA_PUBLIC_URL` and the reverse proxy.
- [Security and privacy](security.md): the passcode, sessions and what the server sends out.
- [Machine scan](scans/machine.md): the agent that uses the upload routes.
