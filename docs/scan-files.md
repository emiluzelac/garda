# Scan files

A scan file is one scan saved as JSON: the scan record, with every step, check and finding and the
moment each happened. This page describes every field, how Garda stores scans, and how a file is
loaded back into Garda.

| Format | Schema      | Largest import | A server keeps |
| ------ | ----------- | -------------- | -------------- |
| JSON   | `schema: 2` | 24 MB          | 1,000 scans    |

## Getting a scan file

Open a finished or failed scan and choose **Download JSON**, the download icon in the **Trace**
panel's header, beside the status badge. It is unavailable while the scan runs. The file is named
for what was scanned and when it started, in your browser's time zone:

```text
garda-dns-example.com-2026-12-08-22-45.json
garda-npm-lodash-4.17.20-2026-12-08-22-45.json
garda-github-owner-name-2026-12-08-22-45.json
```

The machine agent writes the same record with `--out FILE`; see [Machine scan](scans/machine.md).
On a self-hosted server, `GET /api/scans/<id>` returns it too, wrapped as `{ "scan": … }`; see
[Server API](api.md).

The file holds the record exactly as Garda keeps it, indented by two spaces. Nothing is added for
the download and nothing is left out.

## An example

A domain scan of `example.com`, shortened to five of its steps. A real one records dozens.

```json
{
  "schema": 2,
  "id": "dns-mxfn9uh8-5f3c9e21",
  "title": "example.com",
  "subtitle": "DNS · 1 A · 0 AAAA · 1 MX",
  "description": "Mail authentication (SPF, DKIM, DMARC), mail transport (MTA-STS, DANE, TLS-RPT), certificate issuance (CAA), name servers and DNSSEC for example.com, read from public DNS.",
  "sourceType": "dns",
  "sourceTarget": "example.com",
  "ranOn": "browser",
  "startedAt": "2026-12-09T04:45:10.412Z",
  "durationMs": 611.42,
  "status": "finished",
  "stages": [
    { "code": "00", "label": "Scope", "description": "The domain" },
    { "code": "01", "label": "Query", "description": "The domain’s own records, over DNS-over-HTTPS (dns.google)" },
    { "code": "02", "label": "Follow", "description": "Names those records point to: SPF includes, mail and name servers, report addresses, parent domains" },
    { "code": "03", "label": "Nested", "description": "One level further: includes inside includes, and each mail server’s DANE record" },
    { "code": "04", "label": "Check", "description": "Mail, transport, certificate and DNS integrity checks" }
  ],
  "steps": [
    { "id": "s1", "parentId": null, "stage": 0, "kind": "scope", "label": "example.com", "startMs": 0, "endMs": 611.42, "status": "ok" },
    {
      "id": "s5",
      "parentId": "s1",
      "stage": 1,
      "kind": "dns",
      "label": "TXT example.com",
      "target": "dns.google/resolve?name=example.com&type=TXT",
      "startMs": 0.61,
      "endMs": 48.27,
      "status": "ok"
    },
    {
      "id": "s10",
      "parentId": "s1",
      "stage": 1,
      "kind": "dns",
      "label": "TXT _dmarc.example.com",
      "target": "dns.google/resolve?name=_dmarc.example.com&type=TXT",
      "startMs": 0.83,
      "endMs": 51.9,
      "status": "ok"
    },
    {
      "id": "s29",
      "parentId": "s5",
      "stage": 4,
      "kind": "check",
      "label": "SPF ends in -all",
      "detail": "v=spf1 include:_spf.mail.example.net -all",
      "target": "example.com",
      "startMs": 48.66,
      "endMs": 48.66,
      "status": "ok"
    },
    {
      "id": "s30",
      "parentId": "s10",
      "stage": 4,
      "kind": "check",
      "label": "DMARC policy only monitors (p=none)",
      "target": "_dmarc.example.com",
      "startMs": 52.14,
      "endMs": 52.14,
      "status": "finding"
    }
  ],
  "findings": [
    {
      "id": "f1",
      "stepId": "s30",
      "atMs": 52.14,
      "title": "example.com's DMARC policy only monitors",
      "severity": "low",
      "category": "Mail authentication",
      "description": "With p=none, receivers send reports but still deliver mail that fails authentication.",
      "evidence": "v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com",
      "remediation": "Once the reports show your own mail passes, change the policy to p=quarantine and then p=reject.",
      "target": "_dmarc.example.com",
      "confidence": "confirmed"
    }
  ],
  "checks": [
    {
      "id": "c1",
      "stepId": "s29",
      "atMs": 48.66,
      "name": "SPF ends in -all",
      "category": "Mail authentication",
      "target": "example.com",
      "status": "passed",
      "note": "v=spf1 include:_spf.mail.example.net -all"
    },
    {
      "id": "c2",
      "stepId": "s30",
      "atMs": 52.14,
      "name": "DMARC policy only monitors (p=none)",
      "category": "Mail authentication",
      "target": "_dmarc.example.com",
      "status": "failed",
      "findingId": "f1"
    }
  ]
}
```

Each check is also a step (`s29`, `s30`), drawn in the Check lane under the lookup it read. The
failed check points at its finding, and the finding points back at the check's step.

## The scan record

| Field          | Type             | Meaning                                                                                                                                        |
| -------------- | ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `schema`       | `2`              | The format version. Garda reads no other.                                                                                                      |
| `id`           | string           | The scan's id: a prefix for its type, the time the id was made in base 36, and eight hex digits. Addresses never show it.                      |
| `title`        | string           | A short name for what was scanned: the domain, the file name, `name@version`, `owner/name`, the host                                           |
| `subtitle`     | string           | A one-line summary the scanner writes, such as `DNS · 1 A · 0 AAAA · 1 MX`                                                                     |
| `description`  | string           | A sentence on what the scan covered                                                                                                            |
| `sourceType`   | string           | The scan type (below)                                                                                                                          |
| `sourceTarget` | string           | What was asked for: the URL after redirects, the file name, `npm/lodash`, `owner/name`, the domain, an ecosystem or `all ecosystems`, the host |
| `ranOn`        | string           | Where the work ran: `browser`, `server` or `agent`                                                                                             |
| `startedAt`    | string           | When the scan started, ISO 8601 in UTC                                                                                                         |
| `durationMs`   | number           | How long the scan took, in milliseconds. While it runs, the time so far.                                                                       |
| `status`       | string           | `running`, `finished` or `failed`                                                                                                              |
| `error`        | string, optional | Why a failed scan stopped, such as `The scan stopped at its 45 s time limit.`, `Canceled.` or `The server is shutting down.`                   |
| `stages`       | array            | The trace's lanes, top to bottom                                                                                                               |
| `steps`        | array            | Every step, in the order it started                                                                                                            |
| `findings`     | array            | Every finding, in the order it was found                                                                                                       |
| `checks`       | array            | Every check, in the order it was made                                                                                                          |
| `inventory`    | array, optional  | Scans that read packages: every package version checked                                                                                        |

| `sourceType`   | Scan       | Id prefix |
| -------------- | ---------- | --------- |
| `web`          | Website    | `web`     |
| `dependencies` | Lockfile   | `dep`     |
| `package`      | Package    | `pkg`     |
| `github`       | Repository | `gh`      |
| `dns`          | Domain     | `dns`     |
| `advisories`   | Advisories | `adv`     |
| `agent`        | Machine    | `agent`   |

Every time in the file other than `startedAt` is in milliseconds since the scan started, rounded
to a hundredth of a millisecond. Each one was measured as the work happened.

### Stages

| Field         | Type   | Meaning                                             |
| ------------- | ------ | --------------------------------------------------- |
| `code`        | string | The lane's two-digit number, `00` for the top lane  |
| `label`       | string | The lane's name, shown with its number on the trace |
| `description` | string | What the lane holds                                 |

### Steps

| Field      | Type             | Meaning                                                                                                          |
| ---------- | ---------------- | ---------------------------------------------------------------------------------------------------------------- |
| `id`       | string           | `s` and a number, in the order steps were opened. `s1` is the scope.                                             |
| `parentId` | string or null   | The step this one followed from: the lookup a check read, the record an include came from. `null` for the scope. |
| `stage`    | number           | The lane, as an index into `stages`                                                                              |
| `kind`     | string           | What the step did (below)                                                                                        |
| `label`    | string           | The step's name, such as `TXT _dmarc.example.com` or `GET https://example.com/`                                  |
| `detail`   | string, optional | What came back, or why it failed. On a check's step, the check's note.                                           |
| `target`   | string, optional | What the step reached: a URL, a name, a package version                                                          |
| `startMs`  | number           | When it started                                                                                                  |
| `endMs`    | number or null   | When it ended; `null` while it runs                                                                              |
| `status`   | string           | How it ended (below)                                                                                             |

| `kind`  | What the step did                                              |
| ------- | -------------------------------------------------------------- |
| `scope` | What was scanned: the root of the trace                        |
| `dns`   | A DNS lookup                                                   |
| `http`  | An HTTP request                                                |
| `tls`   | A TLS handshake                                                |
| `api`   | A call to a service's API, such as OSV.dev, deps.dev or GitHub |
| `parse` | Reading a dependency file                                      |
| `host`  | A command or a settings file on the machine the agent runs on  |
| `check` | A check, made from what earlier steps fetched                  |

| `status`  | Meaning                                                                                        |
| --------- | ---------------------------------------------------------------------------------------------- |
| `running` | Still working                                                                                  |
| `ok`      | Done                                                                                           |
| `finding` | Done, and a finding was recorded on it                                                         |
| `skipped` | Not needed or not applicable, a check that could not run, or still open when the scan finished |
| `error`   | Failed, a check that failed without a finding, or still open when the scan failed              |

A machine scan that was stopped in Garda, whose agent stopped reporting, or that was open when the
server shut down, is saved by the server from the events it had, so its steps still open are saved
as `skipped`. One saved before the agent's first upload has no steps: its `title` is the machine's
host name, its `subtitle` is `Machine agent`, and its one lane is Scope.

### Checks

A check is recorded twice: once in `checks`, and once as a step of kind `check` that starts and
ends at the same moment, because it reads data an earlier step fetched.

| Field       | Type             | Meaning                                                               |
| ----------- | ---------------- | --------------------------------------------------------------------- |
| `id`        | string           | `c` and a number, in the order checks were made                       |
| `stepId`    | string           | The check's own step                                                  |
| `atMs`      | number           | When it was made                                                      |
| `name`      | string           | The result as a line, such as `SPF ends in -all` or `No DMARC policy` |
| `category`  | string           | The group it belongs to, such as `Mail authentication`                |
| `target`    | string           | What it looked at                                                     |
| `status`    | string           | `passed`, `failed` or `not-checked`                                   |
| `note`      | string, optional | What it read, or why it failed or could not run                       |
| `findingId` | string, optional | The finding a failed check produced                                   |

A check's step takes its status from the check: `passed` makes it `ok`, `failed` makes it
`finding` (or `error` when there is no finding), and `not-checked` makes it `skipped`.

### Findings

| Field          | Type             | Meaning                                                                                       |
| -------------- | ---------------- | --------------------------------------------------------------------------------------------- |
| `id`           | string           | `f` and a number, in the order findings were recorded                                         |
| `stepId`       | string           | The step that produced it; for a check's finding, the check's step                            |
| `atMs`         | number           | When it was found                                                                             |
| `title`        | string           | One line                                                                                      |
| `severity`     | string           | `critical`, `high`, `medium` or `low`                                                         |
| `category`     | string           | The group it belongs to                                                                       |
| `description`  | string           | What the problem is and why it matters                                                        |
| `evidence`     | string           | What Garda saw                                                                                |
| `remediation`  | string           | How to fix it                                                                                 |
| `target`       | string           | What has the problem                                                                          |
| `referenceId`  | string, optional | The advisory's id, such as a CVE or GHSA id                                                   |
| `referenceUrl` | string, optional | The advisory, specification or documentation behind the finding                               |
| `cvss`         | object, optional | `version` (`3.0`, `3.1` or `4.0`), `vector` (the CVSS vector string) and `score` (0 to 10)    |
| `confidence`   | string           | `confirmed` when Garda saw it directly, `likely` when it is inferred, as from a version range |

### Inventory

Lockfile, package, repository and machine scans list every package version they checked, so a
later Advisories scan can match new advisories against them. Only finished scans count: on a
server, the newest 50 finished scans that have an inventory; in the browser, every one.

| Field       | Type   | Meaning                                                                                 |
| ----------- | ------ | --------------------------------------------------------------------------------------- |
| `ecosystem` | string | `npm`, `PyPI`, `Go`, `crates.io`, `RubyGems`, `Packagist`, `Maven` or `NuGet`           |
| `name`      | string | The package name                                                                        |
| `version`   | string | The version                                                                             |
| `basis`     | string | `exact` when pinned or locked; `lowest` or `newest` for the two ends of a version range |

## Events

A scan file holds the finished record, not the events that built it. While a scan runs, Garda
builds the record from five events, applied in order:

| Event     | Carries   | What it does                                                                        |
| --------- | --------- | ----------------------------------------------------------------------------------- |
| `begin`   | `scan`    | Starts the record: no steps yet, status `running`                                   |
| `step`    | `step`    | Adds a step, or replaces the step with the same id when it closes or gets a finding |
| `finding` | `finding` | Adds a finding, once                                                                |
| `check`   | `check`   | Adds a check, once                                                                  |
| `end`     | `scan`    | Replaces the record with the final one                                              |

A self-hosted server relays these events to the app over its live connection, and the machine
agent uploads them to the server in batches. [Server API](api.md) describes both.

## Loading a file back

Choose **New scan → Import**, drop the file on **Drop a saved scan here, or choose one**, and
choose **Import**. Garda checks the file, gives the scan a new id, and keeps it where you are: on
your server, or in this browser. Apart from what the checks below correct, everything else in the
record stays as it was, including when the scan started and where it ran.

Importing runs nothing again. Opening the imported scan replays it from the times in the file, as
with any finished scan; see [Reading a scan](reading-a-scan.md). The scan takes its address from
what was scanned, so when you already have scans of the same thing, it joins them as one more run
in start-time order.

| Outcome                           | Message                                     |
| --------------------------------- | ------------------------------------------- |
| The file is larger than 24 MB     | `<file> is 30.2 MB; the limit is 24.0 MB.`  |
| The file is not JSON              | `<file> is not JSON.`                       |
| The record is not `schema: 2`     | `This file is not a Garda scan (schema 2).` |
| `steps` or `stages` is not a list | `The scan has no steps.`                    |
| `stages` is empty                 | `The scan has no stages.`                   |
| The scan was still running        | `That scan had not finished.`               |

An imported scan with an inventory counts toward the package versions the Advisories scan
matches, like any other finished scan.

### What Garda checks in a file

Garda rebuilds the record field by field rather than trusting it. The same checks apply to every
event the machine agent sends, and to the files a server reads when it rebuilds its scan list.

- Lists stop at 12 stages, 20,000 steps, 5,000 findings, 20,000 checks and 20,000 inventory
  entries. Anything past that is dropped.
- A step, finding or check whose id is not its letter and one to seven digits (`s12`, `f3`,
  `c7`) is dropped, and so is the second item with an id already seen.
- A finding or check whose step is not in the file is dropped. A `findingId` that names no
  finding is removed. A step whose parent is not listed before it loses its parent.
- Times below zero or not numbers become 0, and no time goes past one hour. A step never ends
  before it starts. In a finished or failed scan, a step still marked `running` is closed as
  `skipped`, and a step with no end ends where it started.
- `durationMs` is at least the end of the last step. A `startedAt` that is not a date becomes
  the time of the import.
- A value outside its list falls back: kind `host`, step status `skipped`, severity `medium`,
  check status `not-checked`, confidence `confirmed`, CVSS version `3.1`, scan status `failed`,
  `sourceType` `dependencies`, `ranOn` `browser`.
- `referenceUrl` is kept only when it is an `http` or `https` address. `cvss` is kept only with a
  vector and a score from 0 to 10.
- An inventory entry needs one of the eight ecosystems, a name and a version.
- Control characters other than tab, newline and carriage return are removed from text, and text
  is cut to a fixed length:

| In               | Longest text, in characters                                                                                                                                       |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The record       | `title` 200, `subtitle` 300, `description` 1,000, `sourceTarget` 300, `error` 500                                                                                 |
| A stage          | `code` 4, `label` 40, `description` 200                                                                                                                           |
| A step           | `label` 300, `detail` 1,000, `target` 300                                                                                                                         |
| A check          | `name` 300, `category` 80, `target` 300, `note` 1,000                                                                                                             |
| A finding        | `title` 300, `category` 80, `description` 2,000, `evidence` 2,000, `remediation` 1,000, `target` 300, `referenceId` 80, `referenceUrl` 500, the CVSS `vector` 200 |
| An inventory row | `name` 214, `version` 100                                                                                                                                         |

## How Garda stores scans

### On a server

A self-hosted server keeps everything in one data directory, `./data` unless `GARDA_DATA_DIR`
names another (`/data` in the Docker image):

```text
data/
  workspace.json     the passcode hash, the session generation and agent tokens (hashed)
  session.key        the key that signs session cookies
  index.json         the scan list
  accepted.json      the accepted findings, each with its reason
  scans/
    dns-mxfn9uh8-5f3c9e21.json
    pkg-mxfnc8o6-0b7d44a9.json
```

- Each scan is one file, `scans/<id>.json`: the same record as a download, without indentation.
  It is written once, when the scan finishes or fails. Until then the scan exists only in the
  server's memory.
- When the server stops (SIGTERM or SIGINT), it ends the scans it is running and saves each as
  failed, with the error `The server is shutting down.`, machine scans still open included. It
  waits up to four seconds for those files and exits within five.
- Every file is written to a temporary name and then renamed, so a crash never leaves a
  half-written scan or list. Garda writes its files readable only by the user the server runs as
  (mode 0600) and creates its folders with mode 0700.
- `index.json` is the list the app shows. When it is missing or unreadable, the server rebuilds it
  at start from the files in `scans/`, putting each through the checks above. A file Garda cannot
  read as a scan stays where it is and is not listed.
- The server keeps 1,000 scans. Saving one more deletes an earlier run of something scanned more
  than once first, and the latest scan of something only when there are none; within each, the
  scan that reached the server first. Never the scan just saved. An imported scan counts from its
  import, not from when it ran, so an older one you import stays like a new scan.
- Deleting a scan in the app deletes its file.

### In the browser

The browser build keeps scans in the browser's IndexedDB, in a database named `garda`: the full
records in the `scans` store and the list in `summaries`. Garda sets no limit of its own; the
browser's storage quota applies, and clearing the site's data deletes them.

When the browser refuses to store a scan, the scan still ends, and the trace says why: "The
browser refused to store the scan. Its storage for this site may be full. The scan stays here
until you leave or reload this page: download it to keep a copy." Where IndexedDB is blocked
altogether, the reason reads "IndexedDB is not available, so this browser cannot keep scans. A
private window or a strict privacy setting can block it."

Scans stay where they ran. To move one between browsers, or from a browser to a server, download
it and import it there.

## Related

- [Reading a scan](reading-a-scan.md): the trace, its lanes, the replay and the findings.
- [Server API](api.md): reading, importing and deleting scans over HTTP, and the live updates.
- [Machine scan](scans/machine.md): the agent, and the file it writes with `--out`.
- [Self-hosting](self-hosting.md): the data directory and the server's settings.
