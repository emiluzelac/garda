# Getting started

Run a first scan in the browser or on your own Garda server, then find your way around: scan
addresses, the scan picker, downloading and deleting scans, and where each mode keeps them.

## A first scan in the browser

1. Open Garda's browser build. The top bar says **In this browser**, and until you have scanned
   something the page says "Run your first scan".
2. Choose **New scan**. Beside its title, the dialog says "runs in this browser".
3. Pick a type, fill in what it asks for, and choose **Start scan**.

The trace starts drawing at once, and the findings list fills while the scan runs. The scan joins
the scan picker as it starts, and is saved in this browser when it ends.

In the browser, **Website** and **Machine** read "Needs a Garda server" and cannot be picked.
**Advisories** stays off, reading "Needs package versions from earlier scans", until a Package,
Lockfile, Repository or Machine scan kept here has found package versions for it to match.

To serve the browser build yourself, run `npm run build:demo` and put what it writes to
`dist/demo` on any static host that answers `index.html` for the [scan addresses](#scan-addresses)
below.

## A first scan on your own server

You need Docker. From the folder that holds Garda's source:

```sh
docker compose up -d --build
docker compose logs garda
```

`compose.yaml` publishes the server on `127.0.0.1:3000` only, so open `http://localhost:3000` on
the same machine. With no passcode set, the log shows a one-time setup code:

```text
No passcode is set yet. Open Garda and enter this one-time setup code:
    K7QM-3WTP-9HZA
(It changes every time the server starts, until a passcode is set.)
```

Garda opens on **Set up this server**. Enter the code, choose a passcode of 10 to 200 characters,
type it again, and choose **Save and sign in**. The code works once. To set the passcode in advance
instead, copy `.env.example` to `.env` and fill in `GARDA_PASSCODE` before you start the server.
A passcode set there must also be 10 to 200 characters long, or the server does not start:

```text
Garda could not start: GARDA_PASSCODE must be 10 to 200 characters long.
```

Once you are signed in, the top bar says **Self-hosted**, and **New scan** says "runs on this
server" and offers every type, Advisories once an earlier scan has found package versions. Scans
are kept in the `garda-data` volume.

[Self-hosting](self-hosting.md) covers the rest: running with Node.js instead of Docker, the
settings, and putting Garda behind a reverse proxy so other machines can reach it.

## What each scan asks for

| Type       | What you give it                                                                                                                      |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Website    | An address such as `https://example.com`. Public addresses only, on port 80, 443, 8080 or 8443 unless `GARDA_ALLOWED_PORTS` adds more |
| Lockfile   | A dependency file, dropped on the dialog or chosen, up to 8 MB                                                                        |
| Package    | An ecosystem, a package name and a version. Leave the version empty for the current one, except on Packagist, which needs a version   |
| Repository | `owner/name` or a `github.com` address                                                                                                |
| Domain     | A domain such as `example.com`                                                                                                        |
| Advisories | One ecosystem, or **Every ecosystem**                                                                                                 |
| Machine    | A name and system for the machine. Garda makes a token for it and shows the commands to run there                                     |
| Import     | A scan saved as JSON, up to 24 MB                                                                                                     |

For npm, crates.io, NuGet and Packagist, matching package names appear as you type. Each scan's
page says what it checks; see the [Introduction](README.md) for the list.

A running scan has a **Stop** button in the trace's header. A stopped scan is kept, marked
FAILED with the reason "Canceled.", with everything it recorded up to then. Stop works on a machine
scan too, from the moment the agent opens it: Garda keeps what the agent has sent, and the agent
ends the next time it reports, which it does every 300 ms while it has something new.

## Scan addresses

A scan's address names what was scanned, never an internal id. You can bookmark it, share it, or
type it.

| Scan       | Address                                                                 |
| ---------- | ----------------------------------------------------------------------- |
| Website    | `/web/example.com`, `/web/example.com/login`                            |
| Lockfile   | `/lockfile/package-lock.json`                                           |
| Package    | `/npm/express@5.1.0`, `/pypi/requests@2.32.3`, `/npm/@scope/name@1.2.3` |
| Repository | `/github/owner/name`                                                    |
| Domain     | `/dns/example.com`                                                      |
| Advisories | `/advisories`, `/advisories/npm`                                        |
| Machine    | `/machine/build-server`, named for the machine's host name              |

Package addresses start with the ecosystem: `npm`, `pypi`, `go`, `crates`, `rubygems`,
`packagist`, `maven` or `nuget`, and end with the version that was checked. Names compare without
regard to case.

When the same thing was scanned more than once, the newest scan owns the bare address, and
`?run=N` picks an earlier one, counting from the oldest: `/dns/example.com?run=1` is the first
scan of `example.com` still kept. Start a new scan of the thing on screen and it takes the bare
address. Run numbers count the scans kept where you are, so deleting one renumbers the later ones.

Scans stay where they ran. Open an address where no scan of it is kept and Garda says so ("No scan
of the domain example.com here yet") and offers **Scan it now**. It cannot offer that for a
lockfile or a machine, which need something only you have, for a website in the browser, or for
the advisory feed before earlier scans have found package versions. A package address without a
version, such as `/npm/express`, offers a scan of the current version.

## The scan picker

The list at the top left holds every scan kept here, newest first. Each entry gives the scan's
title, its type and when it started, in your browser's date format, with "· running" or "· failed"
added when that applies: `example.com · Domain · Dec 9, 02:30 PM`. The type is one of Website,
Lockfile, Package, Repository, Domain, Advisories or Machine, the names **New scan** uses.

Choosing a scan opens it and changes the address. The browser's Back and Forward move between the
scans you opened. When the list is empty it says "No scans yet".

## Downloading a scan

**Download JSON**, in the trace's header, saves the whole scan: every step, check and finding,
with their times. The file is named for what was scanned and when it started, in your local time,
for example `garda-dns-example.com-2026-12-09-14-30.json`. The button is off while the scan runs.

A downloaded scan opens again under **New scan → Import**, in this mode or the other one.
[Scan files](scan-files.md) describes the format.

## Deleting a scan

**Delete**, beside the download button, asks "Delete this scan?" and then removes the scan and
its trace from this server or this browser. It cannot be undone, so download the scan first if
you may want it back. The button is off while the scan runs.

## Where scans are kept

|                    | In this browser                                                       | Self-hosted                                                                                                                          |
| ------------------ | --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| Where              | This browser's IndexedDB, for this site                               | One JSON file per scan in the server's data folder: the `garda-data` volume in Docker                                                |
| Who sees them      | Only this browser                                                     | Everyone signed in to the server                                                                                                     |
| A scan in progress | Saved when it ends. Closing or reloading the tab before then loses it | Runs on the server, and keeps running when you close the tab                                                                         |
| How many           | No limit set by Garda                                                 | 1,000. Saving one more deletes an older run of something scanned more than once first; [Self-hosting](self-hosting.md) has the order |

Clearing this site's data in the browser deletes the scans kept there. To move a scan between
browsers or servers, download it and import it.

### When the browser cannot keep scans

When the browser blocks Garda's storage, the page says "Scans could not be loaded", gives the
reason, and offers **New scan**: scans still run, but none can be kept. When a scan cannot be
saved, it still ends, and a note under the trace's header gives the reason, followed by "The scan
stays here until you leave or reload this page: download it to keep a copy." The reasons:

| Message                                                                                                                     | What it means                                                           |
| --------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| "IndexedDB is not available, so this browser cannot keep scans. A private window or a strict privacy setting can block it." | The browser has no IndexedDB for this site, or will not open it         |
| "The browser refused to store the scan. Its storage for this site may be full."                                             | The browser would not save the scan; a full storage quota is one cause  |
| "The browser refused to delete the scan."                                                                                   | Shown in the **Delete** dialog when the browser would not remove a scan |

## The top bar

From left to right: the scan picker, **New scan**, Garda's logo, then:

- **The mode chip.** **Self-hosted** when a Garda server runs the scans, **In this browser** when
  the browser does. It is hidden on screens 760 pixels wide or narrower.
- **● LIVE** while the page receives scan updates. On a server, **RECONNECTING** means the
  connection dropped and Garda is trying again.
- The time, hidden on screens from 761 to 999 pixels wide.
- **Docs**, a book icon that opens these pages, and on a server **Sign out**.

## Related

- [Reading a scan](reading-a-scan.md): the trace, the findings, the drawer and the replay.
- [Self-hosting](self-hosting.md): the full server setup and every setting.
- [Scan files](scan-files.md): the JSON a download holds, and what an import accepts.
- [Troubleshooting](troubleshooting.md): when a scan or the server does not do what you expect.
