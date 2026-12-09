# Introduction

Garda is an open-source security scanner for websites, dependency files, packages, GitHub
repositories, domains and machines. It draws every request a scan makes as it happens, so each
finding arrives with the work that produced it.

## What Garda does differently

A finding in Garda is never a bare verdict. Every DNS lookup, HTTP request, TLS handshake, API
call, file read, command and check a scan makes is a step in a trace, recorded with its real start
and end time and drawn the moment it starts. Open a finding and you see what is wrong, the
evidence, how to fix it, and the chain of steps that led to it. Any saved scan replays: slow it
down, pause it or scrub through it.

Garda has no accounts and sends no telemetry. It keeps no vulnerability database of its own:
advisories come from [OSV.dev](https://osv.dev) and the
[GitHub Advisory Database](https://github.com/advisories) at the moment a scan runs, and
[deps.dev](https://deps.dev) says which published versions a version range allows and which
version a fresh install gets.

## Two ways to run it

**In the browser.** The browser build is the same app as static files. Scans run in the tab and
are kept in that browser's storage. Nothing goes to a Garda server: the requests go from your
browser straight to the public services each scan uses. The top bar says **In this browser**.

**Self-hosted.** A small Node.js server, run with Docker or Node.js. It runs every scan type, keeps
scans on disk, streams them live to every signed-in browser, and is protected by one passcode. The
top bar says **Self-hosted**.

The Website and Machine scans need the server. A browser is not allowed to read another site's
response headers or certificate, and the machine agent streams its scan to a server.

## Scan types

| Scan                              | What it looks at                                                                                                                                                                                                                                               | Runs in                              |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------ |
| [Website](scans/website.md)       | A public website: its DNS, TLS certificate and versions, redirects to HTTPS, security headers, cookies, CORS and `security.txt`                                                                                                                                | Server                               |
| [Lockfile](scans/lockfile.md)     | A dependency file: every package version in it against OSV.dev, with version ranges resolved through deps.dev                                                                                                                                                  | Browser or server                    |
| [Package](scans/package.md)       | One package: every advisory on record for it, and which of them affect the version you use                                                                                                                                                                     | Browser or server                    |
| [Repository](scans/repository.md) | A public GitHub repository, or a private one on a server whose `GITHUB_TOKEN` can read it: the dependency file at its root, audited like a lockfile, and its security policy, update automation, license and archived status                                   | Browser or server                    |
| [Domain](scans/domain.md)         | A domain's public DNS: SPF, DKIM, DMARC, mail servers and encrypted delivery, name servers, CAA and DNSSEC                                                                                                                                                     | Browser or server                    |
| [Advisories](scans/advisories.md) | The 30 newest reviewed GitHub advisories, matched against the package versions your earlier scans found                                                                                                                                                        | Browser or server                    |
| [Machine](scans/machine.md)       | A machine, from the inside: listening ports, firewall, SSH server settings, disk encryption, automatic updates and pending restarts, the system's own protections (Gatekeeper, System Integrity Protection, Defender), and the dependency files under a folder | The machine, streamed to your server |

**New scan → Import** also opens a scan saved as JSON, from Garda's download button or from the
machine agent. [Scan files](scan-files.md) describes the format.

## Related

- [Getting started](getting-started.md): a first scan in the browser or on your own server.
- [Reading a scan](reading-a-scan.md): the trace, the findings, the drawer and the replay.
- [Self-hosting](self-hosting.md): Docker, Node.js, settings and the reverse proxy.
- [Security and privacy](security.md): what each scan sends, and where.
