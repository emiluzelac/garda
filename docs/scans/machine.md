# Machine scan

A machine scan runs Garda's agent on the machine itself. It reads the listening ports, firewall,
SSH server settings, disk encryption and updates, audits the dependency files under a folder, and
streams the scan to your Garda server. It changes nothing.

| Runs in                              | Address             | Takes             | Sends                                                                                         |
| ------------------------------------ | ------------------- | ----------------- | --------------------------------------------------------------------------------------------- |
| The machine, streamed to your server | `/machine/build-01` | At most 5 minutes | The scan to your Garda server; package names and versions to `api.deps.dev` and `api.osv.dev` |

## Running it

Machine scans need a [self-hosted](../self-hosting.md) Garda server. In the browser build, the
**Machine** tile reads "Needs a Garda server".

### Make a token

Choose **New scan → Machine**. Enter a name for the machine ("Machine name, e.g. build server"),
choose its system (**Any system**, **Linux**, **macOS** or **Windows**) and choose **Make a
token**. The system only decides which commands Garda shows you: PowerShell for Windows, a POSIX
shell for the others. Nothing ties a token to one machine or one system.

Garda shows the token once, with the commands to run: "Run these on build server. The token is
shown only now: Garda keeps a hash of it. The agent needs Node.js 20.10 or later and sends nothing
but the scan." **Copy the commands** and **Copy the token** put them on the clipboard; **Make
another** goes back to the form for the next machine.

### Run the agent

On the machine, with Node.js 20.10 or later installed, run the three commands Garda showed. They
take this shape:

```sh
export GARDA_AGENT_TOKEN=garda_…
curl -fsSL -o garda-agent.mjs \
  -H "Authorization: Bearer $GARDA_AGENT_TOKEN" \
  https://garda.example.com/api/agents/download
node garda-agent.mjs --dir ~/projects
```

On Windows, in PowerShell:

```text
$env:GARDA_AGENT_TOKEN = "garda_…"
Invoke-WebRequest -OutFile garda-agent.mjs `
  -Headers @{ Authorization = "Bearer $env:GARDA_AGENT_TOKEN" } `
  https://garda.example.com/api/agents/download
node garda-agent.mjs --dir $HOME\projects
```

The download address in them is the one your browser has Garda open on. Change `--dir` to the
folder whose dependency files you want audited.

The download answers to the token, or to a signed-in browser (**Download the agent file**, under
the list of machines). The file is the same for every token. The server writes its own address
into it: `GARDA_PUBLIC_URL` when it is set, otherwise the address the download request came in on.
When that address is not usable, the download answers "Set GARDA_PUBLIC_URL: this request did not
carry a usable host name."

The agent prints a line when it starts and a summary when it ends:

```text
Garda agent 1.0.0: scanning build-01, Linux 6.8.0-45-generic (x64)
Done in 6.2 s: 41 checks, 3 findings (0 critical, 1 high, 1 medium, 1 low).
Open it in Garda: https://garda.example.com/machine/build-01
```

The scan appears in Garda as running from the moment the agent opens it, titled with the
machine's name. Until the agent's first upload replaces it, its record holds only the subtitle
"Machine agent" and the description "The agent opened this scan and has not sent its first results
yet." Then every signed-in browser sees its steps arrive, and the server saves it when the agent
sends the last one. Its address is `/machine/<host name>`, which opens the newest scan of that
machine.

The agent exits with 2 when an option is wrong, and prints the usage. When the server refuses to
open a scan, the agent prints why and exits with 1 without retrying, for example
"garda-agent: This agent token already has three scans running." When the server cannot be reached
or answers with an error of its own (HTTP 500 and up), the agent tries three times in all before
it gives up the same way: "garda-agent: The server answered 500: Something went wrong on the
server."

### Options

```text
--dir PATH      Folder whose dependency files to audit (default: the current folder)
--server URL    Your Garda server (default: the one this file came from)
--out FILE      Also save the scan as JSON (Garda can import it)
--no-upload     Run locally only; needs --out
--token TOKEN   Agent token (prefer the GARDA_AGENT_TOKEN variable: arguments show in ps)
```

With `--no-upload` the agent needs no token and no server. It writes the scan to the `--out` file
(a new file is readable by your user only) and still asks deps.dev and OSV.dev about the packages
it finds. Open the file in any Garda, the browser build included, with **New scan → Import**.
[Scan files](../scan-files.md) describes the format.

### What it needs

Node.js 20.10 or later, and nothing else. The download is one file: the agent's source, the parts
of Garda it shares (the dependency file reader and the OSV.dev and deps.dev lookups) and the
libraries they use, bundled by [`scripts/build-server.mjs`](../../scripts/build-server.mjs). You
can read the source before you run it: [`src/agent/main.ts`](../../src/agent/main.ts),
[`src/agent/listeners.ts`](../../src/agent/listeners.ts) and
[`src/agent/upload.ts`](../../src/agent/upload.ts).

It runs as the user who starts it, needs no administrator rights, installs nothing and starts no
service. It runs once and exits. The only file it writes is the one you name with `--out`.

A few readings need more than an ordinary user has:

- **Linux, with no firewall service active:** reading the loaded nftables or iptables rules needs
  root.
- **SSH settings:** files that `sshd_config` includes and only root can read.
- **Process names:** on Linux and macOS, ports opened by other users show no process name.
- **Windows:** the BitLocker state needs an administrator prompt.

`sudo` drops environment variables, so pass the token on:

```sh
sudo --preserve-env=GARDA_AGENT_TOKEN node garda-agent.mjs --dir ~/projects
```

### What it runs

Each command has 8 seconds and 4 MB of output. All of them only read.

| Reads             | Linux                                                                                                                                                                                                                                                   | macOS                                                              | Windows                                                             |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ | ------------------------------------------------------------------- |
| Listening ports   | `ss -tlnpH`, or `netstat -tln` when `ss` fails                                                                                                                                                                                                          | `netstat -anp tcp`, and `lsof -iTCP -sTCP:LISTEN -nP` for names    | `netstat -ano`, and `tasklist /fo csv /nh` for names                |
| Firewall          | `systemctl is-active ufw firewalld nftables`; when none is active and the agent runs as root, `nft list ruleset`, or `iptables -S INPUT` when that prints nothing                                                                                       | `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` | `netsh advfirewall show allprofiles state`                          |
| SSH server        | `/etc/ssh/sshd_config` and the files it includes                                                                                                                                                                                                        | The same                                                           | Not read                                                            |
| Disk encryption   | `lsblk -rno TYPE,MOUNTPOINT`                                                                                                                                                                                                                            | `fdesetup status`                                                  | `manage-bde -status C:`                                             |
| System protection | Not read                                                                                                                                                                                                                                                | `csrutil status`, `spctl --status`                                 | `(Get-MpComputerStatus).RealTimeProtectionEnabled`, in `powershell` |
| Updates           | `/var/run/reboot-required`, `/var/run/reboot-required.pkgs`, `/etc/apt/apt.conf.d/20auto-upgrades`; when there is no `reboot-required`, whether `/usr/share/update-notifier/notify-reboot-required` exists, then the hooks in `/etc/kernel/postinst.d/` | Not read                                                           | Not read                                                            |
| Dependencies      | The dependency files under `--dir`                                                                                                                                                                                                                      | The same                                                           | The same                                                            |

## What Garda looks up

The agent records its commands, file reads and requests as steps in the trace, in six lanes:

| Lane        | What it holds                                                                                                                                       |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Scope**   | The machine: its host name and system                                                                                                               |
| **Inspect** | Each command, labeled with the command itself (`ss -tlnpH`); each settings file read (`Read /etc/ssh/sshd_config`); the search for dependency files |
| **Parse**   | Each dependency file found under the folder                                                                                                         |
| **Resolve** | For each package given as a range, the versions published on deps.dev                                                                               |
| **Query**   | OSV.dev: every package version, then each advisory found, once                                                                                      |
| **Check**   | The checks below                                                                                                                                    |

A few reads happen inside the step that needs them, without a step of their own: `lsof` and
`tasklist`, which only add process names, the files `sshd_config` includes,
`/var/run/reboot-required.pkgs`, and the files that show what writes `/var/run/reboot-required`.

The agent runs the commands one after another, then reads the dependency files one at a time. Its
steps are timed on the machine, and the scan's **Duration** tile says "measured by the agent".

## Checks

Each check passes, fails with a finding, or is marked not checked with the reason. A finding has a
severity, the evidence Garda saw, and how to fix it. The sections below list every outcome.

### Listening ports

Garda reads which TCP ports listen and on which address. A port bound to an address that starts
with `127.`, to `::1` or to `localhost` takes connections from this machine only; any other
address, including `0.0.0.0` and `::`, takes them from the network. IPv4 and IPv6 sockets on the
same port are one check, and a port with any socket on a network address counts as open to it.

| Outcome                                                                                                                                                                     | Result              |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------- |
| A port listens on this machine only                                                                                                                                         | Passed              |
| A port not named below listens on a network address                                                                                                                         | Passed, with a note |
| Telnet (23), the Docker API without TLS (2375) or Redis (6379) listens on a network address                                                                                 | Critical            |
| FTP (21), etcd (2379), MySQL (3306), PostgreSQL (5432), VNC (5900), CouchDB (5984), Elasticsearch (9200), Memcached (11211) or MongoDB (27017) listens on a network address | High                |
| NetBIOS (139), SMB file sharing (445) or Remote Desktop (3389) listens on a network address                                                                                 | Medium              |
| Neither `ss` nor `netstat` answered                                                                                                                                         | Not checked         |

Garda reads the address a service is bound to, not whether a firewall lets connections through,
and each finding says so.

**A sensitive port on a network address.** Bind the service to `127.0.0.1` if only this machine
uses it, or let only the hosts that need it through the firewall. Most services have one setting
for this:

```text
Redis       redis.conf         bind 127.0.0.1
PostgreSQL  postgresql.conf    listen_addresses = 'localhost'
MySQL       my.cnf [mysqld]    bind-address = 127.0.0.1
Docker      a published port   -p 127.0.0.1:6379:6379
```

Telnet and FTP send passwords unencrypted: turn them off and use SSH and SFTP. The Docker API on
port 2375 gives whoever reaches it control of Docker and the machine: remove the `tcp://` listener,
or reach Docker over SSH.

### Firewall

| Outcome                                                                                    | Result                                         |
| ------------------------------------------------------------------------------------------ | ---------------------------------------------- |
| Linux: a ufw, firewalld or nftables service is active                                      | Passed                                         |
| Linux, as root: the loaded rules drop incoming connections by default                      | Passed                                         |
| Linux, as root: no rule drops incoming connections by default                              | Medium                                         |
| Linux, not root, and no firewall service is active                                         | Not checked                                    |
| macOS: the Application Firewall is on                                                      | Passed                                         |
| macOS: it is off                                                                           | Medium                                         |
| Windows: Defender Firewall is on for every profile                                         | Passed                                         |
| Windows: it is off for a profile                                                           | Medium, or High when the Public profile is off |
| macOS or Windows: the answer could not be read (on Windows, a language other than English) | Not checked                                    |

On Linux as root, "drop by default" means an nftables input chain with `policy drop`, or
`iptables -P INPUT DROP`.

**Linux.** With no firewall, every listening port is reachable from the network. Turn on ufw
with a default of deny, allowing SSH first so you keep your session:

```sh
sudo ufw default deny incoming && sudo ufw allow ssh && sudo ufw enable
```

Or give your nftables input chain a policy of `drop`.

**macOS.** Any app that opens a port can be reached from the same network, public Wi-Fi
included. Turn the firewall on in System Settings → Network → Firewall.

**Windows.** With a profile off, every listening service is reachable on networks of that type.
Turn the firewall on for every profile in Windows Security → Firewall & network protection.

### SSH server

This check runs on Linux and macOS when `/etc/ssh/sshd_config` exists and the agent can read it;
when it cannot, the Read step says "Not present." or "Permission denied: run as root to read it."
Garda reads the file the way `sshd` does: the first value of a setting wins, and `Include` files
are read where they appear. It stops at the first `Match` block. "From the network" below means
something listens on port 22 on a network address.

| Outcome                                                                                        | Result                                              |
| ---------------------------------------------------------------------------------------------- | --------------------------------------------------- |
| `PermitRootLogin` is anything but `yes`, or not set (OpenSSH's default is `prohibit-password`) | Passed                                              |
| `PermitRootLogin yes`                                                                          | Medium, or High when port 22 is open to the network |
| Port 22 is not open to the network                                                             | Passed (password logins)                            |
| `PasswordAuthentication no`                                                                    | Passed                                              |
| `PasswordAuthentication yes`, or not set (OpenSSH's default is `yes`)                          | Low                                                 |
| An included file the agent cannot read may set the value                                       | Not checked                                         |

**Root signs in with a password.** Password guessing against root is the most common attack on
SSH, and a right guess owns the machine. Set `PermitRootLogin no`, or `prohibit-password` to keep
key logins for root.

**Password logins.** Passwords can be guessed; keys cannot. Once every user has a key, set
`PasswordAuthentication no`.

Because the first value wins, a line at the end of `sshd_config` does not override one in an
included file. Many systems include `/etc/ssh/sshd_config.d/*.conf` at the top, and cloud images
often put a file there that sets `PasswordAuthentication`. Put your settings in a file that sorts
first, such as `/etc/ssh/sshd_config.d/00-hardening.conf`. Check the values `sshd` will use, then
reload the SSH service:

```sh
sudo sshd -T | grep -Ei '^(permitrootlogin|passwordauthentication) '
```

**Not checked.** The agent could not read an included file that comes before the setting, so it
does not guess. Run it as root.

### Disk encryption

| Outcome                                                                           | Result      |
| --------------------------------------------------------------------------------- | ----------- |
| Linux: a LUKS volume is in use (a `crypt` device in `lsblk`)                      | Passed      |
| Linux: none                                                                       | Low         |
| macOS: FileVault is on                                                            | Passed      |
| macOS: FileVault is off                                                           | High        |
| Windows: BitLocker protects C:                                                    | Passed      |
| Windows: BitLocker is off on C:                                                   | High        |
| macOS or Windows: no readable answer (`manage-bde` needs an administrator prompt) | Not checked |

On Linux, when `lsblk` prints nothing, there is no check.

**Not encrypted.** Anyone who gets hold of the disk can read every file on it. On a Mac, turn on
FileVault in System Settings → Privacy & Security. On Windows, turn on BitLocker or Device
Encryption for C:. On Linux, LUKS full-disk encryption is chosen when the system is installed, so
plan it for the next install; a server in a locked room may accept the Low finding, a laptop
should not.

### System protection

On macOS, System Integrity Protection and Gatekeeper. On Windows, Microsoft Defender's real-time
protection.

| Outcome                                                                  | Result      |
| ------------------------------------------------------------------------ | ----------- |
| macOS: System Integrity Protection is on                                 | Passed      |
| macOS: System Integrity Protection is off                                | High        |
| macOS: Gatekeeper checks downloaded apps                                 | Passed      |
| macOS: Gatekeeper is off                                                 | Medium      |
| Windows: Defender real-time protection is on                             | Passed      |
| Windows: Defender real-time protection is off                            | High        |
| No readable answer (on Windows, another antivirus product may be active) | Not checked |

**System Integrity Protection off.** Malware running as an administrator can then change
protected system files and hide there. Restart into Recovery and run `csrutil enable`.

**Gatekeeper off.** Apps from anywhere open without a check of their signature or notarization:

```sh
sudo spctl --master-enable
```

**Real-time protection off.** Files are not scanned as they are opened or downloaded. Turn it on
in Windows Security, or check that another antivirus product is active.

### Updates

On Linux, Garda reads the files Debian and Ubuntu keep for updates. A pending restart shows as
`/var/run/reboot-required`, but only where something on the machine writes that file:
update-notifier (`/usr/share/update-notifier/notify-reboot-required`) or a kernel hook in
`/etc/kernel/postinst.d/` that mentions `reboot-required`, such as unattended-upgrades'.

| Outcome                                                                      | Result      |
| ---------------------------------------------------------------------------- | ----------- |
| `/var/run/reboot-required` is absent, and something on the machine writes it | Passed      |
| Installed updates wait for a restart (`/var/run/reboot-required` exists)     | Low         |
| `/var/run/reboot-required` is absent, and nothing on the machine writes it   | Not checked |
| `20auto-upgrades` sets `APT::Periodic::Unattended-Upgrade "1"`               | Passed      |
| `20auto-upgrades` exists without it                                          | Low         |

The check that cannot see a restart is named "Updates waiting for a restart", with the note
"Nothing on this machine writes /var/run/reboot-required, so a pending restart cannot be seen.
Debian and Ubuntu write it with update-notifier or unattended-upgrades." When `20auto-upgrades` is
absent, there is no check.

**A restart is waiting.** Until it happens, the old versions of the updated packages keep running,
often the kernel. The evidence names up to 12 of them. Restart at a convenient time.

**No automatic security updates.** Fixes for known vulnerabilities wait until someone installs
them by hand:

```sh
sudo dpkg-reconfigure -plow unattended-upgrades
```

### Dependencies

The agent looks for dependency files under `--dir`, down to four folders below it, and audits up
to 100 of them. It searches level by level, the folders nearest `--dir` first, so a deep folder
with a great many entries cannot keep it from the files near the top. It skips folders whose names
start with a dot and these:

```text
node_modules, .git, vendor, target, dist, build, .venv, venv, __pycache__, .next, .cache,
coverage, .tox, .terraform, Library
```

It reads `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`,
`package.json`, `requirements*.txt` and `requirements*.in`, `Pipfile.lock`, `poetry.lock`,
`uv.lock`, `go.mod`, `Cargo.lock`, `Cargo.toml`, `Gemfile.lock` and `composer.lock`. Where a
folder holds both, it reads the lockfile and skips the manifest: `package.json` beside an npm,
pnpm, Yarn or Bun lockfile, `Cargo.toml` beside `Cargo.lock`. Files over 8 MB are skipped.

A workspace counts as one project. When a folder holds an npm, pnpm, Yarn or Bun lockfile and
names its members (`packages:` in `pnpm-workspace.yaml`, or `workspaces` in its `package.json`),
the agent skips each member's own `package.json`: the lockfile at the top pins what the member
installs, and the member's ranges alone would be judged as if nothing pinned them. The search's
step counts them: "4 found; 9 package.json files covered by a workspace lockfile". A
`package.json` under that folder that is not a member is still read.

Each file gets the same checks as a [lockfile scan](lockfile.md), and each finding's evidence names
the file, relative to `--dir`.

| Outcome                                                                 | Result                                 |
| ----------------------------------------------------------------------- | -------------------------------------- |
| A package version with no known advisory                                | Passed                                 |
| An exact version that an advisory affects                               | The advisory's severity, confirmed     |
| A range whose lowest or newest allowed version is affected              | The advisory's severity, marked likely |
| A version Garda cannot look up (`*`, `latest`, a git URL, a local path) | Not checked                            |
| A range that no published version fits                                  | Not checked                            |
| No dependency files under the folder                                    | Not checked                            |

The search's step says how many files it found ("3 found"), with "(stopped at the limit)" when it
reached 100 files or 200,000 folder entries. Symbolic links inside the folder are not followed. A
file the agent cannot read gives no checks; its Parse step says why, for example "Larger than
8 MB; skipped." The check "Dependencies: no dependency files found" comes
with the note "Pass --dir to point the agent at a project."

The [lockfile scan](lockfile.md) page explains severities, confirmed and likely findings, and how
to fix each.

## Stopping and revoking

**Stopping a scan on the machine.** Press Ctrl-C where the agent runs. The agent ends the command
or request in flight at once, closes the scan as failed, "Stopped with Ctrl-C.", and still uploads
what it recorded. It prints "Stopped: Stopped with Ctrl-C. in 2.1 s: …" with the counts so far.

**Stopping it from Garda.** Choose **Stop** in the trace's header. The server saves the scan at
once as failed, "Canceled.", with what it has received; steps still running are saved as skipped.
The agent learns of it at its next upload, which the server refuses (HTTP 410, "This scan was
stopped in Garda."). That is usually within 300 milliseconds; while a command (up to 8 seconds) or
a request is still running, it is when that ends. The agent then stops at once, prints "Stopped:
This scan was stopped in Garda. in 3.4 s: …" and "Open it in Garda: …", and exits with 0. With
`--out`, its file holds what the agent recorded up to then.

Stop works from the moment the scan opens. Before the agent's first upload, the scan is saved as
failed, "Canceled.", with no steps.

When the agent stops reporting (the machine went to sleep, the network dropped, the process was
killed), the server waits 10 minutes from the last batch it received, or from the opening when
none arrived, then saves what arrived as failed: "The agent stopped reporting."

When the Garda server shuts down, it saves every open machine scan the same way, as failed with
"The server is shutting down." and what arrived. An upload that reaches the server while it stops
is refused (HTTP 410, "Garda is shutting down. The scan was saved with what reached it."), and the agent stops as it does
when the scan is stopped in Garda. An upload after the server has gone fails instead: the agent
finishes the scan on the machine, prints "Upload failed: …" and exits with 1.

**Revoking a token.** Under **New scan → Machine**, the list of machines shows each token's name,
system, first ten characters, and when and on which host it last opened a scan ("seen 5 min ago
on build-01", or "not used yet"). A scan the server refused to open does not count. Choose the bin
icon beside a token, then **Revoke**. The server deletes the token's hash at once, and every later
request with it is refused with "Unknown or revoked agent token.": the download, a new scan, and
the uploads of a scan in progress. An agent that is running finishes the scan on the machine,
prints "Upload failed: The server refused the agent token (revoked or mistyped).", and exits with
1; with `--out`, it still saves the file. The server ends that scan as failed 10 minutes later.

The same happens when an upload fails for another reason, for example after three tries at a
server that cannot be reached: the agent sends nothing more, finishes the scan on the machine,
prints "Upload failed: …" and exits with 1. Import the `--out` file to keep the whole scan.

**Cleaning up.** The agent leaves nothing behind but `garda-agent.mjs` and any `--out` file.
Delete them, and `unset GARDA_AGENT_TOKEN`. The `export` line also sits in your shell's history:
revoke the token when the machine no longer needs it.

## Limits

- Needs a self-hosted Garda server to upload to; `--no-upload` runs without one.
- The platform checks exist for Linux, macOS and Windows. SSH is not checked on Windows.
- TCP ports only, by the address they are bound to, not by what a firewall lets through.
- SSH counts as open to the network when something listens on port 22; another port is not
  recognized. `Match` blocks in `sshd_config` are not read.
- An active firewall service passes without its rules being read.
- Linux disk encryption: LUKS only. Windows: drive C: only.
- Linux updates: the Debian and Ubuntu files above only.
- Windows firewall: the profile states are read from English output only.
- Dependency files: four folders deep, 100 files, 200,000 folder entries, 8 MB a file. SBOM files
  are not read; scan them with a [lockfile scan](lockfile.md).
- Each command has 8 seconds and 4 MB of output. The whole scan stops after 5 minutes, failed,
  with "The scan stopped at its 300 s time limit."
- Three scans open at once per token: a fourth is refused with "This agent token already has three
  scans running." Each of the three shows in Garda as running. A scan whose agent was killed keeps
  its place until you stop it, or until the server gives up on it 10 minutes after its last upload.
- 50 tokens per server: **Make a token** then answers "There are 50 agent tokens already. Revoke
  one first."

## What leaves the machine

**To your Garda server, and nowhere else**, with the token as an `Authorization: Bearer` header
and the User-Agent `garda-agent/1.0.0`:

- When a scan opens: the host name, system, architecture, OS release and agent version. The
  server keeps the host name to show where the token last opened a scan, and titles the scan with
  it until the agent's first upload.
- Then the scan as it is recorded, in batches every 300 milliseconds: each step (the command it
  ran or the file it read, and how long it took), each check and finding, and the finished
  record. Together they hold the host name and system; the user the agent ran as and whether that
  was root; the path given to `--dir` and the paths of the dependency files under it; each
  listening port with its addresses and, when known, its process name (on Windows, otherwise its
  process id); the paths of SSH files it could not read; and the name and version of every package
  in those files. The finished record also carries the list of package versions it checked, which
  later [advisories scans](advisories.md) match against.
- Findings quote what they are based on: the setting line (`PermitRootLogin yes`), the output of
  `socketfilterfw`, `fdesetup`, `csrutil` and `spctl`, the Windows firewall profile states, the
  first 300 characters of `20auto-upgrades`, and up to 12 package names waiting for a restart. A
  step that failed carries the first line of the command's error, and a reading Garda did not
  recognize can carry up to 200 characters of it.

The contents of dependency files, the rest of `sshd_config`, and anything else a command prints
are not sent. The server checks every event before it shows or saves it: it caps each text,
checks every reference, and sets the scan's id and type itself.

**To deps.dev and OSV.dev, directly from the machine**: the ecosystem, name and version of each
package in the dependency files (deps.dev gets only the names of packages given as ranges) and the
id of each advisory found. These requests do not pass through your server. They carry the
User-Agent `Garda/1.0 (self-hosted security scanner)`, with the value of `GARDA_CONTACT` added
when that variable is set where the agent runs.

So the machine needs to reach your Garda server, `api.deps.dev` and `api.osv.dev`, and nothing
else.

## Related

- [Self-hosting](../self-hosting.md): the server the agent reports to, and `GARDA_PUBLIC_URL`.
- [Security and privacy](../security.md): everything Garda sends, scan type by scan type.
- [Scan files](../scan-files.md): the JSON `--out` writes, and importing it.
- [Lockfile scan](lockfile.md): the dependency checks, file formats and fixes.
