# Troubleshooting

What Garda's messages mean and what to do about them, grouped by where you meet them: starting
the server, signing in, the proxy, starting a scan, the browser build, GitHub, the Website scan,
the machine agent, upgrades and browser storage.

Messages appear in a few places. The **New scan** dialog shows why a scan could not start, under
the form. A scan that started and then failed has a **FAILED** badge in the trace's header, with
the reason under it. A step that failed shows its reason in the drawer when you open it. The server
writes to its log (`docker compose logs garda` with Docker), and the machine agent to the terminal
it runs in.

## Starting the server

**"Garda could not start: Invalid URL"** `GARDA_PUBLIC_URL` is not a full address. Write it with
its scheme: `https://garda.example.com`.

**"Garda could not start: GARDA_PUBLIC_URL must start with http:// or https://"** The value has
another scheme, or is a host name and port without one, such as `garda.example.com:443`.

**"Garda could not start: GARDA_PASSCODE must be 10 to 200 characters long."** Set a passcode
of 10 to 200 characters, or leave `GARDA_PASSCODE` empty to choose one in the browser. Spaces at
either end do not count.

**"Garda could not start: EACCES: permission denied"**, followed by a path. The server cannot
create or write its data directory. Make `GARDA_DATA_DIR` writable by the user that runs the
server. In Docker, the server runs as the image's `node` user (user id 1000): the named volume in
`compose.yaml` is set up for it, but a host folder mounted in its place must be writable by that
user id.

**"listen EADDRINUSE: address already in use"** Another program holds the port. Stop it, or set
`PORT` (from source) or change the `ports` line in `compose.yaml` (Docker).

**"Cannot find module", naming `dist/server.mjs`.** The server has not been built. Run
`npm run build`, then `npm start`.

**No setup code in the log.** The log shows only "Garda is listening on …" when a passcode is
already set: one saved in the data directory, or `GARDA_PASSCODE`. Sign in with it, or set a new
one as [Self-hosting](self-hosting.md) describes.

**Nothing answers on port 3000 (Docker).** `compose.yaml` publishes the port on the host's
loopback address only, so other machines reach Garda through your proxy, not directly. If
`localhost:3000` on the host does not answer either, check `HOST` and `PORT` in `.env`: inside
the container the server must listen on `0.0.0.0` and port 3000. Set them back to those values
and run `docker compose up -d` again.

## Signing in

**"That setup code is not right. It is printed in the server's log."** Until a passcode is set,
the code changes every time the server starts. Use the newest one in the log. Letter case does not
matter.

**"Choose a passcode of 10 to 200 characters."** A passcode is 10 to 200 characters long. The
setup form's fields stop at 200 characters.

**"The two passcodes differ."** The second box must match the first.

**"A passcode is already set. Sign in instead."** Someone finished the setup step first, or
`GARDA_PASSCODE` is set. Reload the page to get the sign-in form.

**"That passcode is not right."** When `GARDA_PASSCODE` is set, it is the only passcode that
works. If nobody knows the passcode, set a new one as [Self-hosting](self-hosting.md) describes.

**"Too many attempts. Try again in 15 minutes."** The number is the minutes left. Garda stops
accepting sign-ins from an address after 10 failures in 15 minutes, and from everyone after 1,000.
An IPv6 address shares its count with the rest of its `/64` network.
Behind a proxy without `GARDA_TRUST_PROXY=1`, every visitor has the proxy's address and shares
one count. The counts are kept in memory, so restarting the server clears them.

**"This request came from another site."** The browser's request named an origin the server does
not recognize as its own. Behind a proxy that serves HTTPS, set `GARDA_PUBLIC_URL` to the address
in your browser's address bar and `GARDA_TRUST_PROXY=1`, make sure the proxy passes the `Host`
header and sets `X-Forwarded-Proto`, and restart Garda.
[Behind a reverse proxy](self-hosting.md) has working configurations.

**Signing in leads back to the sign-in page, with no message.** The browser did not keep the
session cookie. When `GARDA_PUBLIC_URL` starts with `https://`, the cookie is marked `Secure`,
and a browser drops it on a plain `http://` address: open Garda at its `https://` address. Also
check that the browser allows cookies for the site.

**"Sign in first."** Your session ended: seven days passed since you signed in, a passcode was
set through the setup step, `GARDA_PASSCODE` changed, or the server's `session.key` or passcode
source changed. A restart alone does not sign anyone out. Reload the page and sign in.

**"Cannot reach the server"**, with **Try again**. The page found a Garda server but could not
ask it whether you are signed in. The reason is under the title; "The server answered 502." and
the like come from a proxy in front of Garda.

## Live updates and the proxy

**RECONNECTING in the top bar, where it usually says LIVE.** The live-update connection is down.
Garda reconnects on its own, waiting longer after each failure, up to about half a minute. While
it is down, a running scan stands still on screen, and a finished one appears after a reload.
When it never comes back:

- the proxy does not forward WebSocket upgrades on `/api/live` (nginx needs the `Upgrade` and
  `Connection` headers set);
- the origin does not match, as for "This request came from another site." above;
- your session ended: reload the page.

**The top bar says "In this browser" on your own server.** The page asks `/api/health` whether a
Garda server is there, and waits four seconds for the answer. Without one, it runs as the browser
build. Your server lets its pages connect only to itself, so every scan then fails with "Could not
reach api.osv.dev: Failed to fetch." or similar. Check that the proxy sends `/api/` to Garda, then
reload.

**"The server answered 413."** The proxy refused an upload before Garda saw it. A scan request
can be up to 12 MB and an import up to 24 MB: in nginx, set `client_max_body_size 25m;`. Above
those sizes, Garda itself answers "That upload is too large."

**"The server answered 502."** (or 504) The proxy could not reach Garda. Check that the server
is running and listens on the address and port the proxy uses.

**"Something went wrong on the server."** An unexpected error. The server's log has a line that
starts with `Unhandled error:` and says what happened.

**"Unhandled rejection; the server keeps running:"** in the server's log, followed by an error and
where it came from. Something in Garda failed with nothing there to handle it, which is a bug. The
server logs it and keeps running.

## Starting a scan

**A tile is grayed out.** "Needs a Garda server" marks Website and Machine in the browser build:
a browser is not allowed to read another site's headers and certificate, and the agent streams to
a server. Both need [your own server](self-hosting.md). "Needs package versions from earlier
scans" marks Advisories until a package, lockfile, repository or machine scan has found package
versions to match.

**"4 scans are already running. Wait for one to finish."** The server runs at most four scans at
once. Machine scans do not count toward the four.

**"Garda is shutting down. Try again in a moment."** The server is stopping, for a restart or an
upgrade. Wait until it is back, reload the page and start the scan again.

**"Choose a lockfile or manifest first."** or **"Choose a scan file first."** Drop a file on the
box, or click it to choose one.

**"yarn.lock is 9.3 MB; the limit is 8.0 MB."** The name and size are your file's. A lockfile can
be up to 8 MB, an import up to 24 MB.

**'Garda does not read "deps.txt". It reads: …'** The file's name tells Garda its format, and it
reads only the names it lists. Rename the file if it is one of those formats under another name.
[Lockfile scan](scans/lockfile.md) lists them.

**"No dependencies were found in package.json."** The file parsed, but lists no packages.

**"Enter a version: the current Packagist version cannot be looked up."** Packagist is the one
ecosystem without a version lookup. Type the version you use.

**"Enter a domain name, for example example.com.", "Enter a GitHub repository as owner/name, for
example expressjs/express." and "Enter a package name."** The text does not have the expected
shape. A domain may be pasted as an address; Garda keeps only the host name.

**"No scan of the domain example.com here yet"** You opened a scan's address where no such scan
is saved. Choose **Scan it now** to run it here.

**A failed scan.** The reason under the trace's header says why:

- "The scan stopped at its 45 s time limit." The number is the scan type's limit: 45 seconds for
  Website and Domain scans, 60 for Package and Advisories, 120 for Lockfile and Repository, 300
  for the machine agent. Try again later; a public service may be slow.
- "Canceled." Someone chose **Stop**. A machine scan stopped this way keeps what the agent had
  sent.
- "The server is shutting down." The server stopped while the scan ran. Run it again.
- "Stopped with Ctrl-C." The machine agent was interrupted where it ran.

**A public service did not answer.** On a step, or as a scan's reason: "api.osv.dev did not
answer within 20 s.", "Could not reach dns.google: …", "api.deps.dev answered HTTP 503." or
"api.osv.dev refused the request (HTTP 429); it is probably rate limiting." The host and numbers
vary. Wait a few minutes and run the scan again.

## In the browser build

**"Could not reach api.osv.dev: Failed to fetch."** The browser blocked the request or could not
make it. The host varies, and the words after the colon are the browser's own. Common causes:

- a content blocker or privacy extension: allow the host, or turn the extension off for Garda;
- a network that filters the host;
- your own copy of the browser build, served with a Content-Security-Policy that does not list the
  host: send the policy in [`vercel.json`](../vercel.json), which lists every host the scans use.

**A scan's address opens empty, with "Scans stay in the browser that ran them, so an address from
another browser opens empty here."** Scans run in the browser are saved in that browser only.
Choose **Scan it now**, or download the scan as JSON where it was made and import it here.

**Your own copy answers 404 for an address such as `/dns/example.com`.** The static host must
answer `index.html` for scan addresses. [`vercel.json`](../vercel.json) has the rewrites to copy.

Messages about the browser's storage are under [Browser storage](#browser-storage).

## GitHub

**"GitHub refused the request: its limit for unauthenticated use is 60 requests an hour per
address. Try again later, or set GITHUB_TOKEN on a self-hosted server."** (Repository scan) and
**"api.github.com refused the request (HTTP 403); it is probably rate limiting."** (Advisories
scan) GitHub allows 60 requests an hour from one address without a token. A Repository scan uses
three or four, an Advisories scan one. In the browser build, the limit is your own address's,
shared with every other program on your network that calls GitHub's API without a token.

Wait for the hour to pass, or run the scan on a server with `GITHUB_TOKEN` set, which raises the
limit to 5,000 an hour. [Self-hosting](self-hosting.md) says which token to make.

**"GitHub refused the request made with GITHUB_TOKEN: the token may have used up its hourly limit,
or it may not be allowed to read this repository. Try again later, or check the token's
access."** (Repository scan on a server with `GITHUB_TOKEN`) The token has used up its 5,000
requests this hour, or GitHub will not let it read the repository. Wait for the hour to pass, or
check the token's access to the repository.

**"GitHub has no public repository named owner/name."** Check the spelling. Without a token,
Garda reads public repositories only.

**"GitHub has no repository named owner/name that GITHUB_TOKEN can read."** The repository does
not exist, or it is private and the server's token cannot read it. Check the spelling, or give
the token access to the repository.

**"GitHub did not find package.json on main."** (on the step that reads the file) The file name
and branch are the repository's. GitHub listed the file but did not serve it. The scan finishes
with the repository checks and without the dependency checks; run it again.

## The Website scan

The address guard keeps a Website scan from reaching your own network or the cloud's internal
services. Garda checks the address before the scan starts, so the first eight messages below
appear in the New scan dialog. It resolves the name once the scan runs, so the last two appear as
the reason a scan failed. A redirect is checked the same way, and one that the guard refuses fails
the scan with the same message. A `security.txt` redirect the guard refuses does not fail the
scan: the `security.txt` check is marked not checked, with the guard's message.

| Message                                                                                         | What it means                                                                              |
| ----------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| "Enter a valid http:// or https:// URL."                                                        | The text is not an address                                                                 |
| "Only http:// and https:// targets can be scanned."                                             | The address has another scheme, such as `ftp://`                                           |
| "URLs with embedded credentials are not allowed."                                               | The address holds a user name or password (`user:secret@`). Remove it                      |
| "Port 9000 is not allowed. Allowed: 80, 443, 8080, 8443 (set GARDA_ALLOWED_PORTS to add more)." | The port is not on the list. Add it with `GARDA_ALLOWED_PORTS`                             |
| "Local and internal hostnames cannot be scanned."                                               | The name is `localhost` or ends in `.localhost`, `.local`, `.internal` or `.home.arpa`     |
| "Private, loopback and metadata addresses cannot be scanned."                                   | The address is an IP address in a private or reserved range                                |
| "Enter a fully qualified hostname."                                                             | The name has no dot, such as `intranet`                                                    |
| "This server scans only example.com and their subdomains. example.net is not one of them."      | The server's `GARDA_ALLOWED_HOSTS` leaves the site out. A Domain scan gets the same answer |
| "example.com does not resolve."                                                                 | The server's resolver found no address for the name                                        |
| "example.com resolves to a private or internal address, which cannot be scanned."               | At least one of the name's addresses is private or reserved                                |

The last message also appears when a site redirects to such a name, and when the server's own
resolver answers your public names with private addresses, as many office networks do. Point the
server at a public resolver, or host Garda outside that network.

No setting lets a scan reach a private address. To check a site on your own network, run Garda
where the site has a public address. [Security and privacy](security.md) lists every range the
guard refuses.

**"The address is not reachable from this server."** The server has no route to the site. A site
with only IPv6 addresses needs a server with IPv6. "Connection refused.", "The connection timed
out." and "No answer within 8 s." come from the site's side: check that it is up and answers on
that port.

**"TLS 1.0 and 1.1" not checked, with "Garda's TLS library on this server will not offer TLS 1.0
or 1.1, so it cannot test them."** The OpenSSL that Node.js uses on your server refuses to offer
those versions, so Garda cannot tell whether the site accepts them. The rest of the scan is not
affected. The same cause on the main handshake marks the certificate not checked, with "Garda's
TLS library on this server will not offer the TLS versions this handshake needs." Both come from
the server's Node.js and OpenSSL build, not from the site.

## The machine agent

**"garda-agent: No valid agent token. Create one in Garda under New scan → Machine."** The agent
found no token, or one with the wrong shape. Make one under **New scan → Machine** and pass it in
the `GARDA_AGENT_TOKEN` variable, as the commands Garda shows do. A token starts with `garda_`.

**"garda-agent: No server given. Pass --server https://your-garda-host."** The agent file did not
come from a Garda server, which writes its address into the file. Download it from your server,
or pass `--server`.

**"garda-agent: The server refused the agent token (revoked or mistyped)."** The token was revoked
or mistyped. Make a new one. The download command fails the same way: curl reports "The requested
URL returned error: 401". A token revoked while the agent runs ends the uploads with "Upload
failed: The server refused the agent token (revoked or mistyped)."

**"garda-agent: fetch failed"** The agent could not reach the server at the address in the file,
after three tries. When that address is wrong (an internal name, `127.0.0.1`, or `http://` where
only `https://` works), set `GARDA_PUBLIC_URL`, restart the server and download the file again,
or pass `--server`.

**"Set GARDA_PUBLIC_URL: this request did not carry a usable host name."** The answer to a
download of the agent file; the curl command shows only "The requested URL returned error: 400".
The request reached Garda without a host name it can write into the file. Set
`GARDA_PUBLIC_URL`.

**"garda-agent: This agent token already has three scans running."** One token may have three
machine scans open at once. Stop the open ones in Garda, where each shows as running under its
machine's name, wait (a scan whose agent sends nothing for 10 minutes is closed), or make a token
for each machine.

**"garda-agent: The server answered 503: Garda is shutting down. Try again in a moment."** The
server was stopping when the agent started. Run the agent again once the server is back. The
agent tries a 5xx answer or a network failure three times before it gives up; any other refusal
ends it at once, with the server's own message.

**"garda-agent: The server answered 500: Something went wrong on the server."** The server's log
has a line that starts with `Unhandled error:` and says what happened.

**"Upload failed: No open scan with that id for this token."** The server restarted while the
agent ran, and no longer has the scan open. A server that stops on `SIGTERM` or `SIGINT` saves
what the agent had sent first, as a failed scan with "The server is shutting down." While the
server is down, the same line reads "Upload failed: fetch failed". The agent finishes the scan on
the machine, prints this, and exits with status 1. Run it again. With `--out FILE`, it also saves
the scan, which you can import; without it, the line ends "Run again with --out scan.json to keep
a copy."

**"Stopped: This scan was stopped in Garda."**, then the time and counts. Someone chose **Stop**
on the scan in Garda. The agent learns it at its next upload, usually within a fraction of a
second, stops what it was running, and exits with status 0. Garda keeps what the agent had
sent as a failed scan, with the error "Canceled." Run the agent again for a full scan.

**"Stopped: Garda is shutting down. The scan was saved with what reached it."**, then the time and counts. The server
stopped while the agent was sending its scan. Garda keeps what arrived as a failed scan, with
"The server is shutting down." The agent exits with status 0. Run it again once the server is
back.

**A machine scan failed with "The agent stopped reporting."** The server heard nothing from the
agent for 10 minutes, from the moment it opened the scan or since its last upload: it was stopped,
the machine slept, or the network dropped.

**"There are 50 agent tokens already. Revoke one first."** Shown in the Machine panel when you
make a token. Revoke tokens you no longer use.

**"Open it in Garda: https://garda.example.com/machine/build-01"** The last line of a run. The
address opens the newest scan of that machine, which is the one the agent just sent.

## After an upgrade

Reload every tab that was open before the upgrade.

**In the browser build, the first scan in an old tab fails with the browser's message about a file
under `/assets/`.** In Chrome it starts "Failed to fetch dynamically imported module". The tab
asks for a script from the previous version, which the host no longer has. Reload; saved scans
are kept. A self-hosted server answers such a request with "Not found".

**"Garda stopped", with "Something in the page failed: …".** Choose **Reload**.

**A scan that ran during the upgrade failed.** A scan running when the server stops, a machine
scan included, is saved as failed, with "The server is shutting down." Run it again.

## Browser storage

**The browser build lists "No scans yet" and says "Run your first scan".** Scans run in the
browser are kept in that browser's storage for the site, and nowhere else. Clearing the site's
data, closing a private window, or opening Garda in another browser or profile leaves the list
empty, and the scans cannot be brought back. To keep a scan, save it with the **Download JSON**
button in the trace's header, and bring it back with **New scan → Import**.
[Scan files](scan-files.md) describes the file.

**"That scan is not here"**, with "It may have been deleted, or it was saved on another Garda
server." Garda could not load the scan it was asked for: it was deleted, from another tab or
browser for example, or its file is missing from the server's data directory. A self-hosted server
keeps 1,000 scans: past that, it deletes earlier runs of things scanned more than once first, then
the scans that reached it first ([Self-hosting](self-hosting.md) has the order). A deleted scan is
gone for everyone who uses that server, unless you restore a backup.

**"Scans could not be loaded"**, with "IndexedDB is not available, so this browser cannot keep
scans. A private window or a strict privacy setting can block it." The browser build has no
storage in this browser. Scans still run, but each one stays only on the page. Open Garda in a
normal window, or allow site data for it.

**"The browser refused to store the scan. Its storage for this site may be full."**, followed by
"The scan stays here until you leave or reload this page: download it to keep a copy." under a
finished scan. The scan ran, but the browser would not save it. The same note follows the
IndexedDB message above when there is no storage at all. Download the scan before you leave the
page, then free space: delete scans you no longer need, or clear other sites' data. An import
that cannot be stored fails in the New scan dialog with one of these two messages.

**"The browser refused to delete the scan."** Shown in the Delete dialog. Reload the page and try
again.

## Related

- [Self-hosting](self-hosting.md): settings, the reverse proxy, backups and upgrades.
- [Security and privacy](security.md): the sign-in rules and the address guard in full.
- [Machine scan](scans/machine.md): the agent's options and what it checks.
- [Reading a scan](reading-a-scan.md): the trace, its steps and the drawer.
