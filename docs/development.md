# Development

How to run Garda from a checkout, change it and check your change: the dev server, the tests and
formatting, the two builds, how a scanner records its steps and findings, and how these docs pages
are written and built.

| Node.js            | Language   | Tests                   | Checks everything |
| ------------------ | ---------- | ----------------------- | ----------------- |
| 22, as in `.nvmrc` | TypeScript | `node:test`, run by tsx | `npm run check`   |

## Getting started

You need Git and Node.js 22, the version in [`.nvmrc`](../.nvmrc), which CI and the Docker image
use too. `package.json` accepts `^20.19.0 || >=22.12.0` for the server and the build. The machine
agent, a separate file, needs Node.js 20.10 or later.

```sh
git clone <repository URL> garda
cd garda
npm ci
npm run dev
```

`npm run dev` starts the server on port 3000 with the app and these docs served through Vite, so
changes to the app show at once. The first time, the server prints a one-time setup code:

```text
Garda is listening on http://localhost:3000

No passcode is set yet. Open Garda and enter this one-time setup code:
    ABCD-EFGH-JKLM
(It changes every time the server starts, until a passcode is set.)
```

Open `http://localhost:3000`, enter the code and choose a passcode of 10 to 200 characters.

## The dev server

`npm run dev` runs `server.ts` with tsx. Without `NODE_ENV=production`, the server builds no
client of its own: it starts Vite in middleware mode on the same HTTP server, with hot reload, and
hands Vite every request its own routes do not answer. So `/api` is Garda's, and the app, its
source files and `/docs` come from Vite.

- Changes to the app reload in the browser. The server's own code, including the `src/core` code
  it runs for scans on the server, loads once: stop the server and run `npm run dev` again after
  changing it.
- Stopping the server (Ctrl-C) ends the scans it is running, open machine scans included, and
  saves each as failed, with the error `The server is shutting down.` The process exits within
  five seconds.
- The machine agent is built from `src/agent/main.ts` with esbuild the first time it is
  downloaded, and kept in memory until the server restarts.
- The server sets its Content-Security-Policy and `X-Frame-Options` headers only when it serves
  the built app. Check anything that depends on them against a production build
  (`npm run build`, then `npm start`).

The server reads its settings from the environment, or from a `.env` file beside `package.json`
(Git ignores it). These are the ones that matter while you work; [Self-hosting](self-hosting.md)
lists the rest.

| Variable          | Default   | In development                                                                                 |
| ----------------- | --------- | ---------------------------------------------------------------------------------------------- |
| `PORT`            | `3000`    | The port                                                                                       |
| `HOST`            | `0.0.0.0` | Every interface. Set `127.0.0.1` to keep the dev server off your network.                      |
| `GARDA_DATA_DIR`  | `./data`  | Scans, agent tokens and the passcode hash. `./data` is ignored by Git.                         |
| `GARDA_PASSCODE`  |           | A passcode of 10 to 200 characters, so you skip the setup code                                 |
| `GITHUB_TOKEN`    |           | A GitHub token: 5,000 requests an hour instead of 60. No scopes needed for public repositories |
| `VITE_GARDA_MODE` |           | `browser` runs the app in browser-only mode (below)                                            |

To start over, stop the server and delete the data directory.

### Browser-only mode

The static build runs every scan in the tab and keeps scans in IndexedDB. To work on that mode,
start the dev server with the variable set:

```sh
VITE_GARDA_MODE=browser npm run dev
```

The server still runs and serves the page, but the app never asks it anything: there is no sign-in,
the mode chip reads "In this browser", and **Website** and **Machine** read "Needs a Garda server".
Without the variable, the app asks `/api/health` and falls back to this mode only when no Garda
server answers.

Set `VITE_GARDA_MODE` on the command line, not in `.env`: Vite reads `.env` when it builds too,
and a server build made with it would never talk to its server.

The deployed browser build sends a Content-Security-Policy from [`vercel.json`](../vercel.json)
that lets the page reach only the hosts listed in its `connect-src`. The dev server sends none. A
browser scan that calls a new host works in development and is blocked when deployed until the
host is added there.

## Scripts

| Script               | Runs                                                    | What it does                                         |
| -------------------- | ------------------------------------------------------- | ---------------------------------------------------- |
| `npm run dev`        | `tsx server.ts`                                         | The server and the app, with hot reload              |
| `npm test`           | `tsx --test 'src/**/*.test.ts' 'src/**/*.test.tsx'`     | Every unit test                                      |
| `npm run typecheck`  | `tsc --noEmit`                                          | The type check                                       |
| `npm run format`     | `prettier --write .`                                    | Formats every file Prettier reads                    |
| `npm run check`      | `tsc --noEmit && prettier --check . && npm test`        | Types, formatting and tests: the first thing CI runs |
| `npm run build`      | `vite build && node scripts/build-server.mjs`           | The self-hosted build in `dist/`                     |
| `npm run build:demo` | `VITE_GARDA_MODE=browser vite build --outDir dist/demo` | The browser build in `dist/demo`                     |
| `npm start`          | `NODE_ENV=production node dist/server.mjs`              | Runs the self-hosted build                           |

## The repository

| Path                         | What it holds                                                                                                            |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `server.ts`                  | The server's entry point: reads the settings, starts the server, and in development mounts Vite                          |
| `src/core/`                  | Code shared by the server, the browser build and the agent: the scan record, the recorder, the scanners, scan addresses  |
| `src/core/scanners/`         | The scans that run anywhere: lockfile, package, repository, domain, advisories                                           |
| `src/server/`                | The HTTP API and live updates, sign-in, the job runner, storage, the website scan and its address checks                 |
| `src/client/`                | The React app: the trace, the panels, the New scan dialog, and the server and browser backends                           |
| `src/agent/`                 | The machine agent: its checks (`main.ts`), its uploads to the server (`upload.ts`) and its port parsing (`listeners.ts`) |
| `src/docs/`                  | The docs build: the nav, the Markdown renderer, the page shell and the Vite plugin                                       |
| `scripts/build-server.mjs`   | Bundles the server and the agent                                                                                         |
| `docs/`                      | These pages, in Markdown                                                                                                 |
| `public/`                    | Files served as they are: icons, logos, fonts                                                                            |
| `index.html`                 | The app's page                                                                                                           |
| `Dockerfile`, `compose.yaml` | The container build                                                                                                      |
| `vercel.json`                | The browser build's hosting: rewrites for scan addresses, and its security headers                                       |

The same `src/core` code runs in Node.js and in browsers, so nothing in it but its tests imports
a `node:` module; code that needs Node.js lives in `src/server` or `src/agent`. The browser build
loads the scanners the first time a scan runs, not with the page.

Imports name the TypeScript file itself (`import { stage } from './trace.ts'`). tsx and Vite
compile it as they load it, so there is no build step while you work.

The license is in [LICENSE](../LICENSE), and [NOTICE](../NOTICE) lists the icons and fonts Garda
ships with, under their own licenses.

## Tests

Tests sit beside the code they test, as `<name>.test.ts`, or `<name>.test.tsx` for a React
component, and use `node:test` with `node:assert/strict`. tsx runs them without a build step.

```sh
npm test
npx tsx --test src/core/trace.test.ts
npx tsx --test --test-name-pattern='lane code' src/core/trace.test.ts
```

The first runs every test, the second one file, the third the tests in that file whose names
match a regular expression.

Where a test needs to control time or the network, the code takes it as an option. `ScanRecorder`
takes `now` and `wallClock`, and `src/core/trace.test.ts` passes a clock it moves by hand, so every
duration is exact. The domain scan takes its resolver as `resolve`, and
`src/core/scanners/dns.test.ts` answers from a fixed zone. The store's and the job runner's tests
each use a fresh temporary directory.

Elsewhere the tests stand in for the outside world:

- The lockfile, package, repository and advisories scanners' tests replace `fetch` with
  `t.mock.method(globalThis, 'fetch', …)` and answer for each service.
- `src/server/webScanner.test.ts` mocks `dns.lookup` and points every connection at HTTP and
  HTTPS servers it starts on `127.0.0.1`.
- `src/server/app.test.ts` starts the whole server on a free port on `127.0.0.1`, with a
  temporary data directory, and calls its routes.
- `src/agent/upload.test.ts` sends the agent's uploads to a stand-in server on `127.0.0.1`.
- `src/client/backend.test.ts` replaces `indexedDB` to test the browser build's storage failures.
- `src/client/components/Drawer.test.tsx` renders the drawer to HTML with `react-dom/server`, so
  it needs no browser.

## Formatting and types

Prettier formats every file it reads, Markdown included, with the settings in
[`.prettierrc.json`](../.prettierrc.json):

```json
{ "singleQuote": true, "printWidth": 180, "trailingComma": "es5" }
```

`npm run format` rewrites the files; `npm run check` fails on any file Prettier would change.
Prettier aligns Markdown tables and leaves the line breaks in prose as you wrote them.

The type check is `tsc --noEmit` over `src`, `server.ts`, `vite.config.ts` and `scripts`, in
strict mode ([`tsconfig.json`](../tsconfig.json)).

## CI

[`.forgejo/workflows/ci.yml`](../.forgejo/workflows/ci.yml) runs on every push to `main` and every
pull request against it, with the Node.js version from `.nvmrc`:

1. `npm ci`
2. `npm run check`: types, formatting and unit tests
3. `npm run build`: the self-hosted build
4. `npm run build:demo`: the browser build
5. Starts the self-hosted build with a passcode on `127.0.0.1:3999`, waits up to 30 seconds for
   `/api/health` to answer with `"service":"garda"`, loads `/` and `/favicon.svg`, and checks that
   `/api/scans` answers 401 without a session.

A run has 20 minutes. A newer run for the same branch or pull request cancels one still going,
except on `main`.

## Building

`npm run build` makes the self-hosted build:

1. Vite builds the app into `dist/client`, and the docs plugin writes every page under
   `dist/client/docs/` with its search index, and the files for search engines and language
   models (see [Search engines, social sites and llms.txt](#search-engines-social-sites-and-llmstxt)).
2. [`scripts/build-server.mjs`](../scripts/build-server.mjs) bundles two files with esbuild:
   - `dist/server.mjs`, the server, as an ES module for Node.js 20. Its npm packages stay outside
     the bundle and load from `node_modules` when it runs, except `@pandatix/js-cvss`, which is
     bundled in: its ES module build imports its own files without file extensions, which Node.js
     refuses. Development packages stay outside too, because the server imports Vite only in
     development.
   - `dist/agent/garda-agent.mjs`, the machine agent: one file with everything in it and a
     `#!/usr/bin/env node` line, which the server hands out at `/api/agents/download`.

`npm start` runs `dist/server.mjs` with `NODE_ENV=production`: it serves `dist/client` and the
agent file. It still needs `node_modules` with Garda's four runtime packages (`dotenv`, `express`,
`semver`, `ws`); the [`Dockerfile`](../Dockerfile) builds, then runs `npm prune --omit=dev` to keep
only those.

`npm run build:demo` makes the browser build in `dist/demo`: the same app with
`VITE_GARDA_MODE=browser` and the docs, as static files. [Self-hosting](self-hosting.md) covers
serving both.

## How a scanner records its work

Every scan is a `ScanRecorder` from [`src/core/trace.ts`](../src/core/trace.ts). A scanner opens a
step before each request, lookup, command or parse and closes it when the work ends, so the trace's
order and durations come from the work itself. Each change becomes an event (`begin`, `step`,
`finding`, `check`, `end`) passed to `onEvent`, and the record those events build is the scan
file, described on [Scan files](scan-files.md).

```ts
const STAGES = [stage(0, 'Scope', 'The repository'), stage(1, 'Fetch', 'GitHub API and file reads'), stage(2, 'Check', 'Repository checks')];

const rec = new ScanRecorder({
  id,
  sourceType: 'github',
  sourceTarget: slug,
  ranOn,
  stages: STAGES,
  title: slug,
  onEvent,
  signal,
  deadlineMs: 120_000,
});
const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: slug });
```

| Call                                                                          | What it does                                                                                                                                                                                                  |
| ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `stage(code, label, description)`                                             | A lane, with its number padded to two digits                                                                                                                                                                  |
| `new ScanRecorder(options)`                                                   | Starts the record and emits `begin`. Options: `id`, `sourceType`, `sourceTarget`, `ranOn`, `stages`, `title`, and optionally `subtitle`, `description`, `onEvent`, `signal`, `deadlineMs`, `now`, `wallClock` |
| `rec.step({ parent, stage, kind, label, detail, target })`                    | Opens a step, `running`, and returns it                                                                                                                                                                       |
| `rec.end(step, status, { label, detail })`                                    | Closes a step as `ok`, `finding`, `skipped` or `error`, optionally changing its label or detail. An `ok` step that has a finding closes as `finding`. A closed step stays closed.                             |
| `rec.track(step, promise, statusOf)`                                          | Closes an opened step when the promise settles: `ok`, or what `statusOf(result)` says; `error` with the message as its detail when it rejects, and rethrows                                                   |
| `rec.run(input, fn, statusOf)`                                                | Opens a step, runs `fn(step)`, and closes it the same way                                                                                                                                                     |
| `rec.check({ parent, name, category, target, status, note, finding, stage })` | Records a check, and its own step in the last lane unless `stage` says otherwise. A `failed` check with a `finding` records the finding on that step.                                                         |
| `rec.finding(step, finding)`                                                  | Records a finding on any step, outside a check. A closed step becomes `finding`; a running one closes as `finding` when it ends `ok`                                                                          |
| `rec.setMeta({ title, subtitle, description, sourceTarget })`                 | Changes what the record says about itself, as the scan learns it                                                                                                                                              |
| `rec.signal`                                                                  | Aborted when the scan is canceled or reaches `deadlineMs`. Pass it to every request.                                                                                                                          |
| `rec.finish()`                                                                | Ends the scan as `finished`, closes steps still open as `skipped`, emits `end` and returns the record                                                                                                         |
| `rec.fail(err)`                                                               | Ends the scan as `failed` with the error's message, closes steps still open as `error`, emits `end` and returns the record                                                                                    |

Use `track` when several requests go out together: open every step first, so each one starts when
its request does, then track each promise. Use `run` for one piece of work at a time. Once the scan
has ended or its signal is aborted, `step` and `check` throw, which stops the scanner at its next
step; a scanner ends inside `try` with `return rec.finish()`, and with
`catch (err) { return rec.fail(err); }`. At `deadlineMs`, the signal aborts with an error such as
`The scan stopped at its 120 s time limit.`

A request whose answer the scanner reads later, or never once the scan stops, needs a handler as
it starts: `src/core/scanners/dns.ts` adds `result.catch(() => undefined)` to each lookup, and
whoever awaits the lookup still sees its error. The server logs a rejection nothing handled as
`Unhandled rejection; the server keeps running:` with its stack, and keeps running; treat that
line as a bug.

### Adding a check

A check reads what an earlier step fetched and passes, fails or cannot run. Give it the step it
read as `parent`; the trace draws the line from that step to the check. A failed check that is a
security problem carries a finding:

```ts
const repoStep = rec.step({ parent: root, stage: 1, kind: 'api', label: 'The repository', target: `api.github.com/repos/${slug}` });
const repo = await rec.track(repoStep, fetchJson<{ archived: boolean }>(`https://api.github.com/repos/${slug}`, { signal: rec.signal }));
if (!repo) throw new Error(`GitHub has no public repository named ${slug}.`);

rec.check({
  parent: repoStep,
  name: repo.archived ? 'The repository is archived' : 'The repository is not archived',
  category: 'Maintenance',
  target: slug,
  status: repo.archived ? 'failed' : 'passed',
  finding: repo.archived
    ? {
        title: `${slug} is archived`,
        severity: 'low',
        category: 'Maintenance',
        description: 'An archived repository takes no more changes, security fixes included.',
        evidence: 'The GitHub API reports archived: true.',
        remediation: 'Move to a maintained fork or to another package.',
        target: slug,
      }
    : undefined,
});
```

A finding needs `title`, `severity` (`critical`, `high`, `medium` or `low`), `category`,
`description`, `evidence`, `remediation` and `target`, and may carry `referenceId`, `referenceUrl`,
`cvss` and `confidence` (`confirmed` unless you say `likely`). When a check cannot run, record it
anyway with `status: 'not-checked'` and the reason in `note`, so the scan shows what it did not
check.

Then add a test beside the scanner that drives it to each outcome, and document the outcome in the
scan's page under `docs/scans/`.

A new scan type touches more: the `SourceType` in `src/core/types.ts` and its list in
`src/core/events.ts`, the request in `src/core/requests.ts`, the id prefixes in
`src/server/jobs.ts` and `src/client/backend.ts`, the address in `src/core/routes.ts` and the
rewrites in `vercel.json`, and a tile in `src/client/components/NewScanDialog.tsx`.

## Writing docs pages

These pages are Markdown files under `docs/`, read on GitHub as they are and built into pages at
`/docs` in the app's look by the Vite plugin in
[`src/docs/vitePlugin.ts`](../src/docs/vitePlugin.ts). `docs/scans/domain.md` becomes
`/docs/scans/domain`, and `docs/README.md` becomes `/docs`.

### The nav

Every page is listed in [`src/docs/nav.ts`](../src/docs/nav.ts), in reading order, with its section
and its sidebar title. A file under `docs/` that the nav does not list fails the build. A page the
nav lists but that has no file yet shows in the sidebar without a link.

### What a page holds

- The first line is `# Title`. It becomes the page's heading and its browser title.
- The first paragraph is the page's meta description, cut at 300 characters.
- `##` and `###` headings make the page's "On this page" list, shown when there are two or more.
  Heading ids are the ones GitHub makes, so a `#fragment` works in both places.
- A relative link to another `.md` file under `docs/` becomes that page's `/docs` address, and
  must name a page in the nav. A relative link to any other file in the repository, such as
  `../LICENSE`, goes to that file on GitHub. Links outside the project are full `https://`
  addresses.
- A table with one row and two to five columns shows as a strip of fact tiles, like the one at the
  top of this page. A code span in a tile, such as an address, wraps only at a space or before a
  slash, never inside a word.
- In a column headed `Result` or `Severity`, a cell that starts with `Critical`, `High`, `Medium`,
  `Low`, `Passed` or `Not checked` shows as a colored badge, and so does `, or High` (or another
  severity) later in the cell. Words in other columns stay words.
- `> [!NOTE]`, `> [!TIP]`, `> [!IMPORTANT]`, `> [!WARNING]` and `> [!CAUTION]` quotes become
  callouts.
- A fenced code block shows its language and a copy button. Name the language: `sh`, `text`,
  `json`, `yaml`, `ts`, `js`, `http`, `caddy` or `nginx`.

A results table, as the scan pages use it:

```text
| Outcome                      | Result                                          |
| ---------------------------- | ----------------------------------------------- |
| One record ending in `-all`  | Passed                                          |
| No SPF record                | Medium, or Low when the domain receives no mail |
```

### What fails the build

- A file under `docs/` that is not in the nav
- A page with no `# Title`
- A link to a `.md` file that is not a page in the nav
- A relative link that climbs out of the repository
- A link to a `#fragment` that names no heading, on the same page or on another page that has
  its file

`npm test` renders every page as well, and also fails on a page with no opening paragraph. To check
the docs alone:

```sh
npx tsx --test src/docs/render.test.ts
```

### Search engines, social sites and llms.txt

[`src/docs/seo.ts`](../src/docs/seo.ts) writes them, from what
[`src/core/site.ts`](../src/core/site.ts) says about Garda: its name, the description (the
repository's description on GitHub, word for word, which the app's first screen shows too), the
home page's title and the public site's address. Each build writes:

- In every page's head: the canonical address on the public site, and Open Graph and Twitter tags
  with the page's title and description. The home page also gets structured data
  (`SoftwareApplication`).
- `robots.txt`. The browser build is the public site: it asks to be indexed and names the sitemap.
  The self-hosted build asks for nothing to be indexed, since a server is someone's own tool.
- `sitemap.xml` (browser build only): the home page and every docs page.
- A Markdown copy of each docs page at its address plus `.md`, such as `/docs/scans/domain.md`,
  with every relative link made absolute: another docs page links to its copy, another file in the
  repository to GitHub.
- `llms.txt` ([llmstxt.org](https://llmstxt.org)): what Garda is, and every docs page's Markdown
  copy in reading order. `llms-full.txt` holds every page in one file.

`npm run dev` serves the same files, made from the current Markdown on each request.

#### Social covers

Each page's `og:image` is a 1200 by 630 cover in `public/covers/`: `home.png` for the app, and
one per docs page at its address (`public/covers/docs/scans/domain.png`). A cover holds the page's
title and first sentence beside the trace of a real scan: a scan page shows its own scan type, any
other page the home cover's. `npm run covers` ([`scripts/covers.mts`](../scripts/covers.mts)) makes
them all again. Run it after adding a page or changing a page's title or first sentence; a test
fails while a page has no cover or a cover has no page. It drives the installed Google Chrome
through `playwright-core` and downloads no browser; set `CHROME_PATH` to use another.

The traces are screenshots of real scans' Trace panels, 1208 by 852 pixels (the panel in a 1100 by
720 window at twice the pixel density), in `scripts/covers/traces/`: a Package scan of
`lodash@4.17.15`, a Lockfile scan of Garda's own `package-lock.json`, a Repository scan of
`emiluzelac/garda`, a Domain scan of `example.com` and an npm Advisories scan, all in the browser
build; and, on a self-hosted server, a Website scan of the public site and a Machine scan of an
empty container. To change one, save the same screenshot under the same name and run
`npm run covers`.

### Previewing

With `npm run dev` running, open `http://localhost:3000/docs`. Each request renders the page from
its file, so reload after you save. The pages follow the shape of
[Domain scan](scans/domain.md): a title, one opening paragraph, `##` sections, and a **Related**
list at the end.

## Related

- [Self-hosting](self-hosting.md): running the self-hosted build with Docker or Node.js.
- [Scan files](scan-files.md): the record a scanner produces, field by field.
- [Server API](api.md): the routes and live updates the app uses.
- [Reading a scan](reading-a-scan.md): how the app draws what a scanner records.
