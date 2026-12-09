# Repository scan

A repository scan reads a GitHub repository's security basics (a security policy, update
automation, its license, whether it is archived) and audits the dependency file at its root
against OSV.dev, the same way a lockfile scan does.

| Runs in           | Address              | Takes             | Sends                                                                              |
| ----------------- | -------------------- | ----------------- | ---------------------------------------------------------------------------------- |
| Browser or server | `/github/owner/name` | At most 2 minutes | Requests to GitHub; package names and versions to `api.deps.dev` and `api.osv.dev` |

## Running it

Choose **New scan → Repository** and enter `owner/name`, or paste a `https://github.com/...`
address: Garda drops `https://github.com/` (with or without `www.`), a trailing slash, a `.git`
ending and anything after the repository's name, such as `/tree/main/src`. The owner may be up to
39 letters, digits and hyphens, and the name up to 100 letters, digits, dots, hyphens and
underscores. Anything else stops with "Enter a GitHub repository as owner/name, for example
expressjs/express."

You can also open `/github/owner/name` directly. When no scan of that repository is saved where
you are, Garda offers to run one (**Scan it now**).

The scan stops with "GitHub has no public repository named owner/name." when GitHub answers that
it does not exist. On a server with `GITHUB_TOKEN`, the message is "GitHub has no repository named
owner/name that GITHUB_TOKEN can read."

### GitHub's rate limit

GitHub allows 60 API requests an hour from one IP address that sends no token. A repository scan
makes three or four: the repository's details, its top-level files, its `.github` folder, and its
`docs` folder when Garda needs to look there. With `GITHUB_TOKEN`, reading the dependency file is
one more. An [advisories scan](advisories.md) makes one, against the same limit.

- **In the browser**, the requests go from your browser, so the limit is your own address's. A
  browser scan sends no token.
- **Self-hosted**, the requests go from the server. Set `GITHUB_TOKEN` and the limit rises to
  5,000 an hour. The token stays on the server and goes only to `api.github.com`, as an
  `Authorization: Bearer` header. For public repositories, a token with no scopes is enough.
  [Self-hosting](../self-hosting.md) shows where to set it.

When GitHub refuses a request (HTTP 403 or 429), the scan stops. Without a token the message is
"GitHub refused the request: its limit for unauthenticated use is 60 requests an hour per address.
Try again later, or set GITHUB_TOKEN on a self-hosted server." With one, it is "GitHub refused the
request made with GITHUB_TOKEN: the token may have used up its hourly limit, or it may not be
allowed to read this repository. Try again later, or check the token's access." The `docs`
folder's request is the exception: when it is refused, only the [security policy](#security-policy)
is not checked. A token GitHub does not accept at all, such as an expired one, stops the scan with
"api.github.com answered HTTP 401."

### Private repositories

Without a token, Garda scans public repositories only. For a private one, GitHub answers as if it
did not exist, and the scan stops with "GitHub has no public repository named owner/name." The
dialog's hint says what can be read: in the browser "Public repositories.", and on a self-hosted
Garda "Public repositories, and private ones if this server has a GITHUB_TOKEN that can read them."

On a server whose `GITHUB_TOKEN` can read a private repository, the scan runs in full: the
repository checks, and the dependency file, which is then read through GitHub's API with the token.
Anyone who can sign in to that Garda can then scan the repositories the token reads. In the
browser, or without such a token, upload the lockfile in a [lockfile scan](lockfile.md) instead.

## What Garda looks up

Every request is a step in the trace, in one of six lanes:

| Lane        | What it holds                                                                                                                                                         |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Scope**   | The repository                                                                                                                                                        |
| **Fetch**   | Three GitHub API calls made at once (the repository's details, its top-level files and its `.github` folder), the `docs` folder when needed, then the dependency file |
| **Parse**   | The dependency file, read into package names and versions                                                                                                             |
| **Resolve** | For each package given as a range (`^4.18.0`, `>=2.0,<3`), the versions published on deps.dev, six packages at a time                                                 |
| **Query**   | OSV.dev: every package version, up to 1,000 in one request, then each advisory found, once                                                                            |
| **Check**   | The checks below                                                                                                                                                      |

Garda reads one dependency file: the first of these at the root of the default branch. Lockfiles
come first, because they pin what is installed:

```text
package-lock.json, pnpm-lock.yaml, yarn.lock, bun.lock, npm-shrinkwrap.json, Cargo.lock,
poetry.lock, uv.lock, Pipfile.lock, go.mod, Gemfile.lock, composer.lock, package.json,
requirements.txt, Cargo.toml
```

Files in subfolders are not read. Without a token, Garda reads the file from
`raw.githubusercontent.com`, which does not count against the API limit. With `GITHUB_TOKEN`, it
reads it through GitHub's API (`api.github.com/repos/owner/name/contents/<file>?ref=<branch>`) with
the token, which is how a private repository's file is read. The read times out after 15 seconds.

When the file list names a file that GitHub then does not serve, the Read step says "GitHub did
not find package-lock.json on main." (with the file and branch), there is no Parse step, and the
scan finishes without dependency checks.

## Checks

Each check passes, fails with a finding, or is marked not checked with the reason. A finding has a
severity, the evidence Garda saw, and how to fix it. The sections below list every outcome.

### Security policy

A `SECURITY.md` tells people who find a vulnerability how to report it privately. GitHub shows it
from the repository's root, `.github/` or `docs/`, and Garda looks in the same three places. It
reads the `docs` folder only when the root has one and the file is in neither of the others.

| Outcome                                                                 | Result      |
| ----------------------------------------------------------------------- | ----------- |
| A `SECURITY.md` in the root, `.github/` or `docs/`                      | Passed      |
| No `SECURITY.md` in any of them                                         | Low         |
| None in the root or `.github/`, and the `docs` folder could not be read | Not checked |

When the request for the `docs` folder fails, the step "The docs folder" shows the error, and the
check "SECURITY.md: not checked" carries the note "There is none in the repository root or
.github/, and the docs folder could not be read." followed by the error. Run the scan again later.

**No security policy.** Without one, a researcher has no private way to reach you and may open a
public issue instead. Add `SECURITY.md` that names a private way to report a vulnerability (an
email address, or GitHub private vulnerability reporting) and the versions you support. Turning on
private vulnerability reporting in the repository's settings gives reporters a form, but Garda
checks only for the file.
([GitHub: adding a security policy](https://docs.github.com/code-security/getting-started/adding-a-security-policy-to-your-repository))

### Dependency update automation

Garda looks for the configuration files of Dependabot and Renovate.

| Outcome                                                                                                                              | Result |
| ------------------------------------------------------------------------------------------------------------------------------------ | ------ |
| `.github/dependabot.yml` or `.yaml`; or `renovate.json`, `.renovaterc` or `.renovaterc.json` at the root; or `.github/renovate.json` | Passed |
| None of these files                                                                                                                  | Low    |

**No automation.** Vulnerable dependencies are then updated only when someone remembers to. Add a
Dependabot configuration, one `updates` entry per package manager and folder:

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: npm
    directory: /
    schedule:
      interval: weekly
```

Or, with the Renovate app installed, a `renovate.json` at the root:

```json
{ "extends": ["config:recommended"] }
```

Settings made outside the repository, such as Dependabot security updates turned on in GitHub's
settings, are not visible to Garda; the check's note says so.

### Archived

| Outcome                        | Result |
| ------------------------------ | ------ |
| The repository is not archived | Passed |
| GitHub marks it archived       | Medium |

**Archived.** An archived repository receives no fixes, security fixes included. The evidence
gives the date of its last push. If you depend on it, move to a maintained fork or another
package. If it is yours and still in use, unarchive it in the repository's settings.

### License

Garda reads the license GitHub detected in the repository.

| Outcome                                                          | Result |
| ---------------------------------------------------------------- | ------ |
| GitHub recognizes a license (the check names it: `License: MIT`) | Passed |
| No license file, or one GitHub cannot identify                   | Low    |

**No recognized license.** Others then have no clear right to use, change or ship the code. Add a
`LICENSE` file with the unchanged text of a standard license. GitHub reports `NOASSERTION` for a
license file it cannot match to a standard one, and the evidence shows that value.

### Branch protection and secret scanning

| Outcome | Result      |
| ------- | ----------- |
| Always  | Not checked |

GitHub shows these settings only to people with admin access to the repository, so Garda does
not ask for them, even with a token.

### Dependencies

Each package in the file is checked against OSV.dev. An exact version, as every lockfile pins,
gives confirmed results. A range, as `package.json`, `requirements.txt` and `Cargo.toml` usually
give, says only which versions are allowed: Garda checks the lowest and the newest published
version the range allows and marks what it finds **likely**.

| Outcome                                                                      | Result                                 |
| ---------------------------------------------------------------------------- | -------------------------------------- |
| An exact version with no known advisory                                      | Passed                                 |
| A range whose lowest and newest allowed versions have no known advisory      | Passed                                 |
| An exact version that an advisory affects                                    | The advisory's severity, confirmed     |
| A range whose newest allowed version is affected, so a fresh install gets it | The advisory's severity, marked likely |
| A range that still allows an affected lowest version                         | The advisory's severity, marked likely |
| A version Garda cannot look up (`*`, `latest`, a git URL, a local path)      | Not checked                            |
| A range that no published version fits                                       | Not checked                            |
| No dependency file at the root                                               | Not checked                            |

A file Garda cannot read gives no dependency checks at all; its Parse step says why, for example
"package-lock.json is not valid JSON." or "No dependencies were found in package.json."

**Severity.** A finding takes the advisory's own rating: the label the advisory database gives it
(critical, high, moderate or low) first; then the newest CVSS vector it publishes (4.0, then 3.1,
then 3.0), scored with the specification's formula: 9.0 and up is critical, 7.0 high, 4.0 medium
and anything lower low. An advisory with neither is shown as medium. The evidence ends with where
the rating came from ("Severity: rated high by the advisory database." or "Severity: CVSS 3.1 base
score 7.5.").

When OSV.dev does not return an advisory's details, its step says "OSV.dev did not return this
advisory." and the finding is shown as medium. Its evidence ends with "Severity: the advisory's
details could not be fetched from OSV.dev, so it is shown as medium.", and its fix reads "Garda
could not fetch the details of GHSA-xxxx-xxxx-xxxx, so its fixed versions are unknown. Read the
advisory for them."

**An affected exact version.** Upgrade the package to the fixed version the finding names, or a
later one, and commit the updated lockfile. When no fixed version is published, the finding says
so: read the advisory for workarounds, or replace the package.

**An affected range.** Raise the lowest version the range allows to the fixed version, so no
install can pick an affected one. A likely finding on the newest allowed version means a fresh
install gets an affected version today. One on the lowest only means an older lockfile may still
hold it: scan the lockfile itself for an exact answer.

The [lockfile scan](lockfile.md) page covers every file format and how each one is read.

## Limits

- Public repositories, or on a server those `GITHUB_TOKEN` can read. Only the default branch.
- One dependency file, at the root: the first in the list above.
- `SECURITY.md` only in the root, `.github/` and `docs/`; a default policy in the owner's
  `.github` repository is not seen.
- Update automation: only the file names above. Other Renovate file names, such as
  `renovate.json5`, and settings made in GitHub are not seen.
- Branch protection, secret scanning and other admin-only settings are not checked.
- A range is checked at its lowest and newest published versions, not every version between.
- Without a token, 60 GitHub API requests an hour per address.
- The whole scan stops after 2 minutes.

## What leaves your browser or server

The repository's name goes to `api.github.com`. The dependency file is read from
`raw.githubusercontent.com`, or on a server with `GITHUB_TOKEN` from `api.github.com`, where the
token goes with every request. The name of each package given as a range goes to `api.deps.dev`.
The ecosystem, name and version of every package in the file, and the id of each advisory found,
go to `api.osv.dev`. The file itself goes nowhere else. All of it goes from your browser when Garda
runs in the browser, or from your server when it is self-hosted. No Garda server is involved in a
browser scan.

## Related

- [Lockfile scan](lockfile.md): the same dependency audit for a file you upload, in every format
  Garda reads.
- [Advisories scan](advisories.md): the newest advisories, matched against the versions this scan
  found.
- [Self-hosting](../self-hosting.md): setting `GITHUB_TOKEN` and the server's other settings.
- [Reading a scan](../reading-a-scan.md): the trace, its lanes, the replay and the findings.
