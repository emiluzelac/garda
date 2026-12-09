# Advisories scan

An advisories scan reads the 30 newest reviewed advisories in the GitHub Advisory Database and
tells you which of them affect a package version your earlier scans found. It needs one of those
scans first.

| Runs in           | Address                            | Takes            | Sends                                                                                     |
| ----------------- | ---------------------------------- | ---------------- | ----------------------------------------------------------------------------------------- |
| Browser or server | `/advisories` or `/advisories/npm` | At most 1 minute | One request to `api.github.com`; names and versions of matching packages to `api.osv.dev` |

## Running it

Choose **New scan → Advisories**, pick an ecosystem or leave **Every ecosystem**, and choose
**Start scan**. The ecosystems are npm, PyPI, Go, crates.io, RubyGems, Packagist, Maven and NuGet.
The dialog says what the scan will match against, for example "The 30 newest reviewed advisories
from GitHub, each matched against the 412 package versions your 3 earlier scans found."

You can also open `/advisories` (every ecosystem) or `/advisories/<ecosystem>` directly, with
`npm`, `pypi`, `go`, `crates`, `rubygems`, `packagist`, `maven` or `nuget`. When no such scan is
saved where you are and you have an inventory, Garda offers to run one (**Scan it now**).

### Why the tile is off

The scan matches advisories against package versions that earlier scans found, its inventory.
When the dialog opens, Garda counts them, and the **Advisories** tile stays off until the count
is in. When it is zero, the tile stays off and reads "Needs package versions from earlier scans".

These scans add to the inventory once they finish:

- A [lockfile scan](lockfile.md): every package version in the file, or for a range, the lowest
  and newest versions it allows.
- A [package scan](package.md): the version it checked.
- A [repository scan](repository.md): the packages in the dependency file it read.
- A [machine scan](machine.md): the packages in the dependency files under its folder.

An imported scan counts too when its file carries an inventory. A failed scan does not count, and
deleting a scan takes its versions out.

Where the inventory is read from depends on where Garda runs:

- **Self-hosted**: the newest 50 finished scans on the server that recorded package versions.
  The dialog asks the server for the count (`GET /api/inventory`, on the
  [Server API](../api.md) page).
- **In the browser**: every finished scan saved in this browser's storage (IndexedDB). Scans in
  another browser, or on a server, do not count.

The same package version found by several scans is matched once, with names compared without
case, and counts as exact when any of those scans found it exact. At most 5,000 versions are
matched in one scan.

## What Garda looks up

Every request is a step in the trace, in one of four lanes:

| Lane      | What it holds                                                                                                                                                                                   |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Scope** | The advisories and the number of package versions in your inventory                                                                                                                             |
| **Fetch** | One request to GitHub's advisory list: reviewed advisories, newest published first, 30 of them, for one ecosystem or all                                                                        |
| **Match** | OSV.dev: each of your package versions that shares a package with one of those advisories, up to 1,000 in one request, then any advisory OSV.dev returned for none of them, looked up by its id |
| **Check** | One check per advisory, or one per affected version you have                                                                                                                                    |

The request to GitHub, for npm:

```http
GET https://api.github.com/advisories?type=reviewed&per_page=30&sort=published&direction=desc&ecosystem=npm
```

GitHub names some ecosystems its own way, and Garda translates: PyPI is `pip`, crates.io is
`rust`, Packagist is `composer`. With **Every ecosystem**, the `ecosystem` parameter is left out.

Garda then works in two steps, and sometimes a third:

1. **By name.** For each advisory, it lists the packages the advisory names and finds the
   versions of those packages in your inventory (same ecosystem, name compared without case).
   Only these versions go further.
2. **By version.** It asks OSV.dev which advisories affect each of those versions. An advisory
   affects your version when OSV.dev's answer includes the advisory's GHSA id or its CVE id.
   Garda does not decide this from version ranges itself; it reads the advisory's ranges only to
   name the fixed version.
3. **By id, when needed.** OSV.dev imports new GitHub advisories after a delay. When you use a
   package an advisory names, none of your versions matched, and OSV.dev's answers did not
   mention the advisory at all, Garda asks for it by its GHSA id, in a step "Advisory
   GHSA-xxxx-xxxx-xxxx" (`api.osv.dev/v1/vulns/<id>`). If OSV.dev has it, your versions are not
   affected. If it has no record, the step is skipped with "OSV.dev has no record of this advisory
   yet." and the check is not checked.

The request to GitHub counts against GitHub's API limit: 60 an hour from one address without a
token. In the browser it goes from your browser with no token. Self-hosted, it goes from the
server, with `GITHUB_TOKEN` as an `Authorization: Bearer` header when one is set (5,000 an hour).
When GitHub refuses it, the scan stops with an error such as "api.github.com refused the request
(HTTP 403); it is probably rate limiting."

## Checks

Each check passes, fails with a finding, or is marked not checked with the reason. A finding has a
severity, the evidence Garda saw, and how to fix it.

### Each advisory

Each advisory in the list gets one check, or one for each affected version you have. Garda names
the advisory by its CVE id when it has one, and by its GHSA id otherwise. An advisory can list a
package several times, once for each affected version branch; a version of yours that it affects
still gets one check and one finding.

| Outcome                                                             | Result                                 |
| ------------------------------------------------------------------- | -------------------------------------- |
| You have none of the packages it names                              | Passed                                 |
| You have the package, but no affected version                       | Passed                                 |
| An exact version you have is affected                               | The advisory's severity, confirmed     |
| The lowest or newest version one of your ranges allows is affected  | The advisory's severity, marked likely |
| You have the package, but OSV.dev has no record of the advisory yet | Not checked                            |
| You have the package, but Garda could not ask OSV.dev about it      | Not checked                            |
| There is no inventory to match against                              | Not checked                            |

A passed check, "GHSA-xxxx-xxxx-xxxx does not affect your packages", carries a note: "Affects
npm:example-lib." when you have none of the packages it names (in GitHub's ecosystem names), or
"You use example-lib, but not an affected version." when you do.

When OSV.dev cannot say, the check "GHSA-xxxx-xxxx-xxxx: not checked" carries one of two notes:
"You use example-lib, but OSV.dev has no record of this advisory yet, so your versions could not be
matched against it." or "You use example-lib, but Garda could not ask OSV.dev about this advisory,
so your versions could not be matched against it." In the second case the lookup step shows the
error. Run the scan again later: once OSV.dev has the advisory, the check passes or fails.

An affected version fails the check "GHSA-xxxx-xxxx-xxxx affects example-lib@2.3.1" with a
finding titled with the same id and the advisory's summary. When both ends of one of your ranges
are affected, there are two. The evidence says when the advisory was published and what OSV.dev
confirmed:

```text
Published 2026-12-01. OSV.dev confirms example-lib@2.3.1 (an exact version from your scans) is affected. Severity: rated high by the advisory database.
```

**Severity.** GitHub's own rating comes first (critical, high, medium or low). Without one, Garda
scores the advisory's CVSS 4.0 vector, then its CVSS 3 vector, then uses the CVSS score GitHub
gives: 9.0 and up is critical, 7.0 high, 4.0 medium, anything lower low. An advisory with none of
these is shown as medium, and the evidence says so.

**An affected version.** Upgrade the package to the patched version the finding names
("Upgrade example-lib to 2.3.2 or later."), or a later one. Garda takes it from the advisory's
entry whose version range contains your version, so a package fixed separately in 1.x and 2.x gets
the fix for its own branch. When none is published yet, the finding says "No patched version is
published yet; read the advisory for workarounds." When Garda cannot tell which entry your version
is in, the fix reads "Garda could not tell which of the advisory's version ranges
example-lib@2.3.1 is in, so its fixed version is unknown. Read the advisory for it." For a version
from a range, raise the lowest version the range allows as well. The finding's link opens the
advisory on GitHub.

Then scan the lockfile, package, repository or machine again, and delete the old scan. The
inventory is read from saved scans, so the old scan's versions keep matching until it is deleted,
or on a server until 50 newer scans with package versions push it out.

**No inventory.** Each advisory is not checked, with the note "No package versions to match
against yet. Scan a package, lockfile, repository or machine first." The dialog and **Scan it now**
do not start a scan without an inventory, so you see this only for a scan started some other way,
for example through the [Server API](../api.md).

## Limits

- The 30 newest reviewed advisories, by publication date, and nothing older. GitHub's unreviewed
  advisories are not read. A [lockfile](lockfile.md), [package](package.md) or
  [repository](repository.md) scan checks your versions against every advisory OSV.dev holds.
- The eight ecosystems above. With **Every ecosystem**, advisories for others GitHub covers, such
  as GitHub Actions, can match nothing and pass.
- A match needs OSV.dev to list the advisory under its GHSA or CVE id. An advisory OSV.dev has not
  imported yet is not checked.
- A range is represented by its lowest and newest allowed versions, not by what you have
  installed.
- Self-hosted, the newest 50 scans with package versions; at most 5,000 versions in one scan.
- Without a token, 60 GitHub API requests an hour per address.
- The whole scan stops after 1 minute.

## What leaves your browser or server

To GitHub: a request for the newest advisories, with the ecosystem you picked. Nothing about your
packages goes to GitHub. On a server with `GITHUB_TOKEN`, the token goes with it. To OSV.dev: the
ecosystem, name and version of each package version you have that one of the 30 advisories names,
and the GHSA id of any advisory it looks up by id; nothing else from your inventory. Both go from
your browser when Garda runs in the browser, or from your server when it is self-hosted. No Garda
server is involved in a browser scan.

## Related

- [Lockfile scan](lockfile.md): every package version in a file, checked against all of OSV.dev.
- [Repository scan](repository.md): a GitHub repository's dependency file, and GitHub's API limit.
- [Reading a scan](../reading-a-scan.md): the trace, its lanes, confirmed and likely findings.
- [Server API](../api.md): `GET /api/inventory` and starting a scan without the app.
