# Package scan

A package scan checks one version of one package against every advisory OSV.dev has on record for
it. The advisories that affect that version fail, and the rest pass, so you also see the package's
history. Leave the version out to check the one a fresh install gets.

| Runs in           | Address               | Takes               | Sends                                                                                |
| ----------------- | --------------------- | ------------------- | ------------------------------------------------------------------------------------ |
| Browser or server | `/npm/express@4.21.2` | Seconds, at most 60 | The name and version to `api.osv.dev`; without a version, the name to `api.deps.dev` |

## Running it

Choose **New scan → Package**, pick the ecosystem, type the package name and, if you want a
particular version, the version. Then choose **Start scan**. The name may be up to 214 characters,
with no spaces.

| Ecosystem | The name                                                        | Address                                             |
| --------- | --------------------------------------------------------------- | --------------------------------------------------- |
| npm       | `express`, or a scoped name such as `@scope/name`               | `/npm/express@4.21.2`                               |
| PyPI      | `requests`                                                      | `/pypi/requests@2.32.3`                             |
| Go        | The module path, such as `golang.org/x/net`                     | `/go/golang.org/x/net@v0.30.0`                      |
| crates.io | `serde`                                                         | `/crates/serde@1.0.210`                             |
| RubyGems  | `rails`                                                         | `/rubygems/rails@7.2.1`                             |
| Packagist | `vendor/package`, such as `symfony/http-kernel`                 | `/packagist/symfony/http-kernel@7.1.5`              |
| Maven     | `group:artifact`, such as `org.apache.logging.log4j:log4j-core` | `/maven/org.apache.logging.log4j:log4j-core@2.24.1` |
| NuGet     | `Newtonsoft.Json`                                               | `/nuget/Newtonsoft.Json@13.0.3`                     |

Garda drops a leading `v` from the version you type (`v4.21.2` is checked as `4.21.2`), except for
Go, whose versions keep it.

You can also open an address directly. When no scan of it is saved where you are, Garda offers
**Scan it now**. The version is whatever follows the last `@` in the address, so a scoped npm name
keeps its own leading `@`. An address without a version, such as `/npm/express`, checks the
current version, and the scan is saved under that version's address.

The version a package scan checks is kept with it. The [Advisories scan](advisories.md) matches
new advisories against it.

### When you give no version

The **Version** box reads "Version (latest if empty)". Leave it empty and Garda asks deps.dev for
the package's published versions and checks the one deps.dev marks as the default, the version a
fresh install gets; when none is marked, the last one in deps.dev's list. The trace's Resolve step
shows which version that was.

deps.dev does not cover Packagist, so for Packagist the box reads "Version" and is required, and
the dialog says "Packagist has no version lookup, so enter the version you use." A Packagist
address without a version is refused with "Enter a version: the current Packagist version cannot
be looked up." When deps.dev does not know a package, the scan stops with
`deps.dev does not list npm package "name".`, and when it lists no version, with "No published
version of name was found."

### Name suggestions

For npm, crates.io, NuGet and Packagist, Garda suggests matching packages as you type. For PyPI,
Go, RubyGems and Maven it has no suggestions, so type the full name.

| Ecosystem | Searched at                  | Downloads shown     |
| --------- | ---------------------------- | ------------------- |
| npm       | `registry.npmjs.org`         | In the last month   |
| crates.io | `crates.io`                  | In the last 90 days |
| NuGet     | `azuresearch-usnc.nuget.org` | All time            |
| Packagist | `packagist.org`              | All time            |

Suggestions appear once you have typed two characters and paused. Garda shows up to eight, with a
package named exactly what you typed first, each with its newest version (not for Packagist), its
downloads and its description. A bare name is often someone else's package; the downloads and the
description help you tell yours apart. NuGet's search leaves out pre-release versions, and
Packagist's virtual and abandoned packages are left out.

Picking a suggestion fills in the name only. The arrow keys move through the list, Enter picks,
and Escape closes the list without closing the dialog. In the browser, your browser asks the
registry directly; on a self-hosted Garda, it asks your server, which asks the registry. Each
search waits up to 6 seconds.

## What Garda looks up

Every request is a step in the trace, in one of four lanes:

| Lane        | What it holds                                                                                                           |
| ----------- | ----------------------------------------------------------------------------------------------------------------------- |
| **Scope**   | The package and its ecosystem                                                                                           |
| **Resolve** | The current version, from deps.dev, when you gave none                                                                  |
| **Query**   | Two questions to OSV.dev at once: the advisories that affect this version, and every advisory on record for the package |
| **Check**   | One check per advisory on record                                                                                        |

Both questions go to `api.osv.dev/v1/query`. The advisories that affect the version become checks
as soon as their answer arrives. The passed checks follow once both answers are in. OSV.dev splits
a long answer into pages, and Garda reads up to 10 pages for each question.

## Checks

Each advisory on record for the package is one check: failed when it affects this version, passed
when it does not. The advisories that affect the version come first, and each group is listed
newest first. The scan's subtitle counts them, for example
"npm · 9 advisories on record · 1 affect 2.3.0".

### Advisories

| Outcome                                              | Result                               |
| ---------------------------------------------------- | ------------------------------------ |
| OSV.dev lists the version as affected by an advisory | The advisory's [severity](#severity) |
| An advisory on record does not affect the version    | Passed                               |
| The package has no advisories on record              | Passed                               |

Garda does not compare versions itself. It sends the version to OSV.dev, which matches it against
each advisory's affected ranges and version lists. Every advisory in the package's history that is
not in that answer becomes a passed check, "… does not affect 2.3.0", with a note: up to three
versions that fixed it, lowest first ("Fixed in 1.8.3, 2.4.1."), or "It affects other versions
only." Garda orders them when it can read each one as a version; otherwise they keep OSV.dev's
order.

A finding's title is the advisory's CVE id when it has one, otherwise OSV.dev's id (such as a
`GHSA-` id), followed by the advisory's summary. It links to the advisory's own page when the
advisory names one, otherwise to its page on osv.dev.

**An affected version.** The finding names up to three versions that fix it, lowest first:
"Upgrade example-lib to 1.8.3 or 2.4.1 or later." Upgrade where you use the package, let your
package manager rewrite the lockfile, and run a [lockfile scan](lockfile.md) to check the rest of
your dependencies too.

**No fix published.** The finding says "No fixed version is published for" the advisory. Read the
advisory for a workaround, or replace the package.

### Severity

Each finding takes its severity from the advisory, in this order:

| The advisory publishes                          | Result   |
| ----------------------------------------------- | -------- |
| A severity label of `CRITICAL`                  | Critical |
| A label of `HIGH`                               | High     |
| A label of `MODERATE` or `MEDIUM`               | Medium   |
| A label of `LOW`                                | Low      |
| No label, and a CVSS vector scoring 9.0 or more | Critical |
| No label, and a CVSS vector scoring 7.0 to 8.9  | High     |
| No label, and a CVSS vector scoring 4.0 to 6.9  | Medium   |
| No label, and a CVSS vector scoring below 4.0   | Low      |
| Neither a label nor a CVSS vector               | Medium   |

The label is the advisory database's own; GitHub's reviewed advisories carry one. Garda scores
CVSS 3.0, 3.1 and 4.0 vectors with each specification's formula and uses the newest version the
advisory publishes. A label other than these four counts as none. The evidence ends with the
basis, for example "Severity: CVSS 3.1 base score 7.5."

## Limits

- One version of one package. Its own dependencies are not checked; a
  [lockfile scan](lockfile.md) checks those.
- Garda does not check that the package or the version exists. A name OSV.dev has no advisories
  for passes, whether or not it exists, so check the spelling.
- Without a version, the package must be known to deps.dev. Packagist always needs a version.
- Name suggestions only for npm, crates.io, NuGet and Packagist.
- Up to 10 pages of OSV.dev's answer per question, each page waiting up to 15 seconds. The
  deps.dev lookup waits up to 10 seconds. The whole scan stops after 60 seconds.

## What leaves your browser or server

The ecosystem, name and version go to `api.osv.dev`, in two questions: one with the version, one
without. When you give no version, the ecosystem and name also go to `api.deps.dev`. While you type
a name for npm, crates.io, NuGet or Packagist, what you have typed so far goes to that registry's
search.

All of it goes from your browser when Garda runs in the browser, or from your server when it is
self-hosted, suggestions included. No Garda server is involved in a browser scan. From a server,
each request carries `User-Agent: Garda/1.0 (self-hosted security scanner)`, with the contact in
`GARDA_CONTACT` added when it is set.

## Related

- [Lockfile scan](lockfile.md): every package in a dependency file, with exact versions or ranges.
- [Advisories scan](advisories.md): new advisories matched against the versions your scans found.
- [Reading a scan](../reading-a-scan.md): the trace, its lanes, the replay and the findings.
- [Security and privacy](../security.md): everything Garda sends, scan type by scan type.
