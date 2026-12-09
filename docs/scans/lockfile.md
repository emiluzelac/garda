# Lockfile scan

A lockfile scan reads one dependency file, such as `package-lock.json`, `poetry.lock` or
`Cargo.toml`, and checks every package version in it against OSV.dev's advisories. Only package
names and versions go to outside services, never the file.

| Runs in           | Address                       | Takes                      | Sends                                                                           |
| ----------------- | ----------------------------- | -------------------------- | ------------------------------------------------------------------------------- |
| Browser or server | `/lockfile/package-lock.json` | Seconds, at most 2 minutes | Package names and versions to `api.osv.dev`; names to `api.deps.dev` for ranges |

## Running it

Choose **New scan → Lockfile**, drop the file on the box ("Drop a lockfile or manifest here, or
choose one") or click it to choose one, then choose **Start scan**. A scan takes one file of up to
8 MB.

Garda decides the format by the file's name, whatever folder it came from, so keep the name your
package manager gave it. The exception is a JSON SBOM: any other `.json` file is read when it says
it is CycloneDX or SPDX.

Garda reads the file before the scan starts. When it cannot, the dialog says why and no scan is
made:

| The file                       | Garda answers                                                        |
| ------------------------------ | -------------------------------------------------------------------- |
| Has a name Garda does not read | `Garda does not read "build.gradle". It reads: package-lock.json, …` |
| Is empty                       | "The file is empty."                                                 |
| Is broken JSON                 | "package-lock.json is not valid JSON."                               |
| Lists no packages              | "No dependencies were found in package.json."                        |
| Is larger than 8 MB            | "package-lock.json is 9.1 MB; the limit is 8.0 MB."                  |

In the browser, the file is read in the tab and never uploaded. On a self-hosted Garda, the file
goes to your server, which reads it there and keeps the scan, not the file.

The scan's address is `/lockfile/` and the file's name, so every scan of a `package-lock.json`
shares one address: the newest has it, and an earlier one adds `?run=N`, counting from the oldest.
Opening a lockfile address where no scan of it is saved cannot start one, since Garda would need
the file.

The package versions a lockfile scan checks are kept with it. The
[Advisories scan](advisories.md) matches new advisories against them.

## Files Garda reads

| File                                       | Ecosystem          | Versions                    | What Garda reads                                                                                                                                                                                                                                                                                                      |
| ------------------------------------------ | ------------------ | --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `package-lock.json`, `npm-shrinkwrap.json` | npm                | Exact                       | Every package under `node_modules/` (lockfile versions 2 and 3), or the nested `dependencies` tree (version 1, numbered versions only). A package installed under an alias is checked as the package it installs. Skips the project itself, workspace packages, links, and packages resolved from git or a local path |
| `yarn.lock`                                | npm                | Exact                       | Yarn 1: every entry. Yarn 2 and later: entries resolved from the npm registry (`@npm:`) and patches of them (`@patch:` of an `npm%3A` resolution); git, tarball (`https://…`), workspace, path and other entries are skipped. An alias (`alias@npm:real@^1.0.0`) is checked as the package it installs                |
| `pnpm-lock.yaml`                           | npm                | Exact                       | The `packages` and `snapshots` sections, with peer suffixes removed. Skips versions that are not numbers, such as links                                                                                                                                                                                               |
| `bun.lock`                                 | npm                | Exact                       | The `packages` map of Bun's text lockfile. The binary `bun.lockb` is not read                                                                                                                                                                                                                                         |
| `package.json`                             | npm                | Ranges                      | `dependencies`, `devDependencies` and `optionalDependencies`. An alias (`npm:real@^1.2.0`) is checked as the package it installs. `peerDependencies` is not read                                                                                                                                                      |
| `requirements.txt`                         | PyPI               | Exact for `==`, else ranges | Any `.txt` or `.in` file whose name contains `requirements`. Removes extras, environment markers and `--hash` options. Skips option lines such as `-r` and `-e`, URLs and paths                                                                                                                                       |
| `Pipfile.lock`                             | PyPI               | Exact                       | The `default` and `develop` sections. Skips entries without a version                                                                                                                                                                                                                                                 |
| `poetry.lock`                              | PyPI               | Exact                       | Every `[[package]]` from a package index, PyPI or another. Skips git, directory, file and URL sources                                                                                                                                                                                                                 |
| `uv.lock`                                  | PyPI               | Exact                       | Every `[[package]]` from a package index (`source = { registry = … }`). Skips git, URL, path, directory, editable and virtual sources, the project's own included                                                                                                                                                     |
| `go.mod`                                   | Go                 | Exact                       | `require` lines and blocks, `// indirect` ones included. `replace` and `exclude` are ignored, and `go.sum` is not read                                                                                                                                                                                                |
| `Cargo.lock`                               | crates.io          | Exact                       | Packages from a registry. Skips the workspace's own crates and git or path sources                                                                                                                                                                                                                                    |
| `Cargo.toml`                               | crates.io          | Ranges                      | `[dependencies]`, `[dev-dependencies]` and `[build-dependencies]`, their target and workspace forms, and `[dependencies.<name>]` tables. A dependency renamed with `package = "<crate>"` is checked as that crate                                                                                                     |
| `Gemfile.lock`                             | RubyGems           | Exact                       | The `specs` of the `GEM` section, with platform suffixes such as `-x86_64-linux` removed. Skips `GIT` and `PATH` gems                                                                                                                                                                                                 |
| `composer.lock`                            | Packagist          | Exact                       | `packages` and `packages-dev`. Skips branch versions such as `dev-main`                                                                                                                                                                                                                                               |
| CycloneDX JSON                             | Any of these eight | Exact                       | Any other `.json` file with `"bomFormat": "CycloneDX"`: every component with a package URL (purl), nested components included                                                                                                                                                                                         |
| SPDX JSON                                  | Any of these eight | Exact                       | Any other `.json` file with `spdxVersion`: each package's `purl` reference                                                                                                                                                                                                                                            |

The eight ecosystems are npm, PyPI, Go, crates.io, RubyGems, Packagist, Maven and NuGet; Maven and
NuGet packages come only from SBOMs. In an SBOM, a package URL of another type (`pkg:deb/…`, for
example) is skipped. A package that appears twice at the same version is checked once.

### Lockfiles and manifests

A lockfile records the exact version that was installed, so its findings are confirmed. A manifest
(`package.json`, `requirements.txt`, `Cargo.toml`) records ranges, such as `^4.17.0` or
`>=2.0,<3`. Any version in the range could be the one you run, so Garda checks the lowest and the
newest published version the range allows and marks what it finds **likely**. In `Cargo.toml`, a
bare `"1.2"` means `^1.2`, as it does to Cargo, and `"=1.2.3"` is exact.

> [!TIP]
> When you have the lockfile, scan it rather than the manifest. Every finding is then confirmed
> for the version you actually install.

## What Garda looks up

Every request is a step in the trace, in one of five lanes:

| Lane        | What it holds                                                                               |
| ----------- | ------------------------------------------------------------------------------------------- |
| **Scope**   | The file and its format                                                                     |
| **Parse**   | Reading the file, and how many packages it lists                                            |
| **Resolve** | For each version range, the published versions of the package, from deps.dev                |
| **Query**   | OSV.dev, asked about up to 1,000 package versions at a time, then each advisory found, once |
| **Check**   | One check per package version, or one per advisory that affects it                          |

The file is parsed before the scan's clock starts; the Parse step says how long it took. Ranges
come first: Garda asks deps.dev for the published versions of up to six packages at a time
(`api.deps.dev/v3/systems/<system>/packages/<name>`). Then every version to check, exact
versions and both ends of each range, goes to OSV.dev in batches of up to 1,000
(`api.osv.dev/v1/querybatch`). OSV.dev answers with the ids of the advisories that affect each
version. Garda then fetches each advisory once (`api.osv.dev/v1/vulns/<id>`), eight at a time, for
its summary, severity and fixed versions.

## Checks

Each package gets a check that passes, fails with one finding per advisory, or is marked not
checked with the reason. A finding's title is the advisory's CVE id when it has one, otherwise
OSV.dev's id (such as a `GHSA-` id), followed by the advisory's summary. It links to the
advisory's own page when the advisory names one, otherwise to its page on osv.dev.

### Exact versions

| Outcome                         | Result                                          |
| ------------------------------- | ----------------------------------------------- |
| No advisory affects the version | Passed                                          |
| An advisory affects the version | The advisory's [severity](#severity), confirmed |

OSV.dev decides whether an advisory affects a version, from the advisory's affected ranges and
version lists.

**An affected version.** The finding names up to four versions that fix it, lowest first:
"Upgrade example-lib to 2.4.1 or later." Upgrade, let your package manager rewrite the lockfile,
and scan it again. When the package is a dependency of a dependency, update the package that pulls
it in. If that one has no release with the fix yet, your package manager can force the version:
npm's `overrides`, Yarn's `resolutions` or pnpm's `pnpm.overrides` in `package.json`. For npm:

```json
{
  "overrides": {
    "example-lib": "2.4.1"
  }
}
```

**No fix published.** The finding says "No fixed version of example-lib is published for" the
advisory. Read the advisory for a workaround, or replace the package.

### Version ranges

| Outcome                                                                                          | Result                                       |
| ------------------------------------------------------------------------------------------------ | -------------------------------------------- |
| Neither the lowest nor the newest allowed version is affected                                    | Passed                                       |
| The newest version the range allows is affected                                                  | The advisory's [severity](#severity), likely |
| Only the lowest version the range allows is affected                                             | The advisory's [severity](#severity), likely |
| No published version fits the range                                                              | Not checked                                  |
| deps.dev does not know the package or does not answer, and the range has no floor Garda can read | Not checked                                  |

The check names the case: "example-lib ^2.0.0 installs 2.3.0 today, which is affected by …" or
"example-lib ^2.0.0 still allows 2.0.0, which is affected by …". An advisory that affects both
ends is reported once, for the newest. A passed check notes which versions were checked. A check
that is not checked says "No published version could be matched to this range."

For npm and crates.io, Garda picks the two ends the way npm does, among the versions deps.dev
lists, leaving out pre-releases unless the range names one. For PyPI it follows PEP 440 and
considers stable releases only. When deps.dev does not know the package or does not answer, Garda
checks only the floor of the range: for npm and crates.io the lowest version the range allows, for
PyPI the version after its first `>=`, `==` or `~=`.

**The newest allowed version is affected.** A fresh install gets an affected version today.
Upgrade, and raise the lowest version your range allows past the fix, so no install can pick an
affected one:

```json
{
  "dependencies": {
    "example-lib": "^2.4.1"
  }
}
```

In `requirements.txt` the same floor is `example-lib>=2.4.1,<3`, and in `Cargo.toml` it is
`example-lib = "2.4.1"`.

**Only the lowest allowed version is affected.** The newest is not, so whether you run an affected
version depends on your lockfile. Raise the range's floor past the fix as above, or scan the
lockfile to see the version you have.

### Versions Garda cannot check

| Outcome                                                                                       | Result      |
| --------------------------------------------------------------------------------------------- | ----------- |
| `*`, `latest`, `x` or an empty version in `package.json`                                      | Not checked |
| A `package.json` dependency from git, a file, a link, a workspace or a URL                    | Not checked |
| An `npm:` alias in `package.json` without a version (`npm:real`)                              | Not checked |
| A version or range npm does not understand                                                    | Not checked |
| A Python requirement with no version, or a specifier Garda cannot read                        | Not checked |
| A `Cargo.toml` dependency with `*`, or from a path, git or the workspace (`workspace = true`) | Not checked |
| A `Cargo.toml` requirement Garda cannot read                                                  | Not checked |
| A package URL without a version in an SBOM                                                    | Not checked |

Each check's note gives the reason, such as "Not installed from the npm registry." or "No version
given." A `[dependencies.<name>]` table in `Cargo.toml` without a `version` line is skipped without
a check. To have these checked, pin a version, or scan the lockfile, which records what was
installed.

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
basis, for example "Severity: rated moderate by the advisory database." or "Severity: CVSS 3.1 base
score 7.5."

When OSV.dev does not return an advisory's details, its step in the trace says "OSV.dev did not
return this advisory.", and the finding still appears under the advisory's id, at Medium. Its
evidence ends "Severity: the advisory's details could not be fetched from OSV.dev, so it is shown as
medium.", its fix reads "Garda could not fetch the details of GHSA-xxxx-xxxx-xxxx, so its fixed
versions are unknown. Read the advisory for them.", and it links to the advisory's page on osv.dev.

## Limits

- One file per scan, up to 8 MB. The format comes from the file's name.
- Ranges: only the lowest and the newest published version are checked, not those between.
- Packages are matched by ecosystem and name, so a package from a private registry is checked
  against any public package with the same name.
- Garda reports every advisory that affects a version in the file. It does not check whether your
  code uses the affected part of the package.
- OSV.dev is asked about 1,000 package versions at a time, deps.dev about six packages at a time,
  and advisory details are fetched eight at a time.
- An OSV.dev batch waits up to 20 seconds, and a deps.dev or advisory lookup 10 seconds. A failed
  batch fails the scan; a failed deps.dev lookup falls back to the range's floor. The whole scan
  stops after 2 minutes.

## What leaves your browser or server

The file itself stays where Garda reads it: in your browser, or on your server when you use a
self-hosted Garda. From there, Garda sends each package's ecosystem, name and version to
`api.osv.dev`, then the id of each advisory it found. For version ranges only, it sends each
package's ecosystem and name to `api.deps.dev`. Names go as written in the file, private packages
included; resolved addresses, hashes and paths in the file are not sent.

These requests go from your browser when Garda runs in the browser, or from your server when it is
self-hosted. No Garda server is involved in a browser scan. From a server, each request carries
`User-Agent: Garda/1.0 (self-hosted security scanner)`, with the contact in `GARDA_CONTACT` added
when it is set.

## Related

- [Reading a scan](../reading-a-scan.md): the trace, likely and confirmed findings, and the replay.
- [Repository scan](repository.md): the same check on the dependency file at a GitHub repository's
  root.
- [Advisories scan](advisories.md): new advisories matched against the versions this scan found.
- [Security and privacy](../security.md): everything Garda sends, scan type by scan type.
