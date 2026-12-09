import test from 'node:test';
import assert from 'node:assert/strict';
import { ManifestError, type ManifestPackage, parseManifest, parsePurl, SUPPORTED_FILES } from './manifests.ts';

/** "ecosystem:name@version" for exact pins, "ecosystem:name~raw" for ranges, "ecosystem:name?" for unknowns. */
function summary(packages: ManifestPackage[]): string[] {
  return packages.map((p) => {
    if (p.spec.kind === 'exact') return `${p.ecosystem}:${p.name}@${p.spec.version}`;
    if (p.spec.kind === 'range') return `${p.ecosystem}:${p.name}~${p.spec.raw}`;
    return `${p.ecosystem}:${p.name}?`;
  });
}

test('SUPPORTED_FILES lists every lockfile and manifest the parser reads', () => {
  for (const name of [
    'package-lock.json',
    'yarn.lock',
    'pnpm-lock.yaml',
    'requirements.txt',
    'poetry.lock',
    'go.mod',
    'Cargo.lock',
    'Gemfile.lock',
    'composer.lock',
    'CycloneDX JSON',
  ]) {
    assert.ok(SUPPORTED_FILES.includes(name), name);
  }
});

test('package-lock.json v2/v3: reads the packages map, skips the root, links, workspaces and non-registry sources', () => {
  const lock = JSON.stringify({
    name: 'demo-app',
    lockfileVersion: 3,
    packages: {
      '': { name: 'demo-app', version: '1.0.0' },
      'node_modules/lodash': { version: '4.17.21', resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz' },
      'node_modules/@acme/widgets': { version: '2.1.0' },
      'node_modules/@acme/widgets/node_modules/left-pad': { version: '1.3.0' },
      'node_modules/demo-workspace': { resolved: 'packages/demo-workspace', link: true },
      'packages/demo-workspace': { version: '0.0.1' },
      'node_modules/from-git': { version: '1.0.0', resolved: 'git+ssh://git@example.com/acme/from-git.git#abc123' },
      'node_modules/no-version': {},
    },
  });
  const parsed = parseManifest('package-lock.json', lock);
  assert.equal(parsed.format, 'package-lock.json');
  assert.equal(parsed.lockfile, true);
  assert.deepEqual(summary(parsed.packages), ['npm:lodash@4.17.21', 'npm:@acme/widgets@2.1.0', 'npm:left-pad@1.3.0']);
});

test('package-lock.json v2/v3: an alias is looked up under the real package name', () => {
  const lock = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { name: 'demo-app', version: '1.0.0', dependencies: { 'my-alias': 'npm:real-pkg@^1.2.0' } },
      'node_modules/my-alias': { name: 'real-pkg', version: '1.2.3', resolved: 'https://registry.npmjs.org/real-pkg/-/real-pkg-1.2.3.tgz' },
      'node_modules/@acme/alias': { name: '@acme/real-scoped', version: '2.0.0' },
      'node_modules/plain': { version: '3.0.0' },
    },
  });
  assert.deepEqual(summary(parseManifest('package-lock.json', lock).packages), ['npm:real-pkg@1.2.3', 'npm:@acme/real-scoped@2.0.0', 'npm:plain@3.0.0']);
});

test('package-lock.json v1: walks nested dependencies and skips non-version specs', () => {
  const lock = JSON.stringify({
    lockfileVersion: 1,
    dependencies: {
      lodash: { version: '4.17.21' },
      'made-up-parent': { version: '1.0.0', dependencies: { 'made-up-child': { version: '2.0.0' } } },
      'from-github': { version: 'github:acme/from-github#abc' },
    },
  });
  assert.deepEqual(summary(parseManifest('npm-shrinkwrap.json', lock).packages), ['npm:lodash@4.17.21', 'npm:made-up-parent@1.0.0', 'npm:made-up-child@2.0.0']);
});

test('the same package at the same version is listed once', () => {
  const lock = JSON.stringify({
    lockfileVersion: 3,
    packages: { 'node_modules/a': { version: '1.0.0' }, 'node_modules/b/node_modules/a': { version: '1.0.0' }, 'node_modules/c/node_modules/a': { version: '2.0.0' } },
  });
  assert.deepEqual(summary(parseManifest('package-lock.json', lock).packages), ['npm:a@1.0.0', 'npm:a@2.0.0']);
});

test('the file name decides the format, whatever its directory', () => {
  const lock = JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/a': { version: '1.0.0' } } });
  assert.equal(parseManifest('C:\\work\\demo\\package-lock.json', lock).format, 'package-lock.json');
  assert.equal(parseManifest('repo/sub/PACKAGE-LOCK.JSON', lock).packages.length, 1);
});

test('a leading byte-order mark is ignored', () => {
  assert.deepEqual(summary(parseManifest('package.json', '\uFEFF' + JSON.stringify({ dependencies: { a: '1.0.0' } })).packages), ['npm:a@1.0.0']);
});

test('package.json: exact, range and unreadable specs from every dependency section', () => {
  const manifest = JSON.stringify({
    name: 'demo',
    dependencies: { lodash: '^4.17.21', 'left-pad': '1.3.0', 'from-git': 'github:acme/from-git', anything: 'latest' },
    devDependencies: { tsx: '~4.21.0' },
    optionalDependencies: { 'made-up-optional': '>=1.0.0 <2.0.0' },
    peerDependencies: { react: '^19.0.0' },
  });
  const parsed = parseManifest('package.json', manifest);
  assert.equal(parsed.lockfile, false);
  assert.deepEqual(summary(parsed.packages), [
    'npm:lodash~^4.17.21',
    'npm:left-pad@1.3.0',
    'npm:from-git?',
    'npm:anything?',
    'npm:tsx~~4.21.0',
    'npm:made-up-optional~>=1.0.0 <2.0.0',
  ]);
});

test('package.json: an npm: alias is checked as the package it installs', () => {
  const manifest = JSON.stringify({ dependencies: { 'my-alias': 'npm:real-pkg@^1.2.0', 'scoped-alias': 'npm:@acme/real@2.0.1', bare: 'npm:other' } });
  assert.deepEqual(summary(parseManifest('package.json', manifest).packages), ['npm:real-pkg~^1.2.0', 'npm:@acme/real@2.0.1', 'npm:other?']);
});

test('yarn.lock v1: names from descriptors, scoped packages, one entry per block', () => {
  const lock = `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@acme/widgets@^1.0.0", "@acme/widgets@^1.1.0":
  version "1.2.3"
  resolved "https://registry.yarnpkg.com/@acme/widgets/-/widgets-1.2.3.tgz#abc"
  integrity sha512-xyz
  dependencies:
    left-pad "^1.3.0"

left-pad@^1.3.0:
  version "1.3.0"
  resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#def"
`;
  const parsed = parseManifest('yarn.lock', lock);
  assert.equal(parsed.lockfile, true);
  assert.deepEqual(summary(parsed.packages), ['npm:@acme/widgets@1.2.3', 'npm:left-pad@1.3.0']);
});

test('yarn.lock v2+ (berry): skips workspace, link and portal entries, whose resolution follows the version', () => {
  const lock = `# This file is generated by running "yarn install" inside your project.

__metadata:
  version: 8
  cacheKey: 10c0

"demo-app@workspace:.":
  version: 0.0.0-use.local
  resolution: "demo-app@workspace:."
  dependencies:
    lodash: "npm:^4.17.21"
  languageName: unknown
  linkType: soft

"lodash@npm:^4.17.21":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
  checksum: 10c0/abc
  languageName: node
  linkType: hard

"made-up-local@link:../made-up-local::locator=demo-app%40workspace%3A.":
  version: 0.0.0-use.local
  resolution: "made-up-local@link:../made-up-local::locator=demo-app%40workspace%3A."
  languageName: node
  linkType: soft

"@acme/portal-pkg@portal:../portal-pkg::locator=demo-app%40workspace%3A.":
  version: 0.0.0-use.local
  resolution: "@acme/portal-pkg@portal:../portal-pkg::locator=demo-app%40workspace%3A."
  languageName: node
  linkType: soft
`;
  assert.deepEqual(summary(parseManifest('yarn.lock', lock).packages), ['npm:lodash@4.17.21']);
});

test('yarn.lock v2+ (berry): only registry entries and patches of them are checked; git and tarball entries are not', () => {
  const lock = `__metadata:
  version: 8
  cacheKey: 10c0

"lodash@npm:^4.17.21":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
  languageName: node
  linkType: hard

"@acme/widgets@npm:^1.0.0":
  version: 1.2.3
  resolution: "@acme/widgets@npm:1.2.3"
  languageName: node
  linkType: hard

"made-up-git@https://github.com/acme/made-up-git.git#commit=0123456789abcdef0123456789abcdef01234567":
  version: 2.0.0
  resolution: "made-up-git@https://github.com/acme/made-up-git.git#commit=0123456789abcdef0123456789abcdef01234567"
  languageName: node
  linkType: hard

"made-up-ssh@git+ssh://git@github.com/acme/made-up-ssh.git#commit=abcdef":
  version: 1.0.0
  resolution: "made-up-ssh@git+ssh://git@github.com/acme/made-up-ssh.git#commit=abcdef"
  languageName: node
  linkType: hard

"made-up-tarball@https://example.com/made-up-tarball-3.0.0.tgz":
  version: 3.0.0
  resolution: "made-up-tarball@https://example.com/made-up-tarball-3.0.0.tgz"
  languageName: node
  linkType: hard

"resolve@patch:resolve@npm%3A^1.22.8#optional!builtin<compat/resolve>":
  version: 1.22.8
  resolution: "resolve@patch:resolve@npm%3A1.22.8#optional!builtin<compat/resolve>::version=1.22.8&hash=c3c19d"
  languageName: node
  linkType: hard

"made-up-patched@patch:made-up-patched@https%3A//github.com/acme/made-up-patched.git%23commit=abcdef#./patches/fix.patch::locator=demo-app%40workspace%3A.":
  version: 4.0.0
  resolution: "made-up-patched@patch:made-up-patched@https%3A//github.com/acme/made-up-patched.git%23commit=abcdef#./patches/fix.patch::version=4.0.0&hash=123456&locator=demo-app%40workspace%3A."
  languageName: node
  linkType: hard
`;
  assert.deepEqual(summary(parseManifest('yarn.lock', lock).packages), ['npm:lodash@4.17.21', 'npm:@acme/widgets@1.2.3', 'npm:resolve@1.22.8']);
});

test('yarn.lock v1 and v2+: an alias is looked up under the real package name', () => {
  const v1 = `# yarn lockfile v1

"my-alias@npm:real-pkg@^1.2.0":
  version "1.2.3"
  resolved "https://registry.yarnpkg.com/real-pkg/-/real-pkg-1.2.3.tgz#abc"

"other-alias@npm:@acme/real-scoped@^2.0.0":
  version "2.0.0"
  resolved "https://registry.yarnpkg.com/@acme/real-scoped/-/real-scoped-2.0.0.tgz#def"
`;
  assert.deepEqual(summary(parseManifest('yarn.lock', v1).packages), ['npm:real-pkg@1.2.3', 'npm:@acme/real-scoped@2.0.0']);
  const berry = `__metadata:
  version: 8

"my-alias@npm:real-pkg@^1.2.0":
  version: 1.2.3
  resolution: "real-pkg@npm:1.2.3"

"lodash@npm:^4.17.21":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
`;
  assert.deepEqual(summary(parseManifest('yarn.lock', berry).packages), ['npm:real-pkg@1.2.3', 'npm:lodash@4.17.21']);
});

test('pnpm-lock.yaml v9: packages and snapshots, peer suffixes stripped, importers ignored', () => {
  const lock = `lockfileVersion: '9.0'

settings:
  autoInstallPeers: true

importers:

  .:
    dependencies:
      lodash:
        specifier: ^4.17.21
        version: 4.17.21

packages:

  '@acme/widgets@2.1.0':
    resolution: {integrity: sha512-abc}

  lodash@4.17.21:
    resolution: {integrity: sha512-def}

snapshots:

  '@acme/widgets@2.1.0(react@19.0.0)':
    dependencies:
      react: 19.0.0

  lodash@4.17.21: {}
`;
  assert.deepEqual(summary(parseManifest('pnpm-lock.yaml', lock).packages), ['npm:@acme/widgets@2.1.0', 'npm:lodash@4.17.21']);
});

test('pnpm-lock.yaml v5: slash keys and underscore peer suffixes', () => {
  const lock = `lockfileVersion: 5.4

specifiers:
  left-pad: ^1.3.0

packages:

  /left-pad/1.3.0:
    resolution: {integrity: sha512-abc}
    dev: false

  /@acme/widgets/2.0.1_react@18.2.0:
    resolution: {integrity: sha512-def}
`;
  assert.deepEqual(summary(parseManifest('pnpm-lock.yaml', lock).packages), ['npm:left-pad@1.3.0', 'npm:@acme/widgets@2.0.1']);
});

test('bun.lock: JSON with comments and trailing commas', () => {
  const lock = `{
  // bun lockfile
  "lockfileVersion": 1,
  "workspaces": { "": { "name": "demo" } },
  "packages": {
    "lodash": ["lodash@4.17.21", "", {}, "sha512-abc"],
    "@acme/widgets": ["@acme/widgets@1.0.0", "", {}, "sha512-def"],
    "local": ["local@workspace:packages/local"],
  },
}
`;
  assert.deepEqual(summary(parseManifest('bun.lock', lock).packages), ['npm:lodash@4.17.21', 'npm:@acme/widgets@1.0.0']);
});

test('requirements.txt: pins, ranges, extras, markers, hashes, comments; skips options, URLs and paths', () => {
  const reqs = [
    '# Top comment',
    'requests==2.31.0',
    'Django>=4.2,<5  # inline comment',
    'flask',
    'uvicorn[standard]==0.29.0 ; python_version >= "3.8"',
    '-r other-requirements.txt',
    '--index-url https://example.com/simple',
    'git+https://example.com/acme/thing.git#egg=thing',
    'made-up-wheel @ https://example.com/made_up_wheel-1.0-py3-none-any.whl',
    'numpy==1.26.4 \\',
    '    --hash=sha256:0123456789abcdef',
    'black ~= 24.1',
    'weird===1.0.0.local',
    'notaspec>>1',
  ].join('\n');
  const parsed = parseManifest('requirements.txt', reqs);
  assert.equal(parsed.lockfile, false);
  assert.equal(parsed.format, 'requirements.txt');
  assert.deepEqual(summary(parsed.packages), [
    'PyPI:requests@2.31.0',
    'PyPI:Django~>=4.2,<5',
    'PyPI:flask?',
    'PyPI:uvicorn@0.29.0',
    'PyPI:numpy@1.26.4',
    'PyPI:black~~= 24.1',
    'PyPI:weird@1.0.0.local',
    'PyPI:notaspec?',
  ]);
});

test('requirements files are recognized by name: dev-requirements.txt, requirements.in', () => {
  assert.equal(parseManifest('dev-requirements.txt', 'pytest==8.0.0').packages.length, 1);
  assert.equal(parseManifest('requirements.in', 'pytest').packages.length, 1);
  assert.throws(() => parseManifest('requirements.md', 'pytest'), ManifestError);
});

test('Pipfile.lock: default and develop sections', () => {
  const lock = JSON.stringify({ _meta: { hash: {} }, default: { requests: { version: '==2.31.0' }, nover: {} }, develop: { pytest: { version: '==8.0.0' } } });
  assert.deepEqual(summary(parseManifest('Pipfile.lock', lock).packages), ['PyPI:requests@2.31.0', 'PyPI:pytest@8.0.0']);
});

test('poetry.lock: [[package]] blocks, ignoring sub-tables and metadata', () => {
  const lock = `# This file is automatically @generated by Poetry.

[[package]]
name = "requests"
version = "2.31.0"
description = "Python HTTP for Humans."
optional = false
python-versions = ">=3.7"

[package.dependencies]
certifi = ">=2017.4.17"

[package.extras]
socks = ["PySocks (>=1.5.6,!=1.5.7)"]

[[package]]
name = "certifi"
version = "2024.2.2"
description = "Python package for providing Mozilla's CA Bundle."

[metadata]
lock-version = "2.0"
content-hash = "abc"
`;
  const parsed = parseManifest('poetry.lock', lock);
  assert.equal(parsed.format, 'poetry.lock');
  assert.deepEqual(summary(parsed.packages), ['PyPI:requests@2.31.0', 'PyPI:certifi@2024.2.2']);
});

test('poetry.lock: skips git, directory, file and url sources, keeps other package indexes', () => {
  const lock = `[[package]]
name = "requests"
version = "2.31.0"
files = [
    {file = "requests-2.31.0.tar.gz", hash = "sha256:abc"},
]

[package.dependencies]
certifi = ">=2017.4.17"

[[package]]
name = "made-up-git"
version = "0.1.0"
files = []
develop = false

[package.source]
type = "git"
url = "https://example.com/acme/made-up-git.git"
reference = "HEAD"
resolved_reference = "abc123"

[[package]]
name = "made-up-local"
version = "0.2.0"
files = []
develop = true

[package.dependencies]
requests = "*"

[package.source]
type = "directory"
url = "../made-up-local"

[[package]]
name = "made-up-wheel"
version = "1.0.0"

[package.source]
type = "file"
url = "dist/made_up_wheel-1.0.0-py3-none-any.whl"

[[package]]
name = "made-up-private"
version = "3.0.0"

[package.source]
type = "legacy"
url = "https://pypi.example.com/simple"
reference = "private"

[metadata]
lock-version = "2.0"
`;
  assert.deepEqual(summary(parseManifest('poetry.lock', lock).packages), ['PyPI:requests@2.31.0', 'PyPI:made-up-private@3.0.0']);
});

test('uv.lock: skips editable and virtual project entries', () => {
  const lock = `version = 1

[[package]]
name = "httpx"
version = "0.27.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "demo-project"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "demo-virtual"
version = "0.1.0"
source = { virtual = "." }
`;
  assert.deepEqual(summary(parseManifest('uv.lock', lock).packages), ['PyPI:httpx@0.27.0']);
});

test('uv.lock: skips git, path, directory and url sources, keeps every registry', () => {
  const lock = `version = 1

[[package]]
name = "made-up-git"
version = "0.1.0"
source = { git = "https://example.com/acme/made-up-git?rev=main#abc123" }

[[package]]
name = "made-up-wheel"
version = "1.0.0"
source = { path = "dist/made_up_wheel-1.0.0-py3-none-any.whl" }

[[package]]
name = "made-up-dir"
version = "0.2.0"
source = { directory = "../made-up-dir" }

[[package]]
name = "made-up-url"
version = "2.0.0"
source = { url = "https://example.com/made_up_url-2.0.0.tar.gz" }

[[package]]
name = "made-up-private"
version = "3.0.0"
source = { registry = "https://pypi.example.com/simple" }

[[package]]
name = "anyio"
version = "4.3.0"
source = { registry = "https://pypi.org/simple" }
`;
  assert.deepEqual(summary(parseManifest('uv.lock', lock).packages), ['PyPI:made-up-private@3.0.0', 'PyPI:anyio@4.3.0']);
});

test('go.mod: single and block requires, comments stripped, replace/exclude ignored', () => {
  const mod = `module example.com/demo

go 1.22

require github.com/acme/errors v0.9.1

require (
	golang.org/x/net v0.24.0 // indirect
	example.com/made/up v1.2.3
)

replace example.com/made/up => ../made-up
exclude example.com/old v0.0.1
`;
  const parsed = parseManifest('go.mod', mod);
  assert.equal(parsed.lockfile, true);
  assert.deepEqual(summary(parsed.packages), ['Go:github.com/acme/errors@v0.9.1', 'Go:golang.org/x/net@v0.24.0', 'Go:example.com/made/up@v1.2.3']);
});

test('Cargo.lock: registry packages only, not the local crate', () => {
  const lock = `# This file is automatically @generated by Cargo.
version = 3

[[package]]
name = "serde"
version = "1.0.197"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "made-up-sparse"
version = "0.2.0"
source = "sparse+https://index.crates.io/"

[[package]]
name = "demo-crate"
version = "0.1.0"
dependencies = [
 "serde",
]

[[package]]
name = "from-git"
version = "0.3.0"
source = "git+https://example.com/acme/from-git#abc"
`;
  assert.deepEqual(summary(parseManifest('Cargo.lock', lock).packages), ['crates.io:serde@1.0.197', 'crates.io:made-up-sparse@0.2.0']);
});

test('Cargo.toml: simple, inline, dotted-table, renamed, path and workspace dependencies', () => {
  const manifest = `[package]
name = "demo"
version = "0.1.0"

[dependencies]
serde = "1.0" # trailing comment
tokio = { version = "=1.36.0", features = ["full"] }
renamed = { package = "made-up-real-name", version = "2" }
local = { path = "../local" }
shared = { workspace = true }

[dev-dependencies.criterion]
version = "0.5"

[target.'cfg(unix)'.dependencies]
libc = "0.2"
`;
  const parsed = parseManifest('Cargo.toml', manifest);
  assert.equal(parsed.lockfile, false);
  assert.deepEqual(summary(parsed.packages), [
    'crates.io:serde~^1.0',
    'crates.io:tokio@1.36.0',
    'crates.io:made-up-real-name~^2',
    'crates.io:local?',
    'crates.io:shared?',
    'crates.io:criterion~^0.5',
    'crates.io:libc~^0.2',
  ]);
  const shared = parsed.packages.find((p) => p.name === 'shared');
  assert.ok(shared?.spec.kind === 'unknown' && shared.spec.reason === 'version set by the workspace');
});

test('Cargo.toml: a [dependencies.<alias>] table with package = "real" is looked up under the real name', () => {
  const manifest = `[package]
name = "demo"
version = "0.1.0"

[dependencies.my-alias]
version = "1.2"
package = "made-up-real"
features = ["std"]

[dependencies.renamed-first]
package = "made-up-other"
version = "=0.4.1"

[dependencies.from-git]
git = "https://example.com/acme/from-git"
package = "made-up-git"

[dependencies.local]
path = "../local"

[build-dependencies.cc]
version = "1.0"`;
  assert.deepEqual(summary(parseManifest('Cargo.toml', manifest).packages), ['crates.io:made-up-real~^1.2', 'crates.io:made-up-other@0.4.1', 'crates.io:cc~^1.0']);
});

test('Gemfile.lock: GEM specs only, platform suffixes removed, nested requirements skipped', () => {
  const lock = `GIT
  remote: https://example.com/acme/from-git.git
  revision: abc
  specs:
    from-git (0.1.0)

GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.16.2-x86_64-linux)
      racc (~> 1.4)
    rack (3.0.9)
    racc (1.7.3)

PLATFORMS
  x86_64-linux

DEPENDENCIES
  rack

BUNDLED WITH
   2.5.6
`;
  assert.deepEqual(summary(parseManifest('Gemfile.lock', lock).packages), ['RubyGems:nokogiri@1.16.2', 'RubyGems:rack@3.0.9', 'RubyGems:racc@1.7.3']);
});

test('composer.lock: packages and packages-dev, leading v dropped, branch versions skipped', () => {
  const lock = JSON.stringify({
    packages: [
      { name: 'monolog/monolog', version: 'v3.5.0' },
      { name: 'acme/dev-branch', version: 'dev-main' },
    ],
    'packages-dev': [{ name: 'phpunit/phpunit', version: '10.5.10' }],
  });
  assert.deepEqual(summary(parseManifest('composer.lock', lock).packages), ['Packagist:monolog/monolog@3.5.0', 'Packagist:phpunit/phpunit@10.5.10']);
});

test('CycloneDX JSON: purls from nested components, under any .json name', () => {
  const bom = JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    components: [
      { type: 'library', name: 'widgets', purl: 'pkg:npm/%40acme/widgets@1.0.0' },
      {
        type: 'library',
        purl: 'pkg:pypi/requests@2.31.0',
        components: [{ purl: 'pkg:maven/org.example/made-up-lib@1.2.3?type=jar' }],
      },
      { type: 'library', name: 'no-purl' },
      { purl: 'pkg:unknownsystem/thing@1.0.0' },
      { purl: 'pkg:golang/github.com/acme/errors@v0.9.1' },
    ],
  });
  const parsed = parseManifest('my-sbom.cdx.json', bom);
  assert.equal(parsed.format, 'CycloneDX SBOM');
  assert.deepEqual(summary(parsed.packages), ['npm:@acme/widgets@1.0.0', 'PyPI:requests@2.31.0', 'Maven:org.example:made-up-lib@1.2.3', 'Go:github.com/acme/errors@v0.9.1']);
});

test('SPDX JSON: purls from external references', () => {
  const doc = JSON.stringify({
    spdxVersion: 'SPDX-2.3',
    packages: [
      {
        name: 'x',
        externalRefs: [
          { referenceType: 'cpe23Type', referenceLocator: 'cpe:2.3:a:x' },
          { referenceType: 'purl', referenceLocator: 'pkg:cargo/serde@1.0.197' },
        ],
      },
      { name: 'no refs' },
    ],
  });
  assert.deepEqual(summary(parseManifest('bom.spdx.json', doc).packages), ['crates.io:serde@1.0.197']);
});

test('parsePurl decodes names and versions and refuses unknown systems', () => {
  assert.deepEqual(parsePurl('pkg:npm/%40acme/widgets@1.0.0%2Bbuild'), {
    ecosystem: 'npm',
    name: '@acme/widgets',
    spec: { kind: 'exact', version: '1.0.0+build', raw: '1.0.0+build' },
  });
  assert.deepEqual(parsePurl('pkg:gem/rack')?.spec, { kind: 'unknown', raw: '', reason: 'no version in the SBOM' });
  assert.equal(parsePurl('pkg:composer/acme/thing@1.0.0#sub/path')?.name, 'acme/thing');
  assert.equal(parsePurl('pkg:nuget/Made.Up@1.0.0')?.ecosystem, 'NuGet');
  assert.equal(parsePurl('pkg:deb/debian/curl@7.0'), null);
  assert.equal(parsePurl('not a purl'), null);
});

test('garbage and empty files raise ManifestError with a plain reason', () => {
  const cases: Array<[string, string, RegExp]> = [
    ['package-lock.json', '', /empty/],
    ['package-lock.json', '   \n\t', /empty/],
    ['package-lock.json', '{not json', /not valid JSON/],
    ['package-lock.json', '[1,2,3]', /not valid JSON/],
    ['package-lock.json', 'null', /not valid JSON/],
    ['composer.lock', '<?php echo 1;', /not valid JSON/],
    ['package-lock.json', '{}', /No dependencies were found in package-lock.json/],
    ['yarn.lock', 'garbage garbage garbage', /No dependencies/],
    ['pnpm-lock.yaml', '\u0000\u0001\u0002binary', /No dependencies/],
    ['go.mod', 'module example.com/empty\n\ngo 1.22\n', /No dependencies/],
    ['Gemfile.lock', 'random words', /No dependencies/],
    ['Cargo.lock', '[[package]]\nname = "x"\n', /No dependencies/],
    ['notes.txt', 'lodash==1.0.0', /does not read "notes.txt"/],
    ['Makefile', 'all: build', /It reads: package-lock.json/],
    ['data.json', '{"hello":"world"}', /does not read "data.json"/],
    ['data.json', 'not json at all', /does not read "data.json"/],
    ['bom.json', JSON.stringify({ bomFormat: 'CycloneDX', components: [] }), /No dependencies/],
  ];
  for (const [file, content, message] of cases) {
    assert.throws(
      () => parseManifest(file, content),
      (err: unknown) => err instanceof ManifestError && message.test(err.message),
      `${file}: ${JSON.stringify(content.slice(0, 20))}`
    );
  }
});
