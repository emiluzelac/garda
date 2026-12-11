import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { findDependencyFiles, isWorkspaceMember, packageJsonWorkspacePatterns, pnpmWorkspacePatterns } from './depfiles.ts';

async function tree(files: Record<string, string>): Promise<string> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'garda-depfiles-'));
  for (const [rel, text] of Object.entries(files)) {
    await fs.mkdir(path.dirname(path.join(root, rel)), { recursive: true });
    await fs.writeFile(path.join(root, rel), text);
  }
  return root;
}
const rel = (root: string, files: string[]) => files.map((f) => path.relative(root, f).split(path.sep).join('/')).sort();

test('pnpm-workspace.yaml: quoted, bare and negated entries, comments, and the keys after the list', () => {
  const yaml = ['packages:', "  - 'packages/*'", '  - "apps/**"', '  - base # the API', "  - '!packages/skip'", '', 'onlyBuiltDependencies:', '  - esbuild'].join('\n');
  assert.deepEqual(pnpmWorkspacePatterns(yaml), ['packages/*', 'apps/**', 'base', '!packages/skip']);
  assert.deepEqual(pnpmWorkspacePatterns('onlyBuiltDependencies:\n  - esbuild\n'), []);
});

test('package.json workspaces: a list, the object form, and anything else', () => {
  assert.deepEqual(packageJsonWorkspacePatterns('{"workspaces":["a","b/*"]}'), ['a', 'b/*']);
  assert.deepEqual(packageJsonWorkspacePatterns('{"workspaces":{"packages":["a"]}}'), ['a']);
  assert.deepEqual(packageJsonWorkspacePatterns('{"name":"x"}'), []);
  assert.deepEqual(packageJsonWorkspacePatterns('not json'), []);
});

test('workspace members: one folder per star, any depth for two, and a later negation wins', () => {
  assert.equal(isWorkspaceMember('base', ['base']), true);
  assert.equal(isWorkspaceMember('packages/ui', ['packages/*']), true);
  assert.equal(isWorkspaceMember('packages/ui/inner', ['packages/*']), false);
  assert.equal(isWorkspaceMember('apps/a/b', ['apps/**']), true);
  assert.equal(isWorkspaceMember('apps', ['apps/**']), false);
  assert.equal(isWorkspaceMember('packages/skip', ['packages/*', '!packages/skip']), false);
  assert.equal(isWorkspaceMember('other', ['base', 'packages/*']), false);
});

test('a workspace member under a lockfile is covered; a folder outside the workspace is still read', async () => {
  const root = await tree({
    'pnpm-lock.yaml': 'lockfileVersion: 9\n',
    'pnpm-workspace.yaml': "packages:\n  - 'base'\n  - 'packages/*'\n",
    'package.json': '{}',
    'base/package.json': '{}',
    'packages/ui/package.json': '{}',
    'retired/package.json': '{}',
    'tools/own/package.json': '{}',
    'tools/own/package-lock.json': '{}',
    'svc/requirements.txt': 'flask==3.0.0\n',
  });
  const out = await findDependencyFiles(root);
  assert.deepEqual(rel(root, out.files), ['pnpm-lock.yaml', 'retired/package.json', 'svc/requirements.txt', 'tools/own/package-lock.json']);
  assert.equal(out.covered, 2);
  assert.equal(out.truncated, false);
});

test('npm workspaces in the root package.json cover their members; without a lockfile they do not', async () => {
  const locked = await tree({ 'package-lock.json': '{}', 'package.json': '{"workspaces":["apps/*"]}', 'apps/a/package.json': '{}' });
  assert.deepEqual(rel(locked, (await findDependencyFiles(locked)).files), ['package-lock.json']);
  const bare = await tree({ 'package.json': '{"workspaces":["apps/*"]}', 'apps/a/package.json': '{}' });
  assert.deepEqual(rel(bare, (await findDependencyFiles(bare)).files), ['apps/a/package.json', 'package.json']);
});

test('a crowded folder does not hide the lockfiles nearer the top', async () => {
  const files: Record<string, string> = { 'zz/pnpm-lock.yaml': 'lockfileVersion: 9\n', 'requirements.txt': 'flask==3.0.0\n' };
  for (let i = 0; i < 60; i++) files[`aa/data/deep/f${i}.bin`] = files[`aa/data/more/f${i}.bin`] = '';
  files['aa/data/more/go.mod'] = 'module unseen\n';
  const root = await tree(files);
  const out = await findDependencyFiles(root, { maxEntries: 20 });
  assert.deepEqual(rel(root, out.files), ['requirements.txt', 'zz/pnpm-lock.yaml']);
  assert.equal(out.truncated, true);
});

test('depth, skipped folders and the file limit', async () => {
  const root = await tree({
    'a/b/c/d/go.mod': 'module x\n',
    'a/b/c/d/e/go.mod': 'module y\n',
    'node_modules/x/package.json': '{}',
    '.hidden/package.json': '{}',
    'one/Cargo.toml': '',
    'one/Cargo.lock': '',
  });
  assert.deepEqual(rel(root, (await findDependencyFiles(root)).files), ['a/b/c/d/go.mod', 'one/Cargo.lock']);
  const capped = await findDependencyFiles(root, { maxFiles: 1 });
  assert.equal(capped.files.length, 1);
  assert.equal(capped.truncated, true);
});
