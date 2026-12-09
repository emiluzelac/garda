// Bundles the server (dist/server.mjs) and the machine agent (dist/agent/garda-agent.mjs).
// The server keeps its npm dependencies external, except @pandatix/js-cvss: its ESM build imports
// its own files without extensions, which Node refuses, so it is bundled in. The agent is one
// file with no dependencies.
import { readFileSync } from 'node:fs';
import { build } from 'esbuild';

const BUNDLED = new Set(['@pandatix/js-cvss']);
const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
// Dev dependencies stay external too: the server imports Vite only in development.
const external = [...Object.keys(pkg.dependencies), ...Object.keys(pkg.devDependencies)].filter((name) => !BUNDLED.has(name));

await build({
  entryPoints: ['server.ts'],
  outfile: 'dist/server.mjs',
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node20',
  external,
  sourcemap: false,
  logLevel: 'warning',
});

await build({
  entryPoints: ['src/agent/main.ts'],
  outfile: 'dist/agent/garda-agent.mjs',
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node20',
  banner: { js: '#!/usr/bin/env node' },
  logLevel: 'warning',
});

console.log('Built dist/server.mjs and dist/agent/garda-agent.mjs');
