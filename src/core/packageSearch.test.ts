import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canSearch, parseCrates, parseNpm, parseNuGet, parsePackagist, rankSuggestions, searchPackages, shortCount } from './packageSearch.ts';

test('npm search results become suggestions with monthly downloads', () => {
  const body = {
    objects: [
      { package: { name: '@icona/generator', version: '0.10.0', description: 'Generate icons' }, downloads: { monthly: 708 } },
      { package: { name: 'icona', version: '0.0.0' }, downloads: { monthly: 15 } },
      { package: { name: '@emiluzelac/icona', version: '0.2.0', description: 'Solar icons for React' }, downloads: { monthly: 2104 } },
      { package: { version: '1.0.0' } },
    ],
  };
  assert.deepEqual(parseNpm(body), [
    { name: '@icona/generator', version: '0.10.0', description: 'Generate icons', downloads: 708, period: 'a month' },
    { name: 'icona', version: '0.0.0', description: null, downloads: 15, period: 'a month' },
    { name: '@emiluzelac/icona', version: '0.2.0', description: 'Solar icons for React', downloads: 2104, period: 'a month' },
  ]);
  assert.deepEqual(parseNpm(null), []);
  assert.deepEqual(parseNpm({ objects: 'nope' as unknown as [] }).length, 0);
});

test('crates.io, NuGet and Packagist answers are read the same way', () => {
  assert.deepEqual(parseCrates({ crates: [{ name: 'serde', max_stable_version: '1.0.230', max_version: '1.1.0-rc', description: 'A framework', recent_downloads: 504801864 }] }), [
    { name: 'serde', version: '1.0.230', description: 'A framework', downloads: 504801864, period: 'in 90 days' },
  ]);
  assert.deepEqual(parseNuGet({ data: [{ id: 'Newtonsoft.Json', version: '13.0.4', description: 'Json.NET', totalDownloads: 10038357843 }] }), [
    { name: 'Newtonsoft.Json', version: '13.0.4', description: 'Json.NET', downloads: 10038357843, period: 'in all' },
  ]);
  assert.deepEqual(
    parsePackagist({
      results: [
        { name: 'guzzlehttp/guzzle', description: 'HTTP client', downloads: 1197038894 },
        { name: 'psr/http-client-implementation', virtual: true },
        { name: 'old/thing', abandoned: 'new/thing' },
      ],
    }),
    [{ name: 'guzzlehttp/guzzle', version: null, description: 'HTTP client', downloads: 1197038894, period: 'in all' }]
  );
});

test('a package named exactly what was typed comes first, and names are not repeated', () => {
  const s = (name: string) => ({ name, version: null, description: null, downloads: null, period: 'a month' as const });
  assert.deepEqual(
    rankSuggestions('Icona', [s('@icona/generator'), s('icona'), s('@emiluzelac/icona'), s('ICONA')]).map((x) => x.name),
    ['icona', '@icona/generator', '@emiluzelac/icona']
  );
});

test('only ecosystems with a public search are asked, and only for two characters or more', async () => {
  assert.equal(canSearch('npm'), true);
  assert.equal(canSearch('NUGET'), true);
  assert.equal(canSearch('PyPI'), false);
  assert.deepEqual(await searchPackages('PyPI', 'requests'), []);
  assert.deepEqual(await searchPackages('npm', 'a'), []);
});

test('download counts read short', () => {
  assert.equal(shortCount(15), '15');
  assert.equal(shortCount(2104), '2.1K');
  assert.equal(shortCount(999_999), '1M');
  assert.equal(shortCount(10_038_357_843), '10B');
});
