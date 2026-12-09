import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { AUTHOR, AUTHOR_URL, DESCRIPTION, REPO_URL, SITE_URL } from '../core/site.ts';
import { allDocs, docPath } from './nav.ts';
import { footer, pageBody } from './page.ts';
import { absoluteMarkdown, COVER_TRACES, coverFor, coverPath, coverText, coverTrace, headTags, homeHead, llmsTxt, robotsTxt, scriptJson, sitemapXml } from './seo.ts';
import { loadDocs, siteFiles } from './vitePlugin.ts';

const root = path.join(import.meta.dirname, '../..');
const real = () => loadDocs(path.join(root, 'docs'));

test('a Markdown copy links other docs pages to their copies on the site, and other files to GitHub', () => {
  const md = [
    'See [the lockfile scan](lockfile.md#what-it-reads), [setup](../self-hosting.md) and [the guard](../../src/server/ssrfGuard.ts).',
    'Also [a section](#here), [OSV](https://osv.dev) and [`vercel.json`](../../vercel.json).',
  ].join('\n');
  const out = absoluteMarkdown('scans/domain.md', md);
  assert.match(out, new RegExp(`\\(${SITE_URL}/docs/scans/lockfile\\.md#what-it-reads\\)`));
  assert.match(out, new RegExp(`\\(${SITE_URL}/docs/self-hosting\\.md\\)`));
  assert.ok(out.includes(`(${REPO_URL}/blob/main/src/server/ssrfGuard.ts)`));
  assert.ok(out.includes(`(${REPO_URL}/blob/main/vercel.json)`));
  assert.ok(out.includes('(#here)') && out.includes('(https://osv.dev)'));
});

test('a Markdown copy leaves code blocks and code spans as they are', () => {
  const md = ['Run `[x](y.md)` as written.', '```md', '[a](b.md)', '```', '~~~', '[c](../d.md)', '~~~', '[after](lockfile.md)'].join('\n');
  const out = absoluteMarkdown('scans/domain.md', md);
  assert.ok(out.includes('`[x](y.md)`'));
  assert.ok(out.includes('\n[a](b.md)\n'));
  assert.ok(out.includes('\n[c](../d.md)\n'));
  assert.ok(out.includes(`[after](${SITE_URL}/docs/scans/lockfile.md)`));
});

test('a Markdown copy refuses a link that leaves the repository', () => {
  assert.throws(() => absoluteMarkdown('README.md', '[x](../../etc/passwd)'), /leaves the repository/);
});

test('every docs page has a Markdown copy at its address plus .md, with no relative link left', () => {
  const { docs, sources } = real();
  const files = siteFiles(docs, sources, true);
  for (const d of allDocs()) {
    const copy = files.get(`${docPath(d.file)}.md`);
    assert.ok(copy, `${d.file} has no Markdown copy`);
    const relative = [...copy.body.replace(/```[\s\S]*?```/g, '').matchAll(/\]\(([^)\s]+)\)/g)].map((m) => m[1]).filter((h) => !/^(https?:|mailto:|#)/.test(h));
    assert.deepEqual(relative, [], `${d.file} keeps relative links`);
  }
});

test('llms.txt lists every docs page in reading order, each as its Markdown copy', () => {
  const { docs } = real();
  const txt = llmsTxt(docs);
  assert.ok(txt.startsWith(`# Garda\n\n> ${DESCRIPTION}\n`));
  const links = [...txt.matchAll(/^- \[[^\]]+\]\(([^)]+)\):/gm)].map((m) => m[1]);
  assert.deepEqual(
    links,
    allDocs().map((d) => `${SITE_URL}${docPath(d.file)}.md`)
  );
});

test('only the public site asks to be indexed and lists a sitemap', () => {
  const { docs, sources } = real();
  assert.match(robotsTxt(true), /^User-agent: \*\nAllow: \/\n/);
  assert.ok(robotsTxt(true).includes(`Sitemap: ${SITE_URL}/sitemap.xml`));
  assert.match(robotsTxt(false), /User-agent: \*\nDisallow: \/\n$/);
  assert.ok(!robotsTxt(false).includes('Sitemap:'));
  assert.ok(siteFiles(docs, sources, true).has('/sitemap.xml'));
  assert.ok(!siteFiles(docs, sources, false).has('/sitemap.xml'));
});

test('the sitemap lists the home page and every docs page', () => {
  const { docs } = real();
  const locs = [...sitemapXml(docs).matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
  assert.deepEqual(locs, [`${SITE_URL}/`, ...allDocs().map((d) => SITE_URL + docPath(d.file))]);
});

test('head tags name the canonical address, escape the text, and use a large card only with a cover', () => {
  const plain = headTags({ title: 'A "quoted" <title>', description: 'd & e', path: '/docs/api', type: 'article' });
  assert.ok(plain.includes(`<link rel="canonical" href="${SITE_URL}/docs/api" />`));
  assert.ok(plain.includes('content="A &quot;quoted&quot; &lt;title&gt;"'));
  assert.ok(plain.includes('content="d &amp; e"'));
  assert.ok(plain.includes('<meta name="twitter:card" content="summary" />'));
  assert.ok(!plain.includes('og:image'));
  const withCover = headTags({ title: 't', description: 'd', path: '/', type: 'website', cover: { src: '/covers/home.png', alt: 'Garda' } });
  assert.ok(withCover.includes(`<meta property="og:image" content="${SITE_URL}/covers/home.png" />`));
  assert.ok(withCover.includes('<meta name="twitter:card" content="summary_large_image" />'));
});

test('structured data cannot close its script element', () => {
  const out = scriptJson({ name: '</script><script>alert(1)</script>' });
  assert.ok(!out.includes('<'));
  assert.equal(JSON.parse(out).name, '</script><script>alert(1)</script>');
});

test('the home page head carries the description and its structured data', () => {
  const head = homeHead();
  assert.ok(head.includes(`<meta name="description" content="${DESCRIPTION}" />`));
  const json = /<script type="application\/ld\+json">([^<]*)<\/script>/.exec(head);
  assert.ok(json, 'no structured data, or it contains a <');
  assert.equal(JSON.parse(json[1]).description, DESCRIPTION);
});

test('index.html keeps the mark the build fills, and the manifest says what the site says', () => {
  assert.match(readFileSync(path.join(root, 'index.html'), 'utf8'), /<!-- garda:head[^>]*-->/);
  assert.equal(JSON.parse(readFileSync(path.join(root, 'public/manifest.webmanifest'), 'utf8')).description, DESCRIPTION);
});

/** A PNG's width and height, from its header. */
function pngSize(file: string): [number, number] {
  const b = readFileSync(file);
  assert.equal(b.toString('latin1', 1, 4), 'PNG', `${file} is not a PNG`);
  return [b.readUInt32BE(16), b.readUInt32BE(20)];
}
const filesUnder = (dir: string, prefix = ''): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? filesUnder(path.join(dir, e.name), `${prefix}${e.name}/`) : [`${prefix}${e.name}`]));

test('the home page and every docs page have a 1200 by 630 cover, and no cover is left over (npm run covers)', () => {
  const expected = [coverPath(), ...allDocs().map((d) => coverPath(d.file))].map((p) => p.replace(/^\/covers\//, '')).sort();
  assert.deepEqual(filesUnder(path.join(root, 'public/covers')).sort(), expected);
  for (const p of expected) assert.deepEqual(pngSize(path.join(root, 'public/covers', p)), [1200, 630], p);
});

test('a scan page shows its own scan’s trace, any other page the home cover’s, and every trace is there', () => {
  assert.equal(coverTrace('scans/machine.md'), 'machine');
  assert.equal(coverTrace('scans/domain.md'), 'domain');
  assert.equal(coverTrace('security.md'), 'package');
  assert.equal(coverTrace(), 'package');
  for (const d of allDocs().filter((d) => d.file.startsWith('scans/'))) assert.equal(coverTrace(d.file), d.file.slice(6, -3), `${d.file} has no trace of its own`);
  for (const t of COVER_TRACES) assert.ok(pngSize(path.join(root, `scripts/covers/traces/${t}.png`))[0] > 0);
});

test('every page names its cover in its head, with words for it', () => {
  assert.ok(homeHead(coverFor()).includes(`content="${SITE_URL}/covers/home.png"`));
  assert.match(coverFor().alt, /^Garda, open-source security scanner, beside the trace of a real package scan$/);
  assert.equal(coverFor('scans/domain.md', 'Domain scan').alt, 'Domain scan, from the Garda docs, beside the trace of a real domain scan');
  assert.equal(coverPath('README.md'), '/covers/docs.png');
  assert.equal(coverPath('scans/domain.md'), '/covers/docs/scans/domain.png');
});

test('a cover’s line is the first sentence, shortened at a parenthesis, then a colon or semicolon', () => {
  assert.equal(coverText('A scan opens as a replay of everything it did. Then more.'), 'A scan opens as a replay of everything it did.');
  const long =
    'A website scan connects to a site from your Garda server and reads what a web page cannot see: the certificate, the TLS versions the server accepts, the headers and the cookies.';
  assert.equal(coverText(long), 'A website scan connects to a site from your Garda server and reads what a web page cannot see.');
  const paren =
    'A repository scan reads a repository’s basics (a security policy, update automation, its license, whether it is archived) and audits the dependency file at its root, the same way a lockfile scan does.';
  assert.equal(coverText(paren), 'A repository scan reads a repository’s basics and audits the dependency file at its root, the same way a lockfile scan does.');
});

test('every docs page ends with the footer line, its year the build’s until the browser moves it on', () => {
  const line = footer(2031);
  assert.match(line, /^<footer class="g-foot d-foot">© <time data-year datetime="2031">2031<\/time> /);
  assert.ok(line.includes(`<a href="${REPO_URL}">Garda</a> · An <a href="${AUTHOR_URL}">${AUTHOR}</a> watchtower · MIT License</footer>`));
  assert.ok(footer().includes(`>${new Date().getFullYear()}</time>`));
  const { docs } = real();
  const written = new Set(docs.map((d) => d.file));
  const icons = { menu: '', close: '', search: '', prev: '', next: '', external: '' };
  for (const d of docs) assert.ok(pageBody(d, written, icons).includes('<footer class="g-foot d-foot">'), `${d.file} has no footer`);
  assert.match(readFileSync(path.join(root, 'src/docs/docs.ts'), 'utf8'), /querySelectorAll<HTMLTimeElement>\('time\[data-year\]'\)/);
});
