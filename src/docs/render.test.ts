import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { allDocs, DOCS_NAV, docPath } from './nav.ts';
import { type ChromeIcons, pageHtml, searchIndex } from './page.ts';
import { type ContentIcons, headingId, plainText, renderDoc } from './render.ts';
import { checkFragments, loadDocs } from './vitePlugin.ts';

const ICONS: ContentIcons = {
  copy: '<i>copy</i>',
  link: '<i>link</i>',
  note: '<i>note</i>',
  warning: '<i>warning</i>',
  critical: '<i>critical</i>',
  high: '<i>high</i>',
  medium: '<i>medium</i>',
  low: '<i>low</i>',
  passed: '<i>passed</i>',
  notChecked: '<i>not-checked</i>',
};
const CHROME: ChromeIcons = { menu: '', close: '', search: '', prev: '', next: '', external: '' };

const render = (markdown: string, file = 'scans/domain.md') => renderDoc(file, markdown, ICONS);

test('docPath gives each page its address under /docs', () => {
  assert.equal(docPath('README.md'), '/docs');
  assert.equal(docPath('getting-started.md'), '/docs/getting-started');
  assert.equal(docPath('scans/domain.md'), '/docs/scans/domain');
});

test('the nav lists each page once, all of them Markdown', () => {
  const files = allDocs().map((d) => d.file);
  assert.equal(new Set(files).size, files.length);
  for (const f of files) assert.match(f, /^[a-z0-9-]+(\/[a-z0-9-]+)*\.md$|^README\.md$/);
  assert.equal(files[0], 'README.md', 'the introduction comes first, at /docs');
  assert.ok(DOCS_NAV.every((s) => s.pages.length > 0));
});

test('heading ids are the ones GitHub gives, so a #fragment works in both places', () => {
  const used = new Map<string, number>();
  assert.equal(headingId('SPF', used), 'spf');
  assert.equal(headingId('Certificate issuance (CAA)', used), 'certificate-issuance-caa');
  assert.equal(headingId('What leaves your browser or server', used), 'what-leaves-your-browser-or-server');
  assert.equal(headingId('Mail servers and encrypted delivery', used), 'mail-servers-and-encrypted-delivery');
  assert.equal(headingId('Server API: /api/scans', used), 'server-api-apiscans');
  assert.equal(headingId('Limits', used), 'limits');
  assert.equal(headingId('Limits', used), 'limits-1', 'a repeated heading is numbered, as on GitHub');
  assert.equal(headingId('Limits', used), 'limits-2');
});

test('the # title becomes the page title and the first paragraph its description', () => {
  const doc = render('# Domain scan\n\nA domain scan reads **public DNS**.\n\n## Checks\n\nMore.\n');
  assert.equal(doc.title, 'Domain scan');
  assert.equal(doc.description, 'A domain scan reads public DNS.');
  assert.doesNotMatch(doc.html, /<h1/, 'the shell prints the title; the body has no second h1');
  assert.equal(doc.path, '/docs/scans/domain');
});

test('a page without a # title is refused', () => {
  assert.throws(() => render('No title here.\n'), /starts with a # title/);
});

test('headings carry their id and a link to themselves, and h2/h3 make "On this page"', () => {
  const doc = render('# T\n\n## Checks\n\n### SPF\n\n#### Deep\n\n## Checks\n');
  assert.match(doc.html, /<h2 id="checks" tabindex="-1">Checks<a class="d-anchor" href="#checks"/);
  assert.match(doc.html, /<h3 id="spf"/);
  assert.match(doc.html, /<h2 id="checks-1"/);
  assert.deepEqual(
    doc.toc.map((t) => [t.depth, t.id]),
    [
      [2, 'checks'],
      [3, 'spf'],
      [2, 'checks-1'],
    ]
  );
});

test('links to other docs pages become their /docs addresses, hash kept', () => {
  const doc = render('# T\n\n[a](../reading-a-scan.md#the-trace) [b](website.md) [c](../README.md) [d](#spf)\n');
  assert.match(doc.html, /href="\/docs\/reading-a-scan#the-trace"/);
  assert.match(doc.html, /href="\/docs\/scans\/website"/);
  assert.match(doc.html, /href="\/docs"/);
  assert.match(doc.html, /href="#spf"/);
});

test('links to other repository files go to GitHub; outside links stay as they are', () => {
  const doc = render('# T\n\n[l](../../LICENSE) [r](https://www.rfc-editor.org/rfc/rfc7208)\n');
  assert.match(doc.html, /href="https:\/\/github\.com\/emiluzelac\/garda\/blob\/main\/LICENSE"/);
  assert.match(doc.html, /href="https:\/\/www\.rfc-editor\.org\/rfc\/rfc7208"/);
});

test('a link to a heading that is not there fails the build, on the same page or another', () => {
  const domain = render('# Domain scan\n\n## SPF\n\n[ok](#spf) [scan](../reading-a-scan.md#the-trace)\n');
  const reading = render('# Reading a scan\n\n## The trace\n', 'reading-a-scan.md');
  assert.doesNotThrow(() => checkFragments([domain, reading]));
  assert.doesNotThrow(() => checkFragments([domain]), 'a page not written yet cannot be checked');
  const wrongHere = render('# T\n\n## SPF\n\n[x](#dkim)\n');
  assert.throws(() => checkFragments([wrongHere]), /links to #dkim in docs\/scans\/domain\.md/);
  const wrongThere = render('# T\n\n[x](../reading-a-scan.md#the-lanes)\n');
  assert.throws(() => checkFragments([wrongThere, reading]), /#the-lanes in docs\/reading-a-scan\.md/);
});

test('a broken link fails the build', () => {
  assert.throws(() => render('# T\n\n[x](../nowhere.md)\n'), /not a docs page in the nav/);
  assert.throws(() => render('# T\n\n[x](../../../outside.txt)\n'), /leaves the repository/);
});

test('code blocks get a copy button tied to their code, and their text is escaped', () => {
  const doc = render('# T\n\n```text\n_dmarc.example.com.  TXT  "v=DMARC1; p=none"\n```\n\n```sh\necho <x> && y\n```\n');
  assert.match(doc.html, /command="--copy" commandfor="code-1"/);
  assert.match(doc.html, /<code id="code-1">_dmarc\.example\.com\.  TXT  &quot;v=DMARC1; p=none&quot;<\/code>/);
  assert.match(doc.html, /<span class="d-code-lang">Shell<\/span>/);
  assert.match(doc.html, /<code id="code-2">echo &lt;x&gt; &amp;&amp; y<\/code>/);
});

test('Result and Severity cells show severity badges', () => {
  const doc = render(
    '# T\n\n| Outcome | Result |\n| --- | --- |\n| No record | Medium |\n| Enforced | Passed |\n| No address | Medium, or High when none has one |\n| Skipped | Not checked |\n'
  );
  assert.match(doc.html, /<span class="g-badge" data-sev="medium"><i>medium<\/i><span>MEDIUM<\/span><\/span>/);
  assert.match(doc.html, /data-state="ok"><i>passed<\/i><span>PASSED/);
  assert.match(doc.html, /, or <span class="g-badge" data-sev="high">/);
  assert.match(doc.html, /data-state="nodata"><i>not-checked<\/i><span>NOT CHECKED/);
  assert.match(doc.html, /<div class="d-table" role="region" tabindex="0"/);
});

test('words in other columns are left alone', () => {
  const doc = render('# T\n\n| Outcome | Meaning |\n| --- | --- |\n| High | Medium |\n| Low | Passed |\n');
  assert.doesNotMatch(doc.html, /g-badge/);
});

test('a one-row table is shown as key-fact tiles', () => {
  const doc = render('# T\n\n| Runs in | Address |\n| --- | --- |\n| Browser or server | `/dns/example.com` |\n');
  assert.match(doc.html, /<dl class="d-facts"><div class="d-fact"><dt>Runs in<\/dt><dd>Browser or server<\/dd><\/div>/);
  assert.doesNotMatch(doc.html, /<table/);
  const long = render('# T\n\n| Runs in | Address |\n| --- | --- |\n| Server | `/lockfile/package-lock.json` |\n');
  assert.match(
    long.html,
    /<code><span class="d-nb">\/lockfile<\/span><wbr><span class="d-nb">\/package-lock\.json<\/span><\/code>/,
    'a long address may wrap before a slash, not before the first one, and not at a hyphen'
  );
  const short = render('# T\n\n| Runs in | Address |\n| --- | --- |\n| Server | `/web/example.com` and `GITHUB_TOKEN` |\n');
  assert.match(
    short.html,
    /<code><span class="d-nb">\/web<\/span><wbr><span class="d-nb">\/example\.com<\/span><\/code> and <code><span class="d-nb">GITHUB_TOKEN<\/span><\/code>/
  );
});

test('GitHub alert quotes become callouts; plain quotes stay quotes', () => {
  const doc = render('# T\n\n> [!NOTE]\n> Garda changes nothing.\n\n> Just a quote.\n');
  assert.match(doc.html, /<aside class="d-note" data-kind="note"><p class="d-note-h"><i>note<\/i><span>Note<\/span><\/p><p>Garda changes nothing\./);
  assert.match(doc.html, /<blockquote>\s*<p>Just a quote\.<\/p>/);
});

test('plainText turns rendered HTML back into its words', () => {
  assert.equal(plainText('<p>A &amp; B <code>&lt;x&gt;</code></p>\n<p>C</p>'), 'A & B <x> C');
});

test('a page fills the shell: title, description, the current page marked, pages not written listed but not linked', () => {
  const doc = render('# Domain scan\n\nReads "DNS" & more.\n\n## One\n\n## Two\n');
  const written = new Set(['README.md', 'scans/domain.md']);
  const html = pageHtml('<title>{{title}}</title><meta name="description" content="{{description}}"><body>{{body}}</body>', doc, written, CHROME);
  assert.match(html, /<title>Domain scan · Garda docs<\/title>/);
  assert.match(html, /content="Reads &quot;DNS&quot; &amp; more\."/);
  assert.match(html, /<a href="\/docs\/scans\/domain" aria-current="page">Domain<\/a>/);
  assert.match(html, /<span class="d-nav-soon">Website<\/span>/);
  assert.match(html, /<a class="d-pager-a" data-dir="prev" href="\/docs">/);
  assert.match(html, /href="https:\/\/github\.com\/emiluzelac\/garda\/blob\/main\/docs\/scans\/domain\.md"/);
  assert.match(html, /<nav class="d-toc-n"/);
});

test('search gets each page with its headings and words', () => {
  const doc = render('# Domain scan\n\nIntro.\n\n## DKIM\n\nSelectors.\n');
  assert.deepEqual(searchIndex([doc]), [{ path: '/docs/scans/domain', title: 'Domain scan', headings: [{ id: 'dkim', text: 'DKIM' }], text: doc.text }]);
});

test('every file under docs/ is in the nav and renders, with every link resolving', () => {
  const { docs, written } = loadDocs(path.join(import.meta.dirname, '../../docs'));
  assert.ok(docs.length > 0);
  for (const doc of docs) {
    assert.ok(written.has(doc.file));
    assert.ok(doc.title, `${doc.file} has a title`);
    assert.ok(doc.description, `${doc.file} opens with a paragraph`);
  }
});
