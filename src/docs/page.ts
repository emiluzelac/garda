import { LOGO_HEIGHT, LOGO_MARK_Y, LOGO_WIDTH, MARK, WORDMARK } from '../client/brandPaths.ts';
import { AUTHOR, AUTHOR_URL } from '../core/site.ts';
import { allDocs, DOCS_NAV, docPath } from './nav.ts';
import { REPO_URL, type RenderedDoc } from './render.ts';
import { coverFor, headTags } from './seo.ts';

/** The chrome's icons, as SVG markup. The build renders them from Icona. */
export interface ChromeIcons {
  menu: string;
  close: string;
  search: string;
  prev: string;
  next: string;
  external: string;
}

const escapeHtml = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

function logo(height: number): string {
  const width = Math.round(((height * LOGO_WIDTH) / LOGO_HEIGHT) * 100) / 100;
  return (
    `<svg height="${height}" width="${width}" viewBox="0 0 ${LOGO_WIDTH} ${LOGO_HEIGHT}" role="img" aria-label="Garda" class="g-logo">` +
    `<defs><linearGradient id="d-mark" x1="86" y1="6" x2="14" y2="94" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="var(--g-brand-a)"/><stop offset="1" stop-color="var(--g-brand-b)"/></linearGradient></defs>` +
    `<g transform="translate(0 ${LOGO_MARK_Y})"><path d="${MARK}" fill="url(#d-mark)"/></g><path d="${WORDMARK}" fill="currentColor"/></svg>`
  );
}

/** The sidebar: every page, grouped, with the current one marked. Pages not written yet are listed but not linked. */
function navList(current: string, written: Set<string>): string {
  return DOCS_NAV.map(
    (s) =>
      `<div class="d-nav-g"><p class="d-nav-h">${escapeHtml(s.section)}</p><ul>${s.pages
        .map((p) => {
          if (!written.has(p.file)) return `<li><span class="d-nav-soon">${escapeHtml(p.title)}</span></li>`;
          const here = p.file === current;
          return `<li><a href="${docPath(p.file)}"${here ? ' aria-current="page"' : ''}>${escapeHtml(p.title)}</a></li>`;
        })
        .join('')}</ul></div>`
  ).join('');
}

function tocList(doc: RenderedDoc): string {
  if (doc.toc.length < 2) return '';
  return `<ul>${doc.toc.map((t) => `<li data-depth="${t.depth}"><a href="#${t.id}">${escapeHtml(t.text)}</a></li>`).join('')}</ul>`;
}

/**
 * The line at the foot of every page. The year is the build's; docs.ts moves it on in the browser,
 * so a page built in December still reads right in January.
 */
export function footer(year = new Date().getFullYear()): string {
  return `<footer class="g-foot d-foot">© <time data-year datetime="${year}">${year}</time> <a href="${REPO_URL}">Garda</a> · An <a href="${AUTHOR_URL}">${escapeHtml(AUTHOR)}</a> watchtower · MIT License</footer>`;
}

/** The whole <body> of a docs page. */
export function pageBody(doc: RenderedDoc, written: Set<string>, icons: ChromeIcons): string {
  const order = allDocs().filter((d) => written.has(d.file));
  const at = order.findIndex((d) => d.file === doc.file);
  const entry = order[at];
  const prev = at > 0 ? order[at - 1] : null;
  const next = at >= 0 && at < order.length - 1 ? order[at + 1] : null;
  const nav = navList(doc.file, written);
  const toc = tocList(doc);
  const pager =
    prev || next
      ? `<nav class="d-pager" aria-label="Previous and next page">${
          prev
            ? `<a class="d-pager-a" data-dir="prev" href="${docPath(prev.file)}"><span class="d-pager-k">${icons.prev}Previous</span><span class="d-pager-t">${escapeHtml(prev.title)}</span></a>`
            : '<span></span>'
        }${next ? `<a class="d-pager-a" data-dir="next" href="${docPath(next.file)}"><span class="d-pager-k">Next${icons.next}</span><span class="d-pager-t">${escapeHtml(next.title)}</span></a>` : ''}</nav>`
      : '';

  return `
<a class="d-skip" href="#d-article">Skip to the page</a>
<header class="d-top g-top">
  <div class="g-top-l">
    <div class="d-search" role="search">
      <label class="g-sr" for="d-q">Search the docs</label>
      <span class="d-search-i" aria-hidden="true">${icons.search}</span>
      <input id="d-q" class="d-search-in" type="search" placeholder="Search the docs" autocomplete="off" spellcheck="false" aria-controls="d-results" aria-describedby="d-results-n" />
      <kbd class="d-kbd" aria-hidden="true">/</kbd>
      <div class="d-results" id="d-results" hidden><p class="d-results-n" id="d-results-n" role="status"></p><ul class="d-results-l"></ul></div>
    </div>
  </div>
  <a class="g-brand" href="/" aria-label="Garda: open the scanner">${logo(40)}</a>
  <div class="g-top-r">
    <button type="button" class="d-menu g-btn" data-size="sm" aria-label="Docs pages" aria-controls="d-drawer" aria-expanded="false">${icons.menu}</button>
    <a class="d-top-link" href="${REPO_URL}">GitHub${icons.external}</a>
    <a class="g-btn" data-primary data-size="sm" href="/">Open Garda</a>
  </div>
</header>
<div class="d-body">
  <nav class="d-side" aria-label="Docs pages">${nav}</nav>
  <main class="d-main">
    <article class="d-article" id="d-article" tabindex="-1">
      <p class="g-eyebrow d-crumb">${escapeHtml(entry?.section ?? 'Docs')}</p>
      <h1 class="d-title">${escapeHtml(doc.title)}</h1>
      <div class="d-prose">${doc.html}</div>
      ${pager}
      <p class="d-source"><a href="${REPO_URL}/blob/main/docs/${escapeHtml(doc.file)}">This page on GitHub${icons.external}</a></p>
    </article>
  </main>
  <aside class="d-toc" aria-label="On this page">${toc ? `<p class="d-toc-h">On this page</p><nav class="d-toc-n" aria-label="Sections on this page">${toc}</nav>` : ''}</aside>
</div>
${footer()}
<dialog class="d-drawer" id="d-drawer" aria-label="Docs pages" closedby="any">
  <div class="d-drawer-sheet">
    <div class="d-drawer-h"><span class="d-drawer-t">Docs</span><button type="button" class="d-drawer-x g-btn" data-quiet data-size="sm" aria-label="Close the pages" autofocus>${icons.close}</button></div>
    <nav aria-label="Docs pages">${nav}</nav>
  </div>
</dialog>
`;
}

/** Fills the built shell's placeholders for one page. */
export function pageHtml(shell: string, doc: RenderedDoc, written: Set<string>, icons: ChromeIcons): string {
  const title = doc.file === 'README.md' ? 'Garda docs' : `${doc.title} · Garda docs`;
  const description = doc.description.slice(0, 300);
  return shell
    .replace('{{title}}', escapeHtml(title))
    .replace('{{description}}', escapeHtml(description))
    .replace('{{head}}', headTags({ title, description, path: doc.path, type: 'article', cover: coverFor(doc.file, doc.title) }))
    .replace('{{body}}', pageBody(doc, written, icons));
}

/** What search needs from each page. */
export function searchIndex(docs: RenderedDoc[]) {
  return docs.map((d) => ({ path: d.path, title: d.title, headings: d.toc.map((t) => ({ id: t.id, text: t.text })), text: d.text }));
}
