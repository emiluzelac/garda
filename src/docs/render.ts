import { Marked, type Token, type Tokens } from 'marked';
import { REPO_URL } from '../core/site.ts';
import { allDocs, docPath } from './nav.ts';

/** Where the repository's files are read on the web, for links to files that are not docs pages. */
export { REPO_URL };

export interface TocEntry {
  id: string;
  text: string;
  depth: 2 | 3;
}

export interface RenderedDoc {
  file: string;
  path: string;
  title: string;
  /** The first paragraph, as plain text: the page's description. */
  description: string;
  html: string;
  toc: TocEntry[];
  /** Every word on the page, for search. */
  text: string;
  /** The id of every heading on the page. */
  ids: string[];
  /** Links to a #fragment, on this page or another docs page, for the build to check. */
  fragments: { file: string; id: string }[];
}

/** SVG markup for the few icons the content itself uses. The build renders them from Icona. */
export interface ContentIcons {
  copy: string;
  link: string;
  note: string;
  warning: string;
  critical: string;
  high: string;
  medium: string;
  low: string;
  passed: string;
  notChecked: string;
}

const escapeHtml = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'", nbsp: ' ' };
/** Tags that end a run of words; any other tag sits inside one ("<code>x</code>." is "x."). */
const BLOCK_TAG = /<\/?(?:p|li|ul|ol|h[1-6]|td|th|tr|table|thead|tbody|div|pre|blockquote|aside|dl|dt|dd|br|hr)\b[^>]*>/gi;

/** Rendered HTML back to its words. */
export function plainText(html: string): string {
  return html
    .replace(BLOCK_TAG, ' ')
    .replace(/<[^>]+>/g, '')
    .replace(/&(amp|lt|gt|quot|#39|nbsp);/g, (_, e: string) => ENTITIES[e] ?? '')
    .replace(/\s+/g, ' ')
    .trim();
}

/** GitHub's heading ids, so a #fragment works the same on GitHub and on the site. */
export function headingId(text: string, used: Map<string, number>): string {
  const base =
    text
      .toLowerCase()
      .trim()
      .replace(/[^\p{L}\p{N}\s_-]/gu, '')
      .replace(/\s/g, '-') || 'section';
  const n = used.get(base) ?? 0;
  used.set(base, n + 1);
  return n === 0 ? base : `${base}-${n}`;
}

/** A relative link resolved against the file it is in, or null when it climbs out of the root. */
export function resolveRelative(fromFile: string, href: string): string | null {
  const parts = fromFile.split('/').slice(0, -1);
  for (const seg of href.split('/')) {
    if (seg === '..') {
      if (parts.length === 0) return null;
      parts.pop();
    } else if (seg && seg !== '.') parts.push(seg);
  }
  return parts.join('/');
}

const RESULT_WORDS: Record<string, keyof ContentIcons> = {
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
  Passed: 'passed',
  'Not checked': 'notChecked',
};

/** A tile is narrow: an address in it may wrap after a slash, never inside a word. */
// A path in a fact tile may wrap before a slash (not the first) and nowhere else, not even at a hyphen.
function breakAtSlashes(html: string): string {
  return html.replace(/<code>([^<]*)<\/code>/g, (_, code: string) => {
    const parts = code.split(/(?<=.)(?=\/)/);
    return `<code>${parts.map((p) => `<span class="d-nb">${p}</span>`).join('<wbr>')}</code>`;
  });
}

function badge(word: string, icons: ContentIcons): string {
  const key = RESULT_WORDS[word];
  const attr = key === 'passed' ? 'data-state="ok"' : key === 'notChecked' ? 'data-state="nodata"' : `data-sev="${key}"`;
  return `<span class="g-badge" ${attr}>${icons[key]}<span>${word.toUpperCase()}</span></span>`;
}

const LANG_NAMES: Record<string, string> = {
  sh: 'Shell',
  bash: 'Shell',
  text: 'Text',
  json: 'JSON',
  yaml: 'YAML',
  ts: 'TypeScript',
  js: 'JavaScript',
  http: 'HTTP',
  caddy: 'Caddyfile',
  nginx: 'nginx',
};
const ALERTS: Record<string, { word: string; icon: keyof ContentIcons }> = {
  NOTE: { word: 'Note', icon: 'note' },
  TIP: { word: 'Tip', icon: 'note' },
  IMPORTANT: { word: 'Important', icon: 'warning' },
  WARNING: { word: 'Warning', icon: 'warning' },
  CAUTION: { word: 'Caution', icon: 'warning' },
};

/**
 * Renders one docs file to the page body. Relative links to other docs files become site
 * addresses; links to other repository files go to GitHub. A link to a file that is not a docs
 * page, or to a page that is not in the nav, is an error, so a broken link fails the build.
 */
export function renderDoc(file: string, markdown: string, icons: ContentIcons): RenderedDoc {
  const known = new Set(allDocs().map((d) => d.file));
  const used = new Map<string, number>();
  const toc: TocEntry[] = [];
  const ids: string[] = [];
  const fragments: { file: string; id: string }[] = [];
  let codeCount = 0;
  let lastHeading = '';

  const marked = new Marked({ gfm: true });
  marked.use({
    renderer: {
      heading(token: Tokens.Heading) {
        const inner = this.parser.parseInline(token.tokens);
        const text = plainText(inner);
        const id = headingId(text, used);
        ids.push(id);
        lastHeading = text;
        if (token.depth === 2 || token.depth === 3) toc.push({ id, text, depth: token.depth });
        return `<h${token.depth} id="${id}" tabindex="-1">${inner}<a class="d-anchor" href="#${id}" aria-label="Link to this section: ${escapeHtml(text)}">${icons.link}</a></h${token.depth}>\n`;
      },
      link(token: Tokens.Link) {
        const inner = this.parser.parseInline(token.tokens);
        const href = token.href;
        if (/^[a-z]+:/i.test(href) || href.startsWith('//')) return `<a href="${escapeHtml(href)}">${inner}</a>`;
        if (href.startsWith('#')) {
          fragments.push({ file, id: decodeURIComponent(href.slice(1)) });
          return `<a href="${escapeHtml(href)}">${inner}</a>`;
        }
        const [pathPart, hash = ''] = href.split('#');
        const target = resolveRelative(file, pathPart);
        if (target !== null && target.endsWith('.md')) {
          if (!known.has(target)) throw new Error(`${file}: the link to ${href} is not a docs page in the nav.`);
          if (hash) fragments.push({ file: target, id: decodeURIComponent(hash) });
          return `<a href="${docPath(target)}${hash ? `#${hash}` : ''}">${inner}</a>`;
        }
        // Another file in the repository, such as ../LICENSE: read it on GitHub.
        const repoPath = resolveRelative(`docs/${file}`, pathPart);
        if (repoPath === null) throw new Error(`${file}: the link to ${href} leaves the repository.`);
        return `<a href="${REPO_URL}/blob/main/${escapeHtml(repoPath)}${hash ? `#${hash}` : ''}">${inner}</a>`;
      },
      code(token: Tokens.Code) {
        codeCount += 1;
        const id = `code-${codeCount}`;
        const lang = (token.lang ?? '').trim().split(/\s+/)[0].toLowerCase();
        const name = LANG_NAMES[lang] ?? (lang ? lang.toUpperCase() : 'Code');
        return (
          `<div class="d-code"><div class="d-code-bar"><span class="d-code-lang">${escapeHtml(name)}</span>` +
          `<span class="d-copy-wrap"><button type="button" class="d-copy" command="--copy" commandfor="${id}" aria-label="Copy this ${escapeHtml(name)} code">${icons.copy}</button><span class="d-tip" role="status"></span></span></div>` +
          `<pre tabindex="0" aria-label="${escapeHtml(name)} code"><code id="${id}">${escapeHtml(token.text)}</code></pre></div>\n`
        );
      },
      table(token: Tokens.Table) {
        // A table of one row is a page's key facts: shown as the app's tile strip.
        if (token.rows.length === 1 && token.header.length >= 2 && token.header.length <= 5) {
          const tiles = token.header
            .map((h, i) => `<div class="d-fact"><dt>${this.parser.parseInline(h.tokens)}</dt><dd>${breakAtSlashes(this.parser.parseInline(token.rows[0][i].tokens))}</dd></div>`)
            .join('');
          return `<dl class="d-facts">${tiles}</dl>\n`;
        }
        const results = token.header.map((h) => /^(result|severity)$/i.test(h.text.trim()));
        const cell = (c: Tokens.TableCell, i: number, tag: 'th' | 'td') => {
          let inner = this.parser.parseInline(c.tokens);
          if (tag === 'td' && results[i]) {
            inner = inner
              .replace(/^(Critical|High|Medium|Low|Passed|Not checked)\b/, (w) => badge(w, icons))
              .replace(/(, or )(Critical|High|Medium|Low)\b/g, (_, sep: string, w: string) => `${sep}${badge(w, icons)}`);
          }
          return `<${tag}${tag === 'th' ? ' scope="col"' : ''}${results[i] ? ' data-result=""' : ''}>${inner}</${tag}>`;
        };
        const head = `<thead><tr>${token.header.map((c, i) => cell(c, i, 'th')).join('')}</tr></thead>`;
        const body = `<tbody>${token.rows.map((row) => `<tr>${row.map((c, i) => cell(c, i, 'td')).join('')}</tr>`).join('')}</tbody>`;
        return `<div class="d-table" role="region" tabindex="0" aria-label="${escapeHtml(lastHeading || 'Table')}"><table>${head}${body}</table></div>\n`;
      },
      blockquote(token: Tokens.Blockquote) {
        let body = this.parser.parse(token.tokens);
        const m = /^<p>\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*/.exec(body);
        if (!m) return `<blockquote>${body}</blockquote>\n`;
        const alert = ALERTS[m[1]];
        body = `<p>${body.slice(m[0].length)}`;
        return `<aside class="d-note" data-kind="${m[1].toLowerCase()}"><p class="d-note-h">${icons[alert.icon]}<span>${alert.word}</span></p>${body}</aside>\n`;
      },
    },
  });

  const tokens = marked.lexer(markdown);
  const h1 = tokens.findIndex((t) => t.type === 'heading' && (t as Tokens.Heading).depth === 1);
  if (h1 === -1) throw new Error(`${file}: a docs page starts with a # title.`);
  const titleToken = tokens.splice(h1, 1)[0] as Tokens.Heading;
  const title = plainText(marked.parseInline(titleToken.text) as string);
  const first = tokens.find((t: Token) => t.type === 'paragraph') as Tokens.Paragraph | undefined;
  const description = first ? plainText(marked.parseInline(first.text) as string) : '';
  const html = marked.parser(tokens);
  return { file, path: docPath(file), title, description, html, toc, text: plainText(html), ids, fragments };
}
