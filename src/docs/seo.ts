/**
 * What the build writes for search engines, social sites and language models: the head tags of
 * the home page and of every docs page, robots.txt, sitemap.xml, llms.txt, llms-full.txt, and a
 * Markdown copy of each docs page at its address plus .md (/docs/scans/domain.md).
 *
 * The public site (the browser build) asks to be indexed. A self-hosted server is someone's own
 * tool behind a passcode, so its robots.txt asks for nothing to be indexed and lists no sitemap;
 * its pages still name the public site as their canonical address.
 */
import { DESCRIPTION, HOME_TITLE, NAME, REPO_URL, SITE_URL } from '../core/site.ts';
import { allDocs, docPath } from './nav.ts';
import { resolveRelative, type RenderedDoc } from './render.ts';

const escapeHtml = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

export interface Cover {
  /** A path on the site, such as /covers/home.png. */
  src: string;
  alt: string;
}

export interface HeadInput {
  title: string;
  description: string;
  /** The page's path on the site, such as / or /docs/scans/domain. */
  path: string;
  type: 'website' | 'article';
  cover?: Cover;
}

/** The canonical address, Open Graph and Twitter tags for one page. */
export function headTags(page: HeadInput): string {
  const url = SITE_URL + page.path;
  const tags = [
    `<link rel="canonical" href="${escapeHtml(url)}" />`,
    `<meta property="og:site_name" content="${NAME}" />`,
    `<meta property="og:type" content="${page.type}" />`,
    `<meta property="og:title" content="${escapeHtml(page.title)}" />`,
    `<meta property="og:description" content="${escapeHtml(page.description)}" />`,
    `<meta property="og:url" content="${escapeHtml(url)}" />`,
    `<meta property="og:locale" content="en_US" />`,
  ];
  if (page.cover) {
    const image = SITE_URL + page.cover.src;
    tags.push(
      `<meta property="og:image" content="${escapeHtml(image)}" />`,
      `<meta property="og:image:type" content="image/png" />`,
      `<meta property="og:image:width" content="1200" />`,
      `<meta property="og:image:height" content="630" />`,
      `<meta property="og:image:alt" content="${escapeHtml(page.cover.alt)}" />`,
      `<meta name="twitter:card" content="summary_large_image" />`,
      `<meta name="twitter:image" content="${escapeHtml(image)}" />`,
      `<meta name="twitter:image:alt" content="${escapeHtml(page.cover.alt)}" />`
    );
  } else {
    tags.push(`<meta name="twitter:card" content="summary" />`);
  }
  tags.push(`<meta name="twitter:title" content="${escapeHtml(page.title)}" />`, `<meta name="twitter:description" content="${escapeHtml(page.description)}" />`);
  return tags.join('\n    ');
}

/** JSON to put inside a <script>: no text in it can close the element. */
export const scriptJson = (value: unknown) => JSON.stringify(value).replace(/</g, '\\u003c');

/** The home page's <title>, description, social tags and structured data. */
export function homeHead(cover?: Cover): string {
  const data = {
    '@context': 'https://schema.org',
    '@type': 'SoftwareApplication',
    name: NAME,
    description: DESCRIPTION,
    url: `${SITE_URL}/`,
    applicationCategory: 'SecurityApplication',
    operatingSystem: 'Any modern web browser; Linux, macOS or Windows for a self-hosted server',
    isAccessibleForFree: true,
    offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
    license: 'https://opensource.org/licenses/MIT',
    sameAs: [REPO_URL],
  };
  return [
    `<title>${escapeHtml(HOME_TITLE)}</title>`,
    `<meta name="description" content="${escapeHtml(DESCRIPTION)}" />`,
    headTags({ title: HOME_TITLE, description: DESCRIPTION, path: '/', type: 'website', cover }),
    `<script type="application/ld+json">${scriptJson(data)}</script>`,
  ].join('\n    ');
}

export function robotsTxt(publicSite: boolean): string {
  return publicSite
    ? `User-agent: *\nAllow: /\nDisallow: /api/\n\nSitemap: ${SITE_URL}/sitemap.xml\n`
    : `# A self-hosted Garda server: nothing here is for search engines. The public site is ${SITE_URL}\nUser-agent: *\nDisallow: /\n`;
}

/** The home page and every docs page. Scan addresses are not listed: each browser keeps its own scans. */
export function sitemapXml(docs: RenderedDoc[]): string {
  const urls = ['/', ...docs.map((d) => d.path)].map((p) => `  <url><loc>${escapeHtml(SITE_URL + p)}</loc></url>`);
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.join('\n')}\n</urlset>\n`;
}

/** The address of a docs page's Markdown copy: the page's address plus .md. */
export const markdownPath = (file: string) => `${docPath(file)}.md`;

/**
 * A docs page's Markdown with every relative link made absolute, so it reads the same wherever it
 * is copied: another docs page becomes its Markdown copy on the site, another file in the
 * repository its page on GitHub. Code blocks and code spans are left as they are.
 */
export function absoluteMarkdown(file: string, source: string): string {
  const resolve = (href: string): string => {
    if (/^[a-z]+:/i.test(href) || href.startsWith('//') || href.startsWith('#')) return href;
    const [pathPart, hash = ''] = href.split('#');
    const frag = hash ? `#${hash}` : '';
    const target = resolveRelative(file, pathPart);
    if (target !== null && target.endsWith('.md')) return `${SITE_URL}${markdownPath(target)}${frag}`;
    const repoPath = resolveRelative(`docs/${file}`, pathPart);
    if (repoPath === null) throw new Error(`${file}: the link to ${href} leaves the repository.`);
    return `${REPO_URL}/blob/main/${repoPath}${frag}`;
  };
  let fence: string | null = null;
  return source
    .split('\n')
    .map((line) => {
      const open = /^\s*(```+|~~~+)/.exec(line);
      if (fence) {
        if (open && open[1][0] === fence[0] && open[1].length >= fence.length) fence = null;
        return line;
      }
      if (open) {
        fence = open[1];
        return line;
      }
      return line.replace(/(`+)[\s\S]*?\1|\]\(([^)\s]+)\)/g, (whole, _ticks: string, href: string | undefined) => (href ? `](${resolve(href)})` : whole));
    })
    .join('\n');
}

/** The scans whose traces the covers show, each captured from a real scan (scripts/covers/traces/). */
export const COVER_TRACES = ['website', 'lockfile', 'package', 'repository', 'domain', 'advisories', 'machine'] as const;
export type CoverTrace = (typeof COVER_TRACES)[number];

/** Where a page's social cover is served: the home page's, or a docs page's beside its address. */
export const coverPath = (file?: string) => (file ? `/covers${docPath(file)}.png` : '/covers/home.png');

/** Which trace a page's cover shows: a scan page shows its own scan type, every other page the home cover's. */
export function coverTrace(file?: string): CoverTrace {
  const kind = /^scans\/([a-z]+)\.md$/.exec(file ?? '')?.[1];
  return COVER_TRACES.find((t) => t === kind) ?? 'package';
}

/** A page's cover and the words that describe it. */
export function coverFor(file?: string, title?: string): Cover {
  const trace = `the trace of a real ${coverTrace(file)} scan`;
  return { src: coverPath(file), alt: file ? `${title}, from the Garda docs, beside ${trace}` : `Garda, open-source security scanner, beside ${trace}` };
}

/**
 * The line under a cover's title: the page's first sentence, shortened when long by dropping a
 * parenthesis, then by ending at the first colon or semicolon, so it stays a sentence.
 */
export function coverText(description: string): string {
  let s = firstSentence(description);
  if (s.length > 170) s = s.replace(/\s*\([^)]*\)/g, '');
  if (s.length > 170) {
    const cut = s.search(/[:;]/);
    if (cut > 40) s = `${s.slice(0, cut)}.`;
  }
  return s;
}

/** The first sentence of a page's description, for a one-line list entry. */
function firstSentence(text: string): string {
  const m = /^(.{20,280}?[.!?])(\s|$)/.exec(text);
  return m ? m[1] : text.slice(0, 280);
}

/** llms.txt (llmstxt.org): what Garda is, and every docs page as Markdown, in reading order. */
export function llmsTxt(docs: RenderedDoc[]): string {
  const byFile = new Map(docs.map((d) => [d.file, d]));
  const sections: string[] = [];
  let current = '';
  for (const entry of allDocs()) {
    const doc = byFile.get(entry.file);
    if (!doc) continue;
    if (entry.section !== current) {
      current = entry.section;
      sections.push(`\n## ${current}\n`);
    }
    sections.push(`- [${entry.title}](${SITE_URL}${markdownPath(entry.file)}): ${firstSentence(doc.description)}`);
  }
  return `# ${NAME}

> ${DESCRIPTION}

Garda runs two ways. The site at ${SITE_URL} is the browser build: Lockfile, Package, Repository, Domain and Advisories scans run in the tab, and nothing goes to a Garda server. A self-hosted Garda server (Docker or Node.js) runs those and adds Website scans and Machine scans, which a small agent streams from the machine. Advisories come from OSV.dev and the GitHub Advisory Database at the moment a scan runs. No accounts, no telemetry. MIT licensed; source at ${REPO_URL}.

Each link below is a docs page in Markdown; the same page reads as HTML at the address without ".md". Every page in one file: ${SITE_URL}/llms-full.txt
${sections.join('\n')}
`;
}

/** Every docs page's Markdown in one file, in reading order. */
export function llmsFullTxt(pages: { file: string; markdown: string }[]): string {
  const order = new Map(allDocs().map((d, i) => [d.file, i]));
  const sorted = [...pages].sort((a, b) => (order.get(a.file) ?? 0) - (order.get(b.file) ?? 0));
  const body = sorted.map((p) => `Source: ${SITE_URL}${docPath(p.file)}\n\n${p.markdown.trim()}`).join('\n\n---\n\n');
  return `# ${NAME}\n\n> ${DESCRIPTION}\n\n---\n\n${body}\n`;
}
