/**
 * Makes the social covers: public/covers/home.png and one per docs page, 1200 by 630, each with the
 * page's title and first sentence beside the trace of a real scan (scripts/covers/traces/).
 *
 *   npm run covers
 *
 * Run it after adding a docs page or changing a page's title or first sentence; a test fails while
 * a page has no cover. It drives Chrome through playwright-core and downloads no browser: it uses
 * the installed Google Chrome, or the browser at CHROME_PATH.
 */
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright-core';
import { DESCRIPTION } from '../src/core/site.ts';
import { allDocs } from '../src/docs/nav.ts';
import { COVER_TRACES, coverPath, coverText, coverTrace } from '../src/docs/seo.ts';
import { loadDocs } from '../src/docs/vitePlugin.ts';

const root = path.join(import.meta.dirname, '..');
const dataUrl = (file: string, type: string) => `data:${type};base64,${readFileSync(path.join(root, file)).toString('base64')}`;
const escapeHtml = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

// Everything inline, so the page needs no server and Chrome loads nothing from disk or the network.
const font = (weight: number, family: string, file: string) =>
  `@font-face { font-family: '${family}'; font-weight: ${weight}; font-display: block; src: url(${dataUrl(`public/fonts/${file}`, 'font/woff2')}) format('woff2'); }`;
const FONTS = [
  font(500, 'Manrope', 'manrope-latin-500-normal.woff2'),
  font(600, 'Manrope', 'manrope-latin-600-normal.woff2'),
  font(600, 'Martian Mono', 'martian-mono-latin-600-normal.woff2'),
].join('\n');
const LOGO = dataUrl('public/garda-logo.svg', 'image/svg+xml');
const TRACES = Object.fromEntries(COVER_TRACES.map((t) => [t, dataUrl(`scripts/covers/traces/${t}.png`, 'image/png')]));

interface Card {
  /** Docs pages only: "Docs · Scans". */
  eyebrow?: string;
  title: string;
  text: string;
  trace: string;
}

function coverHtml(card: Card): string {
  const docs = Boolean(card.eyebrow);
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><style>
${FONTS}
* { box-sizing: border-box; }
html, body { margin: 0; }
body { width: 1200px; height: 630px; overflow: hidden; position: relative; background: #07060c; color: #eeecf7; font-family: Manrope, sans-serif; -webkit-font-smoothing: antialiased; }
.glow { position: absolute; inset: 0; background: radial-gradient(520px 360px at 900px 330px, rgba(180, 166, 255, 0.13), transparent 70%), radial-gradient(380px 280px at 760px 520px, rgba(255, 111, 216, 0.07), transparent 70%); }
.dots { position: absolute; inset: 0; background-image: radial-gradient(rgba(180, 166, 255, 0.1) 1px, transparent 1.4px); background-size: 24px 24px; -webkit-mask-image: linear-gradient(90deg, transparent 0, #000 45%, #000 100%); }
.copy { position: absolute; left: 64px; top: 60px; bottom: 60px; width: 448px; display: flex; flex-direction: column; }
.logo { height: 46px; width: auto; align-self: flex-start; }
.eyebrow { margin: 52px 0 0; font-family: 'Martian Mono', monospace; font-weight: 600; font-size: 14px; letter-spacing: 0.1em; text-transform: uppercase; color: #b4a6ff; }
h1 { margin: ${docs ? '14px' : '58px'} 0 0; font-weight: 600; font-size: ${docs ? 48 : 54}px; line-height: 1.06; letter-spacing: -0.025em; text-wrap: balance; }
.text { margin: ${docs ? 18 : 22}px 0 0; font-weight: 500; font-size: ${docs ? 21 : 22}px; line-height: 1.42; color: #a4a0bd; text-wrap: pretty; display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 4; overflow: hidden; }
.tagline { margin: auto 0 0; padding-top: 18px; border-top: 1px solid #262138; font-weight: 600; font-size: 19px; line-height: 1.4; color: #b4a6ff; }
figure { position: absolute; margin: 0; right: 48px; top: 50%; transform: translateY(-50%); width: 604px; filter: drop-shadow(0 24px 60px rgba(0, 0, 0, 0.55)); }
figure img { display: block; width: 100%; height: auto; }
</style></head><body>
<div class="glow"></div><div class="dots"></div>
<div class="copy">
  <img class="logo" src="${LOGO}" alt="">
  ${card.eyebrow ? `<p class="eyebrow">${escapeHtml(card.eyebrow)}</p>` : ''}
  <h1>${escapeHtml(card.title)}</h1>
  <p class="text">${escapeHtml(card.text)}</p>
  <p class="tagline">Every scan draws as a live trace you can replay</p>
</div>
<figure><img src="${card.trace}" alt=""></figure>
</body></html>`;
}

const { docs } = loadDocs(path.join(root, 'docs'));
const sectionOf = new Map(allDocs().map((d) => [d.file, d.section]));
const cards: { out: string; card: Card }[] = [
  {
    out: coverPath(),
    card: { title: 'Open-source security scanner', text: 'For websites, dependency files, packages, GitHub repositories, domains and machines.', trace: TRACES[coverTrace()] },
  },
  ...docs.map((d) => ({
    out: coverPath(d.file),
    card: { eyebrow: `Docs · ${sectionOf.get(d.file)}`, title: d.title, text: coverText(d.description), trace: TRACES[coverTrace(d.file)] },
  })),
];
// The home card's line is DESCRIPTION's first half, said as a card says it; keep them in step.
if (!DESCRIPTION.includes('websites, dependency files, packages, GitHub repositories, domains and machines')) {
  throw new Error('src/core/site.ts DESCRIPTION changed: update the home cover’s line in scripts/covers.mts.');
}

const outDir = path.join(root, 'public/covers');
rmSync(outDir, { recursive: true, force: true });
const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: 'chrome' });
try {
  const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1 });
  for (const { out, card } of cards) {
    await page.setContent(coverHtml(card), { waitUntil: 'load' });
    await page.evaluate(async () => {
      await document.fonts.ready;
      await Promise.all([...document.images].map((i) => i.decode()));
    });
    const file = path.join(root, 'public', out);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, await page.screenshot({ type: 'png' }));
    console.log(out);
  }
} finally {
  await browser.close();
}
const count = (dir: string): number => readdirSync(dir, { withFileTypes: true }).reduce((n, e) => n + (e.isDirectory() ? count(path.join(dir, e.name)) : 1), 0);
console.log(`${count(outDir)} covers in public/covers`);
