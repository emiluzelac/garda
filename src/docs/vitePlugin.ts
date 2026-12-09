import {
  AltArrowLeftLinear,
  AltArrowRightLinear,
  CheckCircleLinear,
  CloseLinear,
  CopyLinear,
  DangerLinear,
  DangerSquareLinear,
  DangerTriangleLinear,
  HamburgerMenuLinear,
  InfoCircleLinear,
  LinkMinimalisticLinear,
  MagnifierLinear,
  MinusCircleLinear,
  SquareArrowRightUpLinear,
} from '@emiluzelac/icona';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { createElement, type ComponentType } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { Plugin } from 'vite';
import { allDocs, docPath } from './nav.ts';
import { type ChromeIcons, pageHtml, searchIndex } from './page.ts';
import { type ContentIcons, type RenderedDoc, renderDoc } from './render.ts';

type IconComponent = ComponentType<{ size?: number; className?: string; 'aria-hidden'?: boolean }>;
const svg = (Icon: IconComponent, size: number) => renderToStaticMarkup(createElement(Icon, { size, className: 'g-icon', 'aria-hidden': true }));

const CONTENT_ICONS: ContentIcons = {
  copy: svg(CopyLinear, 16),
  link: svg(LinkMinimalisticLinear, 16),
  note: svg(InfoCircleLinear, 16),
  warning: svg(DangerTriangleLinear, 16),
  critical: svg(DangerLinear, 14),
  high: svg(DangerSquareLinear, 14),
  medium: svg(DangerTriangleLinear, 14),
  low: svg(InfoCircleLinear, 14),
  passed: svg(CheckCircleLinear, 14),
  notChecked: svg(MinusCircleLinear, 14),
};

const CHROME_ICONS: ChromeIcons = {
  menu: svg(HamburgerMenuLinear, 18),
  close: svg(CloseLinear, 18),
  search: svg(MagnifierLinear, 16),
  prev: svg(AltArrowLeftLinear, 16),
  next: svg(AltArrowRightLinear, 16),
  external: svg(SquareArrowRightUpLinear, 14),
};

/** Every .md file under docs/, as a path relative to it. */
function filesUnder(dir: string, prefix = ''): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? filesUnder(path.join(dir, e.name), `${prefix}${e.name}/`) : e.name.endsWith('.md') ? [`${prefix}${e.name}`] : []
  );
}

/** Every link to a #fragment must name a heading on its page. A page not written yet cannot be checked. */
export function checkFragments(docs: RenderedDoc[]): void {
  const byFile = new Map(docs.map((d) => [d.file, new Set(d.ids)]));
  const broken = docs.flatMap((d) =>
    d.fragments.filter((f) => byFile.has(f.file) && !byFile.get(f.file)?.has(f.id)).map((f) => `docs/${d.file} links to #${f.id} in docs/${f.file}, which has no such heading`)
  );
  if (broken.length) throw new Error(broken.join('\n'));
}

/** Reads and renders every docs page. A file the nav does not list is an error. */
export function loadDocs(docsDir: string): { docs: RenderedDoc[]; written: Set<string> } {
  const listed = new Set(allDocs().map((d) => d.file));
  const present = filesUnder(docsDir);
  const stray = present.filter((f) => !listed.has(f));
  if (stray.length) throw new Error(`docs/${stray.join(', docs/')} ${stray.length === 1 ? 'is' : 'are'} not in the docs nav (src/docs/nav.ts).`);
  const written = new Set(present);
  const docs = allDocs()
    .filter((d) => written.has(d.file))
    .map((d) => renderDoc(d.file, readFileSync(path.join(docsDir, d.file), 'utf8'), CONTENT_ICONS));
  checkFragments(docs);
  return { docs, written };
}

/**
 * Builds the docs into static pages: docs/<slug>/index.html beside the app, in the app's look, from
 * the Markdown under docs/. The shell (src/docs/shell.html) is a second Vite entry, so its CSS and
 * script are bundled and hashed like the app's; each page is the built shell with its content filled in.
 */
export function gardaDocs(): Plugin {
  let root = process.cwd();
  const shellFile = () => path.join(root, 'src/docs/shell.html');
  const docsDir = () => path.join(root, 'docs');

  return {
    name: 'garda-docs',
    config(config) {
      root = config.root ? path.resolve(config.root) : process.cwd();
      return { build: { rollupOptions: { input: { main: path.join(root, 'index.html'), docs: shellFile() } } } };
    },
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const url = decodeURIComponent((req.url ?? '').split('?')[0]).replace(/\/+$/, '');
        if (url !== '/docs' && !url.startsWith('/docs/')) return next();
        void (async () => {
          const { docs, written } = loadDocs(docsDir());
          if (url === '/docs/search.json') {
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify(searchIndex(docs)));
            return;
          }
          const doc = docs.find((d) => d.path === url);
          if (!doc) return next();
          const shell = await server.transformIndexHtml('/src/docs/shell.html', readFileSync(shellFile(), 'utf8'));
          res.setHeader('Content-Type', 'text/html; charset=utf-8');
          res.end(pageHtml(shell, doc, written, CHROME_ICONS));
        })().catch(next);
      });
    },
    // After Vite's own HTML step, which is what writes the built shell into the bundle.
    generateBundle: {
      order: 'post',
      handler(_options, bundle) {
        const key = Object.keys(bundle).find((k) => k.endsWith('src/docs/shell.html'));
        if (!key) throw new Error('The docs shell was not built.');
        const asset = bundle[key];
        if (asset.type !== 'asset') throw new Error('The docs shell is not an HTML asset.');
        const shell = String(asset.source);
        delete bundle[key];
        const { docs, written } = loadDocs(docsDir());
        for (const doc of docs) {
          const dir = docPath(doc.file).replace(/^\//, '');
          this.emitFile({ type: 'asset', fileName: `${dir}/index.html`, source: pageHtml(shell, doc, written, CHROME_ICONS) });
        }
        this.emitFile({ type: 'asset', fileName: 'docs/search.json', source: JSON.stringify(searchIndex(docs)) });
      },
    },
  };
}
