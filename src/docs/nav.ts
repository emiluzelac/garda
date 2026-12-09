/**
 * The docs, in reading order. Each page is a Markdown file under docs/ in the repository, read on
 * GitHub as it is and built into a page at /docs/<slug> on the site. A test checks that every file
 * under docs/ is listed here and every page listed here has its file.
 */
export interface DocEntry {
  /** The file under docs/, for example scans/domain.md. */
  file: string;
  /** The title in the sidebar; the page's own title is its first heading. */
  title: string;
}

export interface DocSection {
  section: string;
  pages: DocEntry[];
}

export const DOCS_NAV: DocSection[] = [
  {
    section: 'Start',
    pages: [
      { file: 'README.md', title: 'Introduction' },
      { file: 'getting-started.md', title: 'Getting started' },
      { file: 'reading-a-scan.md', title: 'Reading a scan' },
    ],
  },
  {
    section: 'Scans',
    pages: [
      { file: 'scans/website.md', title: 'Website' },
      { file: 'scans/lockfile.md', title: 'Lockfile' },
      { file: 'scans/package.md', title: 'Package' },
      { file: 'scans/repository.md', title: 'Repository' },
      { file: 'scans/domain.md', title: 'Domain' },
      { file: 'scans/advisories.md', title: 'Advisories' },
      { file: 'scans/machine.md', title: 'Machine' },
    ],
  },
  {
    section: 'Run your own',
    pages: [
      { file: 'self-hosting.md', title: 'Self-hosting' },
      { file: 'security.md', title: 'Security and privacy' },
    ],
  },
  {
    section: 'Reference',
    pages: [
      { file: 'scan-files.md', title: 'Scan files' },
      { file: 'api.md', title: 'Server API' },
      { file: 'troubleshooting.md', title: 'Troubleshooting' },
      { file: 'development.md', title: 'Development' },
    ],
  },
];

/** The page address for a docs file: README.md is /docs, scans/domain.md is /docs/scans/domain. */
export function docPath(file: string): string {
  const slug = file.replace(/\.md$/, '').replace(/(^|\/)README$/, '');
  return slug ? `/docs/${slug}` : '/docs';
}

export function allDocs(): (DocEntry & { section: string })[] {
  return DOCS_NAV.flatMap((s) => s.pages.map((p) => ({ ...p, section: s.section })));
}
