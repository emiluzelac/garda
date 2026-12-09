/**
 * What the docs pages do in the browser: the footer's year, copy buttons on code, "On this page"
 * following the reading position, the pages drawer on narrow screens, and search. Every page works
 * without it.
 */

// --------------------------------------------------------------------------- the footer's year
// The page carries the year it was built in; the reader's clock says what year it is now.
for (const year of document.querySelectorAll<HTMLTimeElement>('time[data-year]')) {
  const now = String(new Date().getFullYear());
  if (year.textContent !== now) {
    year.textContent = now;
    year.dateTime = now;
  }
}

// --------------------------------------------------------------------------- copy buttons
const timers = new WeakMap<HTMLElement, number>();
let lastMessage = '';

function report(button: HTMLElement, ok: boolean) {
  const tip = button.nextElementSibling as HTMLElement | null;
  if (!tip) return;
  clearTimeout(timers.get(button));
  button.removeAttribute('data-copied');
  button.removeAttribute('data-failed');
  let message = ok ? 'Copied' : 'Copy failed';
  // VoiceOver skips a message identical to the last one; a no-break space makes it differ.
  if (message === lastMessage) message += ' ';
  lastMessage = message;
  tip.textContent = '';
  button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
  requestAnimationFrame(() => (tip.textContent = message));
  timers.set(
    button,
    window.setTimeout(() => {
      button.removeAttribute('data-copied');
      button.removeAttribute('data-failed');
      tip.textContent = '';
    }, 2000)
  );
}

async function copy(button: HTMLElement, target: HTMLElement) {
  const text = target.innerText.replace(/\n$/, '');
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    report(button, true);
  } catch {
    report(button, false);
  }
}

if ('CommandEvent' in window) {
  // Command events do not bubble: listen in the capture phase.
  document.addEventListener(
    'command',
    (event) => {
      const e = event as Event & { command: string; source: HTMLElement };
      if (e.command === '--copy' && e.target instanceof HTMLElement) void copy(e.source, e.target);
    },
    true
  );
} else {
  document.addEventListener('click', (event) => {
    if (event.defaultPrevented) return;
    const button = (event.target as Element | null)?.closest<HTMLElement>('button[command="--copy"]');
    const target = button && document.getElementById(button.getAttribute('commandfor') ?? '');
    if (button && target) void copy(button, target);
  });
}

// --------------------------------------------------------------------------- on this page
const tocLinks = [...document.querySelectorAll<HTMLAnchorElement>('.d-toc-n a')];
if (tocLinks.length) {
  if (CSS.supports('scroll-target-group: auto')) {
    const sync = () => {
      const current = document.querySelector('.d-toc-n a:target-current');
      for (const a of tocLinks) a.setAttribute('aria-current', a === current ? 'true' : 'false');
    };
    sync();
    // The browser settles :target-current in the frame after scrollend, not before it fires.
    document.addEventListener('scrollend', () => requestAnimationFrame(() => requestAnimationFrame(sync)));
  } else {
    const headings = tocLinks.map((a) => document.getElementById(decodeURIComponent(a.hash.slice(1)))).filter((h): h is HTMLElement => Boolean(h));
    const mark = (id: string) => {
      for (const a of tocLinks) {
        const on = a.hash === `#${id}`;
        a.classList.toggle('is-current', on);
        a.setAttribute('aria-current', on ? 'true' : 'false');
      }
    };
    const observer = new IntersectionObserver(
      (entries) => {
        const seen = entries.filter((e) => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top)[0];
        if (seen) mark(seen.target.id);
      },
      { rootMargin: '-96px 0px -60% 0px', threshold: 0 }
    );
    for (const h of headings) observer.observe(h);
  }
}

// --------------------------------------------------------------------------- pages drawer
const drawer = document.getElementById('d-drawer') as HTMLDialogElement | null;
const menu = document.querySelector<HTMLButtonElement>('.d-menu');
if (drawer && menu) {
  menu.addEventListener('click', () => {
    drawer.showModal();
    menu.setAttribute('aria-expanded', 'true');
  });
  drawer.querySelector('.d-drawer-x')?.addEventListener('click', () => drawer.close());
  drawer.addEventListener('close', () => menu.setAttribute('aria-expanded', 'false'));
  // Older browsers without closedby: a click on the backdrop lands on the dialog itself.
  drawer.addEventListener('click', (e) => {
    if (e.target === drawer && !('closedBy' in HTMLDialogElement.prototype)) drawer.close();
  });
  // A wide window has the sidebar again.
  matchMedia('(min-width: 900px)').addEventListener('change', (m) => m.matches && drawer.open && drawer.close());
}

// --------------------------------------------------------------------------- search
interface IndexedPage {
  path: string;
  title: string;
  headings: { id: string; text: string }[];
  text: string;
}

const input = document.getElementById('d-q') as HTMLInputElement | null;
const panel = document.getElementById('d-results');
const list = panel?.querySelector('.d-results-l');
const count = document.getElementById('d-results-n');
let index: Promise<IndexedPage[]> | null = null;

const loadIndex = () =>
  (index ??= fetch('/docs/search.json')
    .then((r) => (r.ok ? (r.json() as Promise<IndexedPage[]>) : []))
    .catch(() => []));

const escapeHtml = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function highlight(text: string, words: string[]): string {
  let html = escapeHtml(text);
  for (const w of words) html = html.replace(new RegExp(`(${escapeRe(escapeHtml(w))})`, 'gi'), '<mark>$1</mark>');
  return html;
}

interface Hit {
  page: IndexedPage;
  heading: { id: string; text: string } | null;
  score: number;
  snippet: string;
}

function search(pages: IndexedPage[], query: string): Hit[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return [];
  const hits: Hit[] = [];
  for (const page of pages) {
    const text = page.text.toLowerCase();
    if (!words.every((w) => text.includes(w) || page.title.toLowerCase().includes(w))) continue;
    const titleHit = words.every((w) => page.title.toLowerCase().includes(w));
    const heading = page.headings.find((h) => words.every((w) => h.text.toLowerCase().includes(w))) ?? null;
    const at = Math.max(0, text.indexOf(words[0]));
    // Start and end the snippet on whole words.
    let start = Math.max(0, at - 50);
    if (start > 0) start = page.text.indexOf(' ', start) + 1 || at;
    let end = Math.min(page.text.length, start + 150);
    if (end < page.text.length) end = page.text.lastIndexOf(' ', end) > at ? page.text.lastIndexOf(' ', end) : end;
    const snippet = `${start > 0 ? '…' : ''}${page.text.slice(start, end).trim()}${end < page.text.length ? '…' : ''}`;
    hits.push({ page, heading, score: (titleHit ? 4 : 0) + (heading ? 2 : 0) + words.filter((w) => text.includes(w)).length / words.length, snippet });
  }
  return hits.sort((a, b) => b.score - a.score).slice(0, 8);
}

function close() {
  if (panel) panel.hidden = true;
}

async function update() {
  if (!input || !panel || !list || !count) return;
  const query = input.value.trim();
  if (!query) {
    close();
    return;
  }
  const words = query.split(/\s+/).filter(Boolean);
  const hits = search(await loadIndex(), query);
  if (input.value.trim() !== query) return;
  list.innerHTML = hits
    .map(
      (h) =>
        `<li><a href="${h.page.path}${h.heading ? `#${h.heading.id}` : ''}"><span class="d-r-t">${highlight(h.page.title, words)}</span>${
          h.heading ? `<span class="d-r-s">${highlight(h.heading.text, words)}</span>` : ''
        }<span class="d-r-x">${highlight(h.snippet, words)}</span></a></li>`
    )
    .join('');
  count.textContent = hits.length ? `${hits.length} ${hits.length === 1 ? 'page' : 'pages'}` : 'Nothing matches';
  panel.hidden = false;
}

if (input && panel) {
  input.addEventListener('focus', () => void loadIndex());
  input.addEventListener('input', () => void update());
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') {
      const first = panel.querySelector<HTMLAnchorElement>('a');
      if (first && !panel.hidden) {
        e.preventDefault();
        first.focus();
      }
    } else if (e.key === 'Escape') {
      if (!panel.hidden) close();
      else input.blur();
    } else if (e.key === 'Enter') {
      panel.querySelector<HTMLAnchorElement>('a')?.click();
    }
  });
  panel.addEventListener('keydown', (e) => {
    const links = [...panel.querySelectorAll<HTMLAnchorElement>('a')];
    const at = links.indexOf(document.activeElement as HTMLAnchorElement);
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const next = e.key === 'ArrowDown' ? at + 1 : at - 1;
      if (next < 0) input.focus();
      else links[Math.min(next, links.length - 1)]?.focus();
    } else if (e.key === 'Escape') {
      close();
      input.focus();
    }
  });
  document.addEventListener('pointerdown', (e) => {
    if (!(e.target as Element).closest('.d-search')) close();
  });
  document.addEventListener('focusin', (e) => {
    if (!(e.target as Element).closest('.d-search')) close();
  });
  // "/" goes to search from anywhere but a field.
  document.addEventListener('keydown', (e) => {
    if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey) return;
    const t = e.target as HTMLElement;
    if (t.closest('input, textarea, select, [contenteditable]')) return;
    e.preventDefault();
    input.focus();
  });
}
