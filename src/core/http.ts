import { abortReason } from './trace.ts';

export class HttpError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly url: string
  ) {
    super(message);
  }
}

export interface FetchOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
  method?: 'GET' | 'POST';
  body?: unknown;
  headers?: Record<string, string>;
}

const IS_BROWSER = typeof window !== 'undefined' && typeof document !== 'undefined';

/**
 * Sent from the server only; browsers set their own User-Agent. An operator can add a contact
 * (an email or URL) with GARDA_CONTACT, which some APIs ask automated clients for.
 */
function serverUserAgent(): string {
  const contact = typeof process !== 'undefined' ? process.env?.GARDA_CONTACT?.trim() : undefined;
  return contact ? `Garda/1.0 (self-hosted security scanner; ${contact.slice(0, 120)})` : 'Garda/1.0 (self-hosted security scanner)';
}

function combinedSignal(signal: AbortSignal | undefined, timeoutMs: number): AbortSignal {
  const timeout = AbortSignal.timeout(timeoutMs);
  return signal ? AbortSignal.any([signal, timeout]) : timeout;
}

export async function fetchResponse(url: string, options: FetchOptions = {}): Promise<Response> {
  if (options.signal?.aborted) throw abortReason(options.signal);
  const headers: Record<string, string> = { Accept: 'application/json', ...options.headers };
  if (!IS_BROWSER) headers['User-Agent'] = serverUserAgent();
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';
  try {
    return await fetch(url, {
      method: options.method ?? (options.body !== undefined ? 'POST' : 'GET'),
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      signal: combinedSignal(options.signal, options.timeoutMs ?? 10_000),
      redirect: 'follow',
    });
  } catch (err) {
    if (options.signal?.aborted) throw abortReason(options.signal);
    if (err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError')) {
      throw new Error(`${new URL(url).host} did not answer within ${Math.round((options.timeoutMs ?? 10_000) / 1000)} s.`);
    }
    throw new Error(`Could not reach ${new URL(url).host}: ${err instanceof Error ? err.message : 'network error'}.`);
  }
}

/** Fetches JSON; a 404 returns null, other failures throw with the host and status. */
export async function fetchJson<T>(url: string, options: FetchOptions = {}): Promise<T | null> {
  const res = await fetchResponse(url, options);
  if (res.status === 404) return null;
  if (!res.ok) {
    const host = new URL(url).host;
    if (res.status === 403 || res.status === 429) {
      throw new HttpError(`${host} refused the request (HTTP ${res.status}); it is probably rate limiting.`, res.status, url);
    }
    throw new HttpError(`${host} answered HTTP ${res.status}.`, res.status, url);
  }
  return (await res.json()) as T;
}

export async function fetchText(url: string, options: FetchOptions = {}): Promise<string | null> {
  const res = await fetchResponse(url, { ...options, headers: { Accept: 'text/plain, */*', ...options.headers } });
  if (res.status === 404) return null;
  if (!res.ok) throw new HttpError(`${new URL(url).host} answered HTTP ${res.status}.`, res.status, url);
  return res.text();
}

/** Runs `fn` over `items` with at most `limit` in flight, keeping order. */
export async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return out;
}
