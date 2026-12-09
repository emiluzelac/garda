import type { ScanEvent } from '../core/types.ts';

/** Where the agent sends its scan, and as whom. */
export interface Connection {
  server: string;
  token: string;
  userAgent: string;
}

/** The server refused the request. Sending it again cannot change the answer, so it is not retried. */
export class ServerRefusal extends Error {
  constructor(
    message: string,
    readonly status: number
  ) {
    super(message);
  }

  /** The scan was stopped in Garda: the agent should stop too. */
  get stopped(): boolean {
    return this.status === 410;
  }
}

/** The `error` the server put in its JSON answer, if any. */
async function serverMessage(res: Response): Promise<string | null> {
  try {
    const error = ((await res.json()) as { error?: unknown } | null)?.error;
    return typeof error === 'string' && error.trim() ? error.trim().slice(0, 300) : null;
  } catch {
    return null;
  }
}

/** POSTs JSON to the server. Network errors and 5xx answers are tried three times; a 4xx answer throws a ServerRefusal at once. */
export async function api<T>(conn: Connection, pathname: string, body: unknown, retryDelayMs = 500): Promise<T> {
  let lastError: unknown;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const res = await fetch(`${conn.server}${pathname}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${conn.token}`, 'User-Agent': conn.userAgent },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(20_000),
      });
      if (res.status === 401) throw new ServerRefusal('The server refused the agent token (revoked or mistyped).', 401);
      if (res.status >= 400 && res.status < 500) throw new ServerRefusal((await serverMessage(res)) ?? `The server answered ${res.status}.`, res.status);
      if (!res.ok) {
        const message = await serverMessage(res);
        throw new Error(`The server answered ${res.status}${message ? `: ${message}` : '.'}`);
      }
      return (await res.json()) as T;
    } catch (err) {
      lastError = err;
      if (err instanceof ServerRefusal) break;
      if (attempt < 2) await new Promise((r) => setTimeout(r, retryDelayMs * 2 ** attempt));
    }
  }
  throw lastError;
}

/** Streams a scan's events to the server in batches, every 300 ms and on `stop`. */
export class Uploader {
  private queue: ScanEvent[] = [];
  private timer: ReturnType<typeof setInterval> | null = null;
  private sending: Promise<void> = Promise.resolve();
  failed: Error | null = null;
  /** Set when the server answered that the scan was stopped in Garda; nothing more is sent. */
  stopped: ServerRefusal | null = null;

  constructor(
    private readonly conn: Connection,
    private readonly scanId: string,
    private readonly onStopped: (reason: ServerRefusal) => void = () => {},
    private readonly retryDelayMs = 500
  ) {}

  start(): void {
    this.timer = setInterval(() => void this.flush(), 300);
  }

  push(event: ScanEvent): void {
    if (!this.stopped) this.queue.push(event);
  }

  flush(): Promise<void> {
    this.sending = this.sending.then(async () => {
      while (this.queue.length && !this.failed && !this.stopped) {
        const batch = this.queue.splice(0, 1000);
        try {
          await api(this.conn, `/api/agent/scans/${encodeURIComponent(this.scanId)}/events`, { events: batch }, this.retryDelayMs);
        } catch (err) {
          if (err instanceof ServerRefusal && err.stopped) {
            this.stopped = err;
            this.queue = [];
            this.onStopped(err);
          } else {
            this.failed = err instanceof Error ? err : new Error(String(err));
          }
        }
      }
    });
    return this.sending;
  }

  async stop(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    await this.flush();
  }
}
