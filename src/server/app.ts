import { existsSync } from 'node:fs';
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { WebSocketServer, type WebSocket } from 'ws';
import { cleanReason, MAX_REASON, MIN_REASON } from '../core/accepted.ts';
import { ScanValidationError, sanitizeScanRecord } from '../core/events.ts';
import { parseScanRequest, runPortableScan } from '../core/requests.ts';
import { searchPackages } from '../core/packageSearch.ts';
import { isAppPath } from '../core/routes.ts';
import { ScanInputError } from '../core/scanners/dependencies.ts';
import { type AgentTokenSummary, inventorySize, summarizeScan } from '../core/types.ts';
import {
  addressKey,
  clearedSessionCookie,
  envPasscodeGeneration,
  FailureLimiter,
  hashPasscode,
  issueSession,
  makeSetupCode,
  MAX_PASSCODE,
  MIN_PASSCODE,
  parseCookies,
  safeEqual,
  SESSION_COOKIE,
  sessionCookie,
  verifyPasscode,
  verifySession,
} from './auth.ts';
import { Jobs, newScanId, type ServerMessage } from './jobs.ts';
import { assertHostAllowed, normalizeAndValidateTargetUrl, TargetRejectedError } from './ssrfGuard.ts';
import { isScanId, LimitError, Store } from './store.ts';
import { runWebTargetAudit } from './webScanner.ts';

export interface ServerConfig {
  dataDir: string;
  /** Where the built client lives; null in development, where Vite serves it. */
  clientDir: string | null;
  /** Where the built agent lives; null to build it on demand (development). */
  agentFile: string | null;
  /** The address people use, e.g. https://garda.example.com. Used for the agent download and Origin checks. */
  publicUrl: URL | null;
  /** A passcode from the environment; overrides the one set in the app. */
  envPasscode: string | null;
  githubToken: string | null;
  trustProxy: boolean;
  log: (message: string) => void;
}

export interface GardaServer {
  app: express.Express;
  server: http.Server;
  store: Store;
  jobs: Jobs;
  setupCode: string | null;
  close: () => Promise<void>;
}

const VERSION = '1.0.0';
const SHUTTING_DOWN = 'Garda is shutting down. Try again in a moment.';

/** The browser bundle talks only to this server; nothing else is loaded or called from the page. */
const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

function asyncRoute(fn: (req: Request, res: Response) => Promise<unknown>) {
  return (req: Request, res: Response, next: NextFunction) => {
    fn(req, res).catch(next);
  };
}

function bearer(req: Request): string | undefined {
  const h = req.headers.authorization;
  return h?.startsWith('Bearer ') ? h.slice(7).trim() : undefined;
}

export async function createServer(config: ServerConfig): Promise<GardaServer> {
  if (config.envPasscode && (config.envPasscode.length < MIN_PASSCODE || config.envPasscode.length > MAX_PASSCODE)) {
    throw new Error(`GARDA_PASSCODE must be ${MIN_PASSCODE} to ${MAX_PASSCODE} characters long.`);
  }
  const store = new Store(config.dataDir);
  await store.init();
  const sessionKey = await store.sessionKey();
  const jobs = new Jobs(store);
  // Ten failures per address (an IPv6 address counts with its /64). The shared count is only a
  // backstop against guessing spread over many addresses: locking everyone out takes 100 of them.
  const loginLimiter = new FailureLimiter(10, 15 * 60_000);
  const globalLimiter = new FailureLimiter(1000, 15 * 60_000);

  const workspace = await store.getWorkspace();
  let setupCode: string | null = !config.envPasscode && !workspace.passcodeHash ? makeSetupCode() : null;
  const envGeneration = config.envPasscode ? envPasscodeGeneration(sessionKey, config.envPasscode) : null;
  const generation = async () => envGeneration ?? (await store.getWorkspace()).sessionGeneration;

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', config.trustProxy ? 1 : false);

  const isSecure = (req: Request) => req.secure || config.publicUrl?.protocol === 'https:';
  const allowedOrigins = (req: Request): string[] => {
    const own = `${req.protocol}://${req.get('host')}`;
    return config.publicUrl ? [config.publicUrl.origin, own] : [own];
  };

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    if (config.clientDir) {
      res.setHeader('Content-Security-Policy', CSP);
      res.setHeader('X-Frame-Options', 'DENY');
    }
    if (isSecure(req)) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
    next();
  });

  const signedIn = async (req: Request) => verifySession(sessionKey, await generation(), parseCookies(req.headers.cookie).get(SESSION_COOKIE));

  // Requests that change something must come from this site: SameSite=Strict keeps the cookie
  // off other sites' requests, and the Origin check covers sibling subdomains.
  const sameOrigin = (req: Request, res: Response, next: NextFunction) => {
    if (req.method === 'GET' || req.method === 'HEAD') return next();
    const origin = req.headers.origin;
    if (origin && !allowedOrigins(req).includes(origin)) {
      res.status(403).json({ error: 'This request came from another site.' });
      return;
    }
    next();
  };

  const authed = (req: Request, res: Response, next: NextFunction) => {
    signedIn(req).then((ok) => (ok ? next() : res.status(401).json({ error: 'Sign in first.' })), next);
  };

  const smallJson = express.json({ limit: '64kb' });

  // --- public ------------------------------------------------------------------------------

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'garda', version: VERSION });
  });

  app.get(
    '/api/session',
    asyncRoute(async (req, res) => {
      const ws = await store.getWorkspace();
      res.json({
        signedIn: await signedIn(req),
        setup: config.envPasscode ? 'environment' : ws.passcodeHash ? 'done' : 'needed',
        version: VERSION,
      });
    })
  );

  app.post(
    '/api/session/setup',
    sameOrigin,
    smallJson,
    asyncRoute(async (req, res) => {
      const ip = addressKey(req.ip ?? 'unknown');
      const wait = Math.max(loginLimiter.retryAfter(ip), globalLimiter.retryAfter('all'));
      if (wait > 0) {
        res.setHeader('Retry-After', String(Math.ceil(wait / 1000)));
        res.status(429).json({ error: `Too many attempts. Try again in ${Math.ceil(wait / 60_000)} minutes.` });
        return;
      }
      if (!setupCode) {
        res.status(409).json({ error: 'A passcode is already set. Sign in instead.' });
        return;
      }
      const code = typeof req.body?.setupCode === 'string' ? req.body.setupCode.trim().toUpperCase() : '';
      const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode : '';
      loginLimiter.fail(ip);
      globalLimiter.fail('all');
      if (!safeEqual(code, setupCode)) {
        res.status(401).json({ error: "That setup code is not right. It is printed in the server's log." });
        return;
      }
      if (passcode.length < MIN_PASSCODE || passcode.length > MAX_PASSCODE) {
        res.status(400).json({ error: `Choose a passcode of ${MIN_PASSCODE} to ${MAX_PASSCODE} characters.` });
        return;
      }
      const gen = await store.setPasscodeHash(await hashPasscode(passcode));
      setupCode = null;
      loginLimiter.clear(ip);
      globalLimiter.forgetOne('all');
      res.setHeader('Set-Cookie', sessionCookie(issueSession(sessionKey, gen), isSecure(req)));
      res.json({ signedIn: true });
    })
  );

  app.post(
    '/api/session/login',
    sameOrigin,
    smallJson,
    asyncRoute(async (req, res) => {
      const ip = addressKey(req.ip ?? 'unknown');
      const wait = Math.max(loginLimiter.retryAfter(ip), globalLimiter.retryAfter('all'));
      if (wait > 0) {
        res.setHeader('Retry-After', String(Math.ceil(wait / 1000)));
        res.status(429).json({ error: `Too many attempts. Try again in ${Math.ceil(wait / 60_000)} minutes.` });
        return;
      }
      const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode.slice(0, MAX_PASSCODE) : '';
      // Counted before the (slow) check, so parallel guesses cannot slip past the limit.
      loginLimiter.fail(ip);
      globalLimiter.fail('all');
      const ws = await store.getWorkspace();
      const ok = config.envPasscode ? safeEqual(passcode, config.envPasscode) : ws.passcodeHash ? await verifyPasscode(passcode, ws.passcodeHash) : false;
      if (!ok) {
        res.status(401).json({ error: ws.passcodeHash || config.envPasscode ? 'That passcode is not right.' : 'No passcode is set yet.' });
        return;
      }
      loginLimiter.clear(ip);
      globalLimiter.forgetOne('all');
      res.setHeader('Set-Cookie', sessionCookie(issueSession(sessionKey, await generation()), isSecure(req)));
      res.json({ signedIn: true });
    })
  );

  app.post('/api/session/logout', sameOrigin, (req, res) => {
    res.setHeader('Set-Cookie', clearedSessionCookie(isSecure(req)));
    res.json({ signedIn: false });
  });

  // --- package names as you type ------------------------------------------------------------

  app.get(
    '/api/packages/search',
    authed,
    asyncRoute(async (req, res) => {
      const ecosystem = typeof req.query.ecosystem === 'string' ? req.query.ecosystem.slice(0, 20) : '';
      const q = typeof req.query.q === 'string' ? req.query.q.slice(0, 214) : '';
      try {
        res.json({ packages: await searchPackages(ecosystem, q) });
      } catch (err) {
        res.status(502).json({ error: err instanceof Error ? err.message : 'The registry did not answer.' });
      }
    })
  );

  // --- what the advisory feed can match against ---------------------------------------------

  app.get(
    '/api/inventory',
    authed,
    asyncRoute(async (_req, res) => {
      res.json(inventorySize(await store.inventoryByScan()));
    })
  );

  // --- scans -------------------------------------------------------------------------------

  app.get(
    '/api/scans',
    authed,
    asyncRoute(async (_req, res) => {
      // A scan that has just finished is listed while its record is written, not only after.
      const stored = await store.listScans();
      const listed = new Set(stored.map((s) => s.id));
      const writing = jobs
        .savingNow()
        .filter((r) => !listed.has(r.id))
        .map(summarizeScan);
      const scans = writing.length ? [...writing, ...stored].sort((x, y) => y.startedAt.localeCompare(x.startedAt)) : stored;
      res.json({ scans, running: jobs.running().map((r) => r.id) });
    })
  );

  app.get(
    '/api/scans/:id',
    authed,
    asyncRoute(async (req, res) => {
      const id = String(req.params.id);
      const scan = jobs.get(id) ?? (isScanId(id) ? await store.getScan(id) : null);
      if (!scan) {
        res.status(404).json({ error: 'No scan with that id.' });
        return;
      }
      res.json({ scan });
    })
  );

  app.post(
    '/api/scans',
    authed,
    sameOrigin,
    express.json({ limit: '12mb' }),
    asyncRoute(async (req, res) => {
      if (jobs.isClosing()) {
        res.status(503).json({ error: SHUTTING_DOWN });
        return;
      }
      if (jobs.busy()) {
        res.status(429).json({ error: `${jobs.maxConcurrent} scans are already running. Wait for one to finish.` });
        return;
      }
      const request = parseScanRequest(req.body);
      if (request.type === 'web') normalizeAndValidateTargetUrl(request.url);
      if (request.type === 'dns') assertHostAllowed(request.domain);
      const id = newScanId(request.type);
      await jobs.start(id, ({ onEvent, signal }) =>
        request.type === 'web'
          ? runWebTargetAudit({ url: request.url, id, onEvent, signal })
          : runPortableScan(request, { id, ranOn: 'server', onEvent, signal, githubToken: config.githubToken ?? undefined, inventory: () => store.inventory() })
      );
      res.status(202).json({ id });
    })
  );

  app.post(
    '/api/scans/import',
    authed,
    sameOrigin,
    express.json({ limit: '24mb' }),
    asyncRoute(async (req, res) => {
      const checked = sanitizeScanRecord(req.body, { id: 'import-pending' });
      const scan = { ...checked, id: newScanId(checked.sourceType) };
      if (scan.status === 'running') {
        res.status(400).json({ error: 'That scan had not finished.' });
        return;
      }
      const summary = await store.saveScan(scan);
      jobs.broadcast({ type: 'scan-saved', summary });
      res.status(201).json({ id: scan.id });
    })
  );

  app.post('/api/scans/:id/cancel', authed, sameOrigin, (req, res) => {
    res.json({ canceled: jobs.cancel(String(req.params.id)) });
  });

  app.delete(
    '/api/scans/:id',
    authed,
    sameOrigin,
    asyncRoute(async (req, res) => {
      const id = String(req.params.id);
      const deleted = isScanId(id) ? await store.deleteScan(id) : false;
      if (deleted) jobs.broadcast({ type: 'scan-deleted', scanId: id });
      res.json({ deleted });
    })
  );

  // --- accepted findings -------------------------------------------------------------------

  app.get(
    '/api/accepted',
    authed,
    asyncRoute(async (_req, res) => {
      res.json({ accepted: await store.listAccepted() });
    })
  );

  app.post(
    '/api/accepted',
    authed,
    sameOrigin,
    smallJson,
    asyncRoute(async (req, res) => {
      const body = (req.body ?? {}) as { scanId?: unknown; findingId?: unknown; reason?: unknown };
      const scanId = typeof body.scanId === 'string' ? body.scanId : '';
      if (jobs.get(scanId)) {
        res.status(409).json({ error: 'That scan has not been saved yet. Accept a finding once the scan has ended.' });
        return;
      }
      const scan = isScanId(scanId) ? await store.getScan(scanId) : null;
      if (!scan) {
        res.status(404).json({ error: 'No scan with that id.' });
        return;
      }
      const findingId = typeof body.findingId === 'string' ? body.findingId : '';
      if (!scan.findings.some((f) => f.id === findingId)) {
        res.status(404).json({ error: 'That scan has no such finding.' });
        return;
      }
      if (!cleanReason(body.reason)) {
        res.status(400).json({ error: `Say why it is acceptable, in ${MIN_REASON} to ${MAX_REASON} characters.` });
        return;
      }
      const { accepted, changed } = await store.acceptFinding(scan, findingId, body.reason);
      for (const summary of changed) jobs.broadcast({ type: 'scan-saved', summary });
      jobs.broadcast({ type: 'accepted-changed' });
      res.status(201).json({ accepted });
    })
  );

  app.delete(
    '/api/accepted',
    authed,
    sameOrigin,
    smallJson,
    asyncRoute(async (req, res) => {
      const key = typeof (req.body as { key?: unknown } | undefined)?.key === 'string' ? (req.body as { key: string }).key : '';
      const { reopened, changed } = await store.reopenFinding(key);
      for (const summary of changed) jobs.broadcast({ type: 'scan-saved', summary });
      if (reopened) jobs.broadcast({ type: 'accepted-changed' });
      res.json({ reopened });
    })
  );

  // --- agents ------------------------------------------------------------------------------

  app.get(
    '/api/agents',
    authed,
    asyncRoute(async (_req, res) => {
      res.json({ tokens: await store.listAgentTokens() });
    })
  );

  app.post(
    '/api/agents',
    authed,
    sameOrigin,
    smallJson,
    asyncRoute(async (req, res) => {
      const label = typeof req.body?.label === 'string' ? req.body.label : '';
      const p = req.body?.platform;
      const platform: AgentTokenSummary['platform'] = p === 'linux' || p === 'macos' || p === 'windows' ? p : 'any';
      const created = await store.createAgentToken(label, platform);
      jobs.broadcast({ type: 'agents-changed' });
      res.status(201).json(created);
    })
  );

  app.delete(
    '/api/agents/:id',
    authed,
    sameOrigin,
    asyncRoute(async (req, res) => {
      const revoked = await store.revokeAgentToken(String(req.params.id));
      if (revoked) jobs.broadcast({ type: 'agents-changed' });
      res.json({ revoked });
    })
  );

  let agentBundle: string | null = null;
  // Signed in, or the machine itself holding an agent token: then one command fetches the agent.
  const sessionOrAgent = (req: Request, res: Response, next: NextFunction) => {
    if (!bearer(req)) {
      authed(req, res, next);
      return;
    }
    store.authenticateAgent(bearer(req)).then((agent) => (agent ? next() : res.status(401).json({ error: 'Unknown or revoked agent token.' })), next);
  };

  app.get(
    '/api/agents/download',
    sessionOrAgent,
    asyncRoute(async (req, res) => {
      if (!agentBundle) {
        if (config.agentFile) agentBundle = await fs.readFile(config.agentFile, 'utf8');
        else {
          const { build } = await import('esbuild');
          const out = await build({
            entryPoints: [path.resolve('src/agent/main.ts')],
            bundle: true,
            platform: 'node',
            format: 'esm',
            target: 'node20',
            write: false,
            banner: { js: '#!/usr/bin/env node' },
            logLevel: 'silent',
          });
          agentBundle = out.outputFiles[0].text;
        }
      }
      const origin = config.publicUrl?.origin ?? `${req.protocol}://${req.get('host')}`;
      if (!/^https?:\/\/[A-Za-z0-9.\-:[\]]+$/.test(origin)) {
        res.status(400).json({ error: 'Set GARDA_PUBLIC_URL: this request did not carry a usable host name.' });
        return;
      }
      res.setHeader('Content-Type', 'text/javascript; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="garda-agent.mjs"');
      res.setHeader('Cache-Control', 'no-store');
      res.send(agentBundle.replace('__GARDA_SERVER_URL__', origin));
    })
  );

  const agentJson = express.json({ limit: '8mb' });

  app.post(
    '/api/agent/scans',
    agentJson,
    asyncRoute(async (req, res) => {
      const host = typeof req.body?.hostname === 'string' ? req.body.hostname.slice(0, 128) : 'unknown host';
      const agent = await store.authenticateAgent(bearer(req));
      if (!agent) {
        res.status(401).json({ error: 'Unknown or revoked agent token.' });
        return;
      }
      if (jobs.isClosing()) {
        res.status(503).json({ error: SHUTTING_DOWN });
        return;
      }
      const scanId = jobs.openAgentScan(agent.id, host);
      // The token's last use and machine change only when a scan was opened, not when one was refused.
      await store.authenticateAgent(bearer(req), host);
      jobs.broadcast({ type: 'agents-changed' });
      res.status(201).json({ scanId });
    })
  );

  app.post(
    '/api/agent/scans/:id/events',
    agentJson,
    asyncRoute(async (req, res) => {
      const agent = await store.authenticateAgent(bearer(req));
      if (!agent) {
        res.status(401).json({ error: 'Unknown or revoked agent token.' });
        return;
      }
      if (jobs.isClosing()) {
        // The scan has been saved with what reached the server; 410 tells the agent to stop, not retry.
        res.status(410).json({ error: 'Garda is shutting down. The scan was saved with what reached it.' });
        return;
      }
      const events = Array.isArray(req.body?.events) ? (req.body.events as unknown[]) : [];
      const upload = await jobs.agentEvents(String(req.params.id), agent.id, events);
      if (upload === 'stopped') {
        // The agent stops when it sees 410.
        res.status(410).json({ error: 'This scan was stopped in Garda.' });
        return;
      }
      if (upload === 'unknown') {
        res.status(404).json({ error: 'No open scan with that id for this token.' });
        return;
      }
      res.json({ ok: true });
    })
  );

  // --- errors and the client ----------------------------------------------------------------

  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'No such endpoint.' });
  });

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof ScanInputError || err instanceof TargetRejectedError || err instanceof ScanValidationError) {
      res.status(400).json({ error: err.message });
      return;
    }
    if (err instanceof LimitError) {
      res.status(err.status).json({ error: err.message });
      return;
    }
    const status = (err as { status?: number; type?: string }).status;
    if (status === 413) {
      res.status(413).json({ error: 'That upload is too large.' });
      return;
    }
    if (status === 400) {
      res.status(400).json({ error: 'The request body is not valid JSON.' });
      return;
    }
    config.log(`Unhandled error: ${err instanceof Error ? err.stack : String(err)}`);
    res.status(500).json({ error: 'Something went wrong on the server.' });
  });

  if (config.clientDir) {
    const clientDir = config.clientDir;
    app.use(
      express.static(clientDir, {
        index: false,
        // A folder such as /docs/scans/domain is a docs page, served below at that address, not at /docs/scans/domain/.
        redirect: false,
        setHeaders(res, file) {
          res.setHeader('Cache-Control', file.includes(`${path.sep}assets${path.sep}`) ? 'public, max-age=31536000, immutable' : 'no-cache');
        },
      })
    );
    // The docs are built pages: /docs/scans/domain is docs/scans/domain/index.html. They need no
    // sign-in, like the app's own files.
    const docsDir = path.join(clientDir, 'docs');
    app.get(/^\/docs(\/[a-z0-9/-]*)?$/, (req, res, next) => {
      const file = path.join(clientDir, req.path.replace(/\/+$/, ''), 'index.html');
      if (!file.startsWith(docsDir) || !existsSync(file)) return next();
      res.setHeader('Cache-Control', 'no-cache');
      res.sendFile(file);
    });
    // Only scan addresses get the app. Anything else, such as a file that is not there (an old
    // build's script, after an upgrade), is a 404, so the browser reports a missing file rather
    // than a wrong content type. Addresses can end in what looks like an extension (/dns/example.com).
    app.get('*', (req, res) => {
      if (!isAppPath(req.path)) {
        res.status(404).type('text/plain').send('Not found');
        return;
      }
      res.setHeader('Cache-Control', 'no-cache');
      res.sendFile(path.join(clientDir, 'index.html'));
    });
  }

  // --- live updates --------------------------------------------------------------------------

  const server = http.createServer(app);
  const wss = new WebSocketServer({ noServer: true, maxPayload: 4096 });
  server.on('upgrade', (request, socket, head) => {
    void (async () => {
      const url = new URL(request.url ?? '/', 'http://localhost');
      if (url.pathname !== '/api/live') {
        if (config.clientDir) socket.destroy();
        return;
      }
      const origin = request.headers.origin;
      const host = request.headers.host;
      const proto = config.trustProxy
        ? String(request.headers['x-forwarded-proto'] ?? '').split(',')[0] || 'http'
        : (request.socket as { encrypted?: boolean }).encrypted
          ? 'https'
          : 'http';
      const allowed = [config.publicUrl?.origin, host ? `${proto}://${host}` : null].filter(Boolean);
      const token = parseCookies(request.headers.cookie).get(SESSION_COOKIE);
      if (!origin || !allowed.includes(origin) || !verifySession(sessionKey, await generation(), token)) {
        socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }
      wss.handleUpgrade(request, socket, head, (ws) => wss.emit('connection', ws, request));
    })();
  });

  wss.on('connection', (ws: WebSocket) => {
    const send = (msg: ServerMessage) => {
      if (ws.readyState === ws.OPEN && ws.bufferedAmount < 8 * 1024 * 1024) ws.send(JSON.stringify(msg));
    };
    const unsubscribe = jobs.subscribe(send);
    let alive = true;
    ws.on('pong', () => {
      alive = true;
    });
    const ping = setInterval(() => {
      if (!alive) return ws.terminate();
      alive = false;
      ws.ping();
    }, 30_000);
    ws.on('close', () => {
      clearInterval(ping);
      unsubscribe();
    });
    ws.on('error', () => ws.terminate());
    send({ type: 'hello', running: jobs.running() });
  });

  return {
    app,
    server,
    store,
    jobs,
    setupCode,
    close: async () => {
      // No new connections; requests already on an open one find the jobs closing.
      const closed = new Promise<void>((resolve) => server.close(() => resolve()));
      server.closeIdleConnections();
      for (const client of wss.clients) client.terminate();
      await jobs.close();
      server.closeAllConnections();
      await closed;
    },
  };
}
