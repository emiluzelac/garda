import 'dotenv/config';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from './src/server/app.ts';
import { allowedHosts } from './src/server/ssrfGuard.ts';

/**
 * Garda's server. In development (`npm run dev`) Vite serves the client with hot reload; the
 * production build (`npm run build`, then `npm start`) serves dist/client and dist/agent.
 */
const here = path.dirname(fileURLToPath(import.meta.url));
const production = process.env.NODE_ENV === 'production';
const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || '0.0.0.0';

function publicUrl(): URL | null {
  const raw = process.env.GARDA_PUBLIC_URL?.trim();
  if (!raw) return null;
  const url = new URL(raw);
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new Error('GARDA_PUBLIC_URL must start with http:// or https://');
  return url;
}

async function main(): Promise<void> {
  // Read once here so a GARDA_ALLOWED_HOSTS entry that is not a domain name stops the start.
  const hosts = allowedHosts();
  // The bundle sits in dist/, beside client/ and agent/; tsx runs this file from the repo root.
  const dist = production ? here : path.resolve(here, 'dist');
  const garda = await createServer({
    dataDir: path.resolve(process.env.GARDA_DATA_DIR || 'data'),
    clientDir: production ? path.join(dist, 'client') : null,
    agentFile: production ? path.join(dist, 'agent', 'garda-agent.mjs') : null,
    publicUrl: publicUrl(),
    envPasscode: process.env.GARDA_PASSCODE?.trim() || null,
    githubToken: process.env.GITHUB_TOKEN?.trim() || null,
    trustProxy: process.env.GARDA_TRUST_PROXY === '1',
    log: (m) => console.error(m),
  });

  if (!production) {
    const { createServer: createVite } = await import('vite');
    const vite = await createVite({ server: { middlewareMode: true, hmr: { server: garda.server } }, appType: 'spa' });
    garda.app.use(vite.middlewares);
  }

  garda.server.listen(port, host, () => {
    console.log(`Garda is listening on http://${host === '0.0.0.0' ? 'localhost' : host}:${port}`);
    if (hosts) console.log(`Website and Domain scans may reach ${hosts.join(', ')} and their subdomains only.`);
    if (garda.setupCode) {
      console.log('');
      console.log('No passcode is set yet. Open Garda and enter this one-time setup code:');
      console.log(`    ${garda.setupCode}`);
      console.log('(It changes every time the server starts, until a passcode is set.)');
      console.log('');
    }
  });

  // Running scans are aborted and saved before the process exits, within five seconds at most.
  let stopping = false;
  const stop = () => {
    if (stopping) return;
    stopping = true;
    garda.close().finally(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

// One scanner's forgotten promise must never take the server and every running scan down with it.
process.on('unhandledRejection', (reason) => {
  console.error('Unhandled rejection; the server keeps running:', reason instanceof Error ? (reason.stack ?? reason.message) : reason);
});

main().catch((err) => {
  console.error('Garda could not start:', err instanceof Error ? err.message : err);
  process.exit(1);
});
