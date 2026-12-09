import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import type { ScanEvent } from '../core/types.ts';
import { api, type Connection, ServerRefusal, Uploader } from './upload.ts';

/** A throwaway server on loopback that answers every request with `answer` and counts them. */
async function fakeGarda(
  t: { after: (fn: () => Promise<void>) => void },
  answer: (n: number) => { status: number; body: unknown }
): Promise<{ conn: Connection; requests: () => number }> {
  let count = 0;
  const server = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      const { status, body } = answer(++count);
      res.writeHead(status, { 'Content-Type': typeof body === 'string' ? 'text/html' : 'application/json' });
      res.end(typeof body === 'string' ? body : JSON.stringify(body));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  const conn = { server: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, token: 'garda_test', userAgent: 'garda-agent/test' };
  return { conn, requests: () => count };
}

test('a 4xx answer is shown with its message and not retried', async (t) => {
  const { conn, requests } = await fakeGarda(t, () => ({ status: 429, body: { error: 'This agent token already has three scans running.' } }));
  await assert.rejects(
    api(conn, '/api/agent/scans', {}, 1),
    (err: unknown) => err instanceof ServerRefusal && err.status === 429 && err.message === 'This agent token already has three scans running.' && !err.stopped
  );
  assert.equal(requests(), 1);
});

test('a 4xx answer without a JSON message names the status', async (t) => {
  const { conn } = await fakeGarda(t, () => ({ status: 404, body: '<html>Not found</html>' }));
  await assert.rejects(api(conn, '/api/agent/scans', {}, 1), { message: 'The server answered 404.' });
});

test('a refused token gets its own message', async (t) => {
  const { conn, requests } = await fakeGarda(t, () => ({ status: 401, body: { error: 'Unknown or revoked agent token.' } }));
  await assert.rejects(api(conn, '/api/agent/scans', {}, 1), { message: 'The server refused the agent token (revoked or mistyped).' });
  assert.equal(requests(), 1);
});

test('a 5xx answer is tried three times, then reported', async (t) => {
  const { conn, requests } = await fakeGarda(t, () => ({ status: 500, body: { error: 'Something went wrong on the server.' } }));
  await assert.rejects(api(conn, '/api/agent/scans', {}, 1), { message: 'The server answered 500: Something went wrong on the server.' });
  assert.equal(requests(), 3);
});

test('a 5xx answer followed by success returns the answer', async (t) => {
  const { conn, requests } = await fakeGarda(t, (n) => (n === 1 ? { status: 502, body: 'Bad gateway' } : { status: 201, body: { scanId: 'agent-abc-123' } }));
  assert.deepEqual(await api(conn, '/api/agent/scans', {}, 1), { scanId: 'agent-abc-123' });
  assert.equal(requests(), 2);
});

test('when the server says the scan was stopped, the uploader stops and says why', async (t) => {
  const { conn, requests } = await fakeGarda(t, (n) => (n === 1 ? { status: 200, body: { ok: true } } : { status: 410, body: { error: 'This scan was stopped in Garda.' } }));
  const reasons: string[] = [];
  const uploader = new Uploader(conn, 'agent-abc-123', (reason) => reasons.push(reason.message), 1);
  const event = { type: 'finding' } as unknown as ScanEvent;
  uploader.push(event);
  await uploader.flush();
  assert.equal(uploader.stopped?.message, undefined);

  uploader.push(event);
  await uploader.flush();
  assert.equal(uploader.stopped?.message, 'This scan was stopped in Garda.');
  assert.equal(uploader.failed, null);
  assert.deepEqual(reasons, ['This scan was stopped in Garda.']);

  // Nothing more is sent, the final end event included.
  uploader.push(event);
  await uploader.stop();
  assert.equal(requests(), 2);
});

test('any other refused upload marks the upload failed', async (t) => {
  const { conn } = await fakeGarda(t, () => ({ status: 404, body: { error: 'No open scan with that id for this token.' } }));
  const uploader = new Uploader(conn, 'agent-abc-123', () => assert.fail('not stopped'), 1);
  uploader.push({ type: 'finding' } as unknown as ScanEvent);
  await uploader.stop();
  assert.equal(uploader.failed?.message, 'No open scan with that id for this token.');
  assert.equal(uploader.stopped, null);
});
