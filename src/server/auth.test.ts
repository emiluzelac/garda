import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  addressKey,
  clearedSessionCookie,
  envPasscodeGeneration,
  FailureLimiter,
  hashPasscode,
  issueSession,
  makeSetupCode,
  parseCookies,
  safeEqual,
  SESSION_COOKIE,
  SESSION_TTL_MS,
  sessionCookie,
  verifyPasscode,
  verifySession,
} from './auth.ts';

const KEY = Buffer.alloc(32, 7);
const NOW = Date.UTC(2026, 0, 1);

/** Builds a token with any payload, signed with `key`, as an attacker who knew the key could. */
function signed(payload: unknown, key = KEY): string {
  const body = Buffer.from(typeof payload === 'string' ? payload : JSON.stringify(payload)).toString('base64url');
  return `${body}.${crypto.createHmac('sha256', key).update(body).digest('base64url')}`;
}

test('hashPasscode produces a salted scrypt hash that verifies only the same passcode', async () => {
  const hash = await hashPasscode('correct horse battery');
  assert.match(hash, /^scrypt\$32768\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
  assert.equal(await verifyPasscode('correct horse battery', hash), true);
  assert.equal(await verifyPasscode('correct horse batterY', hash), false);
  assert.equal(await verifyPasscode('', hash), false);
  const again = await hashPasscode('correct horse battery');
  assert.notEqual(again, hash); // a fresh salt every time
});

test('verifyPasscode fails closed on malformed or empty stored hashes', async () => {
  const good = await hashPasscode('some passcode');
  const [, n, salt] = good.split('$');
  for (const stored of [
    '',
    'plaintext',
    'bcrypt$10$abc$def',
    'scrypt$32768$salt',
    `scrypt$${n}$${salt}$`,
    `scrypt$${n}$${salt}$zz`,
    `scrypt$${n}$${salt}$abcd`,
    'saltonly:',
    `salt:${'ab'.repeat(32)}`,
    `scrypt$NaN$${salt}$${'ab'.repeat(32)}`,
    `scrypt$1000$${salt}$${'ab'.repeat(32)}`,
    `scrypt$${1 << 24}$${salt}$${'ab'.repeat(32)}`,
    `${good}$extra`,
  ]) {
    assert.equal(await verifyPasscode('some passcode', stored), false, JSON.stringify(stored));
  }
});

test('safeEqual compares strings of any length', () => {
  assert.equal(safeEqual('abc', 'abc'), true);
  assert.equal(safeEqual('abc', 'abd'), false);
  assert.equal(safeEqual('abc', 'abcd'), false);
  assert.equal(safeEqual('', ''), true);
  assert.equal(safeEqual('', 'a'), false);
});

test('a fresh session verifies with the same key and generation until it expires', () => {
  const token = issueSession(KEY, 3, NOW);
  assert.match(token, /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
  assert.equal(verifySession(KEY, 3, token, NOW), true);
  assert.equal(verifySession(KEY, 3, token, NOW + SESSION_TTL_MS - 1), true);
  assert.equal(verifySession(KEY, 3, token, NOW + SESSION_TTL_MS), false);
  assert.equal(verifySession(KEY, 3, token, NOW + SESSION_TTL_MS + 1), false);
  assert.notEqual(issueSession(KEY, 3, NOW), token); // each token carries a random nonce
});

test('a session is refused after the passcode changes (new generation) or with another key', () => {
  const token = issueSession(KEY, 3, NOW);
  assert.equal(verifySession(KEY, 4, token, NOW), false);
  assert.equal(verifySession(KEY, 2, token, NOW), false);
  assert.equal(verifySession(Buffer.alloc(32, 8), 3, token, NOW), false);
});

test('tampered, truncated or malformed tokens are refused', () => {
  const token = issueSession(KEY, 1, NOW);
  const [payload, sig] = token.split('.');
  const forgedPayload = Buffer.from(JSON.stringify({ g: 1, exp: NOW + 10 * SESSION_TTL_MS, n: 'x' })).toString('base64url');
  // Flip a middle character: the last one of a 43-character signature carries padding bits that decoding ignores.
  const flipped = sig.slice(0, 5) + (sig[5] === 'A' ? 'B' : 'A') + sig.slice(6);
  for (const bad of [
    undefined,
    '',
    payload,
    `${payload}.`,
    `.${sig}`,
    `${forgedPayload}.${sig}`,
    `${payload}.${flipped}`,
    `${payload}.${sig.slice(0, 10)}`,
    `${token}.extra`,
    `${payload}.${sig}${'A'.repeat(600)}`,
  ]) {
    assert.equal(verifySession(KEY, 1, bad, NOW), false, String(bad).slice(0, 40));
  }
});

test('a correctly signed token still needs a well-formed payload', () => {
  assert.equal(verifySession(KEY, 1, signed({ g: 1, exp: NOW + 1000 }), NOW), true);
  assert.equal(verifySession(KEY, 1, signed('not json'), NOW), false);
  assert.equal(verifySession(KEY, 1, signed({ g: '1', exp: NOW + 1000 }), NOW), false);
  assert.equal(verifySession(KEY, 1, signed({ g: 1, exp: String(NOW + 1000) }), NOW), false);
  assert.equal(verifySession(KEY, 1, signed({ g: 1 }), NOW), false);
  assert.equal(verifySession(KEY, 1, signed(null), NOW), false);
});

test('parseCookies reads pairs, decodes values, and keeps undecodable values raw', () => {
  const cookies = parseCookies(`${SESSION_COOKIE}=abc.def; theme=dark%20blue; broken=%E0%A4%A; noequals;=nameless; spaced = value `);
  assert.equal(cookies.get(SESSION_COOKIE), 'abc.def');
  assert.equal(cookies.get('theme'), 'dark blue');
  assert.equal(cookies.get('broken'), '%E0%A4%A');
  assert.equal(cookies.get('spaced'), 'value');
  assert.equal(cookies.has('noequals'), false);
  assert.equal(cookies.has(''), false);
  assert.equal(parseCookies(undefined).size, 0);
  assert.equal(parseCookies('').size, 0);
});

test('session cookies are HttpOnly, SameSite=Strict, and Secure only when asked', () => {
  const plain = sessionCookie('tok', false);
  assert.equal(plain, `${SESSION_COOKIE}=tok; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_TTL_MS / 1000}`);
  assert.match(sessionCookie('tok', true), /; Secure$/);
  assert.equal(clearedSessionCookie(false), `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`);
  assert.match(clearedSessionCookie(true), /Max-Age=0; Secure$/);
});

test('setup codes are three groups of four unambiguous characters', () => {
  const seen = new Set<string>();
  for (let i = 0; i < 50; i++) {
    const code = makeSetupCode();
    assert.match(code, /^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/);
    seen.add(code);
  }
  assert.equal(seen.size, 50);
});

test('addressKey counts an IPv4 address alone and an IPv6 address with its /64 network', () => {
  assert.equal(addressKey('203.0.113.7'), '203.0.113.7');
  assert.equal(addressKey('::ffff:203.0.113.7'), '203.0.113.7', 'an IPv4-mapped address is the IPv4 address');
  assert.equal(addressKey('2001:db8:1:2:aaaa:bbbb:cccc:dddd'), '2001:db8:1:2::/64');
  assert.equal(addressKey('2001:0DB8:0001:0002::1'), '2001:db8:1:2::/64', 'written another way, the same network');
  assert.equal(addressKey('2001:db8:1:2::9'), addressKey('2001:db8:1:2:ffff::'), 'two hosts in one /64 share a count');
  assert.notEqual(addressKey('2001:db8:1:2::1'), addressKey('2001:db8:1:3::1'), 'neighboring /64s do not');
  assert.equal(addressKey('2001:db8::1'), '2001:db8:0:0::/64');
  assert.equal(addressKey('::1'), '0:0:0:0::/64');
  assert.equal(addressKey('fe80::1%eth0'), 'fe80:0:0:0::/64');
  assert.equal(addressKey('64:ff9b::192.0.2.1'), '64:ff9b:0:0::/64');
  assert.equal(addressKey('unknown'), 'unknown');
});

test('FailureLimiter blocks a key after max failures inside the window', () => {
  const limiter = new FailureLimiter(3, 1000);
  assert.equal(limiter.retryAfter('ip-a', 0), 0);
  limiter.fail('ip-a', 0);
  limiter.fail('ip-a', 100);
  assert.equal(limiter.retryAfter('ip-a', 150), 0);
  limiter.fail('ip-a', 200);
  assert.equal(limiter.retryAfter('ip-a', 300), 700); // until the first failure leaves the window
  assert.equal(limiter.retryAfter('ip-b', 300), 0); // keys are independent
  assert.equal(limiter.retryAfter('ip-a', 999), 1);
  assert.equal(limiter.retryAfter('ip-a', 1000), 0); // the first failure has aged out
});

test('FailureLimiter clear() and forgetOne() take failures back', () => {
  const limiter = new FailureLimiter(2, 1000);
  limiter.fail('k', 0);
  limiter.fail('k', 1);
  assert.ok(limiter.retryAfter('k', 2) > 0);
  limiter.forgetOne('k');
  assert.equal(limiter.retryAfter('k', 2), 0);
  limiter.fail('k', 3);
  assert.ok(limiter.retryAfter('k', 4) > 0);
  limiter.clear('k');
  assert.equal(limiter.retryAfter('k', 4), 0);
  limiter.forgetOne('never-seen'); // harmless
});

test('FailureLimiter keeps at most 10,000 keys, dropping the oldest', () => {
  const limiter = new FailureLimiter(1, 60_000);
  for (let i = 0; i <= 10_000; i++) limiter.fail(`key-${i}`, 0);
  assert.equal(limiter.retryAfter('key-0', 1), 0); // evicted
  assert.ok(limiter.retryAfter('key-1', 1) > 0);
  assert.ok(limiter.retryAfter('key-10000', 1) > 0);
});

test('envPasscodeGeneration is stable for one passcode and key, and changes with either', () => {
  const g = envPasscodeGeneration(KEY, 'correct horse battery');
  assert.ok(Number.isSafeInteger(g) && g >= 0);
  assert.equal(envPasscodeGeneration(KEY, 'correct horse battery'), g);
  assert.notEqual(envPasscodeGeneration(KEY, 'correct horse battery!'), g);
  assert.notEqual(envPasscodeGeneration(Buffer.alloc(32, 8), 'correct horse battery'), g);

  // A session made under one passcode is not valid under another.
  const token = issueSession(KEY, g, NOW);
  assert.equal(verifySession(KEY, g, token, NOW), true);
  assert.equal(verifySession(KEY, envPasscodeGeneration(KEY, 'a different passcode'), token, NOW), false);
});
