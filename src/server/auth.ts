import crypto from 'node:crypto';
import net from 'node:net';
import { promisify } from 'node:util';

const scrypt = promisify(crypto.scrypt) as (password: string, salt: string, keylen: number, options: crypto.ScryptOptions) => Promise<Buffer>;
const SCRYPT = { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

export const SESSION_COOKIE = 'garda_session';
export const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const MIN_PASSCODE = 10;
/** Longer passcodes are cut to this length at sign-in. */
export const MAX_PASSCODE = 200;

export async function hashPasscode(passcode: string): Promise<string> {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = await scrypt(passcode, salt, 64, SCRYPT);
  return `scrypt$${SCRYPT.N}$${salt}$${derived.toString('hex')}`;
}

export async function verifyPasscode(passcode: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  if (parts.length !== 4 || parts[0] !== 'scrypt' || !parts[2]) return false;
  const [, cost, salt, hex] = parts;
  // The cost is read back from the hash, so it must be one Garda could have written.
  const N = Number(cost);
  if (!Number.isInteger(N) || N < 1 << 14 || N > 1 << 20 || (N & (N - 1)) !== 0) return false;
  // An empty or non-hex digest decodes to an empty buffer, which would match any passcode.
  if (!/^(?:[0-9a-f]{2}){16,}$/i.test(hex)) return false;
  const expected = Buffer.from(hex, 'hex');
  const derived = await scrypt(passcode, salt, expected.length, { ...SCRYPT, N, maxmem: 256 * N * SCRYPT.r });
  return crypto.timingSafeEqual(derived, expected);
}

/** Constant-time comparison of two strings of possibly different length. */
export function safeEqual(a: string, b: string): boolean {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb) && a.length === b.length;
}

/**
 * The session generation for a passcode set with GARDA_PASSCODE: the same passcode always gives
 * the same number, so sessions survive a restart, and a new passcode signs everyone out. It is
 * keyed with the session key because the cookie shows it, and a plain hash of the passcode could
 * be guessed offline.
 */
export function envPasscodeGeneration(key: Buffer, passcode: string): number {
  return crypto.createHmac('sha256', key).update(`GARDA_PASSCODE:${passcode}`).digest().readUIntBE(0, 6);
}

export function issueSession(key: Buffer, generation: number, now = Date.now()): string {
  const payload = Buffer.from(JSON.stringify({ g: generation, exp: now + SESSION_TTL_MS, n: crypto.randomBytes(9).toString('base64url') })).toString('base64url');
  const sig = crypto.createHmac('sha256', key).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

export function verifySession(key: Buffer, generation: number, token: string | undefined, now = Date.now()): boolean {
  if (!token || token.length > 512) return false;
  const [payload, sig, extra] = token.split('.');
  if (!payload || !sig || extra !== undefined) return false;
  const expected = crypto.createHmac('sha256', key).update(payload).digest();
  const given = Buffer.from(sig, 'base64url');
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return false;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as { g?: number; exp?: number };
    return data.g === generation && typeof data.exp === 'number' && data.exp > now;
  } catch {
    return false;
  }
}

export function parseCookies(header: string | undefined): Map<string, string> {
  const out = new Map<string, string>();
  for (const part of (header ?? '').split(';')) {
    const i = part.indexOf('=');
    if (i <= 0) continue;
    const name = part.slice(0, i).trim();
    const value = part.slice(i + 1).trim();
    try {
      out.set(name, decodeURIComponent(value));
    } catch {
      out.set(name, value);
    }
  }
  return out;
}

export function sessionCookie(token: string, secure: boolean): string {
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}${secure ? '; Secure' : ''}`;
}

export function clearedSessionCookie(secure: boolean): string {
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure ? '; Secure' : ''}`;
}

/** A one-time code printed at first start: whoever sets the passcode must have read the server's log. */
export function makeSetupCode(): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = crypto.randomBytes(12);
  const chars = [...bytes].map((b) => alphabet[b % alphabet.length]);
  return `${chars.slice(0, 4).join('')}-${chars.slice(4, 8).join('')}-${chars.slice(8, 12).join('')}`;
}

/**
 * What failed sign-ins from `ip` are counted under: an IPv4 address as it is, an IPv6 address by
 * its /64 network. One machine on IPv6 is usually given a whole /64, so counting single addresses
 * would let it try again from billions of them.
 */
export function addressKey(ip: string): string {
  const bare = ip.split('%')[0].toLowerCase();
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(bare);
  if (mapped) return mapped[1];
  if (!net.isIPv6(bare)) return ip;
  const groups = (part: string) => (part ? part.split(':').flatMap((g) => (g.includes('.') ? ['0', '0'] : [g])) : []);
  const [head, tail] = bare.includes('::') ? bare.split('::') : [bare, null];
  const headGroups = groups(head);
  const full = tail === null ? headGroups : [...headGroups, ...Array(8 - headGroups.length - groups(tail).length).fill('0'), ...groups(tail)];
  return `${full
    .slice(0, 4)
    .map((g) => parseInt(g, 16).toString(16))
    .join(':')}::/64`;
}

/** Counts failures per key in a sliding window. */
export class FailureLimiter {
  private readonly hits = new Map<string, number[]>();

  constructor(
    private readonly max: number,
    private readonly windowMs: number
  ) {}

  /** Milliseconds until `key` may try again; 0 when it may try now. */
  retryAfter(key: string, now = Date.now()): number {
    const recent = (this.hits.get(key) ?? []).filter((t) => now - t < this.windowMs);
    if (recent.length) this.hits.set(key, recent);
    else this.hits.delete(key);
    return recent.length >= this.max ? this.windowMs - (now - recent[0]) : 0;
  }

  fail(key: string, now = Date.now()): void {
    this.hits.set(key, [...(this.hits.get(key) ?? []).filter((t) => now - t < this.windowMs), now]);
    if (this.hits.size > 10_000) this.hits.delete(this.hits.keys().next().value as string);
  }

  clear(key: string): void {
    this.hits.delete(key);
  }

  /** Takes back the newest failure, for an attempt that turned out to succeed. */
  forgetOne(key: string): void {
    this.hits.get(key)?.pop();
  }
}
