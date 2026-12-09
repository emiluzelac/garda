import dns from 'node:dns/promises';
import net from 'node:net';
import { normalizeDomain } from '../core/scanners/dns.ts';

export interface SafeResolvedTarget {
  url: URL;
  /** Hostname without IPv6 brackets. */
  hostname: string;
  resolvedIp: string;
  family: 4 | 6;
  /** Every address the name resolved to. */
  addresses: string[];
}

export class TargetRejectedError extends Error {}

/** Web ports a target may use unless GARDA_ALLOWED_PORTS widens the list. */
const DEFAULT_PORTS = [80, 443, 8080, 8443];

export function allowedPorts(): number[] {
  const extra = (process.env.GARDA_ALLOWED_PORTS ?? '')
    .split(',')
    .map((p) => Number(p.trim()))
    .filter((p) => Number.isInteger(p) && p > 0 && p < 65536);
  return [...new Set([...DEFAULT_PORTS, ...extra])];
}

/**
 * The sites Website and Domain scans may reach when GARDA_ALLOWED_HOSTS is set: each domain in the
 * comma-separated list and every subdomain of it. Null when the setting is empty, which leaves every
 * public site open. A leading "*." is read as the domain itself; anything that is not a domain
 * name is an error, so a typo cannot quietly narrow or widen the list.
 */
export function allowedHosts(): string[] | null {
  const entries = (process.env.GARDA_ALLOWED_HOSTS ?? '')
    .split(',')
    .map((h) => h.trim())
    .filter(Boolean);
  if (entries.length === 0) return null;
  const domains = entries.map((entry) => {
    try {
      return normalizeDomain(entry.replace(/^\*\./, ''));
    } catch {
      throw new Error(`GARDA_ALLOWED_HOSTS lists "${entry.slice(0, 100)}", which is not a domain name.`);
    }
  });
  return [...new Set(domains)];
}

/** True when `host` is on the list or a subdomain of a name on it. With a list, an IP address never is. */
export function hostAllowed(host: string, list: string[] | null = allowedHosts()): boolean {
  if (!list) return true;
  const name = host
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.+$/, '');
  return !net.isIP(name) && list.some((d) => name === d || name.endsWith(`.${d}`));
}

/** Refuses a host GARDA_ALLOWED_HOSTS leaves out, naming the sites this server may scan. */
export function assertHostAllowed(host: string): void {
  const list = allowedHosts();
  if (list && !hostAllowed(host, list)) {
    const name = host
      .toLowerCase()
      .replace(/^\[|\]$/g, '')
      .replace(/\.+$/, '');
    throw new TargetRejectedError(`This server scans only ${list.join(', ')} and their subdomains. ${name} is not one of them.`);
  }
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const val = Number.parseInt(part, 10);
    if (val > 255) return null;
    num = (num << 8) | val;
  }
  return num >>> 0;
}

function inIpv4Cidr(ipInt: number, base: string, prefixLen: number): boolean {
  const baseInt = ipv4ToInt(base) as number;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

const BLOCKED_V4: Array<[string, number]> = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

/** Expands an IPv6 address to eight 16-bit groups; null if it is not one. */
function ipv6Groups(ip: string): number[] | null {
  let addr = ip;
  let tail: number[] = [];
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(addr);
  if (v4) {
    const n = ipv4ToInt(v4[1]);
    if (n === null) return null;
    tail = [n >>> 16, n & 0xffff];
    addr = addr.slice(0, -v4[1].length) + '0:0';
  }
  const halves = addr.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - rest.length;
  if (halves.length === 1 && missing !== 0) return null;
  const groups = [...head, ...Array(Math.max(0, missing)).fill('0'), ...rest].map((g) => Number.parseInt(g, 16));
  if (groups.length !== 8 || groups.some((g) => !Number.isFinite(g) || g < 0 || g > 0xffff)) return null;
  if (tail.length) {
    groups[6] = tail[0];
    groups[7] = tail[1];
  }
  return groups;
}

function embeddedV4(groups: number[], highIndex: number): string {
  const hi = groups[highIndex];
  const lo = groups[highIndex + 1];
  return `${hi >>> 8}.${hi & 0xff}.${lo >>> 8}.${lo & 0xff}`;
}

/** True for loopback, private, link-local, metadata, documentation and other non-public ranges. */
export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = rawIp
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/%.*$/, '');
  const version = net.isIP(ip);
  if (version === 0) return true;
  if (version === 4) {
    const n = ipv4ToInt(ip);
    return n === null || BLOCKED_V4.some(([base, len]) => inIpv4Cidr(n, base, len));
  }
  const g = ipv6Groups(ip);
  if (!g) return true;
  const allZeroUntil = (end: number) => g.slice(0, end).every((x) => x === 0);
  if (allZeroUntil(8)) return true; // ::
  if (allZeroUntil(7) && g[7] === 1) return true; // ::1
  if (allZeroUntil(5) && g[5] === 0xffff) return isPrivateOrReservedIp(embeddedV4(g, 6)); // ::ffff:a.b.c.d
  if (allZeroUntil(6)) return isPrivateOrReservedIp(embeddedV4(g, 6)); // ::a.b.c.d (deprecated)
  if (g[0] === 0x64 && g[1] === 0xff9b) return isPrivateOrReservedIp(embeddedV4(g, 6)); // NAT64 64:ff9b::/96 and /48
  if (g[0] === 0x2002) return isPrivateOrReservedIp(embeddedV4(g, 1)); // 6to4
  if (g[0] === 0x2001 && g[1] === 0) return true; // Teredo
  if (g[0] === 0x2001 && g[1] === 0xdb8) return true; // documentation
  if ((g[0] & 0xfe00) === 0xfc00) return true; // unique local
  if ((g[0] & 0xffc0) === 0xfe80) return true; // link-local
  if ((g[0] & 0xff00) === 0xff00) return true; // multicast
  if (g[0] === 0x100 && allZeroUntil(0) && g[1] === 0 && g[2] === 0 && g[3] === 0) return true; // discard 100::/64
  return false;
}

/** Parses and checks a target URL without touching the network. */
export function normalizeAndValidateTargetUrl(rawInput: string): URL {
  const trimmed = rawInput.trim();
  if (!trimmed) throw new TargetRejectedError('Enter a URL to scan.');
  if (trimmed.length > 2048) throw new TargetRejectedError('The URL is too long.');
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new TargetRejectedError('Enter a valid http:// or https:// URL.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new TargetRejectedError('Only http:// and https:// targets can be scanned.');
  }
  if (parsed.username || parsed.password) throw new TargetRejectedError('URLs with embedded credentials are not allowed.');

  const port = Number(parsed.port || (parsed.protocol === 'https:' ? 443 : 80));
  if (!allowedPorts().includes(port)) {
    throw new TargetRejectedError(`Port ${port} is not allowed. Allowed: ${allowedPorts().join(', ')} (set GARDA_ALLOWED_PORTS to add more).`);
  }

  // A trailing dot names the same host ("localhost." is localhost), so it is dropped before the checks.
  const host = parsed.hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.+$/, '');
  if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.home.arpa')) {
    throw new TargetRejectedError('Local and internal hostnames cannot be scanned.');
  }
  if (net.isIP(host) && isPrivateOrReservedIp(host)) {
    throw new TargetRejectedError('Private, loopback and metadata addresses cannot be scanned.');
  }
  if (!net.isIP(host) && !host.includes('.')) throw new TargetRejectedError('Enter a fully qualified hostname.');
  assertHostAllowed(host);
  return parsed;
}

/**
 * Resolves the target once and refuses it if ANY address is non-public, so a name that mixes a
 * public and a private address cannot slip through. Requests then connect to `resolvedIp` only.
 */
export async function resolveSafeTargetUrl(rawInput: string): Promise<SafeResolvedTarget> {
  const url = normalizeAndValidateTargetUrl(rawInput);
  const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (net.isIP(hostname)) {
    return { url, hostname, resolvedIp: hostname, family: net.isIPv6(hostname) ? 6 : 4, addresses: [hostname] };
  }
  let records: Array<{ address: string; family: number }>;
  try {
    records = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch {
    throw new TargetRejectedError(`${hostname} does not resolve.`);
  }
  if (records.length === 0) throw new TargetRejectedError(`${hostname} does not resolve.`);
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new TargetRejectedError(`${hostname} resolves to a private or internal address, which cannot be scanned.`);
    }
  }
  const preferred = records.find((r) => r.family === 4) ?? records[0];
  return {
    url,
    hostname,
    resolvedIp: preferred.address,
    family: preferred.family === 6 ? 6 : 4,
    addresses: records.map((r) => r.address),
  };
}
