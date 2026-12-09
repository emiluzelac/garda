/** Parsers for the listening-socket tables each operating system prints. */

export interface Listener {
  addr: string;
  port: number;
  proc: string | null;
}

function splitHostPort(value: string, sep: ':' | '.'): { addr: string; port: number } | null {
  const i = value.lastIndexOf(sep);
  if (i <= 0) return null;
  const port = Number(value.slice(i + 1));
  if (!Number.isInteger(port) || port <= 0 || port > 65535) return null;
  return {
    addr: value
      .slice(0, i)
      .replace(/^\[|\]$/g, '')
      .replace(/%.*$/, ''),
    port,
  };
}

/** Parses `ss -tlnpH`, `netstat -tln`, macOS `netstat -anp tcp`, macOS `lsof` and Windows `netstat -ano`. */
export function parseListeners(raw: string, format: 'ss' | 'netstat-linux' | 'netstat-mac' | 'lsof' | 'netstat-win'): Listener[] {
  const out: Listener[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const t = line.trim();
    if (!t) continue;
    if (format === 'ss') {
      const parts = t.split(/\s+/);
      if (parts[0] !== 'LISTEN' || parts.length < 4) continue;
      const hp = splitHostPort(parts[3], ':');
      if (hp) out.push({ ...hp, proc: /users:\(\("([^"]+)"/.exec(t)?.[1] ?? null });
    } else if (format === 'netstat-linux') {
      const m = /^tcp6?\s+\d+\s+\d+\s+(\S+)\s+\S+\s+LISTEN/.exec(t);
      const hp = m ? splitHostPort(m[1], ':') : null;
      if (hp) out.push({ ...hp, proc: null });
    } else if (format === 'netstat-mac') {
      const m = /^tcp[46]*\s+\d+\s+\d+\s+(\S+)\s+\S+\s+LISTEN/.exec(t);
      const hp = m ? splitHostPort(m[1], '.') : null;
      if (hp) out.push({ ...hp, proc: null });
    } else if (format === 'lsof') {
      const m = /^(\S+)\s+\d+\s+\S+\s+\S+\s+IPv[46]\s+\S+\s+\S+\s+TCP\s+(\S+)\s+\(LISTEN\)/.exec(t);
      const hp = m ? splitHostPort(m[2], ':') : null;
      if (m && hp) out.push({ ...hp, proc: m[1].replace(/\\x20/g, ' ') });
    } else {
      const m = /^TCP\s+(\S+)\s+\S+\s+LISTENING\s+(\d+)/i.exec(t);
      const hp = m ? splitHostPort(m[1], ':') : null;
      if (m && hp) out.push({ ...hp, proc: `pid ${m[2]}` });
    }
  }
  return out;
}

export function isLoopback(addr: string): boolean {
  const a = addr.toLowerCase();
  return a === 'localhost' || a === '::1' || a.startsWith('127.') || a.startsWith('::ffff:127.');
}
