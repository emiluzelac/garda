/**
 * Garda's machine agent. One file, no dependencies beyond Node.js 20.10 or later.
 *
 * It inspects the machine it runs on (listening ports, firewall, SSH settings, disk encryption,
 * pending updates) and audits the dependency files under a folder against OSV.dev, recording
 * every command and request as a timed step. The scan streams to your Garda server as it runs.
 * Dependency files are read here: only package names and versions leave the machine (to OSV.dev
 * and deps.dev), never file contents.
 *
 *   GARDA_AGENT_TOKEN=garda_… node garda-agent.mjs [--dir PATH] [--server URL] [--out scan.json]
 */
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { ManifestError, parseManifest } from '../core/manifests.ts';
import { scanPath } from '../core/routes.ts';
import { auditPackages } from '../core/scanners/dependencies.ts';
import { abortReason, ScanRecorder, stage } from '../core/trace.ts';
import type { InventoryEntry, ScanRecord, Severity, Step } from '../core/types.ts';
import { isLoopback, type Listener, parseListeners } from './listeners.ts';
import { api, type Connection, Uploader } from './upload.ts';

/** Replaced with the server's address when the server hands this file out. */
const PRESET_SERVER = '__GARDA_SERVER_URL__';
const AGENT_VERSION = '1.0.0';

export const AGENT_STAGES = [
  stage(0, 'Scope', 'This machine'),
  stage(1, 'Inspect', 'Commands and configuration files read on this machine'),
  stage(2, 'Parse', 'Dependency files found under the folder'),
  stage(3, 'Resolve', 'Which published versions each range allows (deps.dev)'),
  stage(4, 'Query', 'Advisory lookups (OSV.dev)'),
  stage(5, 'Check', 'Host and dependency checks'),
];

const LANE = { scope: 0, inspect: 1, parse: 2, resolve: 3, query: 4, check: 5 };

interface Args {
  server: string;
  token: string;
  dir: string;
  out: string | null;
  upload: boolean;
}

function usage(message?: string): never {
  if (message) console.error(`garda-agent: ${message}\n`);
  console.error(
    [
      'Usage: GARDA_AGENT_TOKEN=garda_… node garda-agent.mjs [options]',
      '',
      '  --dir PATH      Folder whose dependency files to audit (default: the current folder)',
      '  --server URL    Your Garda server (default: the one this file came from)',
      '  --out FILE      Also save the scan as JSON (Garda can import it)',
      '  --no-upload     Run locally only; needs --out',
      '  --token TOKEN   Agent token (prefer the GARDA_AGENT_TOKEN variable: arguments show in ps)',
    ].join('\n')
  );
  process.exit(2);
}

function parseArgs(argv: string[]): Args {
  const out: Args = {
    server: PRESET_SERVER.startsWith('http') ? PRESET_SERVER : '',
    token: process.env.GARDA_AGENT_TOKEN ?? '',
    dir: process.cwd(),
    out: null,
    upload: true,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i] ?? usage(`${a} needs a value.`);
    if (a === '--server') out.server = next();
    else if (a === '--token') out.token = next();
    else if (a === '--dir') out.dir = path.resolve(next());
    else if (a === '--out') out.out = path.resolve(next());
    else if (a === '--no-upload') out.upload = false;
    else if (a === '--help' || a === '-h') usage();
    else usage(`Unknown option ${a}.`);
  }
  if (out.upload) {
    if (!out.server) usage('No server given. Pass --server https://your-garda-host.');
    if (!/^garda_[A-Za-z0-9_-]{20,}$/.test(out.token)) usage('No valid agent token. Create one in Garda under New scan → Machine.');
    out.server = out.server.replace(/\/+$/, '');
  } else if (!out.out) {
    usage('--no-upload needs --out FILE.');
  }
  return out;
}

interface CmdResult {
  ok: boolean;
  stdout: string;
  stderr: string;
}

/** Runs a command; `signal` (the scan's) ends it at once when the scan is stopped. */
function runCmd(cmd: string, args: string[], signal: AbortSignal, timeoutMs = 8000): Promise<CmdResult> {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024, windowsHide: true, signal }, (err, stdout, stderr) => {
      resolve({ ok: !err, stdout: String(stdout ?? ''), stderr: String(stderr ?? err?.message ?? '') });
    });
  });
}

// ----------------------------------------------------------------------------------------------
// Listening ports
// ----------------------------------------------------------------------------------------------

/** Ports that should not face a network without a deliberate decision. */
const SENSITIVE_PORTS = new Map<number, { service: string; severity: Severity; why: string }>([
  [21, { service: 'FTP', severity: 'high', why: 'FTP sends passwords and files unencrypted.' }],
  [23, { service: 'Telnet', severity: 'critical', why: 'Telnet sends the whole session, password included, unencrypted.' }],
  [139, { service: 'NetBIOS', severity: 'medium', why: 'File-sharing services are a common way in for worms and ransomware.' }],
  [445, { service: 'SMB file sharing', severity: 'medium', why: 'File-sharing services are a common way in for worms and ransomware.' }],
  [2375, { service: 'Docker API without TLS', severity: 'critical', why: 'Anyone who reaches it controls Docker, and with it the machine.' }],
  [2379, { service: 'etcd', severity: 'high', why: 'etcd often holds cluster secrets.' }],
  [3306, { service: 'MySQL', severity: 'high', why: 'Databases should be reached through the application, not directly.' }],
  [3389, { service: 'Remote Desktop', severity: 'medium', why: 'Remote Desktop is a frequent target for password guessing.' }],
  [5432, { service: 'PostgreSQL', severity: 'high', why: 'Databases should be reached through the application, not directly.' }],
  [5900, { service: 'VNC', severity: 'high', why: 'VNC often has weak or no authentication.' }],
  [5984, { service: 'CouchDB', severity: 'high', why: 'Databases should be reached through the application, not directly.' }],
  [6379, { service: 'Redis', severity: 'critical', why: 'Redis has no password by default, and an open instance can be turned into remote code execution.' }],
  [9200, { service: 'Elasticsearch', severity: 'high', why: 'Open search clusters are a common source of data leaks.' }],
  [11211, { service: 'Memcached', severity: 'high', why: 'Memcached has no authentication.' }],
  [27017, { service: 'MongoDB', severity: 'high', why: 'Open MongoDB instances are a common source of data leaks.' }],
]);

async function collectListeners(rec: ScanRecorder, parent: Step, platform: NodeJS.Platform): Promise<{ step: Step; listeners: Listener[] } | null> {
  const attempts: Array<{ cmd: string; args: string[]; format: Parameters<typeof parseListeners>[1] }> =
    platform === 'win32'
      ? [{ cmd: 'netstat', args: ['-ano'], format: 'netstat-win' }]
      : platform === 'darwin'
        ? [{ cmd: 'netstat', args: ['-anp', 'tcp'], format: 'netstat-mac' }]
        : [
            { cmd: 'ss', args: ['-tlnpH'], format: 'ss' },
            { cmd: 'netstat', args: ['-tln'], format: 'netstat-linux' },
          ];
  for (const a of attempts) {
    const step = rec.step({ parent, stage: LANE.inspect, kind: 'host', label: `${a.cmd} ${a.args.join(' ')}`, detail: 'Listening TCP ports' });
    const res = await runCmd(a.cmd, a.args, rec.signal);
    if (!res.ok && !res.stdout) {
      rec.end(step, 'error', { detail: res.stderr.split('\n')[0]?.slice(0, 200) || `${a.cmd} failed` });
      continue;
    }
    let listeners = parseListeners(res.stdout, a.format);
    if (platform === 'darwin') {
      // netstat has every port but no names; lsof names the ones this user owns.
      const names = await runCmd('lsof', ['-iTCP', '-sTCP:LISTEN', '-nP'], rec.signal);
      const byPort = new Map(parseListeners(names.stdout, 'lsof').map((l) => [l.port, l.proc]));
      listeners = listeners.map((l) => ({ ...l, proc: byPort.get(l.port) ?? null }));
    }
    if (platform === 'win32') {
      const tasks = await runCmd('tasklist', ['/fo', 'csv', '/nh'], rec.signal);
      const byPid = new Map<string, string>();
      for (const line of tasks.stdout.split(/\r?\n/)) {
        const m = /^"([^"]+)","(\d+)"/.exec(line.trim());
        if (m) byPid.set(m[2], m[1]);
      }
      listeners = listeners.map((l) => ({ ...l, proc: byPid.get(l.proc?.replace('pid ', '') ?? '') ?? l.proc }));
    }
    rec.end(step, 'ok', { detail: `${listeners.length} listening sockets` });
    return { step, listeners };
  }
  return null;
}

function checkListeners(rec: ScanRecorder, step: Step, hostname: string, listeners: Listener[]): void {
  // One check per port: IPv4 and IPv6 sockets for the same service are one exposure.
  const byPort = new Map<number, Listener[]>();
  for (const l of listeners) byPort.set(l.port, [...(byPort.get(l.port) ?? []), l]);
  for (const [port, socks] of [...byPort.entries()].sort((a, b) => a[0] - b[0])) {
    const exposed = socks.filter((s) => !isLoopback(s.addr));
    const proc = socks.find((s) => s.proc)?.proc ?? null;
    const who = proc ? ` (${proc})` : '';
    const addrs = [...new Set(socks.map((s) => s.addr || '*'))].join(', ');
    const sensitive = SENSITIVE_PORTS.get(port);
    if (exposed.length === 0) {
      rec.check({
        parent: step,
        name: `Port ${port}${who} listens on this machine only`,
        category: 'Network exposure',
        target: `${hostname}:${port}`,
        status: 'passed',
        note: addrs,
      });
    } else if (sensitive) {
      rec.check({
        parent: step,
        name: `${sensitive.service} on port ${port}${who} listens on ${addrs}`,
        category: 'Network exposure',
        target: `${hostname}:${port}`,
        status: 'failed',
        finding: {
          title: `${sensitive.service} (port ${port}) accepts connections from the network`,
          severity: sensitive.severity,
          category: 'Network exposure',
          description: `${sensitive.why} A firewall may still block it: Garda reads which address the service is bound to, not whether it can be reached from outside.`,
          evidence: `Port ${port}${who} is listening on ${addrs} on ${hostname}.`,
          remediation: `Bind it to 127.0.0.1 if only this machine uses it, or allow only the hosts that need it in the firewall.`,
          target: `${hostname}:${port}`,
        },
      });
    } else {
      rec.check({
        parent: step,
        name: `Port ${port}${who} listens on ${addrs}`,
        category: 'Network exposure',
        target: `${hostname}:${port}`,
        status: 'passed',
        note: port === 22 ? 'SSH; see the SSH configuration checks.' : 'Reachable from the network unless a firewall blocks it; not a port Garda flags.',
      });
    }
  }
}

// ----------------------------------------------------------------------------------------------
// Firewall, SSH, platform checks
// ----------------------------------------------------------------------------------------------

async function inspect(rec: ScanRecorder, parent: Step, label: string, cmd: string, args: string[]): Promise<{ step: Step; res: CmdResult }> {
  const step = rec.step({ parent, stage: LANE.inspect, kind: 'host', label: `${cmd.split('/').pop()} ${args.join(' ')}`.trim(), detail: label });
  const res = await runCmd(cmd, args, rec.signal);
  rec.end(step, res.ok || res.stdout ? 'ok' : 'error', res.ok || res.stdout ? undefined : { detail: res.stderr.split('\n')[0]?.slice(0, 200) });
  return { step, res };
}

async function readFileStep(rec: ScanRecorder, parent: Step, file: string, label: string): Promise<{ step: Step; text: string | null; error?: string }> {
  const step = rec.step({ parent, stage: LANE.inspect, kind: 'host', label: `Read ${file}`, detail: label });
  try {
    const text = await fs.readFile(file, 'utf8');
    rec.end(step, 'ok');
    return { step, text };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    const error = code === 'ENOENT' ? 'Not present.' : code === 'EACCES' ? 'Permission denied: run as root to read it.' : String((err as Error).message);
    rec.end(step, code === 'ENOENT' ? 'skipped' : 'error', { detail: error });
    return { step, text: null, error };
  }
}

/**
 * Debian and Ubuntu record a pending restart in /var/run/reboot-required, but only through a hook
 * that writes it: update-notifier's script, or a kernel hook such as unattended-upgrades'.
 */
async function writesRebootRequired(): Promise<boolean> {
  const notifier = await fs.access('/usr/share/update-notifier/notify-reboot-required').then(
    () => true,
    () => false
  );
  if (notifier) return true;
  const hooks = await fs.readdir('/etc/kernel/postinst.d').catch(() => [] as string[]);
  for (const name of hooks.slice(0, 50)) {
    const text = await fs.readFile(path.join('/etc/kernel/postinst.d', name), 'utf8').catch(() => '');
    if (text.includes('reboot-required')) return true;
  }
  return false;
}

async function checkFirewall(rec: ScanRecorder, parent: Step, hostname: string, platform: NodeJS.Platform): Promise<void> {
  const target = `${hostname} firewall`;
  if (platform === 'darwin') {
    const { step, res } = await inspect(rec, parent, 'Application Firewall', '/usr/libexec/ApplicationFirewall/socketfilterfw', ['--getglobalstate']);
    const on = /enabled|state = [12]/i.test(res.stdout);
    const off = /disabled|state = 0/i.test(res.stdout);
    if (!on && !off) {
      rec.check({ parent: step, name: 'macOS firewall', category: 'Firewall', target, status: 'not-checked', note: res.stderr.slice(0, 200) || 'Unrecognized answer.' });
      return;
    }
    rec.check({
      parent: step,
      name: on ? 'macOS firewall is on' : 'macOS firewall is off',
      category: 'Firewall',
      target,
      status: on ? 'passed' : 'failed',
      finding: on
        ? undefined
        : {
            title: `The macOS firewall is off on ${hostname}`,
            severity: 'medium',
            category: 'Firewall',
            description: 'Any app that opens a port can be reached by other devices on the same network, including public Wi-Fi.',
            evidence: res.stdout.trim(),
            remediation: 'Turn it on in System Settings → Network → Firewall.',
            target,
          },
    });
    return;
  }

  if (platform === 'win32') {
    const { step, res } = await inspect(rec, parent, 'Windows Defender Firewall profiles', 'netsh', ['advfirewall', 'show', 'allprofiles', 'state']);
    const profiles = [...res.stdout.matchAll(/^(\w+) Profile Settings:[\s\S]*?^State\s+(ON|OFF)/gim)].map((m) => ({ name: m[1], on: m[2].toUpperCase() === 'ON' }));
    if (profiles.length === 0) {
      rec.check({
        parent: step,
        name: 'Windows Defender Firewall',
        category: 'Firewall',
        target,
        status: 'not-checked',
        note: 'Could not read the profile states (non-English Windows prints them differently).',
      });
      return;
    }
    const off = profiles.filter((p) => !p.on).map((p) => p.name);
    rec.check({
      parent: step,
      name: off.length ? `Windows Defender Firewall is off for ${off.join(', ')}` : 'Windows Defender Firewall is on for every profile',
      category: 'Firewall',
      target,
      status: off.length ? 'failed' : 'passed',
      finding: off.length
        ? {
            title: `Windows Defender Firewall is off for the ${off.join(', ')} profile${off.length > 1 ? 's' : ''}`,
            severity: off.some((p) => /public/i.test(p)) ? 'high' : 'medium',
            category: 'Firewall',
            description: 'With a profile off, every listening service is reachable on networks of that type.',
            evidence: profiles.map((p) => `${p.name}: ${p.on ? 'ON' : 'OFF'}`).join(', '),
            remediation: 'Turn the firewall on for every profile in Windows Security → Firewall & network protection.',
            target,
          }
        : undefined,
    });
    return;
  }

  // Linux: a firewall service, or (as root) the ruleset itself.
  const { step, res } = await inspect(rec, parent, 'Firewall services', 'systemctl', ['is-active', 'ufw', 'firewalld', 'nftables']);
  const states = res.stdout.trim().split(/\s+/);
  const active = ['ufw', 'firewalld', 'nftables'].filter((_, i) => states[i] === 'active');
  if (active.length) {
    rec.check({ parent: step, name: `Firewall service active: ${active.join(', ')}`, category: 'Firewall', target, status: 'passed' });
    return;
  }
  if (process.getuid?.() === 0) {
    const nft = await inspect(rec, parent, 'Loaded nftables rules', 'nft', ['list', 'ruleset']);
    const ipt = nft.res.stdout ? null : await inspect(rec, parent, 'Loaded iptables rules', 'iptables', ['-S', 'INPUT']);
    const filtering = /hook input[^\n]*policy drop/i.test(nft.res.stdout) || /^-P INPUT (DROP|REJECT)/m.test(ipt?.res.stdout ?? '');
    rec.check({
      parent: ipt?.step ?? nft.step,
      name: filtering ? 'Incoming connections are filtered (input policy drop)' : 'No rule drops incoming connections by default',
      category: 'Firewall',
      target,
      status: filtering ? 'passed' : 'failed',
      finding: filtering
        ? undefined
        : {
            title: `${hostname} accepts incoming connections on every listening port`,
            severity: 'medium',
            category: 'Firewall',
            description: 'No firewall service is active and the loaded rules do not drop unsolicited incoming traffic.',
            evidence: 'systemctl reports ufw, firewalld and nftables inactive; no input chain with policy drop was found.',
            remediation: 'Enable ufw (sudo ufw default deny incoming && sudo ufw allow ssh && sudo ufw enable) or an nftables input policy of drop.',
            target,
          },
    });
    return;
  }
  rec.check({
    parent: step,
    name: 'Firewall',
    category: 'Firewall',
    target,
    status: 'not-checked',
    note: 'No firewall service (ufw, firewalld, nftables) is active, but rules can be loaded other ways. Run the agent as root to read them.',
  });
}

/**
 * sshd uses the first value it reads for a keyword, with Include files read where they appear.
 * A value read after an included file this user cannot open may be overridden by that file, so it
 * is marked uncertain instead of guessed.
 */
interface SshdValue {
  value: string;
  certain: boolean;
}

async function readSshdConfig(
  rec: ScanRecorder,
  parent: Step
): Promise<{ step: Step; get: (key: string, fallback: string) => SshdValue & { set: boolean }; unreadable: string[] } | null> {
  const main = await readFileStep(rec, parent, '/etc/ssh/sshd_config', 'OpenSSH server settings');
  if (main.text === null) return null;
  const values = new Map<string, SshdValue>();
  const unreadable: string[] = [];
  let blind = false;
  let stop = false;
  const take = (line: string) => {
    const t = line.trim();
    if (stop || !t || t.startsWith('#')) return;
    if (/^Match\s/i.test(t)) {
      stop = true;
      return;
    }
    const m = /^(\S+)\s+(.+)$/.exec(t);
    if (!m) return;
    const key = m[1].toLowerCase();
    if (!values.has(key)) values.set(key, { value: m[2].trim().toLowerCase(), certain: !blind });
  };
  for (const line of main.text.split(/\r?\n/)) {
    const inc = /^\s*Include\s+(.+)$/i.exec(line);
    if (!inc) {
      take(line);
      continue;
    }
    for (const pattern of inc[1].trim().split(/\s+/)) {
      const full = pattern.startsWith('/') ? pattern : `/etc/ssh/${pattern}`;
      const dir = path.dirname(full);
      const glob = new RegExp(
        `^${path
          .basename(full)
          .replace(/[.+^${}()|[\]\\]/g, '\\$&')
          .replace(/\*/g, '.*')
          .replace(/\?/g, '.')}$`
      );
      const names = (await fs.readdir(dir).catch(() => [] as string[])).filter((n) => glob.test(n)).sort();
      for (const n of names) {
        const file = path.join(dir, n);
        const text = await fs.readFile(file, 'utf8').catch(() => null);
        if (text === null) {
          unreadable.push(file);
          blind = true;
          continue;
        }
        for (const l of text.split(/\r?\n/)) take(l);
      }
    }
  }
  const get = (key: string, fallback: string) => {
    const v = values.get(key);
    return v ? { ...v, set: true } : { value: fallback, certain: !blind, set: false };
  };
  return { step: main.step, get, unreadable };
}

async function checkSsh(rec: ScanRecorder, parent: Step, hostname: string, sshExposed: boolean): Promise<void> {
  const cfg = await readSshdConfig(rec, parent);
  if (!cfg) return;
  const target = '/etc/ssh/sshd_config';
  const blindNote = `${cfg.unreadable.join(', ')} can only be read as root and may change this setting. Run the agent with sudo to check it.`;
  const root = cfg.get('permitrootlogin', 'prohibit-password');
  if (!root.certain) {
    rec.check({ parent: cfg.step, name: 'SSH root login', category: 'SSH', target, status: 'not-checked', note: blindNote });
  } else {
    rec.check({
      parent: cfg.step,
      name: root.value === 'yes' ? 'SSH allows root to sign in with a password' : `SSH root login: ${root.value}`,
      category: 'SSH',
      target,
      status: root.value === 'yes' ? 'failed' : 'passed',
      note: root.set ? undefined : 'Not set; OpenSSH defaults to prohibit-password.',
      finding:
        root.value === 'yes'
          ? {
              title: `SSH on ${hostname} lets root sign in with a password`,
              severity: sshExposed ? 'high' : 'medium',
              category: 'SSH',
              description: 'Password guessing against root is the most common attack on SSH; a correct guess owns the machine.',
              evidence: 'PermitRootLogin yes',
              remediation: 'Set PermitRootLogin no (or prohibit-password) and reload sshd.',
              target,
            }
          : undefined,
    });
  }
  const pw = cfg.get('passwordauthentication', 'yes');
  if (!sshExposed) {
    rec.check({ parent: cfg.step, name: 'SSH password logins', category: 'SSH', target, status: 'passed', note: 'sshd is not listening on a network address.' });
    return;
  }
  if (!pw.certain) {
    rec.check({ parent: cfg.step, name: 'SSH password logins', category: 'SSH', target, status: 'not-checked', note: blindNote });
    return;
  }
  rec.check({
    parent: cfg.step,
    name: pw.value === 'no' ? 'SSH accepts keys only' : 'SSH accepts passwords from the network',
    category: 'SSH',
    target,
    status: pw.value === 'no' ? 'passed' : 'failed',
    note: pw.set ? undefined : 'Not set; OpenSSH defaults to yes.',
    finding:
      pw.value === 'no'
        ? undefined
        : {
            title: `SSH on ${hostname} accepts password logins from the network`,
            severity: 'low',
            category: 'SSH',
            description: 'Password logins can be guessed; keys cannot.',
            evidence: pw.set ? `PasswordAuthentication ${pw.value}` : 'PasswordAuthentication is not set (default yes), and sshd listens on a network address.',
            remediation: 'Set PasswordAuthentication no once every user has a key, and reload sshd.',
            target,
          },
  });
}

async function checkMac(rec: ScanRecorder, parent: Step, hostname: string): Promise<void> {
  const fv = await inspect(rec, parent, 'FileVault disk encryption', 'fdesetup', ['status']);
  if (/FileVault is (On|Off)/.test(fv.res.stdout)) {
    const on = /FileVault is On/.test(fv.res.stdout);
    rec.check({
      parent: fv.step,
      name: on ? 'FileVault is on' : 'FileVault is off',
      category: 'Disk encryption',
      target: hostname,
      status: on ? 'passed' : 'failed',
      finding: on
        ? undefined
        : {
            title: `The disk of ${hostname} is not encrypted`,
            severity: 'high',
            category: 'Disk encryption',
            description: 'Anyone who gets hold of the Mac can read every file on it without the password.',
            evidence: fv.res.stdout.trim(),
            remediation: 'Turn on FileVault in System Settings → Privacy & Security.',
            target: hostname,
          },
    });
  } else {
    rec.check({ parent: fv.step, name: 'FileVault', category: 'Disk encryption', target: hostname, status: 'not-checked', note: fv.res.stderr.slice(0, 200) });
  }
  const sip = await inspect(rec, parent, 'System Integrity Protection', 'csrutil', ['status']);
  const sipOn = /status:\s*enabled/i.test(sip.res.stdout);
  const sipKnown = /status:\s*(enabled|disabled)/i.test(sip.res.stdout);
  rec.check({
    parent: sip.step,
    name: !sipKnown ? 'System Integrity Protection' : sipOn ? 'System Integrity Protection is on' : 'System Integrity Protection is off',
    category: 'System integrity',
    target: hostname,
    status: !sipKnown ? 'not-checked' : sipOn ? 'passed' : 'failed',
    finding:
      sipKnown && !sipOn
        ? {
            title: `System Integrity Protection is off on ${hostname}`,
            severity: 'high',
            category: 'System integrity',
            description: 'Without it, malware running as an administrator can change protected system files and hide there.',
            evidence: sip.res.stdout.trim(),
            remediation: 'Restart into Recovery and run csrutil enable.',
            target: hostname,
          }
        : undefined,
  });
  const gk = await inspect(rec, parent, 'Gatekeeper', 'spctl', ['--status']);
  const gkOn = /assessments enabled/i.test(gk.res.stdout + gk.res.stderr);
  const gkKnown = /assessments (enabled|disabled)/i.test(gk.res.stdout + gk.res.stderr);
  rec.check({
    parent: gk.step,
    name: !gkKnown ? 'Gatekeeper' : gkOn ? 'Gatekeeper checks downloaded apps' : 'Gatekeeper is off',
    category: 'System integrity',
    target: hostname,
    status: !gkKnown ? 'not-checked' : gkOn ? 'passed' : 'failed',
    finding:
      gkKnown && !gkOn
        ? {
            title: `Gatekeeper is off on ${hostname}`,
            severity: 'medium',
            category: 'System integrity',
            description: 'Apps from anywhere open without a check of their signature or notarization.',
            evidence: (gk.res.stdout + gk.res.stderr).trim(),
            remediation: 'Run sudo spctl --master-enable.',
            target: hostname,
          }
        : undefined,
  });
}

async function checkLinux(rec: ScanRecorder, parent: Step, hostname: string): Promise<void> {
  const blk = await inspect(rec, parent, 'Block devices', 'lsblk', ['-rno', 'TYPE,MOUNTPOINT']);
  if (blk.res.stdout) {
    const crypt = /^crypt\b/m.test(blk.res.stdout);
    rec.check({
      parent: blk.step,
      name: crypt ? 'An encrypted volume (LUKS) is in use' : 'No encrypted volume found',
      category: 'Disk encryption',
      target: hostname,
      status: crypt ? 'passed' : 'failed',
      finding: crypt
        ? undefined
        : {
            title: `No disk encryption found on ${hostname}`,
            severity: 'low',
            category: 'Disk encryption',
            description: 'Anyone with the disk can read it. A server in a locked room may accept this; a laptop should not.',
            evidence: 'lsblk lists no volume of type crypt.',
            remediation: 'Use LUKS full-disk encryption when the machine is next installed.',
            target: hostname,
          },
    });
  }
  const reboot = await readFileStep(rec, parent, '/var/run/reboot-required', 'Updates waiting for a restart');
  if (reboot.text !== null) {
    const pkgs = await fs.readFile('/var/run/reboot-required.pkgs', 'utf8').catch(() => '');
    rec.check({
      parent: reboot.step,
      name: 'Installed updates are waiting for a restart',
      category: 'Updates',
      target: hostname,
      status: 'failed',
      finding: {
        title: `${hostname} needs a restart to finish installing updates`,
        severity: 'low',
        category: 'Updates',
        description: 'Until the restart, the old versions of the updated packages (often the kernel) keep running.',
        evidence: pkgs.trim() ? `Packages: ${[...new Set(pkgs.trim().split(/\s+/))].slice(0, 12).join(', ')}` : '/var/run/reboot-required exists.',
        remediation: 'Restart the machine at a convenient time.',
        target: hostname,
      },
    });
  } else if (reboot.error === 'Not present.') {
    // The file's absence means nothing unless something on this machine would have written it.
    if (await writesRebootRequired()) rec.check({ parent: reboot.step, name: 'No restart pending for updates', category: 'Updates', target: hostname, status: 'passed' });
    else
      rec.check({
        parent: reboot.step,
        name: 'Updates waiting for a restart',
        category: 'Updates',
        target: hostname,
        status: 'not-checked',
        note: 'Nothing on this machine writes /var/run/reboot-required, so a pending restart cannot be seen. Debian and Ubuntu write it with update-notifier or unattended-upgrades.',
      });
  }
  const apt = await readFileStep(rec, parent, '/etc/apt/apt.conf.d/20auto-upgrades', 'Automatic security updates (Debian, Ubuntu)');
  if (apt.text !== null) {
    const on = /APT::Periodic::Unattended-Upgrade\s+"1"/.test(apt.text);
    rec.check({
      parent: apt.step,
      name: on ? 'Security updates install automatically' : 'Automatic security updates are turned off',
      category: 'Updates',
      target: hostname,
      status: on ? 'passed' : 'failed',
      finding: on
        ? undefined
        : {
            title: `${hostname} does not install security updates automatically`,
            severity: 'low',
            category: 'Updates',
            description: 'Fixes for known vulnerabilities wait until someone installs them by hand.',
            evidence: apt.text.trim().slice(0, 300),
            remediation: 'Run sudo dpkg-reconfigure -plow unattended-upgrades.',
            target: hostname,
          },
    });
  }
}

async function checkWindows(rec: ScanRecorder, parent: Step, hostname: string): Promise<void> {
  const def = await inspect(rec, parent, 'Microsoft Defender', 'powershell', ['-NoProfile', '-NonInteractive', '-Command', '(Get-MpComputerStatus).RealTimeProtectionEnabled']);
  const v = def.res.stdout.trim();
  if (v === 'True' || v === 'False') {
    rec.check({
      parent: def.step,
      name: v === 'True' ? 'Defender real-time protection is on' : 'Defender real-time protection is off',
      category: 'Malware protection',
      target: hostname,
      status: v === 'True' ? 'passed' : 'failed',
      finding:
        v === 'True'
          ? undefined
          : {
              title: `Real-time malware protection is off on ${hostname}`,
              severity: 'high',
              category: 'Malware protection',
              description: 'Files are not scanned as they are opened or downloaded.',
              evidence: 'Get-MpComputerStatus: RealTimeProtectionEnabled = False',
              remediation: 'Turn on real-time protection in Windows Security, or check that another antivirus product is active.',
              target: hostname,
            },
    });
  } else {
    rec.check({
      parent: def.step,
      name: 'Defender real-time protection',
      category: 'Malware protection',
      target: hostname,
      status: 'not-checked',
      note: 'Get-MpComputerStatus gave no answer (another antivirus product may be active).',
    });
  }
  const bl = await inspect(rec, parent, 'BitLocker', 'manage-bde', ['-status', 'C:']);
  const on = /Protection Status:\s*Protection On/i.test(bl.res.stdout);
  const off = /Protection Status:\s*Protection Off/i.test(bl.res.stdout);
  rec.check({
    parent: bl.step,
    name: on ? 'BitLocker protects C:' : off ? 'BitLocker is off on C:' : 'BitLocker',
    category: 'Disk encryption',
    target: `${hostname} C:`,
    status: on ? 'passed' : off ? 'failed' : 'not-checked',
    note: on || off ? undefined : 'manage-bde needs an administrator prompt.',
    finding: off
      ? {
          title: `The system drive of ${hostname} is not encrypted`,
          severity: 'high',
          category: 'Disk encryption',
          description: 'Anyone who gets hold of the machine can read every file on it.',
          evidence: 'manage-bde: Protection Off',
          remediation: 'Turn on BitLocker (or Device Encryption) for C:.',
          target: `${hostname} C:`,
        }
      : undefined,
  });
}

// ----------------------------------------------------------------------------------------------
// Dependency files
// ----------------------------------------------------------------------------------------------

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'vendor',
  'target',
  'dist',
  'build',
  '.venv',
  'venv',
  '__pycache__',
  '.next',
  '.cache',
  'coverage',
  '.tox',
  '.terraform',
  'Library',
]);
const DEP_FILES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lock',
  'package.json',
  'Pipfile.lock',
  'poetry.lock',
  'uv.lock',
  'go.mod',
  'Cargo.lock',
  'Cargo.toml',
  'Gemfile.lock',
  'composer.lock',
]);
const NPM_LOCKS = ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock'];

export async function findDependencyFiles(root: string, maxDepth = 4, maxFiles = 25): Promise<{ files: string[]; truncated: boolean }> {
  const found: string[] = [];
  let visited = 0;
  let truncated = false;
  async function walk(dir: string, depth: number): Promise<void> {
    if (found.length >= maxFiles || visited > 20_000) {
      truncated = true;
      return;
    }
    const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => []);
    visited += entries.length;
    const names = new Set(entries.filter((e) => e.isFile()).map((e) => e.name));
    for (const name of [...names].sort()) {
      const isReq = /^requirements[\w.-]*\.(txt|in)$/i.test(name);
      if (!DEP_FILES.has(name) && !isReq) continue;
      // A lockfile pins what the manifest beside it only allows.
      if (name === 'package.json' && NPM_LOCKS.some((l) => names.has(l))) continue;
      if (name === 'Cargo.toml' && names.has('Cargo.lock')) continue;
      if (found.length < maxFiles) found.push(path.join(dir, name));
      else truncated = true;
    }
    if (depth >= maxDepth) return;
    for (const e of entries) {
      if (e.isDirectory() && !e.name.startsWith('.') && !SKIP_DIRS.has(e.name)) await walk(path.join(dir, e.name), depth + 1);
    }
  }
  await walk(root, 0);
  return { files: found, truncated };
}

async function auditDirectory(rec: ScanRecorder, parent: Step, dir: string): Promise<InventoryEntry[]> {
  const walkStep = rec.step({
    parent,
    stage: LANE.inspect,
    kind: 'host',
    label: `Look for dependency files under ${dir}`,
    detail: 'Four folders deep; node_modules, .git, vendor and build output skipped',
  });
  const { files, truncated } = await findDependencyFiles(dir);
  rec.end(walkStep, 'ok', { detail: `${files.length} found${truncated ? ' (stopped at the limit)' : ''}` });
  if (files.length === 0) {
    rec.check({
      parent: walkStep,
      name: 'Dependencies: no dependency files found',
      category: 'Dependencies',
      target: dir,
      status: 'not-checked',
      note: 'Pass --dir to point the agent at a project.',
    });
    return [];
  }
  const inventory: InventoryEntry[] = [];
  for (const file of files) {
    const rel = path.relative(dir, file) || path.basename(file);
    const parseStep = rec.step({ parent: walkStep, stage: LANE.parse, kind: 'parse', label: `Parse ${rel}` });
    try {
      const stat = await fs.stat(file);
      if (stat.size > 8 * 1024 * 1024) throw new ManifestError('Larger than 8 MB; skipped.');
      const manifest = parseManifest(path.basename(file), await fs.readFile(file, 'utf8'));
      rec.end(parseStep, 'ok', { detail: `${manifest.format}, ${manifest.packages.length} packages` });
      if (manifest.packages.length === 0) continue;
      inventory.push(...(await auditPackages(rec, parseStep, manifest, { parse: LANE.parse, resolve: LANE.resolve, query: LANE.query, check: LANE.check }, rel)));
    } catch (err) {
      if (rec.signal.aborted) throw err;
      rec.end(parseStep, 'error', { detail: err instanceof Error ? err.message : String(err) });
    }
  }
  return inventory;
}

// ----------------------------------------------------------------------------------------------

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const platform = os.platform();
  const hostname = os.hostname();
  const osLabel = `${platform === 'darwin' ? 'macOS' : platform === 'win32' ? 'Windows' : platform === 'linux' ? 'Linux' : platform} ${os.release()} (${os.arch()})`;

  // Aborted by Ctrl-C, or when the server answers that the scan was stopped in Garda.
  const stopScan = new AbortController();
  let scanId = `agent-local-${Date.now().toString(36)}`;
  let uploader: Uploader | null = null;
  if (args.upload) {
    const conn: Connection = { server: args.server, token: args.token, userAgent: `garda-agent/${AGENT_VERSION}` };
    const created = await api<{ scanId: string }>(conn, '/api/agent/scans', { hostname, platform, arch: os.arch(), release: os.release(), agentVersion: AGENT_VERSION });
    scanId = created.scanId;
    uploader = new Uploader(conn, scanId, (reason) => stopScan.abort(reason));
    uploader.start();
  }

  console.log(`Garda agent ${AGENT_VERSION}: scanning ${hostname}, ${osLabel}`);
  const rec = new ScanRecorder({
    id: scanId,
    sourceType: 'agent',
    sourceTarget: hostname,
    ranOn: 'agent',
    stages: AGENT_STAGES,
    title: hostname,
    subtitle: `Machine agent · ${osLabel}`,
    description: `Ran on ${hostname} as ${os.userInfo().username}${process.getuid?.() === 0 ? ' (root)' : ''}; dependency files under ${args.dir}.`,
    // The recorder's own end event is not sent: the one sent below carries the inventory too.
    onEvent: (e) => {
      if (e.type !== 'end') uploader?.push(e);
    },
    signal: stopScan.signal,
    deadlineMs: 5 * 60_000,
  });

  const sigint = () => stopScan.abort(new Error('Stopped with Ctrl-C.'));
  process.once('SIGINT', sigint);

  let scan: ScanRecord;
  try {
    const root = rec.step({ parent: null, stage: LANE.scope, kind: 'scope', label: hostname, target: osLabel });
    const ports = await collectListeners(rec, root, platform);
    if (ports) checkListeners(rec, ports.step, hostname, ports.listeners);
    else
      rec.check({ parent: root, name: 'Listening ports', category: 'Network exposure', target: hostname, status: 'not-checked', note: 'Neither ss nor netstat gave an answer.' });
    await checkFirewall(rec, root, hostname, platform);
    if (platform !== 'win32') {
      const sshExposed = Boolean(ports?.listeners.some((l) => l.port === 22 && !isLoopback(l.addr)));
      await checkSsh(rec, root, hostname, sshExposed);
    }
    if (platform === 'darwin') await checkMac(rec, root, hostname);
    else if (platform === 'linux') await checkLinux(rec, root, hostname);
    else if (platform === 'win32') await checkWindows(rec, root, hostname);
    const inventory = await auditDirectory(rec, root, args.dir);
    rec.end(root, 'ok');
    scan = { ...rec.finish(), inventory };
  } catch (err) {
    // A stopped scan can fail with whatever the interrupted command or request threw; the reason it stopped is the better message.
    scan = rec.fail(rec.signal.aborted ? abortReason(rec.signal) : err);
  }
  process.removeListener('SIGINT', sigint);

  if (uploader) {
    // The end event carries the inventory too.
    uploader.push({ type: 'end', scan });
    await uploader.stop();
  }
  if (args.out) await fs.writeFile(args.out, JSON.stringify(scan, null, 2), { mode: 0o600 });

  const counts = { critical: 0, high: 0, medium: 0, low: 0 } as Record<Severity, number>;
  for (const f of scan.findings) counts[f.severity] += 1;
  // Stop can come after the scan's last event; then the server refuses the final upload, and Garda keeps what it had.
  const ended = uploader?.stopped ? `Stopped: ${uploader.stopped.message}` : scan.status === 'finished' ? 'Done' : `Stopped: ${scan.error}`;
  console.log(
    `${ended} in ${(scan.durationMs / 1000).toFixed(1)} s: ${scan.checks.length} checks, ` +
      `${scan.findings.length} findings (${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low).`
  );
  if (uploader?.failed) {
    console.error(`Upload failed: ${uploader.failed.message}${args.out ? '' : ' Run again with --out scan.json to keep a copy.'}`);
    process.exitCode = 1;
  } else if (uploader) {
    console.log(`Open it in Garda: ${args.server}${scanPath(scan)}`);
  }
  if (args.out) console.log(`Saved ${args.out}`);
}

main().catch((err) => {
  console.error(`garda-agent: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
