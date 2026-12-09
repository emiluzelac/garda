import test from 'node:test';
import assert from 'node:assert/strict';
import { isLoopback, type Listener, parseListeners } from './listeners.ts';

const row = (addr: string, port: number, proc: string | null = null): Listener => ({ addr, port, proc });

test('ss -ltnH: addresses with interface suffixes, IPv6 brackets and wildcards', () => {
  const out = [
    'LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*          ',
    'LISTEN 0      128          0.0.0.0:22         0.0.0.0:*          ',
    'LISTEN 0      511        127.0.0.1:5432       0.0.0.0:*          ',
    'LISTEN 0      128             [::]:22            [::]:*          ',
    'LISTEN 0      4096           [::1]:631           [::]:*          ',
    'LISTEN 0      4096 [fe80::1%eth0]:8080           [::]:*          ',
    'LISTEN 0      4096               *:9100             *:*          ',
  ].join('\n');
  assert.deepEqual(parseListeners(out, 'ss'), [
    row('127.0.0.53', 53),
    row('0.0.0.0', 22),
    row('127.0.0.1', 5432),
    row('::', 22),
    row('::1', 631),
    row('fe80::1', 8080),
    row('*', 9100),
  ]);
});

test('ss -tlnpH: process names from the users column', () => {
  const out = [
    'LISTEN 0      511        127.0.0.1:58703 0.0.0.0:* users:(("node",pid=798881,fd=31))    ',
    'LISTEN 0      128          0.0.0.0:22      0.0.0.0:* users:(("sshd",pid=1200,fd=3),("sshd",pid=1201,fd=3))',
    'LISTEN 0      128          0.0.0.0:80      0.0.0.0:*',
  ].join('\n');
  assert.deepEqual(parseListeners(out, 'ss'), [row('127.0.0.1', 58703, 'node'), row('0.0.0.0', 22, 'sshd'), row('0.0.0.0', 80)]);
});

test('ss: header lines, other states and junk are skipped', () => {
  const out = [
    'State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process',
    'ESTAB  0      0      10.0.0.5:22        10.0.0.9:51000',
    'LISTEN 0      128',
    'LISTEN 0      128    no-port-here       0.0.0.0:*',
    'LISTEN 0      128    0.0.0.0:0          0.0.0.0:*',
    'LISTEN 0      128    0.0.0.0:70000      0.0.0.0:*',
    'LISTEN 0      128    0.0.0.0:http       0.0.0.0:*',
    '',
    '   ',
  ].join('\n');
  assert.deepEqual(parseListeners(out, 'ss'), []);
});

test('netstat -tln on Linux: tcp and tcp6 LISTEN rows only', () => {
  const out = [
    'Active Internet connections (only servers)',
    'Proto Recv-Q Send-Q Local Address           Foreign Address         State      ',
    'tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN     ',
    'tcp        0      0 127.0.0.1:6379          0.0.0.0:*               LISTEN     ',
    'tcp6       0      0 :::80                   :::*                    LISTEN     ',
    'tcp6       0      0 ::1:631                 :::*                    LISTEN     ',
    'tcp        0      0 10.0.0.5:22             10.0.0.9:51000          ESTABLISHED',
    'udp        0      0 0.0.0.0:68              0.0.0.0:*                          ',
  ].join('\n');
  assert.deepEqual(parseListeners(out, 'netstat-linux'), [row('0.0.0.0', 22), row('127.0.0.1', 6379), row('::', 80), row('::1', 631)]);
});

test('netstat -anp tcp on macOS: the port follows the last dot', () => {
  const out = [
    'Active Internet connections (including servers)',
    'Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)    ',
    'tcp4       0      0  127.0.0.1.5432         *.*                    LISTEN     ',
    'tcp46      0      0  *.22                   *.*                    LISTEN     ',
    'tcp6       0      0  ::1.631                *.*                    LISTEN     ',
    'tcp4       0      0  192.168.1.20.52000     93.184.216.34.443      ESTABLISHED',
  ].join('\n');
  assert.deepEqual(parseListeners(out, 'netstat-mac'), [row('127.0.0.1', 5432), row('*', 22), row('::1', 631)]);
});

test('lsof -iTCP -sTCP:LISTEN -nP: process names, escaped spaces and both address families', () => {
  const out = [
    'COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME',
    'postgres  12345   demo    7u  IPv4 0x0123456789abcdef      0t0  TCP 127.0.0.1:5432 (LISTEN)',
    'Code\\x20H   678   demo   40u  IPv6 0x1111111111111111      0t0  TCP [::1]:9222 (LISTEN)',
    'sshd        900   root    3u  IPv6 0x2222222222222222      0t0  TCP *:22 (LISTEN)',
    'node       4242   demo   21u  IPv4 0x3333333333333333      0t0  TCP 10.0.0.5:52000->93.184.216.34:443 (ESTABLISHED)',
  ].join('\n');
  assert.deepEqual(parseListeners(out, 'lsof'), [row('127.0.0.1', 5432, 'postgres'), row('::1', 9222, 'Code H'), row('*', 22, 'sshd')]);
});

test('netstat -ano on Windows: CRLF lines, LISTENING rows with their PID', () => {
  const out = [
    '',
    'Active Connections',
    '',
    '  Proto  Local Address          Foreign Address        State           PID',
    '  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1092',
    '  TCP    127.0.0.1:5939         0.0.0.0:0              LISTENING       4567',
    '  TCP    [::]:445               [::]:0                 LISTENING       4',
    '  TCP    [::1]:49664            [::]:0                 LISTENING       812',
    '  TCP    192.168.1.5:52000      93.184.216.34:443      ESTABLISHED     1234',
    '  UDP    0.0.0.0:500            *:*                                    3344',
  ].join('\r\n');
  assert.deepEqual(parseListeners(out, 'netstat-win'), [
    row('0.0.0.0', 135, 'pid 1092'),
    row('127.0.0.1', 5939, 'pid 4567'),
    row('::', 445, 'pid 4'),
    row('::1', 49664, 'pid 812'),
  ]);
});

test('empty output parses to no listeners in every format', () => {
  for (const format of ['ss', 'netstat-linux', 'netstat-mac', 'lsof', 'netstat-win'] as const) {
    assert.deepEqual(parseListeners('', format), [], format);
    assert.deepEqual(parseListeners('\n\n  \r\n', format), [], format);
  }
});

test('isLoopback: the whole 127/8 range, ::1, mapped loopback and the name localhost', () => {
  for (const addr of ['127.0.0.1', '127.0.0.53', '127.255.255.254', '::1', '::ffff:127.0.0.1', 'localhost', 'LOCALHOST']) {
    assert.equal(isLoopback(addr), true, addr);
  }
  for (const addr of ['0.0.0.0', '::', '*', '10.0.0.5', '192.168.1.20', 'fe80::1', '::ffff:10.0.0.1', '128.0.0.1']) {
    assert.equal(isLoopback(addr), false, addr);
  }
});

test('the parser and isLoopback together find the listeners exposed to the network', () => {
  const out = ['LISTEN 0 128 127.0.0.1:5432 0.0.0.0:*', 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:*', 'LISTEN 0 128 [::1]:631 [::]:*', 'LISTEN 0 128 [::]:443 [::]:*'].join('\n');
  const exposed = parseListeners(out, 'ss').filter((l) => !isLoopback(l.addr));
  assert.deepEqual(
    exposed.map((l) => l.port),
    [22, 443]
  );
});
