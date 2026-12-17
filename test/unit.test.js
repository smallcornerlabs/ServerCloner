// Black-box unit tests written from the contract only (lib/migrate.js + server.js).
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, chmodSync, existsSync, rmSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { tmpdir, networkInterfaces } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import http from 'node:http';
import net from 'node:net';

import {
  EXCLUDES, parseOsRelease, osMatch, shellQuote, renderUnit, buildRsyncCmd,
} from '../lib/migrate.js';
// Namespace import: features still being implemented resolve to undefined instead of breaking the whole file.
import * as M from '../lib/migrate.js';
import { createServer } from '../server.js';
import {
  UPGRADE_PATHS, versionGte, canUpgrade, parseShowManual, buildDumpCmds, buildRestoreCmds,
  KEEP_NEW, planInstall, configWarnings, CONFIG_AUDIT_SH, TZ_SH,
} from '../lib/upgrade.js';
import { dnsCheck, validDnsCheck } from '../lib/dns-check.js';
import { parseItemize, parseDu, diffResult, verifyExcludes, filesMatch, DIFF_MAX_LINES } from '../lib/inspect.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
// Job logs of servers created by these tests go here, never into ~/.server-cloner/logs.
const LOGS = mkdtempSync(join(tmpdir(), 'sc-logs-'));
after(() => rmSync(LOGS, { recursive: true, force: true }));

describe('parseOsRelease', () => {
  test('ubuntu, quoted values', () => {
    const text = [
      'PRETTY_NAME="Ubuntu 24.04.1 LTS"', 'NAME="Ubuntu"', 'VERSION_ID="24.04"',
      'VERSION="24.04.1 LTS (Noble Numbat)"', 'ID=ubuntu', 'ID_LIKE=debian', '',
    ].join('\n');
    assert.deepEqual(parseOsRelease(text), { id: 'ubuntu', versionId: '24.04' });
  });
  test('unquoted, single quotes, comments, blank lines', () => {
    assert.deepEqual(parseOsRelease('# c\n\nID=alpine\nVERSION_ID=3.20.1\n'), { id: 'alpine', versionId: '3.20.1' });
    assert.deepEqual(parseOsRelease("ID='debian'\nVERSION_ID='12'"), { id: 'debian', versionId: '12' });
  });
  test('does not confuse ID with VERSION_ID / ID_LIKE order', () => {
    assert.deepEqual(parseOsRelease('VERSION_ID="9.4"\nID_LIKE="rhel centos fedora"\nID="rocky"\n'), { id: 'rocky', versionId: '9.4' });
  });
});

describe('osMatch', () => {
  const a = { id: 'ubuntu', versionId: '24.04', arch: 'x86_64' };
  test('equal -> true', () => assert.equal(osMatch(a, { ...a }), true));
  test('any field differs -> false', () => {
    assert.equal(osMatch(a, { ...a, id: 'debian' }), false);
    assert.equal(osMatch(a, { ...a, versionId: '22.04' }), false);
    assert.equal(osMatch(a, { ...a, arch: 'aarch64' }), false);
  });
});

describe('shellQuote', () => {
  const nasty = [
    '', 'plain', 'with space', "it's", "''", '"dq"', '$(id)', '`id`', '$HOME', 'a;b|c&d',
    'new\nline', 'tab\there', 'back\\slash', '*?[x]', '-n', '--', 'ünïcødé ✓', "'; touch /tmp/pwn; '",
  ];
  for (const s of nasty) {
    test(`round-trips ${JSON.stringify(s)} through sh`, () => {
      const out = execFileSync('sh', ['-c', `printf %s ${shellQuote(s)}`], { encoding: 'utf8' });
      assert.equal(out, s);
    });
  }
  test('quoted value is a single shell word', () => {
    const out = execFileSync('sh', ['-c', `set -- ${shellQuote('a b  c')}; echo $#`], { encoding: 'utf8' });
    assert.equal(out.trim(), '1');
  });
});

describe('renderUnit', () => {
  const unit = renderUnit({
    name: 'sync-clouds-app-1', user: 'alice', cwd: '/var/www/app',
    cmd: '/usr/bin/node server.js', env: { PORT: '3000', NODE_ENV: 'production' },
  });
  const lines = unit.split('\n').map((l) => l.trim());
  test('has the three sections in order', () => {
    const i = ['[Unit]', '[Service]', '[Install]'].map((s) => lines.indexOf(s));
    assert.ok(i.every((x) => x >= 0), unit);
    assert.ok(i[0] < i[1] && i[1] < i[2], unit);
  });
  test('service fields', () => {
    assert.ok(lines.some((l) => l.startsWith('Description=')), unit);
    assert.ok(lines.includes('User=alice'), unit);
    assert.ok(lines.includes('WorkingDirectory=/var/www/app'), unit);
    assert.ok(lines.includes('ExecStart=/usr/bin/node server.js'), unit);
    assert.ok(lines.includes('Environment="PORT=3000"'), unit);
    assert.ok(lines.includes('Environment="NODE_ENV=production"'), unit);
    assert.ok(lines.includes('Restart=always'), unit);
    assert.ok(lines.includes('WantedBy=multi-user.target'), unit);
  });
  test('empty env -> no Environment lines', () => {
    const u = renderUnit({ name: 'x', user: 'root', cwd: '/', cmd: '/bin/true', env: {} });
    assert.ok(!/^Environment=/m.test(u), u);
  });
});

describe('buildRsyncCmd', () => {
  // Run the command through sh with a fake `rsync` on PATH that prints its argv, NUL-separated.
  const dir = mkdtempSync(join(tmpdir(), 'sc-rsync-'));
  const fake = join(dir, 'rsync');
  writeFileSync(fake, '#!/bin/sh\nfor a in "$@"; do printf \'%s\\0\' "$a"; done\n');
  chmodSync(fake, 0o755);
  after(() => rmSync(dir, { recursive: true, force: true }));
  const argv = (cmd) => execFileSync('sh', ['-c', cmd], {
    cwd: dir, encoding: 'utf8', env: { ...process.env, PATH: `${dir}:${process.env.PATH}` },
  }).split('\0').slice(0, -1);

  const base = { srcHost: '203.0.113.7', srcPort: 2222, srcUser: 'root', keyPath: '/run/sync-clouds/k', excludeFile: '/run/sync-clouds/excludes' };

  test('starts with rsync', () => assert.match(buildRsyncCmd(base), /^\s*rsync\s/));

  test('root: flags, ssh transport, src/dst, no rsync-path', () => {
    const a = argv(buildRsyncCmd(base));
    for (const f of ['-aAXHx', '--numeric-ids', '--delete', '--info=progress2', '--exclude-from=/run/sync-clouds/excludes']) {
      assert.ok(a.includes(f), `missing ${f} in ${JSON.stringify(a)}`);
    }
    const e = a[a.indexOf('-e') + 1];
    assert.ok(a.includes('-e') && e, JSON.stringify(a));
    assert.match(e, /^ssh\s/);
    assert.match(e, /-i\s+'?\/run\/sync-clouds\/k'?/);
    assert.match(e, /-p\s+'?2222'?/);
    assert.match(e, /StrictHostKeyChecking=accept-new/);
    assert.deepEqual(a.slice(-2), ['root@203.0.113.7:/', '/']);
    assert.ok(!a.some((x) => x.startsWith('--rsync-path')), JSON.stringify(a));
  });

  test('non-root: --rsync-path="sudo rsync"', () => {
    const a = argv(buildRsyncCmd({ ...base, srcUser: 'ubuntu' }));
    assert.ok(a.includes('--rsync-path=sudo rsync'), JSON.stringify(a));
    assert.deepEqual(a.slice(-2), ['ubuntu@203.0.113.7:/', '/']);
  });

  test('interpolated values are quoted (no injection)', () => {
    const evil = "/tmp/x'; touch PWNED; echo '";
    let cmd;
    try {
      cmd = buildRsyncCmd({ ...base, excludeFile: evil, keyPath: '/k$(touch PWNED2)' });
    } catch { return; } // rejecting bad input is also acceptable
    const a = argv(cmd);
    assert.ok(!existsSync(join(dir, 'PWNED')) && !existsSync(join(dir, 'PWNED2')), 'command injection executed');
    assert.ok(a.includes(`--exclude-from=${evil}`), JSON.stringify(a));
  });

  test('bwlimit > 0 -> --bwlimit=<n>', () => {
    assert.ok(argv(buildRsyncCmd({ ...base, bwlimit: 5120 })).includes('--bwlimit=5120'));
  });
  test('bwlimit undefined / 0 -> no --bwlimit', () => {
    for (const bwlimit of [undefined, 0]) {
      const a = argv(buildRsyncCmd({ ...base, bwlimit }));
      assert.ok(!a.some((x) => x.startsWith('--bwlimit')), `${bwlimit}: ${JSON.stringify(a)}`);
    }
  });
  test('bwlimit non-integer / negative -> throws', () => {
    for (const bwlimit of [1.5, -1, NaN, Infinity]) {
      assert.throws(() => buildRsyncCmd({ ...base, bwlimit }), undefined, String(bwlimit));
    }
  });
});

describe('bwlimitFromProbe', () => {
  test('60% of measured KiB/s', () => assert.equal(M.bwlimitFromProbe(104857600, 1000), 61440));
  test('slow link floors at 1024', () => assert.equal(M.bwlimitFromProbe(1000, 1000), 1024));
  test('invalid measurement -> 0 (no limit)', () => {
    for (const [b, ms] of [[0, 1000], [1000, 0], [-1, 1000], [1000, -5], [NaN, 1000], [1000, Infinity], [undefined, 1000]]) {
      assert.equal(M.bwlimitFromProbe(b, ms), 0, `(${b}, ${ms})`);
    }
  });
});

// ---------- detached remote jobs ----------

describe('buildDetachedCmd', () => {
  test('rejects ids outside [A-Za-z0-9_-]', () => {
    for (const id of ['', 'a b', '../x', 'a;b', "a'b", 'a/b', 'a\nb', '$(id)']) {
      assert.throws(() => M.buildDetachedCmd('true', id), undefined, JSON.stringify(id));
    }
  });
  test('references the job files', () => {
    const s = M.buildDetachedCmd('true', 'abc_1-2');
    for (const f of ['job-abc_1-2.log', 'job-abc_1-2.rc', 'job-abc_1-2.pid']) assert.ok(s.includes(f), `${f} missing: ${s}`);
  });

  // Run the real script locally: /run/sync-clouds is swapped for a temp dir, and `setsid` (absent on macOS)
  // is a pass-through shim. Proves it detaches, captures stdout+stderr, and records the exit code.
  test('runs detached, logs output, writes rc', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sc-detach-'));
    after(() => rmSync(dir, { recursive: true, force: true }));
    const bin = join(dir, 'bin');
    execFileSync('/bin/mkdir', ['-p', bin, join(dir, 'run')]);
    writeFileSync(join(bin, 'setsid'), '#!/bin/sh\nwhile case "$1" in -*) true;; *) false;; esac; do shift; done\nexec "$@"\n');
    chmodSync(join(bin, 'setsid'), 0o755);
    const script = M.buildDetachedCmd('echo out-line; echo err-line >&2; sleep 2; exit 23', 'j1')
      .split('/run/sync-clouds').join(join(dir, 'run'));
    const t0 = Date.now();
    execFileSync('/bin/sh', ['-c', script], { env: { ...process.env, PATH: `${bin}:${process.env.PATH}` }, timeout: 10_000 });
    assert.ok(Date.now() - t0 < 1500, `script blocked ${Date.now() - t0}ms: not detached (or holds stdout open)`);
    const rc = join(dir, 'run', 'job-j1.rc');
    assert.ok(!existsSync(rc), 'rc written before the job finished');
    for (let i = 0; i < 100 && !existsSync(rc); i++) await new Promise((r) => setTimeout(r, 100));
    assert.equal(readFileSync(rc, 'utf8').trim(), '23');
    const log = readFileSync(join(dir, 'run', 'job-j1.log'), 'utf8');
    assert.match(log, /out-line/);
    assert.match(log, /err-line/);
    assert.match(readFileSync(join(dir, 'run', 'job-j1.pid'), 'utf8').trim(), /^\d+$/);
  });
});

// Fake remote host for waitDetached: a growing log file + rc file shared by every fake connection.
// The impl's commands are recognised by the file names in them; `tail -c +N` returns bytes from offset N (1-based).
// Each non-tail command touching the job (rc / pid check) counts as one poll and first applies the next step:
// a string is appended to the log, { log, rc } appends and writes the rc file (i.e. between the impl's log read
// and its rc check, so the impl must drain the log once more after seeing rc).
function fakeRemote(id, steps) {
  const st = { log: Buffer.alloc(0), rc: null };
  const queue = [...steps];
  const handle = (cmd) => {
    const t = cmd.match(/tail\s+-c\s*\+?(\d+)/);
    if (t && cmd.includes(`job-${id}.log`)) {
      return { code: 0, stdout: st.log.subarray(Math.max(Number(t[1]), 1) - 1).toString('utf8'), stderr: '' };
    }
    if (!cmd.includes(`job-${id}`)) return { code: 0, stdout: '', stderr: '' };
    const step = queue.shift();
    const add = typeof step === 'string' ? step : step?.log;
    if (add) st.log = Buffer.concat([st.log, Buffer.from(add)]);
    if (step?.rc !== undefined) st.rc = step.rc;
    if (cmd.includes(`job-${id}.rc`)) {
      return st.rc === null ? { code: 1, stdout: '', stderr: 'No such file or directory' } : { code: 0, stdout: `${st.rc}\n`, stderr: '' };
    }
    return { code: st.rc === null ? 0 : 1, stdout: '', stderr: '' }; // pid liveness: alive until rc exists
  };
  // failAfter: the connection dies (closed + exec rejects) after that many exec calls.
  const conn = (failAfter = Infinity) => {
    let n = 0;
    const c = {
      closed: false,
      async exec(cmd) {
        if (c.closed || ++n > failAfter) { c.closed = true; throw new Error('SSH: kết nối bị đóng'); }
        return handle(cmd);
      },
      close() { c.closed = true; },
    };
    return c;
  };
  return { st, conn };
}
const count = (logs, s) => logs.filter((l) => l.includes(s)).length;
const opts = { pollMs: 5, reconnectForMs: 2000 };

describe('waitDetached', { timeout: 15_000 }, () => {
  test('logs each appended line once, holds partial lines, resolves rc 0', async () => {
    // Multi-byte chars: the offset must count bytes, or the next read re-sends a tail fragment.
    const r = fakeRemote('a1', ['alpha-line\nbra', '', 'vo-line\n', 'charlie-üü-line\n', 'delta-line\n', { log: 'echo-line\n', rc: '0' }]);
    const conn = r.conn();
    const logs = [];
    assert.equal(await M.waitDetached(async () => conn, 'a1', (l) => logs.push(String(l)), opts), 0);
    const want = ['alpha-line', 'bravo-line', 'charlie-üü-line', 'delta-line', 'echo-line'];
    for (const s of want) assert.equal(count(logs, s), 1, `${s}: ${JSON.stringify(logs)}`);
    assert.ok(logs.every((l) => want.some((w) => l.includes(w))), `partial/junk line logged: ${JSON.stringify(logs)}`);
  });

  test('non-zero rc is returned as a number', async () => {
    const r = fakeRemote('a2', ['rsync error: some files could not be transferred\n', { rc: '23' }]);
    const conn = r.conn();
    assert.equal(await M.waitDetached(async () => conn, 'a2', () => {}, opts), 23);
  });

  test('progress2 lines are throttled, normal lines all pass', async () => {
    let chunk = '';
    for (let i = 0; i < 40; i++) {
      chunk += `  ${i + 1},234,567  ${i + 1}%  10.00MB/s  0:01:00\n`;
      if (i % 10 === 0) chunk += `note-${i}\n`;
    }
    const r = fakeRemote('a3', [chunk, { rc: '0' }]);
    const conn = r.conn();
    const logs = [];
    assert.equal(await M.waitDetached(async () => conn, 'a3', (l) => logs.push(String(l)), opts), 0);
    for (const i of [0, 10, 20, 30]) assert.equal(count(logs, `note-${i}`), 1, JSON.stringify(logs));
    const progress = logs.filter((l) => /\d+%\s+[\d.]+[KMG]B\/s/.test(l)).length;
    assert.ok(progress >= 1 && progress < 40, `${progress} of 40 progress lines logged`);
  });

  test('connection drop: reconnects, keeps offset, no duplicate lines', async () => {
    const r = fakeRemote('a4', ['one-line\n', 'two-line\n', 'three-line\n', 'four-line\n', 'five-line\n', { rc: '0' }]);
    const first = r.conn(3);
    let calls = 0; let failures = 0;
    const getConn = async () => {
      calls++;
      if (!first.closed) return first;
      if (failures < 2) { failures++; throw new Error('connect ECONNREFUSED'); }
      return r.conn();
    };
    const logs = [];
    assert.equal(await M.waitDetached(getConn, 'a4', (l) => logs.push(String(l)), opts), 0);
    assert.ok(first.closed && calls >= 4, `drop not exercised (getConn calls: ${calls})`);
    assert.ok(logs.some((l) => l.includes('Mất kết nối')), JSON.stringify(logs));
    for (const s of ['one-line', 'two-line', 'three-line', 'four-line', 'five-line']) assert.equal(count(logs, s), 1, `${s}: ${JSON.stringify(logs)}`);
  });

  test('reconnect never succeeds -> rejects after reconnectForMs', async () => {
    const r = fakeRemote('a5', ['one-line\n']);
    const first = r.conn(2);
    const getConn = async () => {
      if (!first.closed) return first;
      throw new Error('connect ECONNREFUSED');
    };
    const t0 = Date.now();
    await assert.rejects(M.waitDetached(getConn, 'a5', () => {}, { pollMs: 5, reconnectForMs: 50 }));
    assert.ok(Date.now() - t0 < 5000, `took ${Date.now() - t0}ms`);
  });
});

// ---------- resume watching a job left running on the target ----------

describe('parseRunningJobs', () => {
  const b64 = (s) => Buffer.from(s).toString('base64');
  test('id, startedAt, last 5 non-progress lines (capped); bad ids / junk ignored', () => {
    const log = `$ rsync -aAXHx a b\nl1\n  1,234  5%  10.00MB/s  0:01:00\rl2\nl3\nl4\nl5\n${'x'.repeat(500)}\n  2,234  9%  10.00MB/s  0:00:50`;
    const out = M.parseRunningJobs(`JOB rsync-1-1 1700000000 ${b64(log)}\nJOB ../x 1700000000 ${b64('a')}\nnoise\nJOB empty-1 1700000001 \n`);
    assert.deepEqual(out.map((j) => j.id), ['rsync-1-1', 'empty-1']);
    assert.equal(out[0].startedAt, '2023-11-14T22:13:20.000Z');
    assert.deepEqual(out[0].tail, ['l2', 'l3', 'l4', 'l5', 'x'.repeat(300)]);
    assert.deepEqual(out[1].tail, []);
  });
  test('no jobs -> []', () => {
    assert.deepEqual(M.parseRunningJobs(''), []);
    assert.deepEqual(M.parseRunningJobs(undefined), []);
  });

  // Run the real script locally against a temp dir; `stat -c` (GNU) is shimmed for macOS.
  test('RUNNING_JOBS_SH lists only live jobs without rc', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sc-jobs-'));
    after(() => rmSync(dir, { recursive: true, force: true }));
    const run = join(dir, 'run'), bin = join(dir, 'bin');
    execFileSync('/bin/mkdir', ['-p', run, bin]);
    writeFileSync(join(bin, 'stat'), '#!/bin/sh\necho 1700000000\n');
    chmodSync(join(bin, 'stat'), 0o755);
    const dead = spawn('true');
    await new Promise((r) => dead.on('exit', r));
    const files = {
      'job-live.pid': `${process.pid}\n`, 'job-live.log': 'hello\nworld\n',
      'job-done.pid': `${process.pid}\n`, 'job-done.log': 'x\n', 'job-done.rc': '0\n',
      'job-dead.pid': `${dead.pid}\n`, 'job-dead.log': 'x\n',
      'job-junk.pid': 'abc\n',
    };
    for (const [f, c] of Object.entries(files)) writeFileSync(join(run, f), c);
    const out = execFileSync('/bin/sh', ['-c', M.RUNNING_JOBS_SH.split('/run/sync-clouds').join(run)],
      { env: { ...process.env, PATH: `${bin}:${process.env.PATH}` }, encoding: 'utf8' });
    const jobs = M.parseRunningJobs(out);
    assert.deepEqual(jobs.map((j) => j.id), ['live'], out);
    assert.deepEqual(jobs[0].tail, ['hello', 'world']);
  });
});

describe('followJob', () => {
  // fakeRemote plus an answer for followJob's "does the job exist" probe.
  const withProbe = (conn, answer) => ({ ...conn, exec: (cmd) => (cmd.startsWith('if [ -f') ? { code: 0, stdout: `${answer}\n`, stderr: '' } : conn.exec(cmd)) });
  test('follows a running job to rc 0, logs its lines and the next step', async () => {
    const conn = withProbe(fakeRemote('f1', [{ log: 'one-line\ntwo-line\n', rc: '0' }]).conn(), 'RUN');
    const logs = [];
    assert.deepEqual(await M.followJob(async () => conn, 'f1', (l) => logs.push(String(l))), { id: 'f1', rc: 0 });
    for (const s of ['one-line', 'two-line', 'Tiếp tục theo dõi', 'Clone/Cutover lại']) assert.equal(count(logs, s), 1, `${s}: ${JSON.stringify(logs)}`);
  });
  test('long log: starts 64 KiB before its end', async () => {
    const conn = withProbe(fakeRemote('f5', [{ log: `old-line\n${'.'.repeat(65536 - 9)}\nnew-line\n`, rc: '0' }]).conn(), `RUN\n${9 + 65536 + 9}`);
    const logs = [];
    await M.followJob(async () => conn, 'f5', (l) => logs.push(String(l)));
    assert.equal(count(logs, 'old-line'), 0, JSON.stringify(logs.map((l) => l.slice(0, 40))));
    assert.equal(count(logs, 'new-line'), 1);
  });
  test('rc 24 is ok like rsync(); other rc throws, still logs the next step', async () => {
    const c24 = withProbe(fakeRemote('f2', [{ rc: '24' }]).conn(), 'RUN');
    assert.equal((await M.followJob(async () => c24, 'f2', () => {})).rc, 24);
    const c23 = withProbe(fakeRemote('f3', [{ log: 'boom\n', rc: '23' }]).conn(), 'DONE');
    const logs = [];
    await assert.rejects(M.followJob(async () => c23, 'f3', (l) => logs.push(String(l))), /exit 23.*boom/);
    assert.equal(count(logs, 'Clone/Cutover lại'), 1, JSON.stringify(logs));
  });
  test('missing job -> clear error, nothing followed', async () => {
    const conn = withProbe(fakeRemote('f4', []).conn(), 'NONE');
    await assert.rejects(M.followJob(async () => conn, 'f4', () => {}), /Không thấy job f4/);
    await assert.rejects(M.followJob(async () => conn, '../x', () => {}), /job id không hợp lệ/);
  });
});

// ---------- HTTP check ----------

describe('parseServerNames', () => {
  // Assumption: HTTP_NAMES_SH output is tokenised on whitespace, so raw nginx/apache directive lines and
  // bare names both work (directive keywords have no dot and are dropped like any dotless name).
  test('nginx + apache directives: unique, lowercased, first-seen order, junk dropped', () => {
    const text = [
      'server_name example.com www.example.com;',
      'server_name  _;',
      'server_name localhost;',
      'server_name *.wild.com ~^(www\\.)?re\\.com$ $host;',
      '    ServerName Shop.Example.org:443',
      '    ServerAlias shop2.example.org 10.0.0.5 10.0.0.6:80 www.example.com',
      'EXAMPLE.COM',
      'api.example.com;',
      'nodot',
      '',
    ].join('\n');
    assert.deepEqual(M.parseServerNames(text), ['example.com', 'www.example.com', 'shop.example.org', 'shop2.example.org', 'api.example.com']);
  });
  test('max 20 names', () => {
    const names = Array.from({ length: 25 }, (_, i) => `site${i}.example.com`);
    assert.deepEqual(M.parseServerNames(names.join('\n')), names.slice(0, 20));
  });
  test('empty -> []', () => assert.deepEqual(M.parseServerNames(''), []));
});

describe('buildHttpProbeCmd', () => {
  // Executed with sh against a fake curl: https:// -> 200, http:// -> 301.
  const dir = mkdtempSync(join(tmpdir(), 'sc-http-'));
  const bin = join(dir, 'bin');
  const empty = join(dir, 'empty');
  execFileSync('/bin/mkdir', ['-p', bin, empty]);
  writeFileSync(join(bin, 'curl'), '#!/bin/sh\nfor a in "$@"; do case "$a" in http://*) printf 301; exit 0;; https://*) printf 200; exit 0;; esac; done\nprintf 000\n');
  chmodSync(join(bin, 'curl'), 0o755);
  after(() => rmSync(dir, { recursive: true, force: true }));
  const run = (cmd, PATH) => {
    try {
      return execFileSync('/bin/sh', ['-c', cmd], { cwd: dir, env: { ...process.env, PATH }, encoding: 'utf8', timeout: 20_000 });
    } catch (e) { return String(e.stdout ?? ''); }
  };

  test('pins to 127.0.0.1 via --resolve', () => {
    const c = M.buildHttpProbeCmd(['a.com']);
    assert.match(c, /--resolve/);
    assert.match(c, /127\.0\.0\.1/);
  });
  test('probe output parses to per-scheme codes', () => {
    const out = run(M.buildHttpProbeCmd(['a.com', 'b.org']), `${bin}:${process.env.PATH}`);
    assert.deepEqual(M.parseHttpProbe(out), { 'a.com': { https: '200', http: '301' }, 'b.org': { https: '200', http: '301' } });
  });
  test('no curl -> NOCURL -> parseHttpProbe null', () => {
    const out = run(M.buildHttpProbeCmd(['a.com']), empty);
    assert.match(out, /NOCURL/);
    assert.equal(M.parseHttpProbe(out), null);
  });
  test('domains are shell-quoted (no injection)', () => {
    const evils = ["a.com'; touch PWN1 #", 'a.com$(touch PWN2)', 'a.com`touch PWN3`', 'a.com"; touch PWN4 #', 'a.com touch PWN5'];
    let cmd;
    try { cmd = M.buildHttpProbeCmd(['ok.com', ...evils]); } catch { return; } // rejecting such names is also acceptable
    run(cmd, `${bin}:${process.env.PATH}`);
    for (const f of ['PWN1', 'PWN2', 'PWN3', 'PWN4', 'PWN5']) assert.ok(!existsSync(join(dir, f)), `command injection executed (${f})`);
  });
});

describe('parseHttpProbe', () => {
  test('NOCURL -> null', () => assert.equal(M.parseHttpProbe('NOCURL\n'), null));
  test('HTTP lines -> map', () => {
    assert.deepEqual(M.parseHttpProbe('HTTP a.com 200 301\nHTTP b.org 000 000\n'), {
      'a.com': { https: '200', http: '301' }, 'b.org': { https: '000', http: '000' },
    });
  });
});

describe('compareHttp', () => {
  const sorted = (r) => ({ ...r, mismatches: [...r.mismatches].sort((x, y) => `${x.domain}${x.scheme}`.localeCompare(`${y.domain}${y.scheme}`)) });
  test('identical -> ok', () => {
    const b = { 'a.com': { https: '200', http: '301' } };
    assert.deepEqual(M.compareHttp(b, structuredClone(b)), { ok: true, checked: 2, mismatches: [] });
  });
  test('changed code -> mismatch', () => {
    const r = M.compareHttp({ 'a.com': { https: '200', http: '301' } }, { 'a.com': { https: '502', http: '301' } });
    assert.deepEqual(r, { ok: false, checked: 2, mismatches: [{ domain: 'a.com', scheme: 'https', source: '200', target: '502' }] });
  });
  test("baseline '000' is not checked", () => {
    assert.deepEqual(M.compareHttp({ 'a.com': { https: '000', http: '301' } }, { 'a.com': { https: '200', http: '301' } }),
      { ok: true, checked: 1, mismatches: [] });
  });
  test("domain missing on target -> target '000'", () => {
    const r = M.compareHttp({ 'a.com': { https: '200', http: '301' }, 'b.org': { https: '200', http: '000' } }, { 'a.com': { https: '200', http: '301' } });
    assert.deepEqual(sorted(r), { ok: false, checked: 3, mismatches: [{ domain: 'b.org', scheme: 'https', source: '200', target: '000' }] });
  });
  test('empty baseline -> ok, checked 0', () => {
    assert.deepEqual(M.compareHttp({}, { 'a.com': { https: '200', http: '200' } }), { ok: true, checked: 0, mismatches: [] });
  });
});

describe('EXCLUDES', () => {
  test('contains the must-not-copy paths', () => {
    for (const p of ['/proc', '/sys', '/dev', '/boot', '/etc/fstab', '/etc/netplan', '/run', '/var/lib/sync-clouds']) {
      assert.ok(EXCLUDES.includes(p), `missing ${p}`);
    }
  });
  test('all absolute, and never excludes data that must be cloned', () => {
    assert.ok(EXCLUDES.every((p) => typeof p === 'string' && p.startsWith('/')));
    for (const p of ['/', '/etc', '/var', '/var/lib/docker', '/etc/shadow', '/etc/passwd', '/home', '/root', '/etc/ssh']) {
      assert.ok(!EXCLUDES.includes(p), `must not exclude ${p}`);
    }
  });
});

// ---------- server ----------

function request(port, { method = 'GET', path = '/', body, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path, headers }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { text += c; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
      res.on('error', reject);
    });
    req.on('error', reject);
    req.setTimeout(60_000, () => req.destroy(new Error('timeout')));
    if (body !== undefined) req.write(body);
    req.end();
  });
}
const postJson = (port, path, obj) => request(port, {
  method: 'POST', path, body: JSON.stringify(obj), headers: { 'content-type': 'application/json' },
});

// Read SSE until a final done/error event (or timeout); returns raw text.
function readSse(port, timeoutMs = 45_000) {
  return new Promise((resolve, reject) => {
    let text = '';
    const req = http.get({ host: '127.0.0.1', port, path: '/api/events' }, (res) => {
      res.setEncoding('utf8');
      res.on('data', (c) => {
        text += c;
        if (/"type"\s*:\s*"(done|error)"/.test(text)) { req.destroy(); resolve(text); }
      });
    });
    req.on('error', (e) => (text ? resolve(text) : reject(e)));
    setTimeout(() => { req.destroy(); resolve(text); }, timeoutMs).unref();
  });
}

async function freePort() {
  const s = net.createServer().listen(0, '127.0.0.1');
  await new Promise((r) => s.once('listening', r));
  const { port } = s.address();
  await new Promise((r) => s.close(r));
  return port;
}

describe('server', () => {
  let server; let port;
  before(async () => {
    server = createServer({ logDir: LOGS });
    assert.equal(server.listening, false, 'createServer() must not auto-listen');
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;
  });
  after(() => { server.closeAllConnections?.(); server.close(); });

  test('GET / serves the dashboard html', async () => {
    const r = await request(port);
    assert.equal(r.status, 200);
    assert.match(r.headers['content-type'], /text\/html/);
    assert.match(r.text, /<html/i);
    assert.match(r.text, /VPS/);
  });

  test('unknown route -> 404', async () => {
    assert.equal((await request(port, { path: '/nope-' + Date.now() })).status, 404);
  });

  test('body > 1MB is rejected', async () => {
    const big = JSON.stringify({ source: { host: 'x'.repeat(1_200_000) }, target: {} });
    try {
      const r = await request(port, { method: 'POST', path: '/api/preflight', body: big, headers: { 'content-type': 'application/json' } });
      assert.ok(r.status >= 400 && r.status < 500, `status ${r.status}`);
    } catch (e) {
      assert.match(e.code ?? e.message, /ECONNRESET|EPIPE|socket hang up/); // server may cut the connection
    }
  });

  test('GET /api/events is an SSE stream', async () => {
    const res = await new Promise((resolve, reject) => {
      const req = http.get({ host: '127.0.0.1', port, path: '/api/events' }, (r) => { resolve(r); req.destroy(); });
      req.on('error', (e) => (e.code === 'ECONNRESET' ? null : reject(e)));
    });
    assert.equal(res.statusCode, 200);
    assert.match(res.headers['content-type'], /^text\/event-stream/);
  });

  test('failed job emits error event and never leaks the password', async () => {
    const secret = 'SUPERSECRET-pw-9f3a';
    const closed = await freePort(); // nothing listens here -> connect fails fast
    const cred = { host: '127.0.0.1', port: closed, username: 'root', password: secret };
    const sse = readSse(port);
    await new Promise((r) => setTimeout(r, 200));
    const r = await postJson(port, '/api/preflight', { source: cred, target: { ...cred, privateKey: `-----BEGIN ${secret}-----` } });
    const events = await sse;
    assert.ok(!r.text.includes(secret), 'password leaked in HTTP response');
    assert.ok(!events.includes(secret), 'password leaked in SSE stream');
    assert.match(events, /"type"\s*:\s*"error"/, `no error event in: ${events.slice(0, 500)}`);
  });

  test('second job while busy -> 409', async () => {
    // Black-hole SSH server: accepts TCP, never sends a banner, so the first job hangs.
    const sockets = new Set();
    const hole = net.createServer((s) => { sockets.add(s); s.on('error', () => {}); }).listen(0, '127.0.0.1');
    await new Promise((r) => hole.once('listening', r));
    const cred = { host: '127.0.0.1', port: hole.address().port, username: 'root', password: 'x' };
    const first = postJson(port, '/api/preflight', { source: cred, target: cred }).catch(() => null);
    await new Promise((r) => setTimeout(r, 500));
    const second = await postJson(port, '/api/rollback', { source: cred });
    for (const s of sockets) s.destroy();
    hole.close();
    await first;
    assert.equal(second.status, 409);
  });
});

describe('server.js run directly', () => {
  test('listens on 127.0.0.1 only', async (t) => {
    const lan = Object.values(networkInterfaces()).flat().find((i) => i && i.family === 'IPv4' && !i.internal);
    const port = await freePort();
    const child = spawn(process.execPath, ['server.js'], { cwd: ROOT, env: { ...process.env, PORT: String(port) }, stdio: 'ignore' });
    t.after(() => child.kill());
    let ok = false;
    for (let i = 0; i < 50 && !ok; i++) {
      await new Promise((r) => setTimeout(r, 100));
      ok = await request(port).then((r) => r.status === 200, () => false);
    }
    assert.ok(ok, 'server.js did not come up on 127.0.0.1:PORT');
    if (!lan) return t.skip('no non-loopback IPv4 to probe');
    const reachable = await new Promise((resolve) => {
      const s = net.connect(port, lan.address, () => { s.destroy(); resolve(true); });
      s.on('error', () => resolve(false));
    });
    assert.equal(reachable, false, `server reachable on ${lan.address}`);
  });
});

// ---------- upgrade mode (lib/upgrade.js) ----------

describe('versionGte', () => {
  const cases = [
    ['24.04', '22.04', true], ['22.04', '22.04', true], ['20.04', '22.04', false],
    ['12', '11', true], ['11', '12', false], ['22.10', '22.04', true], ['22.04', '22.10', false],
    ['10', '9.4', true], ['9.4', '10', false], ['24.04.1', '24.04', true], ['3.20', '3.9', true],
  ];
  for (const [a, b, want] of cases) {
    test(`versionGte(${a}, ${b}) === ${want}`, () => assert.equal(versionGte(a, b), want));
  }
});

describe('canUpgrade', () => {
  const src = { id: 'ubuntu', versionId: '22.04', arch: 'x86_64' };
  const check = (dst, ok) => {
    const r = canUpgrade(src, dst);
    assert.equal(r.ok, ok, JSON.stringify(r));
    assert.equal(typeof r.reason, 'string');
    if (!ok) assert.ok(r.reason.trim().length > 0, 'reason must explain the refusal');
  };
  test('newer version -> ok', () => check({ ...src, versionId: '24.04' }, true));
  test('same version -> ok', () => check({ ...src }, true));
  test('downgrade -> refused', () => check({ ...src, versionId: '20.04' }, false));
  test('other distro -> refused', () => check({ ...src, id: 'debian', versionId: '24.04' }, false));
  test('other arch -> refused', () => check({ ...src, versionId: '24.04', arch: 'aarch64' }, false));
  test('debian 11 -> 12 ok, 12 -> 11 refused', () => {
    assert.equal(canUpgrade({ id: 'debian', versionId: '11', arch: 'x86_64' }, { id: 'debian', versionId: '12', arch: 'x86_64' }).ok, true);
    assert.equal(canUpgrade({ id: 'debian', versionId: '12', arch: 'x86_64' }, { id: 'debian', versionId: '11', arch: 'x86_64' }).ok, false);
  });
});

describe('parseShowManual', () => {
  test('trims, drops blanks, dedupes, ignores lines with spaces', () => {
    const out = parseShowManual('nginx\n  curl  \n\nnginx\r\nWARNING: apt does not have a stable CLI\nlibc6\n\t\n');
    assert.deepEqual([...out].sort(), ['curl', 'libc6', 'nginx']);
  });
  test('empty input -> []', () => assert.deepEqual(parseShowManual(''), []));
});

describe('UPGRADE_PATHS', () => {
  const forbidden = ['/', '/usr', '/lib', '/bin', '/sbin', '/etc', '/etc/mysql', '/etc/postgresql',
    '/var/lib/mysql', '/var/lib/postgresql', '/var/lib/mongodb'];
  test('non-empty array of absolute strings without newline or ..', () => {
    assert.ok(Array.isArray(UPGRADE_PATHS) && UPGRADE_PATHS.length > 0);
    for (const p of UPGRADE_PATHS) {
      assert.ok(typeof p === 'string' && p.startsWith('/') && !p.includes('\n') && !p.split('/').includes('..'), p);
    }
  });
  test('no forbidden entry', () => {
    for (const p of forbidden) assert.ok(!UPGRADE_PATHS.includes(p), `must not copy ${p}`);
  });
  test('no ancestor of system or DB-engine dirs (e.g. /var, /var/lib)', () => {
    const inside = ['/usr/bin', '/usr/lib', '/lib/x86_64-linux-gnu', '/bin/sh', '/sbin/init', '/etc/mysql/my.cnf',
      '/etc/postgresql/16', '/var/lib/mysql/ibdata1', '/var/lib/postgresql/16', '/var/lib/mongodb/x', '/etc/passwd'];
    for (const p of UPGRADE_PATHS) {
      const base = p.replace(/\/+$/, '');
      for (const d of inside) assert.ok(!d.startsWith(`${base}/`), `${p} would copy ${d}`);
    }
  });
  test('covers the data paths from the plan', () => {
    for (const p of ['/home', '/root', '/opt', '/srv', '/var/www', '/usr/local', '/etc/nginx', '/etc/letsencrypt',
      '/etc/systemd/system', '/etc/docker', '/var/lib/docker', '/var/lib/redis']) {
      assert.ok(UPGRADE_PATHS.includes(p), `missing ${p}`);
    }
  });
});

describe('upgrade config paths (cron, logrotate, supervisor, fail2ban, ufw)', () => {
  test('copied in upgrade mode; every KEEP_NEW dir is an UPGRADE_PATHS entry', () => {
    for (const p of ['/etc/crontab', '/etc/cron.hourly', '/etc/cron.daily', '/etc/cron.weekly', '/etc/cron.monthly',
      '/etc/logrotate.d', '/etc/supervisor', '/etc/ufw', '/etc/fail2ban']) assert.ok(UPGRADE_PATHS.includes(p), `missing ${p}`);
    for (const p of KEEP_NEW) assert.ok(UPGRADE_PATHS.includes(p), p);
  });
  test('ufw rule files + ufw.conf are copied over, after the --ignore-existing /etc/ufw pass', () => {
    for (const f of ['/etc/ufw/user.rules', '/etc/ufw/user6.rules', '/etc/ufw/ufw.conf']) {
      assert.ok(UPGRADE_PATHS.indexOf(f) > UPGRADE_PATHS.indexOf('/etc/ufw'), f);
      const r = M.pathRule({ path: f, kind: 'f' }, []);
      assert.equal(r.root, '/etc/ufw');
      assert.deepEqual(r.rules, [`+ /${f.split('/').pop()}`, '- *']);
      assert.ok(!r.ignoreExisting, f);
    }
  });
  test('pathRule: package dirs only take user-added files; /etc/crontab is a single file', () => {
    for (const p of ['/etc/cron.daily', '/etc/logrotate.d', '/etc/ufw', '/etc/fail2ban', '/etc/supervisor']) {
      const r = M.pathRule({ path: p, kind: 'd' }, []);
      assert.equal(r.ignoreExisting, true, p);
      assert.equal(r.del, false, p);
    }
    assert.equal(M.pathRule({ path: '/etc/nginx', kind: 'd' }, []).ignoreExisting, false);
    assert.deepEqual(M.pathRule({ path: '/etc/crontab', kind: 'f' }, []), { root: '/etc', rules: ['+ /crontab', '- *'], del: false, numericIds: false });
  });
  test('buildRsyncCmd: --ignore-existing only when asked', () => {
    const base = { srcHost: '203.0.113.7', keyPath: '/k', excludeFile: '/x' };
    assert.match(buildRsyncCmd({ ...base, ignoreExisting: true }), / --ignore-existing /);
    assert.doesNotMatch(buildRsyncCmd(base), /ignore-existing/);
  });
  test('planInstall installs ufw/fail2ban/supervisor/cron/logrotate only when the source has them', () => {
    const inv = { pkgs: ['ufw', 'fail2ban', 'cron', 'bash'], manual: [], docker: null, nodeMajor: '', nodesource: false, pm2: false, mongo: '' };
    const names = planInstall(inv, { id: 'ubuntu', codename: 'noble' }).stack.map((s) => s.name);
    for (const p of ['ufw', 'fail2ban', 'cron']) assert.ok(names.includes(p), `${p}: ${names}`);
    for (const p of ['supervisor', 'logrotate']) assert.ok(!names.includes(p), `${p}: ${names}`);
  });
});

describe('configWarnings (upgrade Preflight: config not migrated)', () => {
  const clean = [
    'FSTAB LABEL=cloudimg-rootfs / ext4', 'FSTAB LABEL=UEFI /boot/efi vfat',
    'HOSTS 127.0.0.1 localhost', 'HOSTS 127.0.1.1 web1.example.com web1', 'HOSTS ::1 ip6-localhost ip6-loopback',
    'HOSTS ff02::1 ip6-allnodes', 'HOSTS ff02::2 ip6-allrouters', 'HOSTNAME web1', 'TZ Etc/UTC',
  ].join('\n');
  test('default cloud image -> no warning', () => assert.deepEqual(configWarnings(clean, 'TZ UTC'), []));
  test('empty / missing output -> no warning', () => {
    assert.deepEqual(configWarnings('', ''), []);
    assert.deepEqual(configWarnings(undefined), []);
  });
  test('php: lists non-default FPM pools', () => {
    const w = configWarnings('PHP\nPOOL /etc/php/8.1/fpm/pool.d/www.conf\nPOOL /etc/php/8.1/fpm/pool.d/shop.conf');
    assert.equal(w.length, 1);
    assert.match(w[0], /\/etc\/php/);
    assert.match(w[0], /shop\.conf/);
    assert.doesNotMatch(w[0], /www\.conf/);
    assert.equal(configWarnings('PHP').length, 1);
  });
  test('fstab extra mounts and active swap, deduped', () => {
    const w = configWarnings(`${clean}\nFSTAB /dev/vdb1 /data ext4\nFSTAB /swapfile none swap\nSWAP /swapfile\nSWAP /dev/vda3`, 'TZ Etc/UTC');
    assert.equal(w.length, 1);
    assert.match(w[0], /fstab/);
    for (const x of ['/data (ext4)', 'swap /swapfile', 'swap /dev/vda3']) assert.ok(w[0].includes(x), w[0]);
    assert.equal(w[0].split('swap /swapfile').length, 2, 'swapfile listed once');
  });
  test('timezone differs -> both shown; same or target unknown -> nothing', () => {
    const w = configWarnings('TZ Asia/Ho_Chi_Minh', 'TZ Etc/UTC');
    assert.equal(w.length, 1);
    assert.ok(w[0].includes('Asia/Ho_Chi_Minh') && w[0].includes('UTC'), w[0]);
    assert.deepEqual(configWarnings('TZ', 'TZ Etc/UTC'), []);
    assert.deepEqual(configWarnings('TZ Asia/Ho_Chi_Minh', ''), []);
  });
  test('ufw enabled -> SSH lockout warning, names a non-22 source port', () => {
    assert.deepEqual(configWarnings(`${clean}\nSSHPORT 2222`, 'TZ UTC'), [], 'ufw off -> nothing');
    const w = configWarnings(`${clean}\nUFW\nSSHPORT 22`, 'TZ UTC');
    assert.equal(w.length, 1);
    assert.match(w[0], /ufw/);
    assert.doesNotMatch(w[0], /cổng SSH 22/);
    assert.match(configWarnings(`${clean}\nUFW\nSSHPORT 2222`, 'TZ UTC')[0], /cổng SSH 2222/);
  });
  test('custom /etc/hosts lines listed, capped at 5', () => {
    const extra = Array.from({ length: 7 }, (_, i) => `HOSTS 10.0.0.${i} db${i}.internal`);
    const w = configWarnings([clean, ...extra].join('\n'), 'TZ UTC');
    assert.equal(w.length, 1);
    assert.match(w[0], /7 dòng/);
    assert.ok(w[0].includes('10.0.0.4 db4.internal') && !w[0].includes('db5.internal'), w[0]);
    assert.match(w[0], /\(\+2\)/);
  });
  test('audit shell is valid sh and only reads', () => {
    for (const sh of [CONFIG_AUDIT_SH, TZ_SH]) execFileSync('sh', ['-n', '-c', sh]);
    assert.doesNotMatch(CONFIG_AUDIT_SH, /\b(rm|mv|cp|tee|sed -i|chmod|chown)\b|>\s*\/(?!dev\/null)/);
  });
});

describe('buildDumpCmds / buildRestoreCmds', () => {
  const ENGINES = ['mysql', 'postgresql', 'mongodb', 'redis'];
  const D = '/var/lib/sync-clouds/dumps';
  const dump = buildDumpCmds(ENGINES, D);
  const restore = buildRestoreCmds(ENGINES, D);

  test('one non-empty command per requested engine', () => {
    for (const r of [dump, restore]) {
      assert.deepEqual(Object.keys(r).sort(), [...ENGINES].sort());
      for (const e of ENGINES) assert.ok(typeof r[e] === 'string' && r[e].trim(), e);
    }
  });
  test('subset in -> subset out', () => {
    assert.deepEqual(Object.keys(buildDumpCmds(['redis'], D)), ['redis']);
    assert.deepEqual(Object.keys(buildRestoreCmds(['postgresql', 'mysql'], D)).sort(), ['mysql', 'postgresql']);
    assert.deepEqual(Object.keys(buildDumpCmds([], D)), []);
  });
  test('every command references the dump dir', () => {
    for (const r of [dump, restore]) for (const e of ENGINES) assert.ok(r[e].includes(D), `${e}: ${r[e]}`);
  });
  test('mysql dump: consistent, complete, users via SHOW CREATE USER / SHOW GRANTS', () => {
    const c = dump.mysql;
    for (const f of ['mysqldump', '--single-transaction', '--routines', '--events', '--triggers']) assert.ok(c.includes(f), `missing ${f}: ${c}`);
    assert.match(c, /SHOW CREATE USER/i);
    assert.match(c, /SHOW GRANTS/i);
    assert.ok(!/--all-databases|(^|\s)-A(\s|$)/.test(c), `must not dump every schema: ${c}`);
  });
  test('postgresql: pg_dumpall as postgres; restore with psql', () => {
    assert.match(dump.postgresql, /pg_dumpall/);
    assert.match(dump.postgresql, /postgres\b/);
    assert.match(restore.postgresql, /psql/);
    assert.match(restore.postgresql, /postgres\b/);
  });
  test('mongodb: archive+gzip dump, restore with --drop', () => {
    for (const f of ['mongodump', '--archive', '--gzip']) assert.ok(dump.mongodb.includes(f), dump.mongodb);
    for (const f of ['mongorestore', '--archive', '--gzip', '--drop']) assert.ok(restore.mongodb.includes(f), restore.mongodb);
  });
  test('redis: SAVE then copy rdb; restore places rdb', () => {
    assert.match(dump.redis, /redis-cli/);
    assert.match(dump.redis, /\bSAVE\b/);
    assert.match(dump.redis, /rdb/i);
    assert.match(restore.redis, /rdb/i);
  });
  test('restore commands use the matching client', () => {
    assert.match(restore.mysql, /\bmysql\b/);
  });

  // Behavioural checks: run the commands under sh with PATH = fake binaries only (no real system tools are
  // reachable except via the passthrough list), recording every invocation.
  describe('executed against fake binaries', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sc-dump-'));
    const bin = join(dir, 'bin');
    const log = join(dir, 'calls.log');
    after(() => rmSync(dir, { recursive: true, force: true }));
    const fake = join(dir, 'fake.cjs');
    writeFileSync(fake, `#!${process.execPath}
const fs = require('fs'); const path = require('path'); const cp = require('child_process');
const name = path.basename(process.argv[1]); const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify([name, ...args]) + '\\n');
const run = (c, a) => process.exit(cp.spawnSync(c, a, { stdio: 'inherit' }).status ?? 1);
if (name === 'sudo' || name === 'runuser') {
  let i = 0;
  while (i < args.length && args[i].startsWith('-')) { if (args[i] === '--') { i++; break; } i += /^-(u|g)$/.test(args[i]) ? 2 : 1; }
  if (i < args.length) run(args[i], args.slice(i + 1));
  process.exit(0);
}
if (name === 'su') { const i = args.indexOf('-c'); if (i >= 0) run('/bin/sh', ['-c', args[i + 1]]); process.exit(0); }
if (name === 'mysql') {
  let q = args.join(' ');
  try { if (!process.stdin.isTTY) q += ' ' + fs.readFileSync(0, 'utf8'); } catch {}
  if (/show\\s+databases|schemata/i.test(q)) {
    const all = ['information_schema', 'mysql', 'performance_schema', 'sys', 'shopdb', 'app2'];
    const filtered = /['"^(|]mysql['"$|)]/.test(q); // query itself excludes system schemas
    process.stdout.write(all.filter((d) => !filtered || !['information_schema', 'mysql', 'performance_schema', 'sys'].includes(d)).join('\\n') + '\\n');
  }
}
process.exit(0);
`);
    chmodSync(fake, 0o755);
    execFileSync('/bin/mkdir', ['-p', bin]);
    const fakes = ['mysql', 'mysqldump', 'mariadb', 'mariadb-dump', 'pg_dumpall', 'psql', 'mongodump', 'mongorestore',
      'mongosh', 'redis-cli', 'sudo', 'su', 'runuser', 'systemctl', 'service', 'chown', 'redis-server', 'pg_ctlcluster',
      'mysqld_safe', 'sleep', 'pkill', 'kill'];
    for (const n of fakes) execFileSync('/bin/ln', ['-sf', fake, join(bin, n)]);
    // Harmless real tools the commands may legitimately pipe through.
    for (const n of ['cat', 'grep', 'sed', 'awk', 'tr', 'head', 'tail', 'cut', 'sort', 'uniq', 'xargs', 'tee', 'mkdir',
      'chmod', 'cp', 'mv', 'ls', 'touch', 'test', 'true', 'false', 'printf', 'echo', 'wc', 'install', 'gzip']) {
      const real = ['/bin', '/usr/bin'].map((d) => join(d, n)).find((p) => existsSync(p));
      if (real) execFileSync('/bin/ln', ['-sf', real, join(bin, n)]);
    }
    const sh = (cmd) => {
      try {
        execFileSync('/bin/sh', ['-c', cmd], { cwd: dir, env: { PATH: bin, HOME: dir }, stdio: ['pipe', 'ignore', 'ignore'], timeout: 20_000 });
      } catch { /* exit status irrelevant: only side effects are checked */ }
    };
    const calls = () => (existsSync(log) ? execFileSync('/bin/cat', [log], { encoding: 'utf8' }) : '')
      .split('\n').filter(Boolean).map((l) => JSON.parse(l));

    test('mysql dump never includes the "mysql" system schema', () => {
      const ddir = join(dir, 'dumps');
      execFileSync('/bin/mkdir', ['-p', ddir]);
      rmSync(log, { force: true });
      sh(buildDumpCmds(['mysql'], ddir).mysql);
      const dumps = calls().filter(([n]) => n === 'mysqldump' || n === 'mariadb-dump');
      assert.ok(dumps.length > 0, `mysqldump never ran; calls: ${JSON.stringify(calls())}`);
      const argv = dumps.flatMap(([, ...a]) => a);
      assert.ok(argv.includes('shopdb') && argv.includes('app2'), `user DBs not dumped: ${JSON.stringify(dumps)}`);
      for (const bad of ['mysql', 'information_schema', 'performance_schema', '--all-databases', '-A']) {
        assert.ok(!argv.includes(bad), `mysqldump got ${bad}: ${JSON.stringify(dumps)}`);
      }
    });

    test('dump dir is shell-quoted (no injection) in every dump/restore command', () => {
      // Payloads keep quotes balanced so a naive implementation still parses (and executes them).
      const evils = [join(dir, 'd i r;touch PWN1;$(touch PWN2)`touch PWN3`'), join(dir, "x'$(touch PWN4)'y\"$(touch PWN5)\"z")];
      for (const evil of evils) {
        execFileSync('/bin/mkdir', ['-p', evil]);
        let cmds;
        try {
          cmds = [...Object.values(buildDumpCmds(ENGINES, evil)), ...Object.values(buildRestoreCmds(ENGINES, evil))];
        } catch { continue; } // rejecting such a dir is also acceptable
        for (const c of cmds) sh(c);
      }
      for (const f of ['PWN1', 'PWN2', 'PWN3', 'PWN4', 'PWN5']) assert.ok(!existsSync(join(dir, f)), `command injection via dir executed (${f})`);
    });
  });
});

describe('server: mode / extraPaths validation', () => {
  let server; let port; let closed;
  before(async () => {
    server = createServer({ logDir: LOGS });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;
    closed = await freePort();
  });
  after(() => { server.closeAllConnections?.(); server.close(); });
  const body = (extra) => {
    const cred = { host: '127.0.0.1', port: closed, username: 'root', password: 'x' };
    return { source: cred, target: cred, phase: 'initial', reboot: false, ...extra };
  };

  for (const path of ['/api/preflight', '/api/sync']) {
    for (const mode of ['bogus', 'UPGRADE', 42, ['upgrade']]) {
      test(`${path} rejects mode ${JSON.stringify(mode)} with 400`, async () => {
        assert.equal((await postJson(port, path, body({ mode }))).status, 400);
      });
    }
    const badPaths = {
      'not an array': '/srv/x',
      'non-string entry': [42],
      'more than 50': Array.from({ length: 51 }, (_, i) => `/data/p${i}`),
      'relative path': ['data/x'],
      'newline': ['/data/x\n/etc'],
    };
    for (const [what, extraPaths] of Object.entries(badPaths)) {
      test(`${path} rejects extraPaths (${what}) with 400`, async () => {
        assert.equal((await postJson(port, path, body({ mode: 'upgrade', extraPaths }))).status, 400);
      });
    }
  }

  test('valid upgrade request is accepted (job starts, fails on SSH, no 400)', async () => {
    const sse = readSse(port);
    await new Promise((r) => setTimeout(r, 200));
    const r = await postJson(port, '/api/preflight', body({ mode: 'upgrade', extraPaths: ['/srv/data'] }));
    assert.ok(r.status < 400, `status ${r.status}: ${r.text}`);
    assert.match(await sse, /"type"\s*:\s*"error"/);
  });
});


describe('server: /api/sync bwlimit', () => {
  let server; let port; let cred;
  const fp = `SHA256:${'A'.repeat(43)}`;
  before(async () => {
    server = createServer({ logDir: LOGS });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;
    cred = { host: '127.0.0.1', port: await freePort(), username: 'root', password: 'x' };
  });
  after(() => { server.closeAllConnections?.(); server.close(); });
  const body = (bwlimit) => ({ source: cred, target: cred, phase: 'initial', reboot: false, expectedFingerprints: { source: fp, target: fp }, bwlimit });

  for (const bwlimit of [-1, 0, 20000, 'fast', '5', 'AUTO', [5], {}]) {
    test(`rejects bwlimit ${JSON.stringify(bwlimit)} with 400`, async () => {
      assert.equal((await postJson(port, '/api/sync', body(bwlimit))).status, 400);
    });
  }
  for (const bwlimit of [undefined, 'auto', 'none', 5, 0.5, 10000]) {
    test(`accepts bwlimit ${JSON.stringify(bwlimit)} (job starts, fails on SSH)`, async () => {
      const sse = readSse(port);
      await new Promise((r) => setTimeout(r, 200));
      const r = await postJson(port, '/api/sync', body(bwlimit));
      assert.ok(r.status < 400, `status ${r.status}: ${r.text}`);
      assert.match(await sse, /"type"\s*:\s*"error"/);
    });
  }
});

describe('server: job log file', () => {
  const sseEvents = (text) => text.split('\n').filter((l) => l.startsWith('data: ')).map((l) => JSON.parse(l.slice(6)));
  const waitFor = async (fn, ms = 20_000) => {
    for (const end = Date.now() + ms; Date.now() < end; await new Promise((r) => setTimeout(r, 100))) {
      const v = fn();
      if (v) return v;
    }
    return fn();
  };
  async function startServer(opts) {
    const server = createServer(opts);
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    return server;
  }

  test('preflight writes one 0600, timestamped, redacted log ending with the error', async (t) => {
    const logDir = mkdtempSync(join(tmpdir(), 'sc-joblog-'));
    const server = await startServer({ logDir });
    t.after(() => { server.closeAllConnections?.(); server.close(); rmSync(logDir, { recursive: true, force: true }); });
    const { port } = server.address();
    const cred = { host: '127.0.0.1', port: await freePort(), username: 'root' };
    const sse = readSse(port);
    await new Promise((r) => setTimeout(r, 200));
    // Target "password" is a word that is guaranteed to appear in the connect error, so the file
    // must show the redactor actually ran on it.
    const r = await postJson(port, '/api/preflight', { source: { ...cred, password: 'S3cretPassw0rd!' }, target: { ...cred, password: 'ECONNREFUSED' } });
    assert.equal(r.status, 202, r.text);
    const events = sseEvents(await sse);
    assert.ok(events.some((e) => e.type === 'error'), JSON.stringify(events));

    const files = readdirSync(logDir);
    assert.equal(files.length, 1, JSON.stringify(files));
    assert.match(files[0], /^preflight-\d{8}-\d{6}\.log$/);
    const file = join(logDir, files[0]);
    assert.equal(statSync(file).mode & 0o777, 0o600);
    const firstLog = events.find((e) => e.type === 'log');
    assert.ok(firstLog && firstLog.line.startsWith('Log: ') && firstLog.line.endsWith(files[0]), JSON.stringify(firstLog));

    const text = await waitFor(() => { const s = readFileSync(file, 'utf8'); return /error/i.test(s.trim().split('\n').at(-1)) && s; });
    assert.ok(text, `final line has no error status: ${readFileSync(file, 'utf8')}`);
    assert.ok(!text.includes('S3cretPassw0rd!') && !text.includes('ECONNREFUSED'), `secret on disk:\n${text}`);
    for (const line of text.split('\n').filter(Boolean)) assert.match(line, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/, line);
  });

  test('log dir that cannot be created: job still finishes', async (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'sc-badlog-'));
    writeFileSync(join(dir, 'file'), 'x');
    const server = await startServer({ logDir: join(dir, 'file', 'logs') });
    t.after(() => { server.closeAllConnections?.(); server.close(); rmSync(dir, { recursive: true, force: true }); });
    const { port } = server.address();
    const cred = { host: '127.0.0.1', port: await freePort(), username: 'root', password: 'x' };
    const sse = readSse(port);
    await new Promise((r) => setTimeout(r, 200));
    const r = await postJson(port, '/api/preflight', { source: cred, target: cred });
    assert.ok(r.status < 400, `status ${r.status}: ${r.text}`);
    assert.match(await sse, /"type"\s*:\s*"error"/);
    assert.equal((await request(port)).status, 200, 'server died');
  });

  test('server.js run directly uses SERVER_CLONER_LOG_DIR', async (t) => {
    const logDir = mkdtempSync(join(tmpdir(), 'sc-envlog-'));
    const port = await freePort();
    const child = spawn(process.execPath, ['server.js'], {
      cwd: ROOT, env: { ...process.env, PORT: String(port), SERVER_CLONER_LOG_DIR: logDir }, stdio: 'ignore',
    });
    t.after(() => { child.kill(); rmSync(logDir, { recursive: true, force: true }); });
    let up = false;
    for (let i = 0; i < 50 && !up; i++) {
      await new Promise((r) => setTimeout(r, 100));
      up = await request(port).then((r) => r.status === 200, () => false);
    }
    assert.ok(up, 'server.js did not start');
    const cred = { host: '127.0.0.1', port: await freePort(), username: 'root', password: 'x' };
    await postJson(port, '/api/preflight', { source: cred, target: cred });
    assert.ok(await waitFor(() => readdirSync(logDir).some((f) => /^preflight-.*\.log$/.test(f))), 'no log file in SERVER_CLONER_LOG_DIR');
  });
});

// ---------- connection check / folder scan / selection ----------

describe('classifyDirs', () => {
  const by = (dirs) => Object.fromEntries(dirs.map((d) => [d.path, d]));
  const entries = [
    { path: '/etc', bytes: 2e6 }, { path: '/usr', bytes: 9e8 }, { path: '/usr/local', bytes: 5e6 },
    { path: '/var/lib/mysql', bytes: 3e8 }, { path: '/var/lib/apt', bytes: 6e7 }, { path: '/var/lib/docker', bytes: 1e9 },
    { path: '/mnt/uploads', bytes: 2e6 }, { path: '/var/cache', bytes: 1e6 }, { path: '/var/log', bytes: 3e5 },
    { path: '/home/alice', bytes: 1e5 }, { path: '/backup', bytes: 7e9 }, { path: '/data1', bytes: null }, { path: '/disk2', bytes: 4e9 },
  ];
  const tierOrder = ['must', 'should', 'optional', 'system'];
  const sortedOk = (dirs) => dirs.every((d, i) => i === 0 || tierOrder.indexOf(dirs[i - 1].tier) < tierOrder.indexOf(d.tier)
    || (dirs[i - 1].tier === d.tier && (dirs[i - 1].bytes ?? -1) >= (d.bytes ?? -1)));

  test('same mode tiers, flags, reasons, order', () => {
    const dirs = M.classifyDirs(entries, { mode: 'same', mounts: ['/disk2'] });
    const d = by(dirs);
    for (const p of ['/etc', '/usr', '/var/lib/mysql', '/var/lib/apt', '/var/lib/docker']) {
      assert.deepEqual([d[p].tier, d[p].locked, d[p].selected], ['must', true, true], p);
    }
    for (const p of ['/mnt/uploads', '/home/alice', '/backup', '/data1', '/disk2', '/usr/local', '/var/log']) {
      assert.deepEqual([d[p].tier, d[p].locked, d[p].selected], ['should', false, true], p);
    }
    assert.deepEqual([d['/var/cache'].tier, d['/var/cache'].locked, d['/var/cache'].selected], ['optional', false, false]);
    assert.equal(d['/disk2'].mount, true);
    assert.ok(dirs.every((x) => typeof x.reason === 'string' && x.reason && x.tier !== 'system'), JSON.stringify(dirs));
    assert.deepEqual(Object.keys(dirs[0]).sort(), ['bytes', 'locked', 'mount', 'net', 'path', 'reason', 'selected', 'tier']);
    assert.ok(sortedOk(dirs), dirs.map((x) => `${x.tier} ${x.bytes}`).join(', '));
  });

  test('upgrade mode: system tier for OS dirs, DB via dump/restore', () => {
    const dirs = M.classifyDirs([...entries, { path: '/home', bytes: 2e5 }, { path: '/var/lib/systemd', bytes: 1e4 }], { mode: 'upgrade', mounts: ['/disk2'] });
    const d = by(dirs);
    for (const p of ['/usr', '/etc', '/var/lib/apt', '/var/lib/systemd']) {
      assert.deepEqual([d[p].tier, d[p].locked, d[p].selected], ['system', true, false], p);
    }
    for (const p of ['/home', '/usr/local', '/var/lib/docker', '/var/lib/mysql']) assert.equal(d[p].tier, 'must', p);
    assert.match(d['/var/lib/mysql'].reason, /dump\/restore/);
    for (const p of ['/mnt/uploads', '/backup', '/disk2', '/data1', '/home/alice']) assert.deepEqual([d[p].tier, d[p].selected], ['should', true], p);
    for (const p of ['/var/log', '/var/cache']) assert.equal(d[p].tier, 'optional', p);
    assert.ok(sortedOk(dirs));
  });
});

describe('normSelPath / validateSelPaths', () => {
  test('accepts and normalizes absolute paths', () => {
    assert.equal(M.normSelPath('/mnt//uploads/'), '/mnt/uploads');
    assert.equal(M.normSelPath('/srv/sp ace ü'), '/srv/sp ace ü');
    assert.equal(M.normSelPath('/'), '/');
  });
  test('rejects bad paths', () => {
    for (const p of ['mnt/x', '', '/a/../etc', '/a/./b', '/a\nb', '/a\0b', `/${'x'.repeat(4100)}`, 42, null]) {
      assert.throws(() => M.normSelPath(p), undefined, JSON.stringify(p));
    }
  });
  test('excludePaths never cover system dirs', () => {
    for (const p of ['/', '/etc', '/usr', '/usr/lib', '/bin', '/sbin/x', '/lib', '/lib64', '/boot', '/var/lib/dpkg', '/var/lib/apt/lists', '/etc/ssh', '/etc/ssh/sshd_config']) {
      assert.throws(() => M.validateSelPaths([], [p]), /excludePaths/, p);
    }
    const r = M.validateSelPaths([], ['/usr/local', '/etc/nginx', '/srv/skipme', '/var/cache']);
    assert.deepEqual(r.exc, ['/usr/local', '/etc/nginx', '/srv/skipme', '/var/cache']);
  });
  test('includes: deduped, nested dropped; arrays capped at 200', () => {
    assert.deepEqual(M.validateSelPaths(['/mnt/a', '/mnt/a/b', '/mnt/a/', '/srv'], []).inc, ['/mnt/a', '/srv']);
    assert.deepEqual(M.validateSelPaths(['/', '/mnt/x'], []).inc, ['/mnt/x']);
    assert.throws(() => M.validateSelPaths(Array.from({ length: 201 }, (_, i) => `/d${i}`), []));
    assert.throws(() => M.validateSelPaths('/mnt', []));
  });
});

describe('selectionRules (rsync filter, same mode)', () => {
  test('excludes first, re-includes only /mnt|/media subtrees with parent chain', () => {
    assert.deepEqual(M.selectionRules(['/mnt/uploads', '/mnt/a/b', '/srv/x', '/var/lib/cloud'], ['/srv/skipme']), [
      '- /srv/skipme', '+ /mnt/', '+ /mnt/a/', '+ /mnt/uploads', '+ /mnt/a/b', '- /mnt/a/*', '- /mnt/*',
    ]);
  });
  test('whole /media; nothing selected -> no rules', () => {
    assert.deepEqual(M.selectionRules(['/media'], []), ['+ /media']);
    assert.deepEqual(M.selectionRules([], []), []);
  });
  test('wildcards in names are escaped', () => {
    assert.deepEqual(M.selectionRules(['/mnt/a*b'], ['/srv/x?y']), ['- /srv/x\\?y', '+ /mnt/', '+ /mnt/a\\*b', '- /mnt/*']);
  });
});

describe('linkHint', () => {
  const o = { host: '203.0.113.7', port: 2222, user: 'root', targetIp: '198.51.100.9' };
  const cases = [
    ['ssh: connect to host 203.0.113.7 port 2222: Connection timed out', /firewall.*2222.*198\.51\.100\.9/],
    ['ssh: connect to host 203.0.113.7 port 2222: No route to host', /firewall/],
    ['ssh: connect to host 203.0.113.7 port 2222: Connection refused', /không lắng nghe cổng 2222/],
    ['root@203.0.113.7: Permission denied (publickey).', /PermitRootLogin/],
    ['Host key verification failed.', /host key/i],
  ];
  for (const [err, re] of cases) test(err, () => assert.match(M.linkHint(err, o), re));
});

describe('server: connect-check / scan / selection', () => {
  let server; let port; let cred;
  const fp = `SHA256:${'A'.repeat(43)}`;
  before(async () => {
    server = createServer({ logDir: LOGS });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;
    cred = { host: '127.0.0.1', port: await freePort(), username: 'root', password: 'x' };
  });
  after(() => { server.closeAllConnections?.(); server.close(); });
  const syncBody = (extra) => ({ source: cred, target: cred, phase: 'initial', expectedFingerprints: { source: fp, target: fp }, ...extra });

  const bad = {
    'includePaths not an array': { includePaths: '/mnt/x' },
    'includePaths relative': { includePaths: ['mnt/x'] },
    'includePaths with ..': { includePaths: ['/mnt/../etc'] },
    'excludePaths /etc': { excludePaths: ['/etc'] },
    'excludePaths /': { excludePaths: ['/'] },
    'excludePaths under /etc/ssh': { excludePaths: ['/etc/ssh/ssh_host_rsa_key'] },
    'excludePaths > 200': { excludePaths: Array.from({ length: 201 }, (_, i) => `/srv/p${i}`) },
  };
  for (const path of ['/api/preflight', '/api/sync']) {
    for (const [what, extra] of Object.entries(bad)) {
      test(`${path} rejects ${what} with 400`, async () => {
        assert.equal((await postJson(port, path, syncBody(extra))).status, 400);
      });
    }
  }
  test('/api/connect-check and /api/scan validate input', async () => {
    assert.equal((await postJson(port, '/api/connect-check', { source: cred })).status, 400);
    assert.equal((await postJson(port, '/api/connect-check', { source: cred, target: cred, expectedFingerprints: { source: 'x' } })).status, 400);
    assert.equal((await postJson(port, '/api/scan', { source: cred, mode: 'bogus' })).status, 400);
    assert.equal((await postJson(port, '/api/scan', {})).status, 400);
  });

  const sseFinal = (text) => text.split('\n').filter((l) => l.startsWith('data: ')).map((l) => JSON.parse(l.slice(6))).find((e) => e.type === 'done' || e.type === 'error');
  test('/api/connect-check: 202, unreachable hosts -> done with ok:false + hints (no throw)', async () => {
    const sse = readSse(port);
    await new Promise((r) => setTimeout(r, 200));
    const r = await postJson(port, '/api/connect-check', { source: cred, target: cred });
    assert.equal(r.status, 202, r.text);
    const fin = sseFinal(await sse);
    assert.equal(fin?.type, 'done', JSON.stringify(fin));
    const res = fin.result;
    assert.equal(res.ok, false);
    assert.equal(res.source.ok, false);
    assert.ok(res.source.error && res.target.error);
    assert.equal(res.link.ok, false);
    assert.deepEqual(res.tools, { source: { rsync: false }, target: { rsync: false, ssh: false, sshKeygen: false } });
    assert.ok(res.hints.length >= 1 && res.hints.every((h) => typeof h === 'string'), JSON.stringify(res.hints));
  });
  test('/api/scan: 202, unreachable source -> error event', async () => {
    const sse = readSse(port);
    await new Promise((r) => setTimeout(r, 200));
    const r = await postJson(port, '/api/scan', { source: cred, mode: 'upgrade' });
    assert.equal(r.status, 202, r.text);
    assert.equal(sseFinal(await sse)?.type, 'error');
  });
  test('/api/sync with valid selection is accepted (fails on SSH)', async () => {
    const sse = readSse(port);
    await new Promise((r) => setTimeout(r, 200));
    const r = await postJson(port, '/api/sync', syncBody({ includePaths: ['/mnt/uploads'], excludePaths: ['/srv/skipme', '/usr/local'] }));
    assert.equal(r.status, 202, r.text);
    assert.equal(sseFinal(await sse)?.type, 'error');
  });
});

describe('server: /api/attach', () => {
  let server; let port; let cred;
  const fp = `SHA256:${'A'.repeat(43)}`;
  before(async () => {
    server = createServer({ logDir: LOGS });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;
    cred = { host: '127.0.0.1', port: await freePort(), username: 'root', password: 'x' };
  });
  after(() => { server.closeAllConnections?.(); server.close(); });
  const body = (extra) => ({ source: cred, target: cred, id: 'rsync-1-1', expectedFingerprints: { source: fp, target: fp }, ...extra });

  test('validates credentials, fingerprints and job id', async () => {
    for (const extra of [{ target: undefined }, { expectedFingerprints: undefined }, { expectedFingerprints: { source: fp } }, { expectedFingerprints: { target: fp, source: 'x' } },
      { id: undefined }, { id: '' }, { id: '../x' }, { id: 'a;b' }, { id: 'a b' }, { id: 7 }, { id: 'a'.repeat(101) }]) {
      assert.equal((await postJson(port, '/api/attach', body(extra))).status, 400, JSON.stringify(extra));
    }
  });
  test('valid body -> 202, unreachable target -> error event', async () => {
    const sse = readSse(port);
    await new Promise((r) => setTimeout(r, 200));
    const r = await postJson(port, '/api/attach', body());
    assert.equal(r.status, 202, r.text);
    const fin = (await sse).split('\n').filter((l) => l.startsWith('data: ')).map((l) => JSON.parse(l.slice(6))).find((e) => e.type === 'done' || e.type === 'error');
    assert.equal(fin?.type, 'error');
    assert.equal(fin?.job, 'Attach');
  });
});

test('classifyDirs: network share is optional, not selected, in both modes', () => {
  for (const mode of ['same', 'upgrade']) {
    const [d] = M.classifyDirs([{ path: '/mnt/nas', bytes: null, mount: true, net: true }], { mode });
    assert.equal(d.tier, 'optional', mode);
    assert.equal(d.selected, false, mode);
    assert.equal(d.net, true, mode);
  }
  const [local] = M.classifyDirs([{ path: '/mnt/uploads', bytes: 1, mount: true }], { mode: 'same' });
  assert.equal(local.selected, true);
});

// ---------- DNS check after switch (public DNS + HTTPS from the local machine) ----------

describe('dnsCheck', () => {
  const SRC = '203.0.113.10', DST = '198.51.100.20';
  const fake = (dns, http) => ({
    resolve4: async (d) => { const v = dns[d]; if (v instanceof Error) throw v; return v; },
    fetch: async (url, opts) => {
      assert.equal(opts.redirect, 'manual');
      assert.ok(opts.signal instanceof AbortSignal);
      const v = http[new URL(url).hostname];
      if (v instanceof Error) throw v;
      return { status: v, body: null };
    },
  });
  const one = async (dns, https, baseline = null) => (await dnsCheck({ domains: ['a.example.com'], sourceIp: SRC, targetIp: DST, baseline },
    fake({ 'a.example.com': dns }, { 'a.example.com': https }))).results[0];

  test('switched: A record = target, HTTPS matches baseline -> ok', async () => {
    const r = await dnsCheck({ domains: ['a.example.com'], sourceIp: SRC, targetIp: DST, baseline: { 'a.example.com': { https: 200 } } },
      fake({ 'a.example.com': [DST] }, { 'a.example.com': 200 }));
    assert.deepEqual(r, { ok: true, results: [{ domain: 'a.example.com', dns: 'target', addresses: [DST], https: 200, expected: 200, ok: true, hint: null }] });
  });
  test('not switched: A record still source -> ttl hint', async () => {
    const r = await one([SRC], 200);
    assert.equal(r.dns, 'source'); assert.equal(r.ok, false); assert.equal(r.hint, 'ttl');
  });
  test('both IPs still listed -> mixed', async () => {
    const r = await one([DST, SRC], 200);
    assert.equal(r.dns, 'target'); assert.equal(r.ok, false); assert.equal(r.hint, 'mixed');
  });
  test('proxied + 526 -> other, proxy_tls hint', async () => {
    const r = await one(['104.16.0.1'], 526);
    assert.equal(r.dns, 'other'); assert.equal(r.https, 526); assert.equal(r.ok, false); assert.equal(r.hint, 'proxy_tls');
  });
  test('proxied + 200 -> ok with proxy hint (DNS alone cannot confirm)', async () => {
    const r = await one(['104.16.0.1'], 200);
    assert.equal(r.ok, true); assert.equal(r.hint, 'proxy');
    const all = await dnsCheck({ domains: ['a.example.com'], sourceIp: SRC, targetIp: DST }, fake(['104.16.0.1'], 200));
    assert.equal(all.ok, false, 'overall ok needs DNS to confirm the switch');
  });
  test('TLS error on direct domain -> cert hint', async () => {
    const r = await one([DST], Object.assign(new TypeError('fetch failed'), { cause: { code: 'CERT_HAS_EXPIRED' } }));
    assert.equal(r.https, 'CERT_HAS_EXPIRED'); assert.equal(r.ok, false); assert.equal(r.hint, 'cert');
  });
  test('fetch timeout / connection error -> conn hint', async () => {
    const t1 = await one([DST], new DOMException('timed out', 'TimeoutError'));
    assert.equal(t1.https, 'timeout'); assert.equal(t1.hint, 'conn'); assert.equal(t1.ok, false);
    const t2 = await one([DST], Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } }));
    assert.equal(t2.https, 'ECONNREFUSED'); assert.equal(t2.hint, 'conn');
  });
  test('baseline mismatch -> mismatch; without baseline any code < 500 is ok', async () => {
    const r = await one([DST], 404, { 'a.example.com': { https: 200 } });
    assert.equal(r.expected, 200); assert.equal(r.ok, false); assert.equal(r.hint, 'mismatch');
    assert.equal((await one([DST], 404)).ok, true);
    assert.equal((await one([DST], 502)).hint, 'server_error');
  });
  test('resolve error -> dns error, resolve hint', async () => {
    const r = await one(Object.assign(new Error('queryA ENOTFOUND'), { code: 'ENOTFOUND' }), 200);
    assert.equal(r.dns, 'error'); assert.deepEqual(r.addresses, ['ENOTFOUND']); assert.equal(r.hint, 'resolve'); assert.equal(r.ok, false);
  });
  test('keeps order, caps at 20, overall ok is the AND', async () => {
    const domains = Array.from({ length: 25 }, (_, i) => `d${i}.example.com`);
    const dns = Object.fromEntries(domains.map((d, i) => [d, [i === 3 ? SRC : DST]]));
    const http = Object.fromEntries(domains.map((d) => [d, 200]));
    const r = await dnsCheck({ domains, sourceIp: SRC, targetIp: DST }, fake(dns, http));
    assert.equal(r.results.length, 20);
    assert.deepEqual(r.results.map((x) => x.domain), domains.slice(0, 20));
    assert.equal(r.ok, false);
  });
});

describe('validDnsCheck', () => {
  const ok = { domains: ['Shop.Example.com', 'shop.example.com'], targetIp: '198.51.100.20' };
  test('normalizes valid input', () => {
    assert.deepEqual(validDnsCheck({ ...ok, sourceIp: '', baseline: { 'shop.example.com': { https: null } } }),
      { domains: ['shop.example.com'], targetIp: '198.51.100.20', sourceIp: null, baseline: { 'shop.example.com': { https: null } } });
  });
  const bad = {
    'domains missing': { targetIp: '198.51.100.20' },
    'domains empty': { ...ok, domains: [] },
    'more than 20': { ...ok, domains: Array.from({ length: 21 }, (_, i) => `d${i}.example.com`) },
    'bad hostname': { ...ok, domains: ['a b.com'] },
    'url not hostname': { ...ok, domains: ['https://x.com/'] },
    'non-string domain': { ...ok, domains: [42] },
    'bad targetIp': { ...ok, targetIp: 'x.example.com' },
    'missing targetIp': { domains: ok.domains },
    'bad sourceIp': { ...ok, sourceIp: '1.2.3' },
    'baseline array': { ...ok, baseline: [] },
    'baseline unlisted domain': { ...ok, baseline: { 'evil.example.com': { https: 200 } } },
    'baseline string code': { ...ok, baseline: { 'shop.example.com': { https: '200' } } },
    'baseline out of range': { ...ok, baseline: { 'shop.example.com': { https: 999 } } },
    'baseline extra key': { ...ok, baseline: { 'shop.example.com': { https: 200, x: 1 } } },
  };
  for (const [what, b] of Object.entries(bad)) test(`rejects ${what}`, () => assert.throws(() => validDnsCheck(b)));

  test('POST /api/dns-check rejects a bad body with 400', async () => {
    const server = createServer({ logDir: LOGS });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    try {
      for (const b of [bad['baseline unlisted domain'], bad['bad targetIp'], bad['more than 20']]) {
        assert.equal((await postJson(server.address().port, '/api/dns-check', b)).status, 400);
      }
    } finally { server.closeAllConnections?.(); server.close(); }
  });
});

// ---------- read-only inspect jobs (lib/inspect.js) ----------

describe('parseItemize (rsync -n -i)', () => {
  const out = [
    'receiving incremental file list',
    '.d..t...... ./',
    '>f+++++++++ new file.txt',
    '>f.st...... app/config.php',
    '>f..t...... app/touched',
    'cd+++++++++ uploads/2026/',
    'cL+++++++++ current -> releases/3',
    'cLc.T...... latest -> releases/4',
    '.f...p..... perms-only',
    '*deleting   old/cache.bin',
    '*deleting   old/',
    '',
    'sent 1,234 bytes  received 56 bytes  2,580.00 bytes/sec',
    'total size is 9,999  speedup is 7.75 (DRY RUN)',
  ].join('\n');
  test('classifies missing / changed / extra and ignores noise', () => {
    const r = parseItemize(out);
    assert.deepEqual({ missing: r.missing, changed: r.changed, extra: r.extra }, { missing: 3, changed: 3, extra: 2 });
    assert.deepEqual(r.sample.slice(0, 3), [
      { kind: 'missing', file: 'new file.txt' }, { kind: 'changed', file: 'app/config.php' }, { kind: 'changed', file: 'app/touched' },
    ]);
    assert.ok(r.sample.some((s) => s.kind === 'extra' && s.file === 'old/cache.bin'));
    assert.ok(!r.sample.some((s) => s.file === './' || s.file === 'perms-only'));
  });
  test('sample is capped at 50, counts are not', () => {
    const r = parseItemize(Array.from({ length: 120 }, (_, i) => `>f+++++++++ f${i}`).join('\n'));
    assert.equal(r.missing, 120);
    assert.equal(r.sample.length, 50);
  });
  test('empty / undefined input', () => {
    assert.deepEqual(parseItemize(''), { missing: 0, changed: 0, extra: 0, sample: [] });
    assert.deepEqual(parseItemize(undefined), { missing: 0, changed: 0, extra: 0, sample: [] });
  });
});

test('file check reports a zero-difference timeout as incomplete', () => {
  const clean = { missing: 0, changed: 0, error: undefined, timedOut: false };
  assert.equal(filesMatch([clean]), true);
  assert.equal(filesMatch([clean, { ...clean, timedOut: true }]), false);
  assert.equal(filesMatch([{ ...clean, error: 'rsync failed' }]), false);
});

describe('verifyExcludes', () => {
  test('relative to the verified dir, includes volatile dirs', () => {
    assert.deepEqual(verifyExcludes('/etc').filter((e) => e === '/fstab' || e === '/network/interfaces*').sort(), ['/fstab', '/network/interfaces*']);
    assert.ok(verifyExcludes('/var/lib').includes('/mysql'));
    assert.ok(verifyExcludes('/var').includes('/log'));
    assert.deepEqual(verifyExcludes('/home'), []);
    assert.ok(verifyExcludes('/').includes('/proc') && verifyExcludes('/').includes('/var/lib/docker'));
  });
  test('user-unticked paths below the dir are excluded, wildcards escaped, others ignored', () => {
    assert.deepEqual(verifyExcludes('/home', ['/home/bob/cache', '/srv/x', '/home/a*b']), ['/bob/cache', '/a\\*b']);
  });
});

describe('parseDu', () => {
  const b64 = (s) => Buffer.from(s).toString('base64');
  test('total + children, largest first, odd names decoded', () => {
    const text = ['RC 0', `S 300 ${b64('/var/www')}`, `S 100 ${b64('/var/www/a b')}`, `S 200 ${b64('/var/www/ünï\tx')}`].join('\n');
    assert.deepEqual(parseDu(text, '/var/www'), {
      path: '/var/www', bytes: 300 * 1024, timedOut: false,
      children: [{ path: '/var/www/ünï\tx', bytes: 200 * 1024 }, { path: '/var/www/a b', bytes: 100 * 1024 }],
    });
  });
  test('timeout: no total line -> sum of children, timedOut', () => {
    const r = parseDu(['RC 124', `S 5 ${b64('/srv/x')}`, `S 7 ${b64('/srv/y')}`].join('\n'), '/srv');
    assert.equal(r.timedOut, true);
    assert.equal(r.bytes, 12 * 1024);
  });
  test('caps children at 50', () => {
    const lines = Array.from({ length: 60 }, (_, i) => `S ${i + 1} ${b64(`/d/c${i}`)}`);
    assert.equal(parseDu(lines.join('\n'), '/d').children.length, 50);
  });
});

describe('diffResult (diff -u exit code)', () => {
  test('0 = identical', () => assert.deepEqual(diffResult(0, ''), { same: true, diff: '', lines: 0 }));
  test('1 = differs, counts +/- lines without headers', () => {
    const out = '--- source\n+++ target\n@@ -1,2 +1,2 @@\n a\n-b\n+c\n';
    assert.deepEqual(diffResult(1, out), { same: false, diff: out.trimEnd(), lines: 2 });
  });
  test('> 1 = error', () => assert.throws(() => diffResult(2, '', 'diff: x: No such file'), /exit 2/));
  test('null (killed) = error', () => assert.throws(() => diffResult(null, '')));
  test(`caps at ${DIFF_MAX_LINES} lines`, () => {
    const out = ['--- source', '+++ target', ...Array.from({ length: 3000 }, (_, i) => `+l${i}`)].join('\n');
    const r = diffResult(1, out);
    const lines = r.diff.split('\n');
    assert.equal(lines.length, DIFF_MAX_LINES + 1);
    assert.match(lines.at(-1), /1002/);
    assert.equal(r.lines, 3000);
  });
});

describe('server: verify / scan-dir / config-diff', () => {
  let server; let port; let cred;
  const fp = `SHA256:${'A'.repeat(43)}`;
  const fps = { source: fp, target: fp };
  before(async () => {
    server = createServer({ logDir: LOGS });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;
    cred = { host: '127.0.0.1', port: await freePort(), username: 'root', password: 'x' };
  });
  after(() => { server.closeAllConnections?.(); server.close(); });

  const bad = {
    '/api/verify': {
      'no fingerprints': { paths: ['/home'] },
      'only source fingerprint': { expectedFingerprints: { source: fp }, paths: ['/home'] },
      'paths missing': { expectedFingerprints: fps },
      'paths empty': { expectedFingerprints: fps, paths: [] },
      'paths > 50': { expectedFingerprints: fps, paths: Array.from({ length: 51 }, (_, i) => `/srv/p${i}`) },
      'relative path': { expectedFingerprints: fps, paths: ['home'] },
      'path with ..': { expectedFingerprints: fps, paths: ['/home/../etc'] },
      'checksum string': { expectedFingerprints: fps, paths: ['/home'], checksum: 'yes' },
      'checksum number': { expectedFingerprints: fps, paths: ['/home'], checksum: 1 },
    },
    '/api/scan-dir': {
      'no fingerprints': { path: '/var/www' },
      'no path': { expectedFingerprints: fps },
      'relative path': { expectedFingerprints: fps, path: 'var/www' },
      '/proc': { expectedFingerprints: fps, path: '/proc' },
    },
    '/api/config-diff': {
      'no fingerprints': { path: '/etc/hosts' },
      'only target fingerprint': { expectedFingerprints: { target: fp }, path: '/etc/hosts' },
      'newline in path': { expectedFingerprints: fps, path: '/etc/hosts\n/etc/shadow' },
      '/proc/x': { expectedFingerprints: fps, path: '/proc/x' },
      '/sys/x': { expectedFingerprints: fps, path: '/sys/kernel/x' },
      '/dev/x': { expectedFingerprints: fps, path: '/dev/sda' },
      '/run/x': { expectedFingerprints: fps, path: '/run/secrets' },
    },
  };
  for (const [route, cases] of Object.entries(bad)) {
    for (const [what, extra] of Object.entries(cases)) {
      test(`${route} rejects ${what} with 400`, async () => {
        assert.equal((await postJson(port, route, { source: cred, target: cred, ...extra })).status, 400);
      });
    }
  }

  const sseFinal = (text) => text.split('\n').filter((l) => l.startsWith('data: ')).map((l) => JSON.parse(l.slice(6))).find((e) => e.type === 'done' || e.type === 'error');
  for (const [route, body] of [
    ['/api/verify', { expectedFingerprints: fps, paths: ['/home', '/var/www'], checksum: true }],
    ['/api/scan-dir', { expectedFingerprints: { source: fp }, path: '/var/www' }],
    ['/api/config-diff', { expectedFingerprints: fps, path: '/etc/nginx/nginx.conf' }],
  ]) {
    test(`${route}: valid body -> 202, unreachable host -> error event`, async () => {
      const sse = readSse(port);
      await new Promise((r) => setTimeout(r, 200));
      const r = await postJson(port, route, { source: cred, target: cred, ...body });
      assert.equal(r.status, 202, r.text);
      assert.equal(sseFinal(await sse)?.type, 'error');
    });
  }

  test('config-diff result goes over SSE but never into the log file', async (t) => {
    const logDir = mkdtempSync(join(tmpdir(), 'sc-cdlog-'));
    const secret = 'DB_PASSWORD=hunter2-in-env';
    const configDiff = async ({ path }, log) => { log(`So sánh ${path}: khác 1 dòng`); return { path, same: false, diff: `--- source\n+++ target\n-${secret}`, source: { exists: true, bytes: 1 }, target: { exists: true, bytes: 1 } }; };
    const s = createServer({ logDir, jobs: { configDiff } });
    await new Promise((r) => s.listen(0, '127.0.0.1', r));
    t.after(() => { s.closeAllConnections?.(); s.close(); rmSync(logDir, { recursive: true, force: true }); });
    const p = s.address().port;
    const sse = readSse(p);
    await new Promise((r) => setTimeout(r, 200));
    const r = await postJson(p, '/api/config-diff', { source: cred, target: cred, expectedFingerprints: fps, path: '/srv/app/.env' });
    assert.equal(r.status, 202, r.text);
    const fin = sseFinal(await sse);
    assert.equal(fin?.type, 'done');
    assert.ok(fin.result.diff.includes(secret), 'SSE must carry the diff');
    const [file] = readdirSync(logDir);
    let text = '';
    for (let i = 0; i < 50 && !/done/.test(text); i++) { await new Promise((res) => setTimeout(res, 50)); text = readFileSync(join(logDir, file), 'utf8'); }
    assert.match(text.trim().split('\n').at(-1), /done \{"logged":false\}$/);
    assert.ok(!text.includes('hunter2'), `diff content on disk:\n${text}`);
  });
});
