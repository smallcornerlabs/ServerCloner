// Scenario (a): app run by hand in a terminal (no docker). ubuntu:24.04 -> ubuntu:24.04.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import {
  LONG, dockerAvailable, buildImage, sourceHost, cname, run, rmContainers, dexec, dtry,
  setRootPassword, waitFor, sshLogin, reachable, logSink, assertNoSecrets,
} from './helpers.js';

const SRC_PW = 'srcpass';
const DST_PW = 'dstpass';
const EXTRA = ['/etc/hosts', '/etc/hostname', '/.dockerenv'];
const SEL = { includePaths: ['/mnt/uploads'], excludePaths: ['/srv/skipme'] };
const skip = !dockerAvailable() ? 'docker not available' : !sourceHost() ? 'no LAN IPv4 (set SYNC_TEST_SRC_HOST)' : false;

describe('integration (a): non-docker clone', { skip, timeout: LONG }, () => {
  const SRC = cname('a-src');
  const DST = cname('a-dst');
  let migrate; let source; let target;
  const sink = logSink('a');

  before(async () => {
    migrate = await import('../../lib/migrate.js');
    const image = buildImage('sc-test-u24');
    const srcHost = sourceHost();
    source = { host: srcHost, port: run({ name: SRC, image, bindIp: srcHost }), username: 'root', password: SRC_PW };
    target = { host: '127.0.0.1', port: run({ name: DST, image, bindIp: '127.0.0.1' }), username: 'root', password: DST_PW };
    setRootPassword(SRC, SRC_PW);
    setRootPassword(DST, DST_PW);
    await waitFor(() => sshLogin(source), 60_000, 'source sshd');
    await waitFor(() => sshLogin(target), 60_000, 'target sshd');
    assert.ok(reachable(DST, source.host, source.port),
      `target container cannot reach ${source.host}:${source.port}; set SYNC_TEST_SRC_HOST to an IP reachable from Mac and containers`);

    // Source fixture: extra user, private file, web app with hardlink + hardcoded IP, existing authorized key.
    dexec(SRC, `
      set -e
      useradd -m -s /bin/bash alice
      echo 'alice secret' > /home/alice/notes.txt && chown alice:alice /home/alice/notes.txt && chmod 600 /home/alice/notes.txt
      mkdir -p /var/www/app/data /root/.ssh && chmod 700 /root/.ssh
      echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExistingKeyForTestsOnly existing@src' > /root/.ssh/authorized_keys
      chmod 600 /root/.ssh/authorized_keys
      printf 'require("http").createServer((q,s)=>s.end("ok")).listen(process.env.PORT)\\n' > /var/www/app/server.js
      echo 'API_HOST=${source.host}' > /var/www/app/config.env
      echo payload > /var/www/app/data/a && ln /var/www/app/data/a /var/www/app/data/b
      chmod 640 /var/www/app/config.env
      mkdir -p /mnt/uploads /srv/skipme
      head -c 2000000 /dev/urandom > /mnt/uploads/photo.jpg
      head -c 3000000 /dev/zero > /srv/skipme/big.bin
    `);
    dexec(DST, 'echo dst-only > /root/dst-only.txt');
    // Manual "npm run"-style process: started from a terminal, detached with setsid.
    dexec(SRC, 'cd /var/www/app && PORT=3123 setsid node server.js > /var/log/app.log 2>&1 < /dev/null & disown; true');
    await waitFor(() => dtry(SRC, 'ss -ltn | grep -q :3123 && echo up'), 30_000, 'source app listening');
  });

  after(() => rmContainers(SRC, DST));

  let report;
  test('preflight reports the source correctly', { timeout: LONG }, async () => {
    report = await migrate.preflight({ source, target }, sink.log);
    assert.equal(report.osMatch, true);
    assert.equal(report.os.source.id, 'ubuntu');
    assert.equal(report.os.source.versionId, '24.04');
    assert.equal(report.arch.source, report.arch.target);
    assert.equal(report.disk.ok, true);
    assert.equal(report.docker.installed, false);
    assert.ok(Array.isArray(report.pm2Users));
    const app = report.manualProcs.find((p) => /server\.js/.test(p.cmd));
    assert.ok(app, `manual node proc not detected: ${JSON.stringify(report.manualProcs)}`);
    assert.equal(app.cwd, '/var/www/app');
    assert.equal(app.user, 'root');
    assert.ok(report.ports.includes(3123), `ports: ${report.ports}`);
    assert.ok(report.ipHits.some((h) => String(h).includes('/var/www/app/config.env')), `ipHits: ${report.ipHits}`);
    assert.ok(report.fingerprints.source && report.fingerprints.target);
    assert.notEqual(report.fingerprints.source, report.fingerprints.target);
    assert.ok(report.warnings.some((w) => w.includes('/mnt/uploads')), `no /mnt warning: ${JSON.stringify(report.warnings)}`);
  });

  let check;
  test('connectCheck: both sides root + target -> source link, temp key removed', { timeout: LONG }, async () => {
    check = await migrate.connectCheck({ source, target, expectedFingerprints: report.fingerprints }, sink.log);
    assert.equal(check.ok, true, JSON.stringify(check));
    assert.equal(check.link.ok, true);
    assert.equal(typeof check.link.latencyMs, 'number');
    assert.ok(check.link.bandwidthMBps === null || check.link.bandwidthMBps > 0, JSON.stringify(check.link));
    assert.equal(check.source.root, true);
    assert.match(check.source.os, /^ubuntu 24\.04 \S+$/);
    assert.equal(check.target.fingerprint, report.fingerprints.target);
    assert.deepEqual(check.tools, { source: { rsync: true }, target: { rsync: true, ssh: true, sshKeygen: true } });
    assert.equal(dtry(SRC, 'grep -c sync-clouds-tmp /root/.ssh/authorized_keys') ?? '0', '0', 'temp key left on source');
    assert.ok(dexec(SRC, 'cat /root/.ssh/authorized_keys').includes('existing@src'), 'existing key lost');
    assert.equal(dtry(DST, 'ls /run/sync-clouds/cc* 2>/dev/null'), null, 'temp key files left on target');
  });

  test('scanDirs: /mnt/uploads is should + selected, OS dirs locked', { timeout: LONG }, async () => {
    const scan = await migrate.scanDirs({ source, expectedFingerprints: { source: report.fingerprints.source } }, sink.log);
    assert.ok(scan.usedBytes > 0);
    const d = Object.fromEntries(scan.dirs.map((x) => [x.path, x]));
    assert.deepEqual([d['/mnt/uploads']?.tier, d['/mnt/uploads']?.selected], ['should', true], JSON.stringify(scan.dirs));
    assert.ok(d['/mnt/uploads'].bytes >= 1_900_000, JSON.stringify(d['/mnt/uploads']));
    assert.deepEqual([d['/etc'].tier, d['/etc'].locked], ['must', true]);
    assert.equal(d['/srv/skipme']?.tier, 'should');
    assert.ok(scan.warnings.some((w) => w.includes('/mnt/uploads')), JSON.stringify(scan.warnings));
  });

  test('pass 1 (initial): data copied while source keeps running', { timeout: LONG }, async () => {
    const r = await migrate.sync({ source, target, phase: 'initial', reboot: false, extraExcludes: EXTRA, bwlimit: 'auto', ...SEL }, sink.log);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.ok(sink.lines.some((l) => l.startsWith('Đo băng thông:')), 'bandwidth probe did not run');
    assert.ok(sink.lines.some((l) => /^\$ rsync .*--bwlimit=\d+/.test(l)), 'rsync ran without --bwlimit');
    assert.equal(dexec(DST, 'cat /var/www/app/server.js').includes('createServer'), true);
    assert.equal(dtry(DST, 'test -e /root/dst-only.txt && echo still'), null, '--delete did not remove target-only file');
    assert.ok(dtry(SRC, 'ss -ltn | grep -q :3123 && echo up'), 'source app must keep running after pass 1');
    assert.equal(dtry(SRC, 'grep -c sync-clouds-tmp /root/.ssh/authorized_keys') ?? '0', '0', 'temp key left on source');
    assert.equal(dexec(DST, 'md5sum < /mnt/uploads/photo.jpg'), dexec(SRC, 'md5sum < /mnt/uploads/photo.jpg'), 'selected /mnt/uploads not copied');
    assert.equal(dtry(DST, 'test -e /srv/skipme && echo yes'), null, 'excluded /srv/skipme copied');
  });

  let verify;
  test('inspect after pass 1: verifyFiles finds 0 diffs, then a source edit; configDiff shows a diff', { timeout: LONG }, async () => {
    const inspect = await import('../../lib/inspect.js');
    const opts = { source, target, expectedFingerprints: report.fingerprints, paths: ['/var/www', '/home', '/var/log'] };
    verify = await inspect.verifyFiles(opts, sink.log);
    assert.deepEqual(verify.paths.map((p) => p.path), ['/var/www', '/home'], '/var/log must be skipped');
    for (const p of verify.paths) assert.deepEqual([p.missing, p.changed, p.error], [0, 0, undefined], JSON.stringify(p));
    dexec(SRC, "printf '// v\\n' >> /var/www/app/server.js"); // harmless for the running app; pass 2 carries it
    const again = await inspect.verifyFiles({ ...opts, paths: ['/var/www'] }, sink.log);
    assert.equal(again.ok, false);
    assert.ok(again.paths[0].sample.some((s) => s.kind === 'changed' && s.file === '/var/www/app/server.js'), JSON.stringify(again));
    assert.equal(dtry(SRC, 'grep -c sync-clouds-tmp /root/.ssh/authorized_keys') ?? '0', '0', 'temp key left on source');
    assert.equal(dtry(DST, 'ls /run/sync-clouds/vf* 2>/dev/null'), null, 'temp key files left on target');
    const cd = await inspect.configDiff({ source, target, expectedFingerprints: report.fingerprints, path: '/etc/hostname' }, sink.log);
    assert.equal(cd.same, false);
    assert.ok(cd.diff.includes(`-${SRC.slice(0, 60)}`) && cd.diff.includes(`+${DST.slice(0, 60)}`), cd.diff);
    assert.ok(!sink.lines.some((l) => l.includes(SRC.slice(0, 60)) && l.startsWith('So sánh')), 'file content reached the log');
  });

  let finalResult;
  test('pass 2 (final, reboot:false, replaceIp)', { timeout: LONG }, async () => {
    dexec(SRC, 'echo late-change > /var/www/app/late.txt'); // delta only pass 2 can carry
    dexec(SRC, 'echo late-upload > /mnt/uploads/late.txt');
    finalResult = await migrate.sync({ source, target, phase: 'final', replaceIp: true, reboot: false, extraExcludes: EXTRA, ...SEL }, sink.log);
    assert.equal(typeof finalResult.ok, 'boolean');
    assert.equal(dexec(DST, 'cat /var/www/app/late.txt'), 'late-change');
    assert.equal(dexec(DST, 'cat /mnt/uploads/late.txt'), 'late-upload');
    assert.ok(dtry(DST, 'test -f /mnt/uploads/photo.jpg && echo yes'), 'photo.jpg missing after pass 2');
    assert.equal(dtry(DST, 'test -e /srv/skipme && echo yes'), null, 'excluded /srv/skipme copied in pass 2');
  });

  test('target is a faithful clone', () => {
    // users + ownership/perms
    assert.ok(dtry(DST, 'id -u alice'), 'user alice missing');
    assert.equal(dexec(DST, 'stat -c "%U %G %a" /home/alice/notes.txt'), 'alice alice 600');
    assert.equal(dexec(DST, 'cat /home/alice/notes.txt'), 'alice secret');
    assert.equal(dexec(DST, 'stat -c "%a" /var/www/app/config.env'), '640');
    assert.equal(dexec(DST, 'grep "^alice:" /etc/shadow | cut -d: -f2'), dexec(SRC, 'grep "^alice:" /etc/shadow | cut -d: -f2'));
    // hardlink preserved
    const [ia, ib] = dexec(DST, 'stat -c %i /var/www/app/data/a /var/www/app/data/b').split('\n');
    assert.equal(ia, ib, 'hardlink not preserved');
    assert.equal(dexec(DST, 'stat -c %h /var/www/app/data/a'), '2');
    // ssh host keys kept from source (clients see no "host key changed" after DNS switch)
    assert.equal(dexec(DST, 'cat /etc/ssh/ssh_host_ed25519_key.pub'), dexec(SRC, 'cat /etc/ssh/ssh_host_ed25519_key.pub'));
    // excluded files stay the target's own
    assert.equal(dexec(DST, 'cat /etc/hostname'), DST.slice(0, 60));
  });

  test('source IP replaced by target IP', () => {
    const cfg = dexec(DST, 'cat /var/www/app/config.env');
    assert.ok(!cfg.includes(source.host), cfg);
    assert.ok(cfg.includes(target.host), cfg);
    assert.equal(dexec(SRC, 'cat /var/www/app/config.env'), `API_HOST=${source.host}`, 'source must not be modified');
  });

  test('systemd unit generated for the manual process', () => {
    const unit = dexec(DST, 'cat /etc/systemd/system/sync-clouds-app-1.service');
    const lines = unit.split('\n').map((l) => l.trim());
    assert.ok(lines.includes('WorkingDirectory=/var/www/app'), unit);
    const exec = lines.find((l) => l.startsWith('ExecStart='));
    assert.match(exec ?? '', /node/, unit);
    assert.match(exec ?? '', /server\.js/, unit);
    assert.ok(lines.includes('User=root'), unit);
    assert.ok(lines.some((l) => l === 'Environment="PORT=3123"'), unit);
    assert.ok(lines.includes('WantedBy=multi-user.target'), unit);
    assert.equal(dtry(SRC, 'test -e /etc/systemd/system/sync-clouds-app-1.service && echo yes'), null, 'unit must not be written on source');
  });

  test('temporary trust key cleaned up', () => {
    const srcKeys = dexec(SRC, 'cat /root/.ssh/authorized_keys');
    assert.ok(!srcKeys.includes('sync-clouds-tmp'), srcKeys);
    assert.ok(srcKeys.includes('existing@src'), 'pre-existing key on source was lost');
    const dstKeys = dtry(DST, 'cat /root/.ssh/authorized_keys') ?? '';
    assert.ok(!dstKeys.includes('sync-clouds-tmp'), `temp key copied to target and left there:\n${dstKeys}`);
    assert.ok(dstKeys.includes('existing@src'), 'target authorized_keys must equal source');
    assert.equal(dtry(SRC, 'test -e /var/lib/sync-clouds/snapshot.json && echo yes'), 'yes', 'snapshot.json missing on source');
    assert.equal(dtry(DST, 'test -e /var/lib/sync-clouds/snapshot.json && echo yes'), null, 'snapshot.json must not be cloned');
  });

  test('target now accepts the SOURCE root password only', async () => {
    assert.equal(await sshLogin({ ...target, password: SRC_PW }), true);
    assert.equal(await sshLogin({ ...target, password: DST_PW }), false);
  });

  test('source was quiesced, rollback restarts it', { timeout: LONG }, async () => {
    assert.equal(dtry(SRC, 'pgrep -fx "node server.js"'), null, 'manual process should be stopped after cutover');
    await migrate.rollbackSource({ source }, sink.log);
    await waitFor(() => dtry(SRC, 'ss -ltn | grep -q :3123 && echo up'), 30_000, 'source app back after rollback');
  });

  test('no credential ever reached log() or results', () => {
    assert.ok(sink.lines.length > 0, 'log() was never called');
    assertNoSecrets(assert, [...sink.lines, report, check, verify, finalResult], [SRC_PW, DST_PW]);
  });
});
