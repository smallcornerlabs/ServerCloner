// Scenario (d): mode 'upgrade', no docker. ubuntu:22.04 (nginx + MariaDB + PostgreSQL + Redis + manual node app)
// -> ubuntu:24.04. Software is reinstalled on the target, data copied, DBs dumped/restored.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import {
  dockerAvailable, buildImage, sourceHost, cname, run, rmContainers, dexec, dtry,
  setRootPassword, waitFor, sshLogin, reachable, logSink, assertNoSecrets, ensureService,
} from './helpers.js';

const LONGER = 60 * 60_000; // apt installs on the target are slow
const SRC_PW = 'srcpass-d';
const DST_PW = 'dstpass-d';
const ALICE_PW = 'alicepw-d1';
const MY_PW = 'myPW-d77';
const PG_PW = 'pgPW-d88';
const ROW = 'ROWSECRET-5d2c'; // DB row content: must never reach the log
const REDIS_VAL = 'redisval-9e1f';
const EXTRA_PATH = '/data/extra';
const skip = !dockerAvailable() ? 'docker not available' : !sourceHost() ? 'no LAN IPv4 (set SYNC_TEST_SRC_HOST)' : false;

const installed = (name, pkg) => dtry(name, `dpkg-query -W -f='\${Status}' ${pkg} 2>/dev/null`) === 'install ok installed';
const osVersion = (name) => dexec(name, '. /etc/os-release && echo $VERSION_ID');

describe('integration (d): upgrade 22.04 -> 24.04, no docker', { skip, timeout: LONGER }, () => {
  const SRC = cname('d-src');
  const DST = cname('d-dst');
  let migrate; let source; let target; let dstHadAptRotate;
  const sink = logSink('d');
  const results = [];

  before(async () => {
    migrate = await import('../../lib/migrate.js');
    const srcHost = sourceHost();
    source = { host: srcHost, port: run({ name: SRC, image: buildImage('sc-test-u22-stack'), bindIp: srcHost }), username: 'root', password: SRC_PW };
    target = { host: '127.0.0.1', port: run({ name: DST, image: buildImage('sc-test-u24'), bindIp: '127.0.0.1' }), username: 'root', password: DST_PW };
    setRootPassword(SRC, SRC_PW);
    setRootPassword(DST, DST_PW);
    await waitFor(() => sshLogin(source), 60_000, 'source sshd');
    await waitFor(() => sshLogin(target), 60_000, 'target sshd');
    assert.ok(reachable(DST, source.host, source.port), `target cannot reach ${source.host}:${source.port}; set SYNC_TEST_SRC_HOST`);
    assert.equal(osVersion(SRC), '22.04');
    assert.equal(osVersion(DST), '24.04');

    dexec(SRC, `
      set -e
      useradd -m -u 1500 -s /bin/bash alice
      echo 'alice:${ALICE_PW}' | chpasswd
      echo 'alice secret' > /home/alice/notes.txt && chown alice:alice /home/alice/notes.txt && chmod 600 /home/alice/notes.txt
      mkdir -p /var/www/app /var/www/shop ${EXTRA_PATH} /root/.ssh && chmod 700 /root/.ssh
      echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExistingKeyForTestsOnly existing@src' > /root/.ssh/authorized_keys
      chmod 600 /root/.ssh/authorized_keys
      printf 'require("http").createServer((q,s)=>s.end("ok")).listen(process.env.PORT)\\n' > /var/www/app/server.js
      echo 'API_HOST=${source.host}' > /var/www/app/config.env
      echo extra-data > ${EXTRA_PATH}/file.txt
      echo shop-ok > /var/www/shop/index.html
      printf 'server {\\n  listen 8081;\\n  listen 80;\\n  server_name shop.example.com;\\n  root /var/www/shop;\\n}\\n' > /etc/nginx/sites-available/shop
      ln -s /etc/nginx/sites-available/shop /etc/nginx/sites-enabled/shop
      mkdir -p /etc/cron.daily /etc/logrotate.d
      printf '#!/bin/sh\\necho backup\\n' > /etc/cron.daily/sc-backup && chmod 755 /etc/cron.daily/sc-backup
      printf '/var/log/app.log {\\n  daily\\n}\\n' > /etc/logrotate.d/sc-app
      echo '17 3 * * * root /bin/true # sc-crontab' >> /etc/crontab
      [ ! -f /etc/logrotate.d/apt ] || echo '# sc-old-release' >> /etc/logrotate.d/apt
    `);
    dexec(DST, 'echo keep > /var/tmp/dst-sentinel');
    dstHadAptRotate = !!dtry(DST, 'test -f /etc/logrotate.d/apt && echo yes');
    for (const s of ['nginx', 'mysql', 'postgresql', 'redis']) await ensureService(SRC, s);
    dexec(SRC, `
      set -e
      mysql -e "CREATE DATABASE shopdb; CREATE TABLE shopdb.orders (id INT PRIMARY KEY, note VARCHAR(64));
        INSERT INTO shopdb.orders VALUES (1,'a'),(2,'b'),(3,'${ROW}');
        CREATE USER 'shopuser'@'localhost' IDENTIFIED BY '${MY_PW}'; GRANT SELECT, INSERT ON shopdb.* TO 'shopuser'@'localhost';"
      cat > /tmp/pg1.sql <<'SQL'
CREATE ROLE pguser LOGIN PASSWORD '${PG_PW}';
CREATE DATABASE pgshop OWNER pguser;
SQL
      cat > /tmp/pg2.sql <<'SQL'
CREATE TABLE items (id int PRIMARY KEY, name text);
INSERT INTO items VALUES (1,'x'),(2,'y'),(3,'${ROW}');
GRANT SELECT, INSERT ON items TO pguser;
SQL
      chmod 644 /tmp/pg1.sql /tmp/pg2.sql
      su postgres -c 'psql -q -v ON_ERROR_STOP=1 -f /tmp/pg1.sql && psql -q -v ON_ERROR_STOP=1 -d pgshop -f /tmp/pg2.sql'
      rm -f /tmp/pg1.sql /tmp/pg2.sql
      redis-cli set sc:key ${REDIS_VAL} >/dev/null
      redis-cli SAVE >/dev/null
    `);
    dexec(SRC, 'cd /var/www/app && PORT=3123 setsid node server.js > /var/log/app.log 2>&1 < /dev/null & disown; true');
    await waitFor(() => dtry(SRC, 'ss -ltn | grep -q :3123 && echo up'), 30_000, 'source app listening');
  });

  after(() => rmContainers(SRC, DST));

  let report;
  test('preflight mode upgrade: compatible, lists stack/manual pkgs, DB engines, data paths', { timeout: LONGER }, async () => {
    report = await migrate.preflight({ source, target, mode: 'upgrade', extraPaths: [EXTRA_PATH] }, sink.log);
    assert.equal(report.mode, 'upgrade');
    assert.equal(report.compatible, true, report.reason);
    assert.equal(typeof report.reason, 'string');
    assert.equal(report.osMatch, false);
    assert.equal(report.os.source.versionId, '22.04');
    assert.equal(report.os.target.versionId, '24.04');
    assert.ok(Array.isArray(report.install.stack) && Array.isArray(report.install.manual), JSON.stringify(report.install));
    const stack = report.install.stack.join(' ');
    for (const re of [/nginx/, /mariadb|mysql/, /postgres/, /redis/]) assert.match(stack, re);
    for (const p of ['nginx', 'jq']) assert.ok(report.install.manual.includes(p), `manual missing ${p}`);
    for (const e of ['mysql', 'postgresql', 'redis']) assert.ok(report.dbEngines.includes(e), `dbEngines: ${report.dbEngines}`);
    assert.ok(!report.dbEngines.includes('mongodb'), `dbEngines: ${report.dbEngines}`);
    for (const p of ['/home', '/root', '/var/www', '/etc/nginx', EXTRA_PATH]) assert.ok(report.dataPaths.includes(p), `dataPaths missing ${p}: ${report.dataPaths}`);
    for (const p of ['/', '/usr', '/etc', '/etc/mysql', '/var/lib/mysql', '/var/lib/postgresql']) assert.ok(!report.dataPaths.includes(p), `dataPaths has ${p}`);
    assert.ok(report.manualProcs.some((p) => /server\.js/.test(p.cmd)), JSON.stringify(report.manualProcs));
  });

  test('preflight mode same on 22.04 -> 24.04: not compatible', { timeout: LONGER }, async () => {
    const r = await migrate.preflight({ source, target }, sink.log);
    assert.equal(r.mode, 'same');
    assert.equal(r.compatible, false);
  });

  test('invalid extraPaths are rejected before anything is touched', { timeout: LONGER }, async () => {
    for (const extraPaths of [['relative/x'], ['/data/../etc'], ['/data/a\nb']]) {
      await assert.rejects(migrate.sync({ source, target, phase: 'initial', mode: 'upgrade', reboot: false, extraPaths }, sink.log),
        undefined, JSON.stringify(extraPaths));
    }
    assert.ok(!(dtry(SRC, 'cat /root/.ssh/authorized_keys') ?? '').includes('sync-clouds-tmp'), 'temp key added');
    assert.equal(dtry(DST, 'test -e /var/www/app && echo yes'), null, 'target touched');
  });

  test('pass 1 (initial): software installed + data copied, source keeps running', { timeout: LONGER }, async () => {
    const r = await migrate.sync({ source, target, phase: 'initial', mode: 'upgrade', reboot: false, extraPaths: [EXTRA_PATH] }, sink.log);
    results.push(r);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.ok(Array.isArray(r.install?.installed) && Array.isArray(r.install?.failed), JSON.stringify(r.install));
    // python2 exists on 22.04 but has no 24.04 package: must be reported, not abort the run.
    assert.ok(JSON.stringify(r.install.failed).includes('python2'), `install.failed: ${JSON.stringify(r.install.failed)}`);
    assert.equal(dexec(DST, 'cat /var/www/app/server.js').includes('createServer'), true);
    assert.ok(dtry(SRC, 'ss -ltn | grep -q :3123 && echo up'), 'source app must keep running after pass 1');
    assert.ok(dtry(SRC, 'mysqladmin ping --silent && echo up'), 'source DB must keep running after pass 1');
    assert.equal(osVersion(DST), '24.04', 'target OS overwritten');
  });

  test('pass 2 (final, reboot:false, replaceIp) carries late changes', { timeout: LONGER }, async () => {
    dexec(SRC, `
      set -e
      echo late-change > /var/www/app/late.txt
      mysql -e "INSERT INTO shopdb.orders VALUES (4,'late')"
      su postgres -c "psql -q -d pgshop -c \\"INSERT INTO items VALUES (4,'late')\\""
      redis-cli set sc:late late-val >/dev/null
    `);
    const r = await migrate.sync({ source, target, phase: 'final', mode: 'upgrade', replaceIp: true, reboot: false, extraPaths: [EXTRA_PATH] }, sink.log);
    results.push(r);
    assert.equal(typeof r.ok, 'boolean');
    assert.ok(sink.lines.some((l) => l.startsWith('HTTP nguồn') && l.includes('shop.example.com')), 'no HTTP baseline on source');
    assert.equal(r.verify.http.checked >= 1, true, JSON.stringify(r.verify.http));
    assert.deepEqual(r.verify.http.mismatches, [], JSON.stringify(r.verify.http));
    assert.equal(dexec(DST, 'cat /var/www/app/late.txt'), 'late-change');
  });

  test('target keeps its own OS; packages installed', () => {
    assert.equal(osVersion(DST), '24.04');
    assert.equal(dexec(DST, 'cat /etc/hostname'), DST.slice(0, 60));
    assert.equal(dexec(DST, 'cat /var/tmp/dst-sentinel'), 'keep');
    assert.ok(installed(DST, 'nginx'), 'nginx');
    assert.ok(installed(DST, 'mariadb-server') || installed(DST, 'mysql-server'), 'mariadb/mysql server');
    assert.ok(dtry(DST, 'ls /usr/lib/postgresql/*/bin/postgres'), 'postgresql server');
    assert.ok(installed(DST, 'redis-server'), 'redis-server');
    assert.ok(installed(DST, 'jq'), 'jq (from apt-mark showmanual)');
    assert.ok(dtry(DST, 'command -v node'), 'node');
  });

  test('MariaDB data + DB user restored', { timeout: 300_000 }, async () => {
    await ensureService(DST, 'mysql');
    assert.equal(dexec(DST, 'mysql -N -e "SELECT count(*) FROM shopdb.orders"'), '4');
    assert.equal(dexec(DST, `mysql -N -e "SELECT note FROM shopdb.orders WHERE id=3"`), ROW);
    assert.equal(dexec(DST, `mysql -ushopuser -p'${MY_PW}' shopdb -N -e 'SELECT count(*) FROM orders'`), '4', 'shopuser cannot log in');
  });

  test('PostgreSQL data + role restored', { timeout: 300_000 }, async () => {
    await ensureService(DST, 'postgresql');
    assert.equal(dexec(DST, `su postgres -c "psql -tA -d pgshop -c 'SELECT count(*) FROM items'"`), '4');
    assert.equal(dexec(DST, `PGPASSWORD='${PG_PW}' psql -h 127.0.0.1 -U pguser -d pgshop -tAc 'SELECT count(*) FROM items'`), '4', 'pguser cannot log in');
  });

  test('Redis keys restored', { timeout: 300_000 }, async () => {
    await ensureService(DST, 'redis');
    assert.equal(dexec(DST, 'redis-cli get sc:key'), REDIS_VAL);
    assert.equal(dexec(DST, 'redis-cli get sc:late'), 'late-val');
  });

  test('app files, extra path, nginx site, users copied', () => {
    assert.equal(dexec(DST, `cat ${EXTRA_PATH}/file.txt`), 'extra-data');
    assert.equal(dexec(DST, 'cat /var/www/shop/index.html'), 'shop-ok');
    assert.match(dexec(DST, 'cat /etc/nginx/sites-available/shop'), /listen 8081/);
    assert.ok(dtry(DST, 'test -L /etc/nginx/sites-enabled/shop && echo yes'), 'sites-enabled symlink');
    assert.ok(dtry(DST, 'nginx -t 2>&1 && echo ok'), 'copied nginx config does not validate on the new nginx');
    assert.equal(dexec(DST, 'id -u alice'), '1500');
    assert.equal(dexec(DST, 'stat -c "%U %G %a" /home/alice/notes.txt'), 'alice alice 600');
    assert.equal(dexec(DST, 'grep "^alice:" /etc/shadow | cut -d: -f2'), dexec(SRC, 'grep "^alice:" /etc/shadow | cut -d: -f2'));
  });

  test('user cron + logrotate config copied, package files keep the new release version', () => {
    assert.match(dexec(DST, 'cat /etc/cron.daily/sc-backup'), /echo backup/);
    assert.ok(dtry(DST, 'test -x /etc/cron.daily/sc-backup && echo yes'), 'cron script lost its exec bit');
    assert.match(dexec(DST, 'cat /etc/logrotate.d/sc-app'), /daily/);
    assert.match(dexec(DST, 'cat /etc/crontab'), /sc-crontab/);
    if (dstHadAptRotate) assert.ok(!dexec(DST, 'cat /etc/logrotate.d/apt').includes('sc-old-release'), 'old package logrotate file overwrote the new one');
  });

  test('source IP replaced by target IP', () => {
    const cfg = dexec(DST, 'cat /var/www/app/config.env');
    assert.ok(!cfg.includes(source.host) && cfg.includes(target.host), cfg);
    assert.equal(dexec(SRC, 'cat /var/www/app/config.env'), `API_HOST=${source.host}`, 'source must not be modified');
  });

  test('systemd unit generated for the manual process', () => {
    const file = dtry(DST, 'grep -l server.js /etc/systemd/system/sync-clouds-app-*.service | head -1');
    assert.ok(file, 'no sync-clouds-app-N.service for node server.js');
    const lines = dexec(DST, `cat ${file}`).split('\n').map((l) => l.trim());
    assert.ok(lines.includes('WorkingDirectory=/var/www/app'), lines.join('\n'));
    assert.match(lines.find((l) => l.startsWith('ExecStart=')) ?? '', /node.*server\.js/);
    assert.ok(lines.includes('Environment="PORT=3123"'), lines.join('\n'));
  });

  test('source quiesced: app and DBs stopped', () => {
    assert.equal(dtry(SRC, 'pgrep -fx "node server.js"'), null, 'manual app still running');
    assert.equal(dtry(SRC, 'pgrep -x mariadbd || pgrep -x mysqld'), null, 'MariaDB still running on source');
    assert.equal(dtry(SRC, 'pgrep -x postgres'), null, 'PostgreSQL still running on source');
    assert.equal(dtry(SRC, 'pgrep -x redis-server'), null, 'Redis still running on source');
  });

  test('temp key + dumps cleaned up', () => {
    const srcKeys = dexec(SRC, 'cat /root/.ssh/authorized_keys');
    assert.ok(!srcKeys.includes('sync-clouds-tmp') && srcKeys.includes('existing@src'), srcKeys);
    const dstKeys = dtry(DST, 'cat /root/.ssh/authorized_keys') ?? '';
    assert.ok(!dstKeys.includes('sync-clouds-tmp') && dstKeys.includes('existing@src'), dstKeys);
    for (const n of [SRC, DST]) assert.ok(!dtry(n, 'ls -A /var/lib/sync-clouds/dumps 2>/dev/null'), `DB dumps left on ${n}`);
  });

  test('target now accepts the SOURCE root password only', async () => {
    assert.equal(await sshLogin({ ...target, password: SRC_PW }), true);
    assert.equal(await sshLogin({ ...target, password: DST_PW }), false);
  });

  test('no credential or DB content ever reached log() or results', () => {
    assert.ok(sink.lines.length > 0, 'log() was never called');
    assertNoSecrets(assert, [...sink.lines, report, ...results], [SRC_PW, DST_PW, ALICE_PW, MY_PW, PG_PW, ROW, REDIS_VAL]);
  });
});
