// Scenario (b): app runs in docker (container + named volume). Nested dockerd, vfs storage driver.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import {
  LONG, dockerAvailable, buildImage, sourceHost, cname, run, rmContainers, dexec, dtry,
  setRootPassword, waitFor, sshLogin, reachable, logSink, assertNoSecrets,
} from './helpers.js';

const SRC_PW = 'srcpass';
const DST_PW = 'dstpass';
const EXTRA = ['/etc/hosts', '/etc/hostname', '/.dockerenv'];
const BUSYBOX = 'busybox:1.36';
const skip = !dockerAvailable() ? 'docker not available' : !sourceHost() ? 'no LAN IPv4 (set SYNC_TEST_SRC_HOST)' : false;

describe('integration (b): docker clone', { skip, timeout: LONG }, () => {
  const SRC = cname('b-src');
  const DST = cname('b-dst');
  let migrate; let source; let target;
  const sink = logSink('b');

  before(async () => {
    migrate = await import('../../lib/migrate.js');
    const image = buildImage('sc-test-u24-docker');
    const srcHost = sourceHost();
    source = { host: srcHost, port: run({ name: SRC, image, bindIp: srcHost, privileged: true, env: { START_DOCKERD: 1 } }), username: 'root', password: SRC_PW };
    // Target: docker installed but dockerd not running (fresh VPS); started by the test after cutover.
    target = { host: '127.0.0.1', port: run({ name: DST, image, bindIp: '127.0.0.1', privileged: true }), username: 'root', password: DST_PW };
    setRootPassword(SRC, SRC_PW);
    setRootPassword(DST, DST_PW);
    await waitFor(() => sshLogin(source), 60_000, 'source sshd');
    await waitFor(() => sshLogin(target), 60_000, 'target sshd');
    assert.ok(reachable(DST, source.host, source.port), `target cannot reach ${source.host}:${source.port}`);
    await waitFor(() => dtry(SRC, 'docker info >/dev/null 2>&1 && echo up'), 90_000, 'nested dockerd on source');

    // Load busybox from the Mac (no Docker Hub access needed inside), then app container + named volume.
    execSync(`docker image inspect ${BUSYBOX} >/dev/null 2>&1 || docker pull -q ${BUSYBOX}`);
    execSync(`docker save ${BUSYBOX} | docker exec -i ${SRC} docker load`, { maxBuffer: 64 << 20 });
    dexec(SRC, `
      set -e
      docker volume create webdata >/dev/null
      docker run --rm -v webdata:/data ${BUSYBOX} sh -c 'echo hello-volume > /data/marker.txt'
      docker run -d --name web --restart always -v webdata:/data ${BUSYBOX} sleep 1000000 >/dev/null
    `);
    await waitFor(() => dtry(SRC, 'docker ps --filter name=^web$ --filter status=running -q'), 60_000, 'web container running on source');
  });

  after(() => rmContainers(SRC, DST));

  let report;
  test('preflight detects docker containers', { timeout: LONG }, async () => {
    report = await migrate.preflight({ source, target }, sink.log);
    assert.equal(report.osMatch, true);
    assert.equal(report.docker.installed, true);
    const web = report.docker.containers.find((c) => c.name === 'web');
    assert.ok(web, JSON.stringify(report.docker));
    assert.equal(web.restart, 'always');
    assert.ok(!report.manualProcs.some((p) => /sleep 1000000/.test(p.cmd)), 'container process must not be a manual proc');
  });

  let finalResult;
  test('initial + final sync', { timeout: LONG }, async () => {
    const r1 = await migrate.sync({ source, target, phase: 'initial', reboot: false, extraExcludes: EXTRA }, sink.log);
    assert.equal(r1.ok, true, JSON.stringify(r1));
    dexec(SRC, "docker exec web sh -c 'echo after-pass1 > /data/late.txt'");
    finalResult = await migrate.sync({ source, target, phase: 'final', reboot: false, extraExcludes: EXTRA }, sink.log);
    assert.equal(typeof finalResult.ok, 'boolean');
    assert.equal(dtry(SRC, 'pgrep -x dockerd'), null, 'source dockerd should be stopped by cutover');
  });

  test('container and volume data exist on target', { timeout: LONG }, async () => {
    if (!dtry(DST, 'pgrep -x dockerd')) dexec(DST, 'dockerd > /var/log/dockerd.log 2>&1 & disown; true');
    await waitFor(() => dtry(DST, 'docker info >/dev/null 2>&1 && echo up'), 90_000, 'dockerd on target');
    assert.ok(dtry(DST, 'docker ps -a --filter name=^web$ -q'), 'container web missing on target');
    await waitFor(() => dtry(DST, 'docker ps --filter name=^web$ --filter status=running -q'), 60_000, 'web running on target (restart=always)');
    assert.equal(dexec(DST, 'docker exec web cat /data/marker.txt'), 'hello-volume');
    assert.equal(dexec(DST, 'docker exec web cat /data/late.txt'), 'after-pass1');
    assert.equal(dexec(DST, 'docker volume ls -q --filter name=^webdata$'), 'webdata');
  });

  test('temp key cleaned + target accepts source password', async () => {
    assert.ok(!(dtry(SRC, 'cat /root/.ssh/authorized_keys') ?? '').includes('sync-clouds-tmp'));
    assert.equal(await sshLogin({ ...target, password: SRC_PW }), true);
  });

  test('no credential ever reached log() or results', () => {
    assertNoSecrets(assert, [...sink.lines, report, finalResult], [SRC_PW, DST_PW]);
  });
});
