// Scenario (e): mode 'upgrade' with docker. ubuntu:22.04 + dockerd (vfs) running a container with a named volume
// -> ubuntu:24.04 with docker.io installed but not running (like scenario b).
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import {
  dockerAvailable, buildImage, sourceHost, cname, run, rmContainers, dexec, dtry,
  setRootPassword, waitFor, sshLogin, reachable, logSink, assertNoSecrets,
} from './helpers.js';

const LONGER = 60 * 60_000;
const SRC_PW = 'srcpass-e';
const DST_PW = 'dstpass-e';
const BUSYBOX = 'busybox:1.36';
const skip = !dockerAvailable() ? 'docker not available' : !sourceHost() ? 'no LAN IPv4 (set SYNC_TEST_SRC_HOST)' : false;

describe('integration (e): upgrade 22.04 -> 24.04 with docker', { skip, timeout: LONGER }, () => {
  const SRC = cname('e-src');
  const DST = cname('e-dst');
  let migrate; let source; let target;
  const sink = logSink('e');
  const results = [];

  before(async () => {
    migrate = await import('../../lib/migrate.js');
    const srcHost = sourceHost();
    source = { host: srcHost, port: run({ name: SRC, image: buildImage('sc-test-u22-docker'), bindIp: srcHost, privileged: true, env: { START_DOCKERD: 1 } }), username: 'root', password: SRC_PW };
    target = { host: '127.0.0.1', port: run({ name: DST, image: buildImage('sc-test-u24-docker'), bindIp: '127.0.0.1', privileged: true }), username: 'root', password: DST_PW };
    setRootPassword(SRC, SRC_PW);
    setRootPassword(DST, DST_PW);
    await waitFor(() => sshLogin(source), 60_000, 'source sshd');
    await waitFor(() => sshLogin(target), 60_000, 'target sshd');
    assert.ok(reachable(DST, source.host, source.port), `target cannot reach ${source.host}:${source.port}`);
    await waitFor(() => dtry(SRC, 'docker info >/dev/null 2>&1 && echo up'), 90_000, 'nested dockerd on source');
    assert.equal(dexec(SRC, "docker info --format '{{.Driver}}'"), 'vfs');

    execSync(`docker image inspect ${BUSYBOX} >/dev/null 2>&1 || docker pull -q ${BUSYBOX}`);
    execSync(`docker save ${BUSYBOX} | docker exec -i ${SRC} docker load`, { maxBuffer: 64 << 20 });
    dexec(SRC, `
      set -e
      docker volume create webdata >/dev/null
      docker run --rm -v webdata:/data ${BUSYBOX} sh -c 'echo hello-volume > /data/marker.txt'
      docker run -d --name web --restart always -v webdata:/data ${BUSYBOX} sleep 1000000 >/dev/null
    `);
    await waitFor(() => dtry(SRC, 'docker ps --filter name=^web$ --filter status=running -q'), 60_000, 'web running on source');
  });

  after(() => rmContainers(SRC, DST));

  let report;
  test('preflight mode upgrade detects docker', { timeout: LONGER }, async () => {
    report = await migrate.preflight({ source, target, mode: 'upgrade' }, sink.log);
    assert.equal(report.compatible, true, report.reason);
    assert.equal(report.docker.installed, true);
    assert.ok(report.docker.containers.some((c) => c.name === 'web'), JSON.stringify(report.docker));
    assert.ok(report.dataPaths.includes('/var/lib/docker'), `dataPaths: ${report.dataPaths}`);
  });

  test('initial + final sync (mode upgrade)', { timeout: LONGER }, async () => {
    const r1 = await migrate.sync({ source, target, phase: 'initial', mode: 'upgrade', reboot: false }, sink.log);
    results.push(r1);
    assert.equal(r1.ok, true, JSON.stringify(r1));
    dexec(SRC, "docker exec web sh -c 'echo after-pass1 > /data/late.txt'");
    const r2 = await migrate.sync({ source, target, phase: 'final', mode: 'upgrade', reboot: false }, sink.log);
    results.push(r2);
    assert.equal(typeof r2.ok, 'boolean');
    assert.equal(dtry(SRC, 'pgrep -x dockerd'), null, 'source dockerd should be stopped by cutover');
  });

  test('container, volume data and storage driver on target', { timeout: LONGER }, async () => {
    assert.equal(dexec(DST, '. /etc/os-release && echo $VERSION_ID'), '24.04');
    if (!dtry(DST, 'pgrep -x dockerd')) dexec(DST, 'dockerd > /var/log/dockerd.log 2>&1 & disown; true');
    await waitFor(() => dtry(DST, 'docker info >/dev/null 2>&1 && echo up'), 90_000, 'dockerd on target');
    assert.equal(dexec(DST, "docker info --format '{{.Driver}}'"), 'vfs', 'storage driver of the source not kept');
    assert.ok(dtry(DST, 'docker ps -a --filter name=^web$ -q'), 'container web missing on target');
    await waitFor(() => dtry(DST, 'docker ps --filter name=^web$ --filter status=running -q'), 60_000, 'web running on target');
    assert.equal(dexec(DST, 'docker exec web cat /data/marker.txt'), 'hello-volume');
    assert.equal(dexec(DST, 'docker exec web cat /data/late.txt'), 'after-pass1');
    assert.equal(dexec(DST, 'docker volume ls -q --filter name=^webdata$'), 'webdata');
  });

  test('temp key cleaned + target accepts source password', async () => {
    assert.ok(!(dtry(SRC, 'cat /root/.ssh/authorized_keys') ?? '').includes('sync-clouds-tmp'));
    assert.ok(!(dtry(DST, 'cat /root/.ssh/authorized_keys') ?? '').includes('sync-clouds-tmp'));
    assert.equal(await sshLogin({ ...target, password: SRC_PW }), true);
  });

  test('no credential ever reached log() or results', () => {
    assertNoSecrets(assert, [...sink.lines, report, ...results], [SRC_PW, DST_PW]);
  });
});
