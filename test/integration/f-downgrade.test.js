// Scenario (f): mode 'upgrade' from ubuntu:24.04 to ubuntu:22.04 (a downgrade) must be refused untouched.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import {
  LONG, dockerAvailable, buildImage, sourceHost, cname, run, rmContainers, dexec, dtry,
  setRootPassword, waitFor, sshLogin, logSink, assertNoSecrets,
} from './helpers.js';

const skip = !dockerAvailable() ? 'docker not available' : !sourceHost() ? 'no LAN IPv4 (set SYNC_TEST_SRC_HOST)' : false;

describe('integration (f): downgrade is refused in upgrade mode', { skip, timeout: LONG }, () => {
  const SRC = cname('f-src');
  const DST = cname('f-dst');
  let migrate; let source; let target;
  const sink = logSink('f');

  before(async () => {
    migrate = await import('../../lib/migrate.js');
    const srcHost = sourceHost();
    source = { host: srcHost, port: run({ name: SRC, image: buildImage('sc-test-u24'), bindIp: srcHost }), username: 'root', password: 'srcpass-f' };
    target = { host: '127.0.0.1', port: run({ name: DST, image: buildImage('sc-test-u22'), bindIp: '127.0.0.1' }), username: 'root', password: 'dstpass-f' };
    setRootPassword(SRC, 'srcpass-f');
    setRootPassword(DST, 'dstpass-f');
    await waitFor(() => sshLogin(source), 60_000, 'source sshd');
    await waitFor(() => sshLogin(target), 60_000, 'target sshd');
    dexec(DST, 'echo keep > /root/sentinel');
  });

  after(() => rmContainers(SRC, DST));

  test('preflight upgrade: compatible false with a reason', { timeout: LONG }, async () => {
    const r = await migrate.preflight({ source, target, mode: 'upgrade' }, sink.log);
    assert.equal(r.mode, 'upgrade');
    assert.equal(r.compatible, false);
    assert.ok(typeof r.reason === 'string' && r.reason.trim(), 'reason must explain the refusal');
    assert.equal(r.os.source.versionId, '24.04');
    assert.equal(r.os.target.versionId, '22.04');
  });

  test('preflight same: compatible false (old osMatch rule)', { timeout: LONG }, async () => {
    const r = await migrate.preflight({ source, target, mode: 'same' }, sink.log);
    assert.equal(r.compatible, false);
    assert.equal(r.osMatch, false);
  });

  const untouched = () => {
    assert.equal(dexec(DST, 'cat /root/sentinel'), 'keep');
    assert.equal(dexec(DST, '. /etc/os-release && echo $VERSION_ID'), '22.04');
    assert.ok(!(dtry(SRC, 'cat /root/.ssh/authorized_keys') ?? '').includes('sync-clouds-tmp'), 'temp key added on source');
    assert.equal(dtry(DST, 'ls -A /run/sync-clouds 2>/dev/null'), null, 'temp key generated on target');
    assert.equal(dtry(SRC, 'test -e /var/lib/sync-clouds/snapshot.json && echo yes'), null, 'source quiesced');
    assert.equal(dtry(SRC, 'test -e /var/lib/sync-clouds/dumps && echo yes'), null, 'source dumped');
  };

  for (const phase of ['initial', 'final']) {
    test(`sync upgrade phase ${phase} rejects without touching either side`, { timeout: LONG }, async () => {
      await assert.rejects(migrate.sync({ source, target, phase, mode: 'upgrade', reboot: false }, sink.log));
      untouched();
    });
  }

  test('sync with an unknown mode rejects', { timeout: LONG }, async () => {
    await assert.rejects(migrate.sync({ source, target, phase: 'initial', mode: 'bogus', reboot: false }, sink.log));
    untouched();
  });

  test('no credential reached log()', () => assertNoSecrets(assert, sink.lines, ['srcpass-f', 'dstpass-f']));
});
