// Scenario (c): ubuntu:24.04 -> ubuntu:22.04 must be blocked before anything is touched.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import {
  LONG, dockerAvailable, buildImage, sourceHost, cname, run, rmContainers, dexec, dtry,
  setRootPassword, waitFor, sshLogin, logSink, assertNoSecrets,
} from './helpers.js';

const skip = !dockerAvailable() ? 'docker not available' : !sourceHost() ? 'no LAN IPv4 (set SYNC_TEST_SRC_HOST)' : false;

describe('integration (c): OS mismatch is rejected', { skip, timeout: LONG }, () => {
  const SRC = cname('c-src');
  const DST = cname('c-dst');
  let migrate; let source; let target;
  const sink = logSink('c');

  before(async () => {
    migrate = await import('../../lib/migrate.js');
    const srcHost = sourceHost();
    source = { host: srcHost, port: run({ name: SRC, image: buildImage('sc-test-u24'), bindIp: srcHost }), username: 'root', password: 'srcpass' };
    target = { host: '127.0.0.1', port: run({ name: DST, image: buildImage('sc-test-u22'), bindIp: '127.0.0.1' }), username: 'root', password: 'dstpass' };
    setRootPassword(SRC, 'srcpass');
    setRootPassword(DST, 'dstpass');
    await waitFor(() => sshLogin(source), 60_000, 'source sshd');
    await waitFor(() => sshLogin(target), 60_000, 'target sshd');
    dexec(DST, 'echo keep > /root/sentinel');
  });

  after(() => rmContainers(SRC, DST));

  test('preflight: osMatch false', { timeout: LONG }, async () => {
    const r = await migrate.preflight({ source, target }, sink.log);
    assert.equal(r.osMatch, false);
    assert.equal(r.os.source.versionId, '24.04');
    assert.equal(r.os.target.versionId, '22.04');
  });

  for (const phase of ['initial', 'final']) {
    test(`sync phase ${phase} rejects without touching either side`, { timeout: LONG }, async () => {
      await assert.rejects(migrate.sync({ source, target, phase, reboot: false }, sink.log));
      assert.equal(dexec(DST, 'cat /root/sentinel'), 'keep');
      assert.equal(dexec(DST, '. /etc/os-release && echo $VERSION_ID'), '22.04');
      assert.ok(!(dtry(SRC, 'cat /root/.ssh/authorized_keys') ?? '').includes('sync-clouds-tmp'), 'temp key added on mismatch');
      assert.equal(dtry(DST, 'ls -A /run/sync-clouds 2>/dev/null'), null, 'temp key generated on mismatch');
      assert.equal(dtry(SRC, 'test -e /var/lib/sync-clouds/snapshot.json && echo yes'), null, 'source quiesced on mismatch');
    });
  }

  test('no credential reached log()', () => assertNoSecrets(assert, sink.lines, ['srcpass', 'dstpass']));
});
