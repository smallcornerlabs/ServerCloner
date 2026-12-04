// Scenario (g): mode 'upgrade' with MongoDB (mongodb-org 8.0, official repo) 22.04 -> 24.04.
// Runs only if mongodb-org installs in the source container; otherwise every test is skipped with the reason.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import {
  dockerAvailable, buildImage, sourceHost, cname, run, rmContainers, dexec, dtry,
  setRootPassword, waitFor, sshLogin, reachable, logSink, assertNoSecrets, ensureService, installMongo,
} from './helpers.js';

const LONGER = 60 * 60_000;
const SRC_PW = 'srcpass-g';
const DST_PW = 'dstpass-g';
const DOC = 'MONGOSECRET-41aa';
const skip = !dockerAvailable() ? 'docker not available' : !sourceHost() ? 'no LAN IPv4 (set SYNC_TEST_SRC_HOST)' : false;
const NO_MONGO = 'mongodb-org could not be installed in the source container: MongoDB upgrade path NOT tested for real';
const count = (name, coll) => dexec(name, `mongosh --quiet shop --eval 'print(db.${coll}.countDocuments())'`);

describe('integration (g): upgrade 22.04 -> 24.04 with MongoDB', { skip, timeout: LONGER }, () => {
  const SRC = cname('g-src');
  const DST = cname('g-dst');
  let migrate; let source; let target; let mongo = false;
  const sink = logSink('g');
  const results = [];

  before(async () => {
    migrate = await import('../../lib/migrate.js');
    const srcHost = sourceHost();
    source = { host: srcHost, port: run({ name: SRC, image: buildImage('sc-test-u22'), bindIp: srcHost }), username: 'root', password: SRC_PW };
    target = { host: '127.0.0.1', port: run({ name: DST, image: buildImage('sc-test-u24'), bindIp: '127.0.0.1' }), username: 'root', password: DST_PW };
    setRootPassword(SRC, SRC_PW);
    setRootPassword(DST, DST_PW);
    await waitFor(() => sshLogin(source), 60_000, 'source sshd');
    await waitFor(() => sshLogin(target), 60_000, 'target sshd');
    assert.ok(reachable(DST, source.host, source.port), `target cannot reach ${source.host}:${source.port}`);
    mongo = await installMongo(SRC, 'jammy');
    if (!mongo) { process.stderr.write(`[g] ${NO_MONGO}\n`); return; }
    dexec(SRC, `mongosh --quiet shop --eval 'db.items.insertMany([{k:1},{k:2},{k:3,v:"${DOC}"}]); db.items.createIndex({k:1})'`);
  });

  after(() => rmContainers(SRC, DST));

  let report;
  test('preflight lists mongodb as a DB engine', { timeout: LONGER }, async (t) => {
    if (!mongo) return t.skip(NO_MONGO);
    report = await migrate.preflight({ source, target, mode: 'upgrade' }, sink.log);
    assert.equal(report.compatible, true, report.reason);
    assert.ok(report.dbEngines.includes('mongodb'), `dbEngines: ${report.dbEngines}`);
  });

  test('initial + final sync (mode upgrade)', { timeout: LONGER }, async (t) => {
    if (!mongo) return t.skip(NO_MONGO);
    const r1 = await migrate.sync({ source, target, phase: 'initial', mode: 'upgrade', reboot: false }, sink.log);
    results.push(r1);
    assert.equal(r1.ok, true, JSON.stringify(r1));
    dexec(SRC, `mongosh --quiet shop --eval 'db.late.insertOne({late:true})'`);
    const r2 = await migrate.sync({ source, target, phase: 'final', mode: 'upgrade', reboot: false }, sink.log);
    results.push(r2);
    assert.equal(typeof r2.ok, 'boolean');
  });

  test('MongoDB installed on target and data restored', { timeout: 300_000 }, async (t) => {
    if (!mongo) return t.skip(NO_MONGO);
    assert.ok(dtry(DST, 'command -v mongod'), 'mongod not installed on target');
    await ensureService(DST, 'mongodb');
    assert.equal(count(DST, 'items'), '3');
    assert.equal(count(DST, 'late'), '1');
    assert.match(dexec(DST, `mongosh --quiet shop --eval 'print(JSON.stringify(db.items.getIndexes().map(i => i.name)))'`), /k_1/);
    assert.ok(!dtry(DST, 'ls -A /var/lib/sync-clouds/dumps 2>/dev/null'), 'dumps left on target');
  });

  test('no credential or DB content reached log() or results', (t) => {
    if (!mongo) return t.skip(NO_MONGO);
    assertNoSecrets(assert, [...sink.lines, report, ...results], [SRC_PW, DST_PW, DOC]);
  });
});
