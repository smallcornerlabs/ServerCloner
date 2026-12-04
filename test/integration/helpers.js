// Shared docker helpers for the integration scenarios. No side effects on import.
import { execFileSync } from 'node:child_process';
import { networkInterfaces } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), 'fixtures');
export const LONG = 30 * 60_000;

export const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8', maxBuffer: 64 << 20 }).trim();
export const dexec = (name, script) => docker('exec', name, 'bash', '-c', script);
export const dtry = (name, script) => { try { return dexec(name, script); } catch { return null; } };

export function dockerAvailable() {
  try { docker('info', '--format', '{{.ServerVersion}}'); return true; } catch { return false; }
}

const BUILDS = {
  'sc-test-u24': [],
  'sc-test-u22': ['--build-arg', 'BASE=ubuntu:22.04'],
  'sc-test-u24-docker': ['--build-arg', 'EXTRA_PKGS=docker.io'],
  // Upgrade scenarios: 22.04 source with a typical stack. jq = extra manual pkg; python2 exists on 22.04 only
  // (no 24.04 package) so the target install must report it as failed instead of aborting.
  'sc-test-u22-stack': ['--build-arg', 'BASE=ubuntu:22.04',
    '--build-arg', 'EXTRA_PKGS=nginx mariadb-server mariadb-client postgresql redis-server jq python2'],
  'sc-test-u22-docker': ['--build-arg', 'BASE=ubuntu:22.04', '--build-arg', 'EXTRA_PKGS=docker.io'],
};
export function buildImage(tag) {
  docker('build', '-q', '-t', tag, ...BUILDS[tag], FIXTURES);
  return tag;
}

// Source host must be reachable from BOTH the Mac (tool's SSH) and the target container (rsync pull).
// 127.0.0.1 is the target itself inside the container and host.docker.internal does not resolve on the Mac,
// so use the Mac's LAN IPv4 (published port bound to that IP only). Override: SYNC_TEST_SRC_HOST.
export function sourceHost() {
  if (process.env.SYNC_TEST_SRC_HOST) return process.env.SYNC_TEST_SRC_HOST;
  const ifs = networkInterfaces();
  const all = [...(ifs.en0 ?? []), ...Object.values(ifs).flat()];
  return all.find((i) => i && i.family === 'IPv4' && !i.internal)?.address ?? null;
}

const suffix = `${process.pid}`;
export const cname = (role) => `sc-test-${role}-${suffix}`;

export function run({ name, image, bindIp, privileged = false, env = {} }) {
  rmContainers(name);
  docker('run', '-d', '--name', name, '--hostname', name.slice(0, 60), '-p', `${bindIp}::22`,
    ...(privileged ? ['--privileged'] : []),
    ...Object.entries(env).flatMap(([k, v]) => ['-e', `${k}=${v}`]),
    image);
  const mapped = docker('port', name, '22/tcp').split('\n')[0]; // "192.168.x.y:55001"
  return Number(mapped.slice(mapped.lastIndexOf(':') + 1));
}

export function rmContainers(...names) {
  for (const n of names) { try { docker('rm', '-f', '-v', n); } catch { /* already gone */ } }
}

export const setRootPassword = (name, pw) => dexec(name, `echo 'root:${pw}' | chpasswd`);

export async function waitFor(fn, timeoutMs, what) {
  const end = Date.now() + timeoutMs;
  for (;;) {
    let v; try { v = await fn(); } catch { v = null; }
    if (v) return v;
    if (Date.now() > end) throw new Error(`timeout waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 1000));
  }
}

// true if `password` logs in. Uses ssh2 directly (independent of lib/ssh.js).
export async function sshLogin({ host, port, username = 'root', password }) {
  const { Client } = (await import('ssh2')).default;
  return new Promise((resolve) => {
    const c = new Client();
    c.on('ready', () => { c.end(); resolve(true); })
      .on('error', () => resolve(false))
      .connect({ host, port, username, password, readyTimeout: 15_000, tryKeyboard: false });
  });
}

// Can the target container open TCP to host:port? (bash /dev/tcp, no extra tools needed)
export const reachable = (from, host, port) =>
  dtry(from, `timeout 5 bash -c 'exec 3<>/dev/tcp/${host}/${port}' && echo ok`) === 'ok';

// Log sink that remembers every line, so tests can assert no secret ever reached it.
export function logSink(tag) {
  const lines = [];
  const log = (line) => {
    lines.push(String(line));
    if (process.env.SYNC_TEST_VERBOSE) process.stderr.write(`[${tag}] ${line}\n`);
  };
  return { log, lines };
}

export function assertNoSecrets(assert, haystacks, secrets) {
  const text = haystacks.map((h) => (typeof h === 'string' ? h : JSON.stringify(h))).join('\n');
  for (const s of secrets) assert.ok(!text.includes(s), `secret "${s}" leaked into logs/results`);
}

// ---------- upgrade-mode fixtures (no systemd in containers: services via `service` / direct daemons) ----------

const SERVICES = {
  mysql: ['(service mariadb start || service mysql start)', 'mysqladmin ping --silent'],
  postgresql: ['service postgresql start', 'pg_isready -q -h 127.0.0.1'],
  redis: ['(service redis-server start || redis-server --daemonize yes)', 'test "$(redis-cli ping 2>/dev/null)" = PONG'],
  nginx: ['(service nginx start || nginx)', 'pgrep -x nginx'],
  mongodb: ['su mongodb -s /bin/sh -c "mongod --fork --dbpath /var/lib/mongodb --logpath /var/log/mongodb/mongod.log --bind_ip 127.0.0.1"',
    'mongosh --quiet --eval "db.runCommand({ping:1}).ok" | grep -qx 1'],
};

// Start `svc` in container `name` unless already up; resolves once its health check passes.
export async function ensureService(name, svc) {
  const [start, check] = SERVICES[svc];
  if (dtry(name, check) === null) dtry(name, `${start} >/dev/null 2>&1`);
  await waitFor(() => dtry(name, check) !== null, 120_000, `${svc} up on ${name}`);
}

// Best-effort mongodb-org 8.0 install from the official repo (same major available for jammy + noble).
// Returns true if mongod runs afterwards.
export async function installMongo(name, codename) {
  const ok = dtry(name, `
    set -e
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq curl gnupg >/dev/null
    curl -fsSL https://pgp.mongodb.com/server-8.0.asc | gpg --dearmor -o /usr/share/keyrings/mongodb-server-8.0.gpg
    echo "deb [ signed-by=/usr/share/keyrings/mongodb-server-8.0.gpg ] https://repo.mongodb.org/apt/ubuntu ${codename}/mongodb-org/8.0 multiverse" > /etc/apt/sources.list.d/mongodb-org-8.0.list
    apt-get update -qq && apt-get install -y -qq mongodb-org >/dev/null
    mkdir -p /var/lib/mongodb /var/log/mongodb && chown -R mongodb:mongodb /var/lib/mongodb /var/log/mongodb
    echo installed`);
  if (ok !== 'installed') return false;
  try { await ensureService(name, 'mongodb'); return true; } catch { return false; }
}
