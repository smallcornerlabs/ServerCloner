import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { createWriteStream, mkdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { preflight, sync, rollbackSource, connectCheck, scanDirs, validateSelPaths, attachJob, JOB_ID } from './lib/migrate.js';
import { normExtraPath, normSelPath } from './lib/upgrade.js';
import * as inspect from './lib/inspect.js';
import { dnsCheck, validDnsCheck } from './lib/dns-check.js';

const MAX_BODY = 1024 * 1024;
const INDEX = new URL('./public/index.html', import.meta.url);

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

function validCred(c, name) {
  if (!c || typeof c !== 'object') throw new HttpError(400, `Thiếu ${name}`);
  const host = typeof c.host === 'string' ? c.host.trim() : '';
  if (!host || /\s/.test(host)) throw new HttpError(400, `${name}.host không hợp lệ`);
  const port = c.port === undefined || c.port === '' ? 22 : Number(c.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new HttpError(400, `${name}.port không hợp lệ`);
  const username = c.username === undefined || c.username === '' ? 'root' : c.username;
  if (typeof username !== 'string' || !/^[a-z_][a-z0-9_.-]*\$?$/i.test(username)) throw new HttpError(400, `${name}.username không hợp lệ`);
  const cred = { host, port, username };
  if (typeof c.password === 'string' && c.password) cred.password = c.password;
  if (typeof c.privateKey === 'string' && c.privateKey.trim()) cred.privateKey = c.privateKey;
  if (!cred.password && !cred.privateKey) throw new HttpError(400, `${name}: cần password hoặc privateKey`);
  return cred;
}

const FP_RE = /^SHA256:[A-Za-z0-9+/]{43}$/;
// Host-key fingerprints the user confirmed after preflight; pinned before any credential is sent.
function validFps(f, keys, required) {
  if (f === undefined && !required) return undefined;
  if (!f || typeof f !== 'object') throw new HttpError(400, 'Thiếu expectedFingerprints (chạy Preflight và xác nhận fingerprint trước)');
  const out = {};
  for (const k of keys) {
    if (typeof f[k] !== 'string' || !FP_RE.test(f[k])) throw new HttpError(400, `expectedFingerprints.${k} không hợp lệ`);
    out[k] = f[k];
  }
  return out;
}

function validMode(m) {
  if (m === undefined) return 'same';
  if (m !== 'same' && m !== 'upgrade') throw new HttpError(400, "mode phải là 'same' hoặc 'upgrade'");
  return m;
}

// Extra absolute paths copied in upgrade mode; they end up in remote shell commands, so reject anything odd.
function validExtraPaths(a) {
  if (a === undefined) return [];
  if (!Array.isArray(a) || a.length > 50) throw new HttpError(400, 'extraPaths phải là mảng tối đa 50 path');
  return a.map((p) => {
    try { return normExtraPath(p); } catch (e) { throw new HttpError(400, e.message); }
  });
}

// Paths for the read-only inspect jobs (verify / scan-dir / config-diff): same rules as the scan selection.
function validPath(p, name = 'path') {
  try { return normSelPath(p, name); } catch (e) { throw new HttpError(400, e.message); }
}
function validPaths(a) {
  if (!Array.isArray(a) || a.length < 1 || a.length > 50) throw new HttpError(400, 'paths phải là mảng 1–50 path');
  return [...new Set(a.map((p) => validPath(p, 'paths')))];
}

// includePaths / excludePaths from the folder scan (same rules as lib preflight/sync).
function validSel(b) {
  try {
    const { inc, exc } = validateSelPaths(b.includePaths ?? [], b.excludePaths ?? []);
    return { includePaths: inc, excludePaths: exc };
  } catch (e) { throw new HttpError(400, e.message); }
}

// Pass-1 bandwidth limit: 'auto' (measure, use 60%), 'none', or MB/s.
export function validBwlimit(x) {
  if (x === undefined) return 'none';
  if (x === 'auto' || x === 'none') return x;
  if (typeof x === 'number' && Number.isFinite(x) && x > 0 && x <= 10000) return x;
  throw new HttpError(400, "bwlimit phải là 'auto', 'none' hoặc số MB/s (0 < n ≤ 10000)");
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    if (Number(req.headers['content-length']) > MAX_BODY) return reject(new HttpError(413, 'Body quá lớn'));
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { req.pause(); reject(new HttpError(413, 'Body quá lớn')); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); }
      catch { reject(new HttpError(400, 'JSON không hợp lệ')); }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, obj) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...(status === 413 && { connection: 'close' }) });
  res.end(JSON.stringify(obj));
}

// `jobs` overrides the inspect functions (tests only).
export function createServer({ logDir = process.env.SERVER_CLONER_LOG_DIR || join(homedir(), '.server-cloner', 'logs'), jobs = inspect } = {}) {
  const clients = new Set();
  let busy = false;
  let job = null;
  let last = null; // final event of the last job, replayed to clients that (re)connect

  const emit = (evt) => {
    const data = `data: ${JSON.stringify(evt)}\n\n`;
    for (const c of clients) c.write(data);
  };

  // Strip every secret of the current job from any text before it leaves the process.
  const redactor = (creds) => {
    const secrets = creds.flatMap((c) => [c.password, c.privateKey]).filter((s) => s && s.length >= 4);
    return (s) => secrets.reduce((t, sec) => t.split(sec).join('***'), String(s));
  };

  // logResult:false keeps the result (e.g. file contents that may hold secrets) out of the local log file; SSE still gets it.
  function startJob(name, creds, run, { logResult = true } = {}) {
    if (busy) throw new HttpError(409, 'Đang có job khác chạy');
    busy = true;
    job = name;
    const redact = redactor(creds);
    // Local copy of the job log: same redaction as SSE; any file error only warns, never fails the job.
    let file = null;
    const fileFail = (e) => {
      if (file === false) return;
      if (file) file.destroy();
      file = false;
      emit({ type: 'log', line: redact(`! Không ghi được file log (${e.message}) — job vẫn chạy tiếp`) });
    };
    const write = (text) => {
      const ts = new Date().toISOString();
      if (file) file.write(text.split('\n').map((l) => `${ts} ${l}\n`).join(''));
    };
    const log = (line) => {
      const l = redact(line);
      write(l);
      emit({ type: 'log', line: l });
    };
    try {
      const dir = resolve(logDir);
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const stamp = new Date().toISOString().replace(/\D/g, '').slice(0, 14); // UTC, like the line timestamps
      const path = join(dir, `${name.toLowerCase()}-${stamp.slice(0, 8)}-${stamp.slice(8)}.log`);
      file = createWriteStream(path, { flags: 'a', mode: 0o600 }).on('error', fileFail);
      log(`Log: ${path}`);
    } catch (e) {
      fileFail(e);
    }
    const finish = (status, result) => {
      write(logResult || status === 'error'
        ? `${status} ${redact(JSON.stringify(result ?? null, (_k, v) => (typeof v === 'string' ? redact(v) : v)))}`
        : `${status} {"logged":false}`);
      if (file) file.end();
      file = false;
      busy = false;
      job = null;
      last = { status, job: name, result };
      emit({ type: status, job: name, result });
    };
    Promise.resolve()
      .then(() => run(log))
      .then(
        (result) => finish('done', result),
        (err) => finish('error', { message: redact(err?.message || err) }),
      );
  }

  const routes = {
    '/api/preflight': (b) => {
      const source = validCred(b.source, 'source'), target = validCred(b.target, 'target');
      const mode = validMode(b.mode), extraPaths = validExtraPaths(b.extraPaths), sel = validSel(b);
      startJob('Preflight', [source, target], (log) => preflight({ source, target, mode, extraPaths, ...sel }, log));
    },
    '/api/connect-check': (b) => {
      const source = validCred(b.source, 'source'), target = validCred(b.target, 'target');
      const expectedFingerprints = validFps(b.expectedFingerprints, ['source', 'target'], false);
      startJob('Connect', [source, target], (log) => connectCheck({ source, target, expectedFingerprints }, log));
    },
    '/api/scan': (b) => {
      const source = validCred(b.source, 'source'), mode = validMode(b.mode);
      const expectedFingerprints = validFps(b.expectedFingerprints, ['source'], false);
      startJob('Scan', [source], (log) => scanDirs({ source, mode, expectedFingerprints }, log));
    },
    '/api/sync': (b) => {
      const source = validCred(b.source, 'source'), target = validCred(b.target, 'target');
      if (b.phase !== 'initial' && b.phase !== 'final') throw new HttpError(400, "phase phải là 'initial' hoặc 'final'");
      const replaceIp = b.replaceIp === true;
      const mode = validMode(b.mode), extraPaths = validExtraPaths(b.extraPaths);
      const expectedFingerprints = validFps(b.expectedFingerprints, ['source', 'target'], true);
      const bwlimit = validBwlimit(b.bwlimit), sel = validSel(b);
      startJob(b.phase === 'initial' ? 'Clone' : 'Cutover', [source, target],
        (log) => sync({ source, target, phase: b.phase, replaceIp, expectedFingerprints, mode, extraPaths, bwlimit, ...sel }, log));
    },
    // Public DNS + HTTPS check after the user switched DNS: no SSH, no credentials.
    '/api/dns-check': (b) => {
      let input;
      try { input = validDnsCheck(b); } catch (e) { throw new HttpError(400, e.message); }
      startJob('DnsCheck', [], (log) => dnsCheck(input, { log }));
    },
    // Resume watching an rsync job still running on the target (reported by connect-check as runningJobs).
    '/api/attach': (b) => {
      const source = validCred(b.source, 'source'), target = validCred(b.target, 'target');
      const f = b.expectedFingerprints; // target required; source optional (the target may switch to it mid-rsync)
      const expectedFingerprints = validFps(f, f?.source === undefined ? ['target'] : ['source', 'target'], true);
      if (typeof b.id !== 'string' || b.id.length > 100 || !JOB_ID.test(b.id)) throw new HttpError(400, 'id không hợp lệ');
      startJob('Attach', [source, target], (log) => attachJob({ source, target, expectedFingerprints, id: b.id }, log));
    },
    // Read-only checks (lib/inspect.js). Fingerprints required: these run after Clone, never trust-on-first-use.
    '/api/verify': (b) => {
      const source = validCred(b.source, 'source'), target = validCred(b.target, 'target');
      const expectedFingerprints = validFps(b.expectedFingerprints, ['source', 'target'], true);
      const paths = validPaths(b.paths);
      const { excludePaths } = validSel({ excludePaths: b.excludePaths }); // unticked scan rows / subfolders
      if (b.checksum !== undefined && typeof b.checksum !== 'boolean') throw new HttpError(400, 'checksum phải là true/false');
      const checksum = b.checksum === true;
      startJob('Verify', [source, target], (log) => jobs.verifyFiles({ source, target, expectedFingerprints, paths, excludePaths, checksum }, log));
    },
    '/api/scan-dir': (b) => {
      const source = validCred(b.source, 'source');
      const expectedFingerprints = validFps(b.expectedFingerprints, ['source'], true);
      const path = validPath(b.path);
      if (inspect.SPECIAL.test(path)) throw new HttpError(400, `Không quét được ${path} (filesystem ảo)`);
      startJob('ScanDir', [source], (log) => jobs.scanDir({ source, expectedFingerprints, path }, log));
    },
    '/api/config-diff': (b) => {
      const source = validCred(b.source, 'source'), target = validCred(b.target, 'target');
      const expectedFingerprints = validFps(b.expectedFingerprints, ['source', 'target'], true);
      const path = validPath(b.path);
      if (inspect.SPECIAL.test(path)) throw new HttpError(400, `Không so sánh được file trong /proc, /sys, /dev, /run: ${path}`);
      startJob('ConfigDiff', [source, target], (log) => jobs.configDiff({ source, target, expectedFingerprints, path }, log), { logResult: false });
    },
    '/api/rollback': (b) => {
      const source = validCred(b.source, 'source');
      const expectedFingerprints = validFps(b.expectedFingerprints, ['source'], false);
      startJob('Rollback', [source], (log) => rollbackSource({ source, expectedFingerprints }, log));
    },
  };

  return http.createServer(async (req, res) => {
    try {
      const { pathname } = new URL(req.url, 'http://localhost');
      // Block cross-site requests from a browser tab on another origin (CSRF / DNS rebinding).
      const origin = req.headers.origin;
      if (origin && URL.parse(origin)?.host !== req.headers.host) throw new HttpError(403, 'Origin bị từ chối');
      const hostname = (req.headers.host || '').replace(/:\d+$/, '');
      if (!['127.0.0.1', 'localhost', '[::1]'].includes(hostname)) throw new HttpError(403, 'Host bị từ chối');

      if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
          'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
          'referrer-policy': 'no-referrer',
        });
        return res.end(await readFile(INDEX));
      }
      if (req.method === 'GET' && pathname === '/api/events') {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive' });
        res.write(`: connected\n\n`);
        // `last` is nested under its own keys so it never looks like a live done/error event.
        res.write(`data: ${JSON.stringify({ type: 'state', busy, job, last })}\n\n`);
        clients.add(res);
        req.on('close', () => clients.delete(res));
        return;
      }
      const route = routes[pathname];
      if (!route) throw new HttpError(404, 'Not found');
      if (req.method !== 'POST') throw new HttpError(405, 'Method not allowed');
      const body = await readJson(req);
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new HttpError(400, 'Body phải là object JSON');
      route(body);
      sendJson(res, 202, { started: true });
    } catch (err) {
      if (res.headersSent) return res.end();
      sendJson(res, err.status || 500, { error: err.status ? err.message : 'Lỗi server' });
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT) || 3000;
  createServer().listen(port, '127.0.0.1', () => console.log(`sync-clouds: http://127.0.0.1:${port}`));
}
