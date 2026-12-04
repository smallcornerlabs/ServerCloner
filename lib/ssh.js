import { Client } from 'ssh2';
import { createHash } from 'node:crypto';

// POSIX single-quote quoting: safe for any input, including ' and newlines.
export const shellQuote = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

const STDOUT_CAP = 8e6; // long rsync runs print progress for hours; keep the tail only

// connect(cred) -> { fingerprint, username, closed, exec(cmd, onLine?, input?), close() }
// cred.expectedFingerprint (string or array of 'SHA256:...'): host key is pinned BEFORE auth, so a
// mismatching server never receives the password/key. Absent = trust on first use (preflight).
// Never puts password/privateKey into errors or logs.
export function connect(cred) {
  const { host, port = 22, username = 'root', password, privateKey, expectedFingerprint } = cred;
  const want = [expectedFingerprint].flat().filter(Boolean);
  return new Promise((resolve, reject) => {
    const conn = new Client();
    const pending = new Set();
    let ready = false;
    let mismatch = false;
    const fail = (msg) => reject(new Error(mismatch
      ? `SSH ${host}:${port}: host key ${client.fingerprint} KHÔNG khớp fingerprint đã xác nhận (có thể bị MITM) — dừng, chưa gửi credential`
      : `SSH ${username}@${host}:${port}: ${msg}`));
    const wrap = (cmd) => (username === 'root' ? cmd : `sudo -n sh -c ${shellQuote(cmd)}`);

    const client = {
      fingerprint: null,
      username,
      closed: false,
      exec(cmd, onLine, input) {
        return new Promise((res, rej) => {
          conn.exec(wrap(cmd), (err, stream) => {
            if (err) return rej(new Error(`SSH exec ${host}: ${err.message}`));
            pending.add(rej);
            let stdout = '';
            let stderr = '';
            let code = null;
            const buf = { out: '', err: '' };
            const feed = (k, s) => {
              if (k === 'out') {
                stdout += s;
                if (stdout.length > STDOUT_CAP) stdout = stdout.slice(-STDOUT_CAP / 2);
              } else stderr += s;
              if (!onLine) return;
              const parts = (buf[k] + s).split(/\r\n|\r|\n/);
              buf[k] = parts.pop();
              for (const l of parts) if (l.trim()) onLine(l);
            };
            stream.setEncoding('utf8');
            stream.stderr.setEncoding('utf8');
            stream.on('data', (d) => feed('out', d));
            stream.stderr.on('data', (d) => feed('err', d));
            stream.on('exit', (c) => { code = c ?? null; });
            stream.on('close', () => {
              pending.delete(rej);
              if (onLine) for (const k of ['out', 'err']) if (buf[k].trim()) onLine(buf[k]);
              res({ code, stdout, stderr });
            });
            stream.end(input ?? undefined);
          });
        });
      },
      close() {
        client.closed = true;
        conn.end();
      },
    };

    conn
      .on('ready', () => { ready = true; resolve(client); })
      .on('error', (e) => {
        if (!ready) fail(e.message);
      })
      .on('close', () => {
        client.closed = true;
        for (const rej of pending) rej(new Error(`SSH ${host}: kết nối bị đóng`));
        pending.clear();
        if (!ready) fail('kết nối bị đóng');
      })
      .on('keyboard-interactive', (_n, _i, _l, prompts, finish) => finish(prompts.map(() => password || '')));

    conn.connect({
      host,
      port: Number(port),
      username,
      ...(password ? { password, tryKeyboard: true } : {}),
      ...(privateKey ? { privateKey } : {}),
      readyTimeout: 20000,
      keepaliveInterval: 10000,
      keepaliveCountMax: 6,
      hostVerifier: (key) => {
        client.fingerprint = 'SHA256:' + createHash('sha256').update(key).digest('base64').replace(/=+$/, '');
        if (want.length && !want.includes(client.fingerprint)) { mismatch = true; return false; }
        return true;
      },
    });
  });
}
