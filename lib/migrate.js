import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { posix } from 'node:path';
import { connect, shellQuote } from './ssh.js';
import {
  UPGRADE_PATHS, PATH_FILTERS, KEEP_NEW, CONFIG_AUDIT_SH, TZ_SH, configWarnings, APT, canUpgrade, INVENTORY_SH, parseInventory, dbEnginesOf, planInstall,
  buildManualInstallCmd, buildDumpCmds, buildRestoreCmds, buildServiceCmd, normExtraPath, validateExtraPaths, normSelPath,
} from './upgrade.js';

export { shellQuote, normSelPath };
// Shared with lib/inspect.js (read-only checks).
export { open, run, soft, openTarget, addKeySh, removeKeySh, sourceHostKeys, sshTransport, TMP, MARK, dec };
const q = shellQuote;

export const EXCLUDES = [
  '/proc', '/sys', '/dev', '/run', '/tmp', '/mnt', '/media', '/lost+found', '/boot',
  '/lib/modules', '/usr/lib/modules', '/etc/fstab', '/etc/netplan', '/etc/network/interfaces*',
  '/etc/sysconfig/network-scripts', '/etc/NetworkManager/system-connections', '/etc/resolv.conf',
  '/etc/cloud', '/var/lib/cloud', '/etc/machine-id', '/swapfile', '/swap.img', '/var/lib/sync-clouds',
  // target-specific network/disk identity: copying these can leave the target unreachable after reboot
  '/etc/udev/rules.d/70-persistent-net.rules', '/etc/systemd/network', '/etc/dhcp', '/var/lib/dhcp', '/var/lib/dhclient',
  '/var/lib/NetworkManager', '/etc/sysconfig/network', '/etc/crypttab', '/etc/mdadm', '/etc/mdadm.conf',
];

const TMP = '/run/sync-clouds';
const SNAP = '/var/lib/sync-clouds/snapshot.json';
const DUMPS = '/var/lib/sync-clouds/dumps'; // upgrade mode: DB dumps, root-only, removed after restore
const MARK = 'sync-clouds-tmp';
const HK_ALIAS = 'sync-clouds-src';
// Docker data dirs that often live on their own mount (and always do in docker:dind); -x would skip them.
const DATA_MOUNTS = ['/var/lib/docker', '/var/lib/containerd'];
const MANUAL_COMM = /^(node|npm|npx|python[0-9.]*|bun|deno|java|php[0-9.]*|ruby[0-9.]*)$/;
const DROP_ENV = /^(SSH_|TMUX|STY$|WINDOW$|TERM|SHLVL$|PWD$|OLDPWD$|_$|LS_COLORS$|MAIL$|XDG_|DBUS_|MOTD_SHOWN$|LESS)/;

// ---------- pure helpers ----------

export function parseOsRelease(text) {
  const kv = {};
  for (const line of String(text).split('\n')) {
    const m = line.match(/^\s*([A-Z_][A-Z0-9_]*)=(.*)$/);
    if (m) kv[m[1]] = m[2].trim().replace(/^(["'])(.*)\1$/, '$2');
  }
  return { id: kv.ID ?? '', versionId: kv.VERSION_ID ?? '' };
}

export function osMatch(a, b) {
  return !!(a && b && a.id && a.arch) && a.id === b.id && a.versionId === b.versionId && a.arch === b.arch;
}

const noNewline = (s, what) => {
  if (/[\r\n]/.test(String(s))) throw new Error(`${what} chứa ký tự xuống dòng`);
  return String(s);
};
const unitEsc = (s) => String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n').replace(/%/g, '%%');
const unitArg = (a) => (/^[A-Za-z0-9_@+=:,./-]+$/.test(a) ? a : `"${unitEsc(a).replace(/\$/g, () => '$$')}"`);

export function renderUnit({ name, user = 'root', cwd, cmd, env = {} }) {
  const lines = [
    '[Unit]', `Description=${noNewline(name, 'name')}`, 'After=network-online.target', 'Wants=network-online.target', '',
    '[Service]', `User=${noNewline(user, 'user')}`,
  ];
  if (cwd) lines.push(`WorkingDirectory=${noNewline(cwd, 'cwd').replace(/%/g, '%%')}`);
  lines.push(`ExecStart=${Array.isArray(cmd) ? cmd.map(unitArg).join(' ') : noNewline(cmd, 'cmd')}`);
  for (const [k, v] of Object.entries(env || {})) {
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) lines.push(`Environment="${k}=${unitEsc(v)}"`);
  }
  lines.push('Restart=always', '', '[Install]', 'WantedBy=multi-user.target', '');
  return lines.join('\n');
}

const HOST_RE = /^(?!-)[A-Za-z0-9.:_-]+$/;
const USER_RE = /^[A-Za-z_][A-Za-z0-9_.-]*\$?$/;
const validPort = (p) => {
  const n = Number(p);
  if (!Number.isInteger(n) || n < 1 || n > 65535) throw new Error(`port không hợp lệ: ${p}`);
  return n;
};

// ssh transport of the target->source leg (shared by rsync and the bandwidth probe).
function sshTransport({ srcHost, srcPort = 22, srcUser = 'root', keyPath, knownHostsFile }) {
  if (!HOST_RE.test(String(srcHost))) throw new Error(`host không hợp lệ: ${srcHost}`);
  if (!USER_RE.test(String(srcUser))) throw new Error(`user không hợp lệ: ${srcUser}`);
  const port = validPort(srcPort);
  const hk = knownHostsFile
    ? `-o StrictHostKeyChecking=yes -o UserKnownHostsFile=${q(knownHostsFile)} -o HostKeyAlias=${HK_ALIAS}`
    : '-o StrictHostKeyChecking=accept-new';
  return `ssh -i ${q(keyPath)} -p ${port} ${hk}`;
}

// Command run ON TARGET: target pulls from source. `path` (extension, default '/') syncs one subtree.
// knownHostsFile (extension): pin the source host key (lines keyed by HK_ALIAS) instead of accept-new.
// del / numericIds (upgrade mode): false = merge into target dir / map owners by name (system UIDs differ between releases).
// bwlimit: KiB/s, 0 = unlimited.
export function buildRsyncCmd({ srcHost, srcPort = 22, srcUser = 'root', keyPath, excludeFile, path = '/', knownHostsFile, del = true, numericIds = true, bwlimit = 0, ignoreExisting = false }) {
  if (!Number.isInteger(bwlimit) || bwlimit < 0) throw new Error(`bwlimit không hợp lệ: ${bwlimit}`);
  const ssh = sshTransport({ srcHost, srcPort, srcUser, keyPath, knownHostsFile });
  const p = path === '/' ? '/' : String(path).replace(/\/*$/, '/');
  const host = isIP(srcHost) === 6 ? `[${srcHost}]` : srcHost;
  return [
    `rsync -aAXHx${numericIds ? ' --numeric-ids' : ''}${del ? ' --delete' : ''}${ignoreExisting ? ' --ignore-existing' : ''} --info=progress2 --modify-window=-1`, // -1: compare mtime ns, else same-second same-size edits are skipped
    ...(bwlimit ? [`--bwlimit=${bwlimit}`] : []),
    `--exclude-from=${q(excludeFile)}`,
    ...(srcUser !== 'root' ? ['--rsync-path="sudo rsync"'] : []),
    `-e ${q(ssh)}`,
    q(`${srcUser}@${host}:${p}`),
    q(p),
  ].join(' ');
}

// KiB/s for rsync --bwlimit: 60% of a measured transfer, at least 1 MiB/s. 0 = no usable measurement.
export function bwlimitFromProbe(bytes, elapsedMs) {
  if (!(Number.isFinite(bytes) && bytes > 0 && Number.isFinite(elapsedMs) && elapsedMs > 0)) return 0;
  return Math.max(1024, Math.floor(bytes / 1024 / (elapsedMs / 1000) * 0.6));
}

// Run ON TARGET: pull up to `bytes` of zeros from the source for <= `secs` over the rsync ssh transport -> "<bytes> <ms>".
function buildBwProbeCmd(base, bytes = 536870912, secs = 8) {
  const ssh = sshTransport(base);
  return `S=$(date +%s%N); B=$(timeout ${Number(secs)} ${ssh} -o BatchMode=yes ${q(`${base.srcUser || 'root'}@${base.srcHost}`)} 'head -c ${Number(bytes)} /dev/zero' 2>/dev/null | wc -c); E=$(date +%s%N)
echo "$B $(( (E - S) / 1000000 ))"`;
}

// ---------- detached jobs (survive the local SSH session dying) ----------

export const JOB_ID = /^[A-Za-z0-9_-]+$/;
// Kill (whole process group: sh -> rsync -> ssh) every job left by an earlier run, then drop its files.
const KILL_JOBS = `for f in ${TMP}/job-*.pid; do [ -f "$f" ] || continue; p=$(cat "$f"); case "$p" in ''|*[!0-9]*) continue;; esac
  kill -TERM "-$p" 2>/dev/null || kill -TERM "$p" 2>/dev/null
  for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$p" 2>/dev/null || break; sleep 0.5; done
  kill -KILL "-$p" 2>/dev/null || kill -KILL "$p" 2>/dev/null
done; rm -f ${TMP}/job-*`;

// Shell text that starts `cmd` in its own session (no systemd needed) and returns at once.
// job-<id>.log: stdout+stderr, job-<id>.pid: pid (= process group), job-<id>.rc: exit code, written atomically at the end.
export function buildDetachedCmd(cmd, id) {
  if (!JOB_ID.test(String(id))) throw new Error(`job id không hợp lệ: ${id}`);
  const j = `${TMP}/job-${id}`;
  const inner = `echo $$ > ${j}.pid
(
${cmd}
)
echo $? > ${j}.rc.tmp && mv -f ${j}.rc.tmp ${j}.rc`;
  return `${KILL_JOBS}
mkdir -p ${TMP} || exit 1
setsid nohup sh -c ${q(inner)} > ${j}.log 2>&1 < /dev/null &`;
}

const PROGRESS = /^\s*[\d,.]+[KMGT]?\s+\d+%/; // rsync --info=progress2 line
const LOST_MSG = '! Mất kết nối tới đích — rsync vẫn chạy trên VPS đích, đang nối lại...';

// Follows a job started by buildDetachedCmd until its rc file appears -> rc (number).
// getConn() is the only source of connections: it must return a live one (reconnecting if needed) or throw.
// startOffset: first log byte to read (attach skips most of a long-running job's log).
export async function waitDetached(getConn, id, log, { pollMs = 2000, reconnectForMs = 15 * 60e3, startOffset = 0 } = {}) {
  if (!JOB_ID.test(String(id))) throw new Error(`job id không hợp lệ: ${id}`);
  const j = `${TMP}/job-${id}`;
  let offset = startOffset;
  let partial = '';
  let last = 0;
  let lostAt = 0;
  const line = (l) => {
    if (!l.trim()) return;
    if (!PROGRESS.test(l)) return log(l);
    if (Date.now() - last > 2000) { last = Date.now(); log(l.trim()); }
  };
  // ponytail: offset counts decoded bytes; non-UTF-8 bytes in the log (odd file names) can shift it a little.
  const readLog = async (c) => {
    const out = (await c.exec(`tail -c +${offset + 1} ${j}.log 2>/dev/null`)).stdout || '';
    offset += Buffer.byteLength(out);
    const parts = (partial + out).split(/\r\n|\r|\n/);
    partial = parts.pop();
    parts.forEach(line);
  };
  for (;;) {
    try {
      const c = await getConn();
      if (!c || c.closed) throw new Error('kết nối bị đóng');
      await readLog(c);
      const rc = String((await c.exec(`cat ${j}.rc 2>/dev/null`)).stdout || '').trim();
      if (lostAt) { log('Đã nối lại tới đích.'); lostAt = 0; }
      if (/^\d+$/.test(rc)) {
        await readLog(c); // lines written between the log read and the rc check
        line(partial);
        return Number(rc);
      }
    } catch (e) {
      if (!lostAt) { lostAt = Date.now(); log(LOST_MSG); }
      if (Date.now() - lostAt >= reconnectForMs) {
        throw new Error(`Không nối lại được VPS đích sau ${Math.round(reconnectForMs / 60e3)} phút (${e.message}) — rsync có thể VẪN ĐANG CHẠY trên VPS đích (log: ${j}.log)`);
      }
    }
    await sleep(pollMs);
  }
}

// Run ON the target: one line per detached job still running (pid alive, no rc yet) — e.g. left by a Clone /
// Cutover whose local app was closed: "JOB <id> <pid file mtime, epoch s> <base64 of the log's last 64 KiB>".
export const RUNNING_JOBS_SH = `for f in ${TMP}/job-*.pid; do [ -f "$f" ] || continue; j=\${f%.pid}; p=$(cat "$f"); case "$p" in ''|*[!0-9]*) continue;; esac
  [ -f "$j.rc" ] && continue; kill -0 "$p" 2>/dev/null || continue
  echo "JOB \${j##*/job-} $(stat -c %Y "$f") $(tail -c 65536 "$j.log" 2>/dev/null | base64 | tr -d '\\n')"; done; true`;

// RUNNING_JOBS_SH output -> [{ id, startedAt (ISO), tail: last 5 non-progress log lines, each <= 300 chars }]
export function parseRunningJobs(text) {
  const out = [];
  for (const m of String(text ?? '').matchAll(/^JOB (\S+) (\d+) ?(\S*)$/gm)) {
    if (!JOB_ID.test(m[1])) continue;
    const tail = dec(m[3]).split(/\r\n|\r|\n/).filter((l) => l.trim() && !PROGRESS.test(l)).slice(-5).map((l) => l.trim().slice(0, 300));
    out.push({ id: m[1], startedAt: new Date(Number(m[2]) * 1000).toISOString(), tail });
  }
  return out;
}

// Follows one detached rsync job to its end; rc 0 / 24 -> rc, anything else throws (shared by rsync() and attach).
async function followRsync(getConn, id, log, opts) {
  const tail5 = [];
  const rc = await waitDetached(getConn, id, (l) => { tail5.push(l); if (tail5.length > 5) tail5.shift(); log(l); }, opts);
  if (rc === 24) log('rsync: vài file biến mất trong lúc copy (exit 24) — bình thường');
  else if (rc !== 0) throw new Error(`rsync thất bại (exit ${rc}): ${tail5.join(' | ')}`);
  return rc;
}

// Resume watching a job found by connectCheck (runningJobs). Never kills or restarts it. -> { id, rc }
export async function followJob(getConn, id, log = noop) {
  if (!JOB_ID.test(String(id))) throw new Error(`job id không hợp lệ: ${id}`);
  const j = `${TMP}/job-${id}`;
  const [st, size] = (await (await getConn()).exec(`if [ -f ${j}.rc ]; then echo DONE; elif p=$(cat ${j}.pid 2>/dev/null) && kill -0 "$p" 2>/dev/null; then echo RUN; else echo NONE; fi; wc -c < ${j}.log 2>/dev/null`)).stdout.trim().split(/\s+/);
  if (st !== 'RUN' && st !== 'DONE') throw new Error(`Không thấy job ${id} trên VPS đích (đã xong và bị dọn, hoặc VPS đã reboot) — chạy lại Clone/Cutover`);
  log(`Tiếp tục theo dõi job ${id} trên VPS đích (không dừng, không chạy lại rsync)...`);
  try {
    // a job running for hours has a huge log: replay only its last 64 KiB (first line may be cut)
    const rc = await followRsync(getConn, id, log, { startOffset: Math.max(0, (Number(size) || 0) - 65536) });
    return { id, rc };
  } finally {
    log('Bước tiếp theo: job này chỉ là phần rsync — các bước còn lại của Clone/Cutover (reboot, kiểm tra, dọn key SSH tạm...) CHƯA chạy. Bấm Clone/Cutover lại: rsync chỉ copy phần chênh lệch.');
  }
}

export async function attachJob({ source, target, expectedFingerprints, id }, log = noop) {
  if (!JOB_ID.test(String(id))) throw new Error(`job id không hợp lệ: ${id}`);
  const fp = expectedFingerprints || {};
  if (!fp.target) throw new Error('Thiếu expectedFingerprints.target');
  // mid-rsync the target may already serve the source's host keys (copied /etc/ssh) and accept its credentials (/etc/shadow)
  target = { ...target, expectedFingerprint: [fp.target, fp.source].filter(Boolean) };
  let dst = await openTarget(source, target, log, true);
  const getDst = async () => (dst && !dst.closed ? dst : (dst = await openTarget(source, target, noop, true)));
  try {
    return await followJob(getDst, id, log);
  } finally {
    dst?.close();
  }
}

// ---------- HTTP check (source baseline vs target, before telling the user to switch DNS) ----------

// Prints nginx server_name / apache ServerName+ServerAlias lines; missing dirs are fine.
export const HTTP_NAMES_SH = `grep -hiE '^[[:space:]]*(server_name|ServerName|ServerAlias)[[:space:]]' /etc/nginx/nginx.conf /etc/nginx/conf.d/* /etc/nginx/sites-enabled/* /etc/apache2/sites-enabled/* /etc/httpd/conf.d/* 2>/dev/null; true`;

export const HOSTNAME_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
// -> unique lowercased hostnames (first-seen order, max 20); wildcards, regexes, variables, IPs, bare names dropped.
export function parseServerNames(text) {
  const out = [];
  for (const raw of String(text ?? '').split('\n')) {
    for (let w of raw.replace(/#.*/, '').split(/[\s;]+/)) {
      w = w.toLowerCase().replace(/^["']|["']$/g, '').replace(/;+$/, '');
      if (/^(server_name|servername|serveralias)$/.test(w) || /[*~$]/.test(w)) continue;
      w = w.replace(/:\d+$/, '');
      if (!w || w === '_' || w === 'localhost' || isIP(w) || !w.includes('.') || !HOSTNAME_RE.test(w)) continue;
      if (!out.includes(w)) out.push(w);
      if (out.length >= 20) return out;
    }
  }
  return out;
}

// Run ON a server: local request per domain (pinned to 127.0.0.1, no redirects) -> "HTTP <d> <https> <http>", or NOCURL.
// Domains run in parallel: a hung target costs ~2 x --max-time per verify attempt, not 20 x 2 of them.
export function buildHttpProbeCmd(domains) {
  const get = (scheme, port) => `$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 --resolve "$d:${port}:127.0.0.1" "${scheme}://$d/" 2>/dev/null)`;
  return `command -v curl >/dev/null 2>&1 || { echo NOCURL; exit 0; }
for d in ${domains.map(q).join(' ')}; do
  ( s=${get('https', 443)}; h=${get('http', 80)}; echo "HTTP $d \${s:-000} \${h:-000}" ) &
done; wait; true`;
}

// -> null when the server has no curl, else { domain: { https, http } }
export function parseHttpProbe(text) {
  if (/^NOCURL$/m.test(String(text ?? ''))) return null;
  const out = {};
  for (const m of String(text ?? '').matchAll(/^HTTP (\S+) (\d{3}) (\d{3})\s*$/gm)) out[m[1]] = { https: m[2], http: m[3] };
  return out;
}

// Pairs that answered on the source (code !== '000') must answer the same on the target.
export function compareHttp(baseline, now) {
  const mismatches = [];
  let checked = 0;
  for (const [domain, codes] of Object.entries(baseline || {})) {
    for (const [scheme, source] of Object.entries(codes || {})) {
      if (!source || source === '000') continue;
      checked++;
      const target = now?.[domain]?.[scheme] || '000';
      if (target !== source) mismatches.push({ domain, scheme, source, target });
    }
  }
  return { ok: mismatches.length === 0, checked, mismatches };
}

// ---------- remote helpers ----------

const who = (c) => `${c.username || 'root'}@${c.host}:${c.port || 22}`;
const noop = () => {};

async function open(cred, log, label) {
  const c = await connect(cred);
  const r = await c.exec('id -u').catch((e) => ({ code: -1, stdout: '', stderr: e.message }));
  if (r.code !== 0 || r.stdout.trim() !== '0') {
    c.close();
    throw new Error(`[${label}] cần root hoặc sudo không mật khẩu (${who(cred)})`);
  }
  log(`[${label}] đã kết nối ${who(cred)} — host key ${c.fingerprint}`);
  return c;
}

async function run(c, cmd, what, input) {
  const r = await c.exec(cmd, undefined, input);
  if (r.code !== 0) throw new Error(`${what} thất bại (exit ${r.code}): ${r.stderr.trim().slice(-500)}`);
  return r.stdout;
}

// best-effort: log, never throw
async function soft(c, cmd, log, what, input) {
  try {
    const r = await c.exec(cmd, (l) => log(`  ${l}`), input);
    if (r.code !== 0) log(`! ${what}: lỗi (exit ${r.code}) — bỏ qua`);
    return r;
  } catch (e) {
    log(`! ${what}: ${e.message} — bỏ qua`);
    return { code: -1, stdout: '', stderr: '' };
  }
}

const homeOf = (user) => `$(awk -F: -v u=${q(user)} '$1==u{print $6}' /etc/passwd)`;
const PIDS_OF = `pids_of() { for p in /proc/[0-9]*; do [ "$(cat "$p/comm" 2>/dev/null)" = "$1" ] && echo "\${p#/proc/}"; done; }`;
const STOP_DOCKERD = `${PIDS_OF}
for p in $(pids_of dockerd); do kill -TERM "$p"; done
for i in $(seq 1 90); do [ -z "$(pids_of dockerd)" ] && break; sleep 1; done
[ -z "$(pids_of dockerd)" ]`;
const START_DOCKERD = `${PIDS_OF}
[ -n "$(pids_of dockerd)" ] || (setsid nohup dockerd >/var/log/sync-clouds-dockerd.log 2>&1 </dev/null &)`;
const WAIT_DOCKER = 'for i in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 1; done';

// Runs pm2 as `user`, finding it on PATH or under nvm.
const PM2_FIND = 'command -v pm2 || ls -d "$HOME"/.nvm/versions/node/*/bin/pm2 /usr/local/lib/node_modules/pm2/bin/pm2 2>/dev/null | tail -n 1';
const pm2As = (user, args) =>
  `su -l -s /bin/sh ${q(user)} -c ${q(`P=$(${PM2_FIND}); [ -n "$P" ] || { echo "không tìm thấy pm2"; exit 1; }; PATH="$(dirname "$P"):$PATH" "$P" ${args}`)}`;

async function osInfo(c) {
  const out = await run(c, 'cat /etc/os-release; echo; echo "ARCH=$(uname -m)"', 'đọc os-release');
  return {
    ...parseOsRelease(out), arch: (out.match(/^ARCH=(.*)$/m) || [])[1]?.trim() || '',
    codename: (out.match(/^VERSION_CODENAME=["']?([a-z]+)/m) || [])[1] || '',
  };
}
const fmtOs = (o) => `${o.id} ${o.versionId} ${o.arch}`;

async function diskFreeBytes(c) {
  return Number((await run(c, "df -Pk / | awk 'NR==2{print $4}'", 'df')).trim()) * 1024;
}

const DETECT_SH = String.raw`b64() { base64 | tr -d '\n'; }
echo "SYSTEMD $([ -d /run/systemd/system ] && echo 1 || echo 0)"
echo "DISKUSED $(df -Pk / | awk 'NR==2{print $3}')"
awk '{print "MOUNT " $2 " " $3}' /proc/mounts
awk '$4=="0A"{split($2,a,":"); print "PORT " a[2]}' /proc/net/tcp /proc/net/tcp6 2>/dev/null
if command -v docker >/dev/null 2>&1; then
  echo DOCKER
  docker info >/dev/null 2>&1 && echo DOCKERUP
  docker ps -q 2>/dev/null | xargs -r docker inspect --format 'CTR {{.Name}}|{{.HostConfig.RestartPolicy.Name}}' 2>/dev/null
fi
for d in /root /home/*; do [ -d "$d/.pm2" ] && echo "PM2 $(stat -c %U "$d")"; done
if [ -d /run/systemd/system ]; then
  for s in mysql mariadb postgresql mongod redis-server redis; do systemctl is-active --quiet "$s" 2>/dev/null && echo "DB $s"; done
fi
cd /proc && for pid in [0-9]*; do
  p=/proc/$pid
  comm=$(cat "$p/comm" 2>/dev/null) || continue
  ppid=$(awk '/^PPid:/{print $2}' "$p/status" 2>/dev/null)
  case "$comm" in
    node*|npm*|npx*|python*|bun*|deno*|java*|php*|ruby*)
      printf 'PROC\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pid" "$ppid" "$(printf %s "$comm" | b64)" \
        "$(stat -c %U "$p" 2>/dev/null)" "$(readlink "$p/exe" 2>/dev/null | b64)" "$(readlink "$p/cwd" 2>/dev/null | b64)" \
        "$(b64 2>/dev/null <"$p/cgroup")" "$(b64 2>/dev/null <"$p/cmdline")" "$(b64 2>/dev/null <"$p/environ")" ;;
    *) printf 'PROC\t%s\t%s\t%s\n' "$pid" "$ppid" "$(printf %s "$comm" | b64)" ;;
  esac
done
true`;

const dec = (s) => Buffer.from(s || '', 'base64').toString('utf8');
const IGNORED_MOUNT = /^\/(proc|sys|dev|run)(\/|$)|^\/boot(\/|$)|^\/etc\/(hosts|hostname|resolv\.conf)$/;
const REAL_FS = /^(ext[234]|xfs|btrfs|zfs|f2fs|jfs|reiserfs|vfat|exfat|ntfs3?|nfs4?|cifs|fuseblk)$/;

async function detect(c) {
  const out = await run(c, DETECT_SH, 'quét VPS nguồn');
  const d = {
    systemd: false, sourceUsedBytes: 0, mounts: [], ports: new Set(),
    docker: { installed: false, running: false, containers: [] }, pm2Users: [], dbServices: [], manualProcs: [],
  };
  const procs = new Map();
  for (const line of out.split('\n')) {
    const [tag, ...rest] = line.split(line.startsWith('PROC\t') ? '\t' : ' ');
    const arg = rest.join(' ');
    if (tag === 'SYSTEMD') d.systemd = arg === '1';
    else if (tag === 'DISKUSED') d.sourceUsedBytes = Number(arg) * 1024;
    else if (tag === 'MOUNT' && rest[0] !== '/' && REAL_FS.test(rest[1]) && !IGNORED_MOUNT.test(rest[0])) d.mounts.push(rest[0]);
    else if (tag === 'PORT') d.ports.add(parseInt(arg, 16));
    else if (tag === 'DOCKER') d.docker.installed = true;
    else if (tag === 'DOCKERUP') d.docker.running = true;
    else if (tag === 'CTR') {
      const [name, restart] = arg.split('|');
      d.docker.containers.push({ name: name.replace(/^\//, ''), restart: restart || 'no' });
    } else if (tag === 'PM2' && arg && !d.pm2Users.includes(arg)) d.pm2Users.push(arg);
    else if (tag === 'DB' && !d.dbServices.includes(arg)) d.dbServices.push(arg);
    else if (tag === 'PROC') {
      const [pid, ppid, comm, user, exe, cwd, cg, cmdline, environ] = rest;
      procs.set(pid, {
        pid: Number(pid), ppid, comm: dec(comm), candidate: rest.length > 3, user,
        exe: dec(exe).trim(), cwd: dec(cwd).replace(/\n$/, ''), cgroup: dec(cg), cmdline: dec(cmdline), environ: dec(environ),
      });
    }
  }
  d.ports = [...d.ports].filter((n) => n > 0).sort((a, b) => a - b);

  const ancestors = function* (p) {
    for (let x = procs.get(p.ppid), n = 0; x && n < 64; x = procs.get(x.ppid), n++) yield x;
  };
  const isManual = (p) => {
    if (!p.candidate || !MANUAL_COMM.test(p.comm.split(' ')[0])) return false;
    const cg = p.cgroup.replace(/user@\d+\.service/g, '');
    if (/\.service\b/.test(cg) || /docker|containerd|kubepods|libpod/.test(cg)) return false;
    if (/(^|\0)pm_id=/.test(p.environ)) return false;
    if (/\.vscode-server|\.cursor-server/.test(p.exe + p.cwd + p.cmdline)) return false;
    for (const a of ancestors(p)) if (a.comm.startsWith('PM2')) return false;
    return true;
  };
  const manual = [...procs.values()].filter(isManual);
  const manualPids = new Set(manual.map((p) => String(p.pid)));
  for (const p of manual) {
    if ([...ancestors(p)].some((a) => manualPids.has(String(a.pid)))) continue; // child of another manual proc (npm -> node)
    let argv = p.cmdline.split('\0');
    while (argv.length && argv.at(-1) === '') argv.pop();
    if (argv.length === 1 && /\s/.test(argv[0])) argv = argv[0].trim().split(/\s+/); // process.title rewrite (npm)
    if (!argv.length) continue;
    const env = {};
    for (const kv of p.environ.split('\0')) {
      const i = kv.indexOf('=');
      if (i > 0 && !DROP_ENV.test(kv.slice(0, i))) env[kv.slice(0, i)] = kv.slice(i + 1);
    }
    const execArgv = argv[0].startsWith('/') ? argv : ['/usr/bin/env', ...argv];
    d.manualProcs.push({ pid: p.pid, user: p.user || 'root', cwd: p.cwd || '/', cmd: execArgv.map(unitArg).join(' '), env, argv });
  }
  return d;
}

async function hostIp(host) {
  const ip = isIP(host) ? host : await lookup(host).then((r) => r.address, () => '');
  return isIP(ip) ? ip : '';
}
const LOOPBACK = /^127\.|^0\.0\.0\.0$|^::1?$/; // never scan/replace these: would rewrite every localhost reference

const excluded = (f) => EXCLUDES.some((e) => { const b = e.replace(/\*$/, ''); return f === b || f.startsWith(e.endsWith('*') ? b : `${b}/`); });

async function scanIp(c, ip) {
  if (!ip || LOOPBACK.test(ip)) return [];
  const r = await c.exec(
    `find /etc /opt /srv /var/www /home /root -xdev \\( -name node_modules -o -name .git \\) -prune -o -type f -size -1024k -print0 2>/dev/null | xargs -0 -r grep -lIwF -e ${q(ip)} 2>/dev/null | head -n 500`,
  );
  return r.stdout.split('\n').filter((f) => f && !excluded(f));
}

async function ensureTools(c, log, label, bins) {
  const miss = (await c.exec(`for b in ${bins}; do command -v $b >/dev/null 2>&1 || echo $b; done`)).stdout.trim();
  if (!miss) return;
  log(`[${label}] cài thêm: ${miss.replace(/\n/g, ' ')}`);
  await run(c, `if command -v apt-get >/dev/null 2>&1; then export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq rsync openssh-client;
elif command -v dnf >/dev/null 2>&1; then dnf -y install rsync openssh-clients;
elif command -v yum >/dev/null 2>&1; then yum -y install rsync openssh-clients;
elif command -v apk >/dev/null 2>&1; then apk add --no-cache rsync openssh-client openssh-keygen;
else echo "không có trình quản lý gói" >&2; exit 1; fi`, `[${label}] cài ${miss}`);
}

let jobSeq = 0;
// rsync runs detached on the target and is followed via getConn(), so a dropped local SSH session
// (laptop off the network) neither kills it nor fails the job while reconnecting works.
async function rsync(getConn, cmd, log) {
  log(`$ ${cmd}`);
  const id = `rsync-${Date.now()}-${++jobSeq}`;
  await run(await getConn(), buildDetachedCmd(cmd, id), 'khởi chạy rsync');
  await followRsync(getConn, id, log);
}

// 'none' | 'auto' | KiB/s from the sync() option (number = MB/s).
function bwOption(bw) {
  if (bw === 'none' || bw === 'auto') return bw;
  if (typeof bw === 'number' && Number.isFinite(bw) && bw > 0 && bw <= 10000) return Math.round(bw * 1024);
  throw new Error(`bwlimit không hợp lệ: ${bw} ('none', 'auto' hoặc MB/s trong (0, 10000])`);
}

// Never fails the job: no measurement = no limit.
async function probeBandwidth(c, base, log) {
  try {
    const r = await c.exec(buildBwProbeCmd(base));
    const [bytes, ms] = r.stdout.trim().split(/\s+/).map(Number);
    const kib = bwlimitFromProbe(bytes, ms);
    if (!kib) throw new Error(`kết quả đo không hợp lệ: ${(r.stdout.trim() || r.stderr.trim() || 'rỗng').slice(0, 200)}`);
    log(`Đo băng thông: ${(bytes / 1048576 / (ms / 1000)).toFixed(1)} MB/s → giới hạn pass 1: ${(kib / 1024).toFixed(1)} MB/s (60%)`);
    return kib;
  } catch (e) {
    log(`! Không đo được băng thông (${e.message}) — pass 1 chạy không giới hạn`);
    return 0;
  }
}

const addKeySh = (user, pub) => `U=${q(user)}; H=${homeOf(user)}; [ -n "$H" ] || { echo "không thấy home của $U" >&2; exit 1; }
f="$H/.ssh/authorized_keys"; mkdir -p "$H/.ssh" && chmod 700 "$H/.ssh"
[ -s "$f" ] && [ -n "$(tail -c1 "$f")" ] && echo >> "$f"
printf '%s\\n' ${q(`no-pty,no-agent-forwarding,no-port-forwarding,no-X11-forwarding ${pub}`)} >> "$f" && chmod 600 "$f" && chown "$U" "$H/.ssh" "$f"`;
const removeKeySh = (user) => `U=${q(user)}; f="${homeOf(user)}/.ssh/authorized_keys"
if [ -f "$f" ]; then sed -i '/ ${MARK}$/d' "$f" && chown "$U" "$f"; fi`;
// known_hosts lines (keyed by HK_ALIAS) of the source, read over our already-pinned SSH session.
async function sourceHostKeys(src) {
  return (await src.exec('cat /etc/ssh/ssh_host_*_key.pub 2>/dev/null')).stdout.split('\n')
    .map((l) => l.trim().split(/\s+/)).filter((a) => a.length >= 2 && /^(ssh-|ecdsa-|sk-)/.test(a[0]))
    .map(([t, k]) => `${HK_ALIAS} ${t} ${k}`);
}

// After pass 1 the target already has the SOURCE's /etc/shadow + authorized_keys, so either
// credential set may be the valid one. `sourceFirst` right after rsync, target-first otherwise.
// Source credentials, aimed at the target (after rsync the target has the source's shadow/keys/host keys).
const asTarget = (source, target, port = target.port) => ({ ...source, host: target.host, port, expectedFingerprint: target.expectedFingerprint });

async function openTarget(source, target, log, sourceFirst = false) {
  const viaSource = asTarget(source, target);
  const [a, b] = sourceFirst ? [viaSource, target] : [target, viaSource];
  try {
    return await open(a, log, 'đích');
  } catch (e) {
    log(`! Chưa đăng nhập được đích (${e.message}) — thử credential ${sourceFirst ? 'đích cũ' : 'của VPS nguồn'}`);
    return open(b, log, 'đích');
  }
}

async function waitUp(source, target, log) {
  await sleep(15000);
  const creds = [
    asTarget(source, target, source.port || 22),
    asTarget(source, target, target.port || 22),
    target,
  ];
  const end = Date.now() + 10 * 60e3;
  while (Date.now() < end) {
    for (const c of creds) {
      try { return await open(c, log, 'đích'); } catch { /* still booting */ }
    }
    log('Đang chờ VPS đích khởi động lại...');
    await sleep(10000);
  }
  throw new Error('VPS đích không lên lại sau 10 phút');
}

// ---------- upgrade mode helpers ----------

const MODES = ['same', 'upgrade'];
function checkModeOpts(mode, extraPaths) {
  if (!MODES.includes(mode)) throw new Error(`mode không hợp lệ: ${mode} (chỉ 'same' hoặc 'upgrade')`);
  return validateExtraPaths(extraPaths);
}
// -> { extra, sel }: upgrade mode copies selected paths as extra paths.
function modeOpts(mode, extraPaths, includePaths, excludePaths) {
  const extra = checkModeOpts(mode, extraPaths);
  const sel = validateSelPaths(includePaths, excludePaths);
  if (mode === 'upgrade') extra.push(...upgradeIncludes(sel.inc).filter((p) => !extra.some((e) => inside(p, e))));
  return { extra, sel };
}

// Run on the source: "<KiB> <b64 path>" per dir directly under /mnt and /media.
const MNT_DU_SH = String.raw`for d in /mnt/* /media/*; do [ -d "$d" ] && [ ! -L "$d" ] || continue
  echo "$(timeout 60 du -xsk -- "$d" 2>/dev/null | cut -f1) $(printf %s "$d" | base64 | tr -d '\n')"; done; true`;
async function mntWarnings(c, covered) {
  return (await c.exec(MNT_DU_SH)).stdout.split('\n').map((l) => l.trim().split(' '))
    .filter(([kb, b]) => b && Number(kb) * 1024 > MiB).map(([kb, b]) => [dec(b), Number(kb) * 1024])
    .filter(([p]) => !covered.some((i) => inside(p, i) || inside(i, p)))
    .map(([p, bytes]) => `Dữ liệu trong ${p} (${fmtSize(bytes)}) KHÔNG được copy — /mnt, /media bị bỏ qua nếu không chọn (Quét thư mục / includePaths)`);
}

// A symlinked extraPath (e.g. /data -> /usr) must not smuggle a system dir past normExtraPath.
async function checkRealPaths(c, paths, who) {
  if (!paths.length) return;
  const out = await run(c, `for p in ${paths.map(q).join(' ')}; do realpath -m -- "$p"; done`, `kiểm tra symlink extraPaths (${who})`);
  for (const r of out.split('\n').filter(Boolean)) normExtraPath(r);
}

// DB services the snapshot saw that no dump/restore engine covers (their data is not migrated).
const SVC_ENGINE = { mysql: 'mysql', mariadb: 'mysql', postgresql: 'postgresql', mongod: 'mongodb', 'redis-server': 'redis', redis: 'redis' };
const uncoveredDbs = (services, engines) => services.filter((s) => !engines.includes(SVC_ENGINE[s]));

// Copied vhosts may point at the old release's php-fpm socket (php8.1-fpm.sock): repoint to the target's PHP.
const PHP_SOCK_FIX = String.raw`F=$(grep -rlE 'php[0-9]+\.[0-9]+-fpm\.sock' /etc/nginx /etc/apache2 2>/dev/null)
[ -n "$F" ] || exit 0
V=$(ls /etc/php 2>/dev/null | grep -E '^[0-9]+\.[0-9]+$')
if [ "$(printf '%s\n' "$V" | grep -c .)" = 1 ]; then
  for f in $F; do sed -i -E "s/php[0-9]+\.[0-9]+-fpm\.sock/php$V-fpm.sock/g" "$f" && echo "socket php-fpm -> php$V-fpm.sock: $f"; done
else echo "! Config web trỏ socket php-fpm của bản cũ, đích có $(printf '%s\n' "$V" | grep -c .) bản PHP — sửa tay:" $F; fi`;

const tail = (s) => String(s || '').trim().split('\n').slice(-3).join(' | ').slice(-400);

async function inventory(c) {
  return parseInventory(await run(c, INVENTORY_SH, 'kiểm kê phần mềm nguồn'));
}

// -> [{ path, kind: 'd' | 'f' }] for the paths that exist on c
async function existingPaths(c, paths) {
  const out = await run(c, `for p in ${paths.map(q).join(' ')}; do if [ -d "$p" ]; then echo "d $p"; elif [ -e "$p" ]; then echo "f $p"; fi; done`, 'liệt kê path dữ liệu');
  return out.split('\n').filter(Boolean).map((l) => ({ kind: l[0], path: l.slice(2) }));
}

async function installTarget(dst, plan, log) {
  const installed = [];
  const failed = [];
  log('Cài phần mềm trên VPS đích bằng apt của bản mới...');
  await run(dst, `export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && ${APT} ca-certificates curl gnupg >/dev/null`, 'apt-get update trên đích');
  for (const s of plan.stack) {
    log(`  cài ${s.name}...`);
    const r = await dst.exec(s.sh).catch((e) => ({ code: -1, stderr: e.message }));
    if (r.code === 0) installed.push(s.name);
    else { failed.push(s.name); log(`! cài ${s.name} lỗi (exit ${r.code}): ${tail(r.stderr)}`); }
  }
  if (plan.manual.length) {
    log(`  thử cài ${plan.manual.length} gói từ apt-mark showmanual của nguồn...`);
    const r = await dst.exec(buildManualInstallCmd(plan.manual)).catch((e) => ({ code: -1, stdout: '', stderr: e.message }));
    const bad = [];
    for (const l of r.stdout.split('\n')) {
      if (l.startsWith('OK ')) installed.push(l.slice(3));
      else if (l.startsWith('FAIL ')) bad.push(l.slice(5));
    }
    if (r.code !== 0) log(`! cài gói showmanual lỗi (exit ${r.code}): ${tail(r.stderr)}`);
    if (bad.length) log(`! Không cài được ${bad.length} gói trên bản mới: ${bad.join(' ')}`);
    failed.push(...bad);
  }
  log(`Cài xong: ${installed.length} mục, lỗi ${failed.length}.`);
  return { installed, failed, requiredFailed: plan.stack.filter((s) => s.required && failed.includes(s.name)).map((s) => s.name) };
}

const USER_NAME = /^[a-z_][a-z0-9_.-]*\$?$/i;
// Recreate users/groups with UID/GID >= 1000 (same ids/home/shell) + their group memberships, then
// copy password hashes (incl. root) via stdin: after the move, target credentials = source credentials.
async function syncUsers(src, dst, log) {
  const read = (f) => run(src, `cat /etc/${f}`, `đọc /etc/${f} nguồn`).then((t) => t.split('\n').filter(Boolean).map((l) => l.split(':')));
  const [passwd, group, shadow] = await Promise.all([read('passwd'), read('group'), read('shadow')]);
  const regular = (id) => Number(id) >= 1000 && Number(id) < 65534;
  const users = passwd.filter((u) => u.length >= 7 && regular(u[2]) && USER_NAME.test(u[0]));
  const names = new Set(users.map((u) => u[0]));
  const lines = ['R=0'];
  for (const g of group.filter((g) => g.length >= 3 && regular(g[2]) && USER_NAME.test(g[0]))) {
    lines.push(`getent group ${q(g[0])} >/dev/null || groupadd -g ${Number(g[2])} ${q(g[0])} || { echo "! không tạo được group ${g[0]}"; R=1; }`);
  }
  for (const [n, , uid, gid, gecos, home, shell] of users) {
    lines.push(`getent passwd ${q(n)} >/dev/null || useradd -M -u ${Number(uid)} -g ${Number(gid)} -d ${q(home)} -s ${q(shell)} -c ${q(gecos)} ${q(n)} || { echo "! không tạo được user ${n} (uid ${Number(uid)})"; R=1; }`);
  }
  for (const g of group.filter((g) => g.length >= 4 && USER_NAME.test(g[0]))) {
    for (const m of g[3].split(',').filter((m) => names.has(m))) {
      lines.push(`getent group ${q(g[0])} >/dev/null && { id -nG ${q(m)} | tr ' ' '\\n' | grep -qxF ${q(g[0])} || usermod -aG ${q(g[0])} ${q(m)}; }`);
    }
  }
  lines.push('exit $R');
  const r = await soft(dst, lines.join('\n'), log, 'tạo lại user/group');
  const hashes = shadow.filter((s) => s.length >= 2 && s[1] && (s[0] === 'root' || names.has(s[0]))).map((s) => `${s[0]}:${s[1]}`);
  if (hashes.length) await run(dst, 'chpasswd -e', 'copy mật khẩu user', hashes.join('\n') + '\n');
  log(`Đã đồng bộ ${users.length} user (UID ≥ 1000) và mật khẩu ${hashes.length} tài khoản (gồm root)${r.code ? ' — có lỗi, xem log' : ''}.`);
}

// Graph driver of the source kept in the target's daemon.json so the new Docker reads the old /var/lib/docker.
const GRAPH_DRIVERS = /^(overlay2|vfs|btrfs|zfs|fuse-overlayfs|devicemapper|aufs)$/;
async function keepDockerDriver(dst, driver, log) {
  if (!driver) return;
  if (!GRAPH_DRIVERS.test(driver)) {
    log(`! Docker nguồn dùng "${driver}" (containerd image store?) — chưa hỗ trợ giữ nguyên, image/container có thể cần tạo lại`);
    return;
  }
  const cur = (await dst.exec('cat /etc/docker/daemon.json 2>/dev/null')).stdout;
  let cfg = {};
  if (cur.trim()) {
    try { cfg = JSON.parse(cur); } catch { log('! /etc/docker/daemon.json trên đích không phải JSON hợp lệ — không ghi storage-driver'); return; }
  }
  if (cfg['storage-driver']) return;
  cfg['storage-driver'] = driver;
  await run(dst, 'mkdir -p /etc/docker && cat > /etc/docker/daemon.json', 'ghi /etc/docker/daemon.json', JSON.stringify(cfg, null, 2) + '\n');
  log(`Giữ storage driver Docker của nguồn trên đích: ${driver}`);
}

// rsync filter rules for one upgrade path: excludes that fall under it (made relative) + PATH_FILTERS.
// A single file is copied as "+ /name, - *" over its parent dir.
const globEsc = (s) => s.replace(/[*?[\\]/g, '\\$&');
// rsync only treats '\' as an escape when the pattern has a wildcard: escape a literal path only then.
const litPat = (s) => (/[*?[]/.test(s) ? globEsc(s) : s);
export function pathRule({ path, kind }, excludes) {
  if (kind === 'f') return { root: posix.dirname(path), rules: [`+ /${globEsc(posix.basename(path))}`, '- *'], del: false, numericIds: false };
  return {
    root: path,
    rules: [...excludes.filter((e) => e.startsWith(`${path}/`)).map((e) => e.slice(path.length)), ...(PATH_FILTERS[path] || [])],
    del: !path.startsWith('/etc/'), // config dirs: merge into what the new packages installed
    ignoreExisting: KEEP_NEW.includes(path),
    numericIds: /^\/var\/lib\/(docker|containerd)(\/|$)/.test(path), // container files carry in-container UIDs
  };
}

// ---------- folder selection (scanDirs -> includePaths / excludePaths) ----------

const MNT_RE = /^\/(mnt|media)(\/|$)/;
// Excluding these would leave a target that does not boot, cannot apt or loses its ssh host keys.
const NO_EXCLUDE = /^\/(etc|usr)?$|^\/(bin|sbin|lib[^/]*|boot|var\/lib\/dpkg|var\/lib\/apt|etc\/ssh)(\/|$)|^\/usr\/(?!local(\/|$))/;
const inside = (p, root) => root === '/' || p === root || p.startsWith(`${root}/`);
const dropNested = (paths) => paths.filter((p) => !paths.some((o) => o !== p && inside(p, o)));

// API input -> { inc, exc }: normalized, deduped; throws a clear error on bad input.
export function validateSelPaths(includePaths = [], excludePaths = []) {
  const norm = (a, name) => {
    if (!Array.isArray(a) || a.length > 200) throw new Error(`${name} phải là mảng tối đa 200 path`);
    return [...new Set(a.map((p) => normSelPath(p, name)))];
  };
  const inc = norm(includePaths, 'includePaths');
  const exc = norm(excludePaths, 'excludePaths');
  for (const p of exc) {
    if (NO_EXCLUDE.test(p)) throw new Error(`excludePaths không được bỏ ${p} (thư mục hệ thống — VPS đích sẽ hỏng)`);
  }
  return { inc: dropNested(inc.filter((p) => p !== '/')), exc }; // '/' is the root pass itself
}

// Same mode: rsync filter rules put BEFORE EXCLUDES (first match wins, verified with rsync 3.2 in the
// test containers): user excludes, then re-include the selected /mnt|/media subtrees only — every other
// EXCLUDES entry (network/disk identity) stays excluded whatever is selected.
export function selectionRules(includePaths = [], excludePaths = []) {
  const rules = excludePaths.map((p) => `- ${litPat(p)}`);
  const inc = dropNested(includePaths.filter((p) => MNT_RE.test(p)));
  const dirs = new Set();
  for (const p of inc) {
    const segs = p.split('/').filter(Boolean);
    for (let i = 1; i < segs.length; i++) dirs.add(`/${segs.slice(0, i).join('/')}`);
  }
  for (const d of dirs) rules.push(`+ ${litPat(d)}/`);
  for (const p of inc) rules.push(`+ ${litPat(p)}`);
  for (const d of [...dirs].sort((a, b) => b.length - a.length)) rules.push(`- ${globEsc(d)}/*`);
  return rules;
}

// Same mode: selected paths on their own filesystem (the root pass runs with -x) -> extra path passes.
function mountPasses(inc, mounts) {
  const own = mounts.filter((m) => m !== '/' && !DATA_MOUNTS.includes(m));
  const ok = (p) => MNT_RE.test(p) || !excluded(p);
  return [...new Set([
    ...inc.filter((p) => ok(p) && own.some((m) => inside(p, m))),
    ...own.filter((m) => ok(m) && inc.some((p) => p !== m && inside(m, p))),
  ])].sort();
}

// Upgrade mode: selected paths not already copied (UPGRADE_PATHS) or dumped (DB dirs) become extra paths.
const DB_DATA = /^\/var\/lib\/(mysql|postgresql|mongodb)(\/|$)/;
function upgradeIncludes(inc) {
  return inc.filter((p) => !UPGRADE_PATHS.some((u) => inside(p, u)) && !DB_DATA.test(p)).map((p) => {
    try { return normExtraPath(p); } catch (e) { throw new Error(`includePaths: ${e.message}`); }
  });
}

const FHS_TOP = new Set(['bin', 'boot', 'dev', 'etc', 'home', 'lib', 'lib32', 'lib64', 'libx32', 'lost+found', 'media', 'mnt',
  'opt', 'proc', 'root', 'run', 'sbin', 'snap', 'srv', 'sys', 'tmp', 'usr', 'var']);
const TIERS = {
  must: { locked: true, selected: true }, should: { locked: false, selected: true },
  optional: { locked: false, selected: false }, system: { locked: true, selected: false },
};
// Network shares (NFS/CIFS): copying them by default could pull a whole NAS onto the new disk.
const NET_TIER = ['optional', 'Ổ mạng (NFS/CIFS) — thường mount lại trên máy mới, chỉ chọn nếu muốn copy toàn bộ dữ liệu của nó'];
const DATA_DIR = /^\/data[^/]*(\/|$)/;
const nonFhs = (p) => !FHS_TOP.has(p.split('/')[1]);

function tierSame(p, mount) {
  if (/^\/var\/lib\/(mysql|postgresql|mongodb|redis)(\/|$)/.test(p)) return ['must', 'Dữ liệu database — copy nguyên trạng'];
  if (/^\/var\/lib\/(docker|containerd)(\/|$)/.test(p)) return ['must', 'Dữ liệu Docker (image, container, volume)'];
  if (/^\/(var\/(cache|tmp|crash|backups)|swapfile|swap\.img)(\/|$)/.test(p)) return ['optional', 'Cache / file tạm / bản sao lưu cũ — không cần để app chạy'];
  if (/^\/usr\/local(\/|$)/.test(p)) return ['should', 'Phần mềm cài tay (/usr/local)'];
  if (/^\/var\/(log|spool)(\/|$)/.test(p)) return ['should', 'Log, cron, hàng đợi mail'];
  if (/^\/(etc|usr|bin|sbin|lib[^/]*|snap)(\/|$)|^\/var(\/lib(\/|$)|$)/.test(p)) return ['must', 'Hệ điều hành, cấu hình, gói đã cài'];
  if (MNT_RE.test(p)) return ['should', 'Dữ liệu trong /mnt, /media (bản cũ bỏ qua)'];
  if (mount) return ['should', 'Ổ đĩa gắn riêng (mount)'];
  if (p === '/root' || /^\/(home|srv|opt|var\/www)(\/|$)/.test(p)) return ['should', 'Dữ liệu người dùng / web / app'];
  if (DATA_DIR.test(p) || nonFhs(p)) return ['should', 'Thư mục ngoài chuẩn — thường là dữ liệu'];
  return ['should', 'Dữ liệu'];
}

function tierUpgrade(p, mount) {
  if (DB_DATA.test(p)) return ['must', 'Database — chuyển bằng dump/restore'];
  if (UPGRADE_PATHS.includes(p)) return ['must', 'Dữ liệu / config luôn được chuyển'];
  if (/^\/var\/(log|cache|tmp|backups)(\/|$)/.test(p)) return ['optional', 'Log / cache — bản mới tự tạo lại'];
  if (MNT_RE.test(p)) return ['should', 'Dữ liệu trong /mnt, /media (bản cũ bỏ qua)'];
  if (mount || DATA_DIR.test(p) || nonFhs(p)) return ['should', mount ? 'Ổ đĩa gắn riêng (mount)' : 'Thư mục ngoài chuẩn — thường là dữ liệu'];
  const root = UPGRADE_PATHS.find((u) => inside(p, u));
  if (root) return ['should', `Nằm trong ${root} (được chuyển)`];
  if (p === '/etc') return ['system', 'Cấu hình hệ thống — chỉ chuyển mục chọn lọc (nginx, ssh, letsencrypt, cron...)'];
  return ['system', 'Hệ điều hành / gói — cài lại bằng apt của bản mới'];
}

// entries [{ path, bytes, mount? }] -> + tier/reason/locked/selected, sorted must, should, optional, system, then bytes desc.
export function classifyDirs(entries, { mode = 'same', mounts = [] } = {}) {
  const rank = Object.keys(TIERS);
  const tierOf = mode === 'upgrade' ? tierUpgrade : tierSame;
  return entries.map((e) => {
    const mount = !!e.mount || !!e.net || mounts.includes(e.path);
    const [tier, reason] = e.net ? NET_TIER : tierOf(e.path, mount);
    return { path: e.path, bytes: e.bytes ?? null, mount, net: !!e.net, tier, reason, ...TIERS[tier] };
  }).sort((a, b) => rank.indexOf(a.tier) - rank.indexOf(b.tier) || (b.bytes ?? -1) - (a.bytes ?? -1) || a.path.localeCompare(b.path));
}

const SCAN_CAP = 150;
const SCAN_BUDGET = 900; // s for all du runs together; later entries get bytes:null
// One pass over the source: candidate dirs (b64) + du size, symlinks leaving the root fs or pointing into /mnt|/media.
const SCAN_SH = String.raw`b64() { printf %s "$1" | base64 | tr -d '\n'; }
echo "USED $(df -Pk / | awk 'NR==2{print $3}')"
{
  for d in /*; do case "$d" in /proc|/sys|/dev|/run|/tmp|/lost+found|/boot) continue;; esac; [ -d "$d" ] && [ ! -L "$d" ] && echo "C $(b64 "$d")"; done
  awk '$3 ~ /${REAL_FS.source}/ && $2 != "/" {print $3, $2}' /proc/mounts | while read -r t m; do
    m=$(printf '%b' "$(printf %s "$m" | sed 's/\\\([0-7][0-7][0-7]\)/\\0\1/g')")
    case "$m" in /proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*|/boot|/boot/*) continue;; esac
    case "$t" in nfs*|cifs) k=N;; *) k=M;; esac # N: network share, never du'd (slow, usually re-mounted on the new host)
    [ -d "$m" ] && echo "$k $(b64 "$m")"
  done
  for d in /var/* /var/lib/* /var/www/* /home/* /srv/* /opt/* /mnt/* /media/* /data*/*; do [ -d "$d" ] && [ ! -L "$d" ] && echo "C $(b64 "$d")"; done
} | awk '!($2 in k){o[++n]=$2; k[$2]="C"} $1!="C"{k[$2]=$1} END{for(i=1;i<=n&&i<=${SCAN_CAP};i++) print k[o[i]], o[i]}' | {
  T0=$(date +%s)
  while read -r k p; do
    d=$(printf %s "$p" | base64 -d); s=
    left=$(( ${SCAN_BUDGET} - $(date +%s) + T0 )); [ "$left" -gt 120 ] && left=120
    [ "$left" -gt 0 ] && [ "$k" != N ] && s=$(timeout "$left" du -xsk -- "$d" 2>/dev/null | cut -f1)
    [ -n "$s" ] || s=-
    echo "S $k $p $s"
  done
}
timeout 60 find /var/www /home /srv /opt -maxdepth 4 -xdev -type l -exec sh -c '
R=$(stat -c %d /)
for l; do t=$(readlink -f -- "$l") && [ -e "$t" ] || continue
  case "$t" in /proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*) continue;; /mnt|/mnt/*|/media|/media/*) ;;
    *) D=$(stat -c %d -- "$t"); [ "$D" = "$R" ] || [ "$D" = "$(stat -c %d -- "$(dirname -- "$l")")" ] && continue;; esac
  echo "L $(printf %s "$l" | base64 | tr -d "\n") $(printf %s "$t" | base64 | tr -d "\n")"
done' sh {} + 2>/dev/null | head -n 50
true`;

const MiB = 1048576;
const fmtSize = (b) => (b >= 1024 * MiB ? `${(b / 1024 / MiB).toFixed(1)} GB` : `${(b / MiB).toFixed(1)} MB`);

// ---------- public API ----------

export async function preflight({ source, target, mode = 'same', extraPaths = [], includePaths = [], excludePaths = [] }, log = noop) {
  const { extra, sel } = modeOpts(mode, extraPaths, includePaths, excludePaths);
  const src = await open(source, log, 'nguồn');
  let dst;
  try {
    dst = await openTarget(source, target, log);
    const [so, to] = await Promise.all([osInfo(src), osInfo(dst)]);
    log('Đang quét VPS nguồn (docker, pm2, process chạy tay, cổng, IP)...');
    const d = await detect(src);
    const targetFreeBytes = await diskFreeBytes(dst);
    const [srcIp, dstIp] = await Promise.all([hostIp(source.host), hostIp(target.host)]);
    const ipHits = await scanIp(src, srcIp);
    const domains = await serverNames(src).catch(() => []);
    const mntWarn = await mntWarnings(src, mode === 'upgrade' ? extra : sel.inc.filter((p) => MNT_RE.test(p))).catch(() => []);
    const same = osMatch(so, to);
    let modeReport = {
      mode, compatible: same, reason: same ? '' : `OS/arch khác nhau: nguồn ${fmtOs(so)} ≠ đích ${fmtOs(to)}`,
      install: { stack: [], manual: [] }, dbEngines: [], dataPaths: [],
    };
    const upWarn = [];
    if (mode === 'upgrade') {
      log('Kiểm kê phần mềm nguồn cho chế độ nâng cấp (apt, docker, node, DB)...');
      const cu = canUpgrade(so, to);
      const inv = await inventory(src);
      const plan = planInstall(inv, to);
      const dbEngines = dbEnginesOf(inv);
      await checkRealPaths(src, extra, 'nguồn');
      await checkRealPaths(dst, extra, 'đích');
      const paths = await existingPaths(src, [...UPGRADE_PATHS, ...extra]);
      const other = uncoveredDbs(d.dbServices, dbEngines);
      if (other.length) upWarn.push(`DB service ${other.join(', ')} không có dump/restore tự động — dữ liệu của nó KHÔNG được chuyển (thêm data dir vào "Đường dẫn dữ liệu thêm" hoặc chuyển tay)`);
      if ((await dst.exec('command -v apt-get')).code !== 0) upWarn.push('VPS đích không có apt-get — chế độ nâng cấp chỉ hỗ trợ Debian/Ubuntu');
      if (dbEngines.some((e) => e === 'mysql' || e === 'postgresql')) {
        upWarn.push('Không copy /etc/mysql, /etc/postgresql: DB trên đích dùng cấu hình mặc định của bản mới — so sánh tay nếu nguồn có tinh chỉnh');
      }
      const none = () => ({ stdout: '' });
      const [audit, dstTz] = await Promise.all([src.exec(CONFIG_AUDIT_SH).catch(none), dst.exec(TZ_SH).catch(none)]);
      upWarn.push(...configWarnings(audit.stdout, dstTz.stdout));
      modeReport = {
        mode, compatible: cu.ok, reason: cu.reason,
        install: { stack: plan.stack.map((s) => s.name), manual: plan.manual }, dbEngines, dataPaths: paths.map((p) => p.path),
      };
    }
    return {
      ...modeReport,
      osMatch: same,
      os: { source: { id: so.id, versionId: so.versionId }, target: { id: to.id, versionId: to.versionId } },
      arch: { source: so.arch, target: to.arch },
      disk: { sourceUsedBytes: d.sourceUsedBytes, targetFreeBytes, ok: d.sourceUsedBytes <= targetFreeBytes },
      mounts: d.mounts,
      docker: { installed: d.docker.installed, running: d.docker.running, containers: d.docker.containers },
      pm2Users: d.pm2Users,
      manualProcs: d.manualProcs.map(({ pid, user, cwd, cmd, env }) => ({ pid, user, cwd, cmd, env })),
      dbServices: d.dbServices,
      ports: d.ports,
      ipHits,
      domains,
      warnings: [...(ipHits.some((f) => f.startsWith('/etc/ssh/'))
        ? ['Cấu hình SSH (/etc/ssh) chứa IP nguồn (vd. ListenAddress) — nên bật "Thay IP", nếu không sshd đích có thể không lên sau reboot']
        : []), ...upWarn, ...mntWarn],
      ips: { source: srcIp, target: dstIp },
      fingerprints: { source: src.fingerprint, target: dst.fingerprint },
    };
  } finally {
    src.close();
    dst?.close();
  }
}

async function serverNames(c) {
  return parseServerNames((await c.exec(HTTP_NAMES_SH)).stdout);
}
async function probeHttp(c, domains) {
  return parseHttpProbe((await c.exec(buildHttpProbeCmd(domains))).stdout);
}
// Never throws: the HTTP check must not block a cutover.
async function httpBaseline(src, log) {
  try {
    const domains = await serverNames(src);
    if (!domains.length) return { skipped: 'không thấy server_name/ServerName trong nginx/apache' };
    const baseline = await probeHttp(src, domains);
    if (!baseline) return { skipped: 'không có curl trên nguồn' };
    log(`HTTP nguồn (https/http): ${Object.entries(baseline).map(([d, c]) => `${d} ${c.https}/${c.http}`).join(', ')}`);
    return { baseline };
  } catch (e) {
    return { skipped: `lỗi đo HTTP nguồn: ${e.message}` };
  }
}

// Stops everything that writes data. NOT best-effort: any failure aborts the cutover, because the
// final rsync must be a consistent point-in-time copy.
// stopDbs:false (upgrade mode) leaves DBs running so they can be dumped; the caller stops them after.
// extra: fields added to a NEW snapshot (e.g. dbEngines, used by rollback).
async function snapshotAndQuiesce(src, log, { stopDbs = true, extra } = {}) {
  let snap;
  let reused = false;
  const prev = await src.exec(`cat ${SNAP} 2>/dev/null`);
  if (prev.code === 0 && prev.stdout.trim()) {
    snap = JSON.parse(prev.stdout);
    reused = true;
    log('Dùng snapshot có sẵn trên nguồn (nguồn đã được dừng ở lần cutover trước).');
  } else {
    const d = await detect(src);
    const http = await httpBaseline(src, log); // before anything is stopped
    if (http.skipped) log(`! Bỏ qua kiểm tra HTTP: ${http.skipped}`);
    snap = {
      at: new Date().toISOString(), systemd: d.systemd, mounts: d.mounts, ports: d.ports,
      docker: d.docker, pm2Users: d.pm2Users, dbServices: d.dbServices, manualProcs: d.manualProcs, http, ...extra,
    };
    await run(src, `mkdir -p /var/lib/sync-clouds && umask 077 && cat > ${SNAP}`, 'ghi snapshot', JSON.stringify(snap));
    log(`Đã lưu snapshot nguồn: ${snap.manualProcs.length} process tay, ${snap.pm2Users.length} user pm2, ${snap.docker.containers.length} container, DB: ${snap.dbServices.join(', ') || 'không'}`);
  }

  log('Dừng app trên VPS nguồn...');
  // On reuse the daemon was already killed: `pm2 save` would overwrite dump.pm2 with an empty list.
  for (const u of snap.pm2Users) await run(src, reused ? pm2As(u, 'kill') : `${pm2As(u, 'save')}; ${pm2As(u, 'kill')}`, `dừng pm2 ${u}`);
  // Only touch a pid whose cwd still matches the snapshot (on reuse the pid may have been recycled).
  const live = snap.manualProcs.filter((p) => Number.isInteger(Number(p.pid)))
    .map((p) => `[ "$(readlink /proc/${Number(p.pid)}/cwd 2>/dev/null)" = ${q(p.cwd)} ] && L="$L ${Number(p.pid)}"`);
  if (live.length) {
    await run(src, `L=
${live.join('\n')}
[ -n "$L" ] || exit 0
for p in $L; do kill -TERM $p 2>/dev/null; done
for i in $(seq 1 20); do a=0; for p in $L; do kill -0 $p 2>/dev/null && a=1; done; [ $a = 0 ] && break; sleep 0.5; done
for p in $L; do kill -KILL $p 2>/dev/null; done; sleep 0.5
for p in $L; do s=$(awk '/^State:/{print $2}' /proc/$p/status 2>/dev/null); [ -n "$s" ] && [ "$s" != Z ] && { echo "pid $p vẫn chạy" >&2; exit 1; }; done; true`, 'dừng process chạy tay');
  }
  if (snap.docker.installed && snap.docker.running) {
    await run(src, snap.systemd ? 'systemctl stop docker.socket docker.service && ! systemctl is-active --quiet docker.service' : STOP_DOCKERD, 'dừng docker');
  }
  if (stopDbs && snap.dbServices.length && snap.systemd) {
    const dbs = snap.dbServices.map(q).join(' ');
    await run(src, `systemctl stop ${dbs} && for s in ${dbs}; do ! systemctl is-active --quiet "$s" || exit 1; done`, 'dừng DB');
  }
  log('Đã dừng app trên VPS nguồn.');
  return snap;
}

// Refuse to reboot into a target whose sshd would not come back (bad config, ListenAddress not local).
const BOOT_CHECK = String.raw`S=$(command -v sshd || echo /usr/sbin/sshd)
mkdir -p /run/sshd 2>/dev/null
$S -t || { echo "sshd -t báo lỗi cấu hình" >&2; exit 1; }
A=$(ip -o addr 2>/dev/null || hostname -I 2>/dev/null)
for a in $($S -T 2>/dev/null | awk '$1=="listenaddress"{print $2}'); do
  h=$(printf %s "$a" | sed 's/:[0-9]*$//; s/^\[//; s/\]$//')
  case "$h" in 0.0.0.0|::|127.*|::1|localhost) continue;; esac
  printf '%s\n' "$A" | grep -qwF -e "$h" || { echo "ListenAddress $h không có trên VPS đích" >&2; exit 1; }
done`;
export async function sync({ source, target, phase, replaceIp = false, reboot = true, extraExcludes = [], expectedFingerprints, mode = 'same', extraPaths = [], bwlimit = 'none', includePaths = [], excludePaths = [] }, log = noop) {
  if (phase !== 'initial' && phase !== 'final') throw new Error("phase phải là 'initial' hoặc 'final'");
  for (const e of extraExcludes) noNewline(e, 'exclude');
  const { extra, sel } = modeOpts(mode, extraPaths, includePaths, excludePaths);
  const upgrade = mode === 'upgrade';
  const bw = phase === 'final' ? 'none' : bwOption(bwlimit); // cutover always runs unlimited
  const fp = expectedFingerprints || {};
  if (!fp.source !== !fp.target) throw new Error('expectedFingerprints cần cả source và target');
  if (fp.source) {
    source = { ...source, expectedFingerprint: fp.source };
    // after pass 1 the target serves the source's host keys (copied /etc/ssh)
    target = { ...target, expectedFingerprint: [fp.target, fp.source] };
  }
  const user = source.username || 'root';
  let src = await open(source, log, 'nguồn');
  let dst;
  let keyAdded = false;
  let quiesced = false;
  let dumped = false;
  // Both sessions may die in the same network outage: reopen on demand. Target: source credentials
  // first, because a drop is most likely mid-rsync or later, after /etc/shadow + authorized_keys were
  // copied (upgrade mode: syncUsers already copied the hashes); openTarget falls back to the target's own.
  const getSrc = async () => (src.closed ? (src = await open(source, noop, 'nguồn')) : src);
  const getDst = async () => (dst && !dst.closed ? dst : (dst = await openTarget(source, target, noop, true)));

  const cleanup = async () => {
    if (!dumped && !keyAdded) return;
    const s = await getSrc().catch(() => null);
    if (!s) log(`! Không vào lại được nguồn để dọn — xoá tay${keyAdded ? ` key tạm (${MARK}) trong authorized_keys của ${user}` : ''}${dumped ? ` và ${DUMPS}` : ''}`);
    if (s && dumped) await soft(s, `rm -rf ${DUMPS}`, log, 'xoá dump DB trên nguồn');
    if (!keyAdded) return;
    if (s) await soft(s, removeKeySh(user), log, 'xoá key tạm khỏi nguồn');
    const d = await getDst().catch(() => null);
    // job failed while rsync may still run (lost connection, Ctrl-C): stop it too
    if (d) await soft(d, `${KILL_JOBS}; ${removeKeySh(user)}; rm -rf ${TMP}${upgrade ? ` ${DUMPS}` : ''}`, noop, 'xoá key tạm trên đích');
    else log(`! Không vào lại được đích để xoá ${TMP}${upgrade ? ` và ${DUMPS}` : ''} — xoá tay nếu còn (rsync nền có thể vẫn chạy, pid trong ${TMP}/job-*.pid)`);
  };
  const onSignal = (sig) => {
    log(`Nhận ${sig} — đang dọn key tạm...`);
    cleanup().finally(() => process.exit(130));
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);

  try {
    await soft(src, `${removeKeySh(user)}; rm -rf ${DUMPS}`, noop, 'xoá key tạm cũ'); // leftovers from a killed run
    dst = await openTarget(source, target, log);
    await soft(dst, `rm -rf ${DUMPS}`, noop, 'xoá dump DB cũ'); // a killed upgrade run may have left DB dumps
    const [so, to] = await Promise.all([osInfo(src), osInfo(dst)]);
    if (upgrade) {
      const cu = canUpgrade(so, to);
      if (!cu.ok) throw new Error(`${cu.reason} — dừng, chưa thay đổi gì`);
      if ((await dst.exec('command -v apt-get')).code !== 0) throw new Error('VPS đích không có apt-get — chế độ nâng cấp chỉ hỗ trợ Debian/Ubuntu; dừng, chưa thay đổi gì');
      await checkRealPaths(src, extra, 'nguồn');
      await checkRealPaths(dst, extra, 'đích');
      log(`Chế độ nâng cấp: ${fmtOs(so)} → ${fmtOs(to)}`);
    } else if (!osMatch(so, to)) throw new Error(`OS/arch khác nhau: nguồn ${fmtOs(so)} ≠ đích ${fmtOs(to)} — dừng, chưa thay đổi gì`);
    const [srcIp, dstIp] = await Promise.all([hostIp(source.host), hostIp(target.host)]);

    await ensureTools(src, log, 'nguồn', 'rsync');
    await ensureTools(dst, log, 'đích', 'rsync ssh ssh-keygen');

    // Upgrade: reinstall software + users on the target while the source still runs (both passes:
    // idempotent, and pass 2 then also works without pass 1).
    let inv = null;
    let engines = [];
    let install = null;
    if (upgrade) {
      inv = await inventory(src);
      engines = dbEnginesOf(inv);
      install = await installTarget(dst, planInstall(inv, to), log);
      if (phase === 'final' && install.requiredFailed.length) {
        throw new Error(`Không cài được ${install.requiredFailed.join(', ')} trên đích — dừng trước khi dừng nguồn`);
      }
      await syncUsers(src, dst, log);
    }

    quiesced = phase === 'final';
    const snap = quiesced ? await snapshotAndQuiesce(src, log, upgrade ? { stopDbs: false, extra: { dbEngines: engines, dockerDriver: inv.docker?.driver || '' } } : undefined) : null;
    // retried cutover: dockerd on the source is already stopped, the driver read before the first stop is the reliable one
    if (snap?.dockerDriver && inv?.docker) inv.docker.driver = snap.dockerDriver;
    if (upgrade && quiesced && engines.length) {
      log(`Dump DB trên nguồn: ${engines.join(', ')}...`);
      dumped = true;
      await run(src, `umask 077; rm -rf ${DUMPS} && mkdir -p ${DUMPS} && chmod 700 ${DUMPS}`, 'tạo thư mục dump');
      const cmds = buildDumpCmds(engines, DUMPS);
      for (const e of engines) await run(src, `umask 077\n${cmds[e]}`, `dump ${e}`);
      await run(src, buildServiceCmd(engines, 'stop'), 'dừng DB trên nguồn');
      log('Đã dump và dừng DB trên nguồn.');
    }
    const otherDbs = upgrade && quiesced ? uncoveredDbs(snap.dbServices, engines) : [];
    if (otherDbs.length && snap.systemd) {
      // not migrated, but must not keep writing on the source after the cutover copy
      const dbs = otherDbs.map(q).join(' ');
      await run(src, `systemctl stop ${dbs} && for s in ${dbs}; do ! systemctl is-active --quiet "$s" || exit 1; done`, 'dừng DB khác');
      log(`! DB service ${otherDbs.join(', ')} không có dump/restore tự động — đã dừng trên nguồn, dữ liệu KHÔNG được chuyển sang đích`);
    }
    const srcMounts = upgrade ? [] : (snap ? snap.mounts : (await detect(src)).mounts) || [];

    log('Tạo key SSH tạm trên đích...');
    const pub = (await run(dst, `umask 077; mkdir -p ${TMP} && rm -f ${TMP}/k ${TMP}/k.pub && ssh-keygen -q -t ed25519 -N '' -C ${MARK} -f ${TMP}/k && cat ${TMP}/k.pub`, 'tạo key tạm')).trim();
    keyAdded = true;
    await run(src, addKeySh(user, pub), 'thêm key tạm vào nguồn');

    // Pin the source host key for the target->source rsync leg: read over our already-pinned SSH session.
    const hostKeys = await sourceHostKeys(src);
    if (hostKeys.length) await run(dst, `umask 077; cat > ${TMP}/known_hosts`, 'ghi known_hosts', hostKeys.join('\n') + '\n');
    else log('! Không đọc được host key của nguồn trong /etc/ssh — rsync dùng accept-new');

    // Files bind-mounted on the target (e.g. /etc/hosts in containers) cannot be replaced by rename.
    const mountFiles = (await dst.exec(`awk '{print $5}' /proc/self/mountinfo | while read -r m; do [ -f "$m" ] && echo "$m"; done; true`)).stdout.split('\n').filter(Boolean);
    const excludes = [...EXCLUDES, ...extraExcludes, ...mountFiles, ...sel.exc.map(litPat)]; // per-path passes (made relative)
    await run(dst, `cat > ${TMP}/excludes`, 'ghi danh sách exclude',
      [...(upgrade ? [] : selectionRules(sel.inc, sel.exc)), ...EXCLUDES, ...extraExcludes, ...mountFiles].join('\n') + '\n');

    const base = {
      srcHost: source.syncHost || source.host, srcPort: source.syncPort || source.port || 22,
      srcUser: user, keyPath: `${TMP}/k`, excludeFile: `${TMP}/excludes`,
      knownHostsFile: hostKeys.length ? `${TMP}/known_hosts` : undefined,
    };
    if (bw === 'auto') base.bwlimit = await probeBandwidth(dst, base, log);
    else if (bw !== 'none') { base.bwlimit = bw; log(`Giới hạn băng thông pass 1: ${(bw / 1024).toFixed(1)} MB/s`); }
    log(`rsync ${phase === 'initial' ? 'pass 1 (nóng, app nguồn vẫn chạy)' : 'pass 2 (cutover, chỉ delta)'}...`);
    if (!upgrade) {
      await rsync(getDst, buildRsyncCmd(base), log);
      for (const m of DATA_MOUNTS.filter((m) => srcMounts.includes(m))) {
        await rsync(getDst, `mkdir -p ${q(m)} && ${buildRsyncCmd({ ...base, path: m })}`, log);
      }
      for (const [i, m] of mountPasses(sel.inc, srcMounts).entries()) {
        await run(await getDst(), `cat > ${TMP}/m${i}`, 'ghi filter rsync', pathRule({ path: m, kind: 'd' }, excludes).rules.join('\n') + '\n');
        log(`— ${m} (mount riêng)`);
        await rsync(getDst, `mkdir -p ${q(m)} && ${buildRsyncCmd({ ...base, excludeFile: `${TMP}/m${i}`, path: m })}`, log);
      }
    } else {
      const items = await existingPaths(src, [...UPGRADE_PATHS, ...extra, ...(dumped ? [DUMPS] : [])]);
      const sdT = (await dst.exec('[ -d /run/systemd/system ]')).code === 0;
      for (const [i, it] of items.entries()) {
        if (/^\/var\/lib\/docker(\/|$)/.test(it.path)) {
          await run(await getDst(), sdT ? 'systemctl stop docker.socket docker.service 2>/dev/null; ! systemctl is-active --quiet docker.service' : STOP_DOCKERD, 'dừng docker trên đích');
        }
        const r = pathRule(it, excludes);
        await run(await getDst(), `cat > ${TMP}/f${i}`, 'ghi filter rsync', r.rules.join('\n') + '\n');
        log(`— ${it.path}`);
        await rsync(getDst, `mkdir -p ${q(r.root)} && ${buildRsyncCmd({ ...base, excludeFile: `${TMP}/f${i}`, path: r.root, del: r.del, numericIds: r.numericIds, ignoreExisting: r.ignoreExisting })}`, log);
      }
      if (inv.docker && items.some((it) => it.path === '/etc/docker' || it.path === '/var/lib/docker')) await keepDockerDriver(await getDst(), inv.docker.driver, log);
      // modules enabled on the old release but not installable on the new one would break nginx/apache
      await soft(await getDst(), `for d in /etc/nginx/modules-enabled /etc/apache2/mods-enabled /etc/apache2/conf-enabled; do [ -d "$d" ] && find "$d" -xtype l -print -delete; done; true`, log, 'xoá module link hỏng');
      await soft(await getDst(), PHP_SOCK_FIX, log, 'sửa socket php-fpm trong config web');
    }

    dst.close();
    dst = await openTarget(source, target, log, true);
    log('Đích giờ dùng mật khẩu/key của VPS nguồn (đã copy /etc/shadow, authorized_keys).');
    await soft(dst, `${removeKeySh(user)}; rm -rf ${TMP}`, log, 'xoá key tạm trên đích');

    if (dumped) {
      log('Restore DB trên đích...');
      const cmds = buildRestoreCmds(engines, DUMPS);
      for (const e of engines) {
        const out = await run(dst, cmds[e], `restore ${e}`);
        for (const l of out.split('\n')) if (l.startsWith('!')) log(l);
      }
      await soft(dst, `rm -rf ${DUMPS}`, log, 'xoá dump DB trên đích');
      log(`Đã restore DB: ${engines.join(', ')}`);
    }

    let verify = null;
    if (phase === 'final') {
      const sd = (await dst.exec('[ -d /run/systemd/system ]')).code === 0;

      let swapIp = (s) => s;
      if (replaceIp && srcIp && dstIp && srcIp !== dstIp) {
        const re = new RegExp(`\\b${srcIp.replace(/\./g, '\\.')}\\b`, 'g');
        swapIp = (s) => String(s).replace(re, dstIp);
        const files = await scanIp(dst, srcIp);
        if (files.length) {
          const expr = `s/\\b${srcIp.replace(/\./g, '\\.')}\\b/${dstIp}/g`;
          await soft(dst, `xargs -0 -r sed -i -e ${q(expr)} --`, log, 'thay IP', files.join('\0'));
        }
        log(`Đã thay IP ${srcIp} → ${dstIp} trong ${files.length} file (và trong lệnh/env của process chạy tay)`);
      }

      const units = snap.manualProcs.map((p, i) => ({ name: `sync-clouds-app-${i + 1}`, p }));
      for (const { name, p } of units) {
        const env = Object.fromEntries(Object.entries(p.env || {}).map(([k, v]) => [k, swapIp(v)]));
        const f = `/etc/systemd/system/${name}.service`;
        // the unit carries the process env (may hold secrets): root-only
        await run(dst, `mkdir -p /etc/systemd/system && (umask 077; cat > ${f}) && chmod 600 ${f}`, `ghi ${name}.service`,
          renderUnit({ name: `${name} (${p.cwd})`, user: p.user, cwd: p.cwd, cmd: swapIp(p.cmd), env }));
        log(`Đã tạo ${name}.service: ${swapIp(p.cmd)}`);
      }
      const unitList = units.map((u) => u.name).join(' ');
      if (sd) {
        await soft(dst, `systemctl daemon-reload; for u in ${unitList}; do systemctl enable "$u"; done; true`, log, 'enable unit');
        for (const u of snap.pm2Users) {
          await soft(dst, `[ -f ${q(`/etc/systemd/system/pm2-${u}.service`)} ] && exit 0
P=$(su -l -s /bin/sh ${q(u)} -c ${q(PM2_FIND)} | tail -n 1); [ -n "$P" ] || exit 1
PATH="$(dirname "$P"):$PATH" "$P" startup systemd -u ${q(u)} --hp "${homeOf(u)}"`, log, `pm2 startup ${u}`);
        }
      }

      const ctrNames = snap.docker.containers.map((c) => q(c.name)).join(' ');
      if (reboot) {
        await run(dst, BOOT_CHECK, 'kiểm tra sshd trước khi reboot').catch((e) => {
          throw new Error(`Huỷ reboot VPS đích: ${e.message}`);
        });
        log('Reboot VPS đích...');
        await soft(dst, "nohup sh -c 'sleep 2; systemctl reboot || reboot' >/dev/null 2>&1 &", log, 'reboot');
        dst.close();
        dst = await waitUp(source, target, log);
      } else {
        if (upgrade) {
          // reload the configs copied over the freshly installed web servers
          await soft(dst, `for n in nginx apache2; do command -v $n >/dev/null 2>&1 || continue
if ${sd ? 'true' : 'false'}; then systemctl restart $n; else /etc/init.d/$n restart; fi; done; true`, log, 'khởi động lại web server');
        }
        if (snap.docker.installed) {
          await soft(dst, sd ? 'systemctl daemon-reload; systemctl restart docker' : `${STOP_DOCKERD}\n${START_DOCKERD}`, log, 'khởi động lại docker');
        }
        if (sd && unitList) await soft(dst, `for u in ${unitList}; do systemctl start "$u"; done`, log, 'start unit');
        for (const u of snap.pm2Users) await soft(dst, pm2As(u, 'resurrect'), log, `pm2 resurrect ${u}`);
      }
      if (ctrNames) await soft(dst, `${WAIT_DOCKER}; docker start ${ctrNames}`, log, 'docker start');
      if (upgrade && inv.docker?.driver && snap.docker.installed) {
        const now = (await dst.exec(`${WAIT_DOCKER}; docker info --format '{{.Driver}}' 2>/dev/null`)).stdout.trim();
        if (now !== inv.docker.driver) log(`! Docker đích đang dùng storage driver "${now || '?'}" ≠ nguồn "${inv.docker.driver}" — container/volume cũ có thể không hiện`);
      }

      verify = await verifyTarget(dst, snap, units.map((u) => u.name), sd, reboot ? 12 : 3, log);
      log(verify.ok
        ? `OK — đổi A record Cloudflare sang ${dstIp || target.host}`
        : `Cảnh báo: verify chưa đạt (thiếu cổng: ${verify.portsMissing.join(', ') || 'không'}${verify.http.mismatches?.length ? `; HTTP khác nguồn: ${verify.http.mismatches.map((m) => `${m.domain} ${m.scheme} ${m.source}≠${m.target}`).join(', ')}` : ''}) — CHƯA nên đổi DNS; VPS nguồn đang dừng, bấm Rollback nếu cần`);
    } else {
      log('Pass 1 xong. Khi sẵn sàng, bấm Cutover (pass 2).');
    }
    const res = { ok: verify ? verify.ok : true, verify };
    if (upgrade) {
      res.install = { installed: install.installed, failed: install.failed };
      if (install.failed.length) log(`! Gói chưa cài được trên đích (cài tay nếu cần): ${install.failed.join(' ')}`);
    }
    return res;
  } catch (e) {
    if (quiesced) {
      const hint = 'VPS nguồn đang bị DỪNG — bấm Rollback để chạy lại app trên VPS nguồn';
      log(`! ${hint}`);
      if (e instanceof Error) e.message += ` — ${hint}`;
    }
    throw e;
  } finally {
    process.off('SIGINT', onSignal);
    process.off('SIGTERM', onSignal);
    await cleanup();
    src.close();
    dst?.close();
  }
}
async function listPorts(c) {
  const out = (await c.exec(`awk '$4=="0A"{split($2,a,":"); print a[2]}' /proc/net/tcp /proc/net/tcp6 2>/dev/null`)).stdout;
  return new Set(out.split('\n').filter(Boolean).map((h) => parseInt(h, 16)));
}

async function verifyTarget(c, snap, unitNames, sd, attempts, log) {
  for (let i = 1; ; i++) {
    const ports = await listPorts(c);
    const portsMissing = snap.ports.filter((p) => !ports.has(p));
    const running = snap.docker.installed
      ? Number((await c.exec('docker ps -q 2>/dev/null | wc -l')).stdout.trim()) || 0
      : 0;
    const units = {};
    for (const u of unitNames) units[u] = sd ? (await c.exec(`systemctl is-active ${u}`)).stdout.trim() || 'unknown' : 'no-systemd';
    const containers = { expected: snap.docker.containers.length, running };
    let http = { skipped: snap.http?.skipped || 'không có baseline HTTP của nguồn' };
    if (snap.http?.baseline) {
      const now = await probeHttp(c, Object.keys(snap.http.baseline));
      http = now ? { ...compareHttp(snap.http.baseline, now), baseline: snap.http.baseline } : { skipped: 'không có curl trên đích' };
    }
    const ok = portsMissing.length === 0 && running >= containers.expected && Object.values(units).every((s) => s === 'active')
      && (!!http.skipped || http.ok);
    if (ok || i >= attempts) {
      for (const m of http.mismatches || []) log(`! HTTP ${m.domain} (${m.scheme}): nguồn ${m.source} ≠ đích ${m.target}`);
      return { ok, portsMissing, containers, units, http };
    }
    log(`Verify lần ${i}: thiếu cổng ${portsMissing.join(', ') || '-'}, container ${running}/${containers.expected}${http.mismatches?.length ? `, HTTP lệch ${http.mismatches.length}/${http.checked}` : ''} — chờ 5s`);
    await sleep(5000);
  }
}

export async function rollbackSource({ source, expectedFingerprints }, log = noop) {
  if (expectedFingerprints?.source) source = { ...source, expectedFingerprint: expectedFingerprints.source };
  const src = await open(source, log, 'nguồn');
  try {
    const r = await src.exec(`cat ${SNAP}`);
    if (r.code !== 0 || !r.stdout.trim()) throw new Error('Không có snapshot trên VPS nguồn — không có gì để khôi phục');
    const snap = JSON.parse(r.stdout);
    const sd = (await src.exec('[ -d /run/systemd/system ]')).code === 0;
    const failed = [];
    const step = async (cmd, what) => { if ((await soft(src, cmd, log, what)).code !== 0) failed.push(what); };

    if (sd && snap.dbServices.length) await step(`systemctl start ${snap.dbServices.map(q).join(' ')}`, 'start DB');
    if (snap.dbEngines?.length) await step(buildServiceCmd(snap.dbEngines, 'start'), `start DB (${snap.dbEngines.join(', ')})`);
    if (snap.docker.installed && snap.docker.running) {
      await step(sd ? 'systemctl start docker.socket docker.service' : START_DOCKERD, 'start docker');
      const names = snap.docker.containers.map((c) => q(c.name)).join(' ');
      if (names) await step(`${WAIT_DOCKER}; docker start ${names}`, 'docker start');
    }
    for (const u of snap.pm2Users) await step(pm2As(u, 'resurrect'), `pm2 resurrect ${u}`);
    for (const p of snap.manualProcs) {
      const env = Object.entries(p.env || {}).map(([k, v]) => q(`${k}=${v}`)).join(' ');
      const inner = `cd ${q(p.cwd)} && env -i ${env} setsid ${p.argv.map(q).join(' ')} </dev/null >/dev/null 2>&1 &`;
      await step(`su -s /bin/sh ${q(p.user)} -c ${q(inner)}`, `start lại: ${p.argv.join(' ')}`);
    }
    if (failed.length) {
      throw new Error(`Rollback chưa xong: ${failed.join('; ')} — snapshot vẫn giữ trên nguồn, sửa lỗi rồi bấm Rollback lại`);
    }
    await run(src, `mv ${SNAP} ${SNAP}.restored-$(date +%s)`, 'đánh dấu snapshot đã khôi phục');
    log('Đã khởi động lại app trên VPS nguồn.');
    return { ok: true };
  } finally {
    src.close();
  }
}

// ---------- folder scan (source only) ----------

export async function scanDirs({ source, mode = 'same', expectedFingerprints } = {}, log = noop) {
  if (!MODES.includes(mode)) throw new Error(`mode không hợp lệ: ${mode} (chỉ 'same' hoặc 'upgrade')`);
  if (expectedFingerprints?.source) source = { ...source, expectedFingerprint: expectedFingerprints.source };
  const src = await open(source, log, 'nguồn');
  try {
    log('Đang quét thư mục VPS nguồn (du từng thư mục, tối đa 2 phút mỗi thư mục)...');
    const out = await run(src, SCAN_SH, 'quét thư mục');
    let usedBytes = 0;
    const entries = [];
    const symlinks = [];
    for (const line of out.split('\n')) {
      const [tag, a, b, c] = line.trim().split(' ');
      if (tag === 'USED') usedBytes = Number(a) * 1024 || 0;
      else if (tag === 'S' && b) entries.push({ path: dec(b), mount: a !== 'C', net: a === 'N', bytes: /^\d+$/.test(c) ? Number(c) * 1024 : null });
      else if (tag === 'L' && b) symlinks.push({ link: dec(a), target: dec(b) });
    }
    const dirs = classifyDirs(entries.filter((e) => e.path.startsWith('/')), { mode });
    const warnings = [];
    for (const d of dirs) {
      if (d.bytes === null && !d.net) d.reason += ' — du quá chậm (>120 giây), chưa rõ dung lượng';
      else if (/^\/(mnt|media)\/[^/]+$/.test(d.path) && d.bytes > MiB) {
        warnings.push(`${d.path}: ${fmtSize(d.bytes)} dữ liệu — bản cũ (≤ 1.1.1) bỏ qua /mnt, /media khi Clone; giờ được chọn mặc định, bỏ chọn nếu không cần`);
      }
    }
    const slow = dirs.filter((d) => d.bytes === null).map((d) => d.path);
    if (slow.length) warnings.push(`Không đo được dung lượng (du quá chậm): ${slow.join(', ')}`);
    for (const l of symlinks.slice(0, 10)) {
      warnings.push(`Symlink ${l.link} → ${l.target}: chỉ copy link — dữ liệu ở ${l.target} chỉ được copy nếu thư mục chứa nó được chọn`);
    }
    if (symlinks.length > 10) warnings.push(`... và ${symlinks.length - 10} symlink khác trỏ ra ngoài ổ gốc / vào /mnt, /media`);
    if (entries.length >= SCAN_CAP) warnings.push(`Quá nhiều thư mục — chỉ quét ${SCAN_CAP} mục đầu`);
    log(`Quét xong: ${dirs.length} thư mục, ${symlinks.length} symlink cần chú ý.`);
    return { mode, usedBytes, dirs, symlinks, warnings };
  } finally {
    src.close();
  }
}

// ---------- connection check (both servers + the target -> source leg rsync uses) ----------

// ssh stderr of the target -> source test -> actionable hint.
export function linkHint(stderr, { host, port, user, targetIp }) {
  const e = String(stderr || '');
  if (/timed out|No route to host|Network is unreachable/i.test(e)) {
    return `VPS đích không tới được ${host}:${port} — mở firewall / security group của VPS nguồn cho cổng ${port} từ IP VPS đích${targetIp ? ` (${targetIp})` : ''}`;
  }
  if (/Connection refused/i.test(e)) return `sshd của VPS nguồn không lắng nghe cổng ${port} trên ${host} — kiểm tra Port trong sshd_config hoặc cổng NAT/forward`;
  if (/Permission denied/i.test(e)) return `VPS nguồn từ chối key tạm của user ${user} — kiểm tra PermitRootLogin, AllowUsers/AllowGroups, AuthorizedKeysFile trong sshd_config`;
  if (/Host key verification failed|IDENTIFICATION HAS CHANGED/i.test(e)) {
    return `Host key của ${host}:${port} nhìn từ VPS đích khác host key của VPS nguồn — host key đã đổi hoặc ${host}:${port} là máy khác`;
  }
  if (/Could not resolve hostname|Name or service not known/i.test(e)) return `VPS đích không phân giải được ${host} — dùng IP hoặc sửa DNS`;
  return `Kết nối VPS đích → nguồn lỗi: ${e.trim().split('\n').pop() || 'không rõ'}`;
}

function sideHint(label, cred, msg) {
  const at = `${cred.host}:${cred.port || 22}`;
  if (/KHÔNG khớp/.test(msg)) return `[${label}] host key khác fingerprint đã xác nhận — kiểm tra lại máy trước khi tiếp tục`;
  if (/authentication methods failed|Permission denied/i.test(msg)) return `[${label}] sai user / mật khẩu / private key cho ${at}`;
  if (/ECONNREFUSED/.test(msg)) return `[${label}] ${at} từ chối kết nối — sshd không chạy hoặc sai cổng`;
  if (/ENOTFOUND|EAI_AGAIN/.test(msg)) return `[${label}] không phân giải được ${cred.host}`;
  if (/timed out|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH/i.test(msg)) return `[${label}] máy bạn không tới được ${at} — kiểm tra IP, cổng, firewall cho IP của bạn`;
  return `[${label}] không kết nối được ${at}: ${msg}`;
}

const SIDE_SH = 'echo "UID $(id -u)"; cat /etc/os-release 2>/dev/null; echo; echo "ARCH=$(uname -m)"; for b in rsync ssh ssh-keygen; do command -v $b >/dev/null 2>&1 && echo "HAS $b"; done; true';

// Never throws: -> { res, c (open connection or null), has: Set of tools }. creds[1+] are tried only on auth failure.
async function sideCheck(creds, label, log) {
  const res = { ok: false, host: creds[0].host, fingerprint: null, os: '', root: false };
  let c = null;
  let err = null;
  for (const cred of creds) {
    try { c = await connect(cred); break; } catch (e) {
      err ??= e;
      if (!/authentication methods failed/i.test(e.message)) break;
    }
  }
  if (!c) {
    log(`! [${label}] ${err.message}`);
    return { res: { ...res, error: err.message }, c: null, has: new Set(), hint: sideHint(label, creds[0], err.message) };
  }
  res.fingerprint = c.fingerprint;
  const r = await c.exec(SIDE_SH).catch((e) => ({ code: -1, stdout: '', stderr: e.message }));
  const o = parseOsRelease(r.stdout);
  res.os = o.id ? `${o.id} ${o.versionId} ${(r.stdout.match(/^ARCH=(.*)$/m) || [])[1]?.trim() || ''}`.trim() : '';
  res.root = res.ok = /^UID 0$/m.test(r.stdout);
  const has = new Set([...r.stdout.matchAll(/^HAS (\S+)$/gm)].map((m) => m[1]));
  if (!res.root) {
    res.error = `cần root hoặc sudo không mật khẩu (${who(creds[0])})`;
    log(`! [${label}] ${res.error}`);
    return { res, c, has, hint: `[${label}] đăng nhập bằng root hoặc user có sudo không mật khẩu (sudo -n)` };
  }
  log(`[${label}] đã kết nối ${who(creds[0])} — ${res.os || 'OS ?'}, host key ${c.fingerprint}`);
  return { res, c, has };
}

const CC_KEY = `${TMP}/cc`; // own files: never touch the k / known_hosts of a sync job
const CC_KH = `${TMP}/cc_known_hosts`;

async function linkTest(src, dst, { user, srcHost, srcPort, targetIp }, link, hints, log) {
  let added = false;
  try {
    log('Tạo key SSH tạm trên đích, thử kết nối đích → nguồn (đường rsync dùng)...');
    const pub = (await run(dst, `umask 077; mkdir -p ${TMP} && rm -f ${CC_KEY} ${CC_KEY}.pub && ssh-keygen -q -t ed25519 -N '' -C ${MARK} -f ${CC_KEY} && cat ${CC_KEY}.pub`, 'tạo key tạm')).trim();
    added = true;
    await run(src, addKeySh(user, pub), 'thêm key tạm vào nguồn');
    const hostKeys = await sourceHostKeys(src);
    if (hostKeys.length) await run(dst, `umask 077; cat > ${CC_KH}`, 'ghi known_hosts', hostKeys.join('\n') + '\n');
    const base = { srcHost, srcPort, srcUser: user, keyPath: CC_KEY, knownHostsFile: hostKeys.length ? CC_KH : undefined };
    const r = await dst.exec(`S=$(date +%s%N); timeout 30 ${sshTransport(base)} -o BatchMode=yes -o ConnectTimeout=10 ${q(`${user}@${srcHost}`)} true; R=$?; E=$(date +%s%N); echo "RC $R $(( (E - S) / 1000000 ))"`);
    const m = r.stdout.match(/^RC (\d+) (\d+)$/m);
    if (!m || m[1] !== '0') {
      link.error = r.stderr.trim().split('\n').filter(Boolean).pop() || (m?.[1] === '124' ? 'Connection timed out (30s)' : `exit ${m?.[1] ?? r.code}`);
      hints.push(linkHint(r.stderr.trim() || link.error, { host: srcHost, port: srcPort, user, targetIp }));
      log(`! Đích → nguồn (${srcHost}:${srcPort}) lỗi: ${link.error}`);
      return;
    }
    link.ok = true;
    link.latencyMs = Number(m[2]);
    const b = await dst.exec(buildBwProbeCmd(base, 64 * MiB, 5)).catch(() => ({ stdout: '' }));
    const [bytes, ms] = b.stdout.trim().split(/\s+/).map(Number);
    if (bytes > 0 && ms > 0) link.bandwidthMBps = Math.round((bytes / MiB / (ms / 1000)) * 10) / 10;
    log(`Đích → nguồn (${srcHost}:${srcPort}) OK: ${link.latencyMs} ms, băng thông ${link.bandwidthMBps ?? '?'} MB/s`);
  } catch (e) {
    link.error = e.message;
    log(`! ${e.message}`);
  } finally {
    if (added) await soft(src, removeKeySh(user), log, 'xoá key tạm khỏi nguồn');
    await soft(dst, `rm -f ${CC_KEY} ${CC_KEY}.pub ${CC_KH}`, log, 'xoá key tạm trên đích');
  }
}

// Throws only on invalid input; every connectivity problem is reported as ok:false + error + hints.
export async function connectCheck({ source, target, expectedFingerprints } = {}, log = noop) {
  for (const [k, c] of [['source', source], ['target', target]]) {
    if (!c || typeof c !== 'object' || typeof c.host !== 'string' || !c.host.trim()) throw new Error(`Thiếu ${k}.host`);
  }
  const fp = expectedFingerprints || {};
  if (fp.source) source = { ...source, expectedFingerprint: fp.source };
  // after pass 1 the target serves the source's host keys (copied /etc/ssh)
  if (fp.target) target = { ...target, expectedFingerprint: [fp.target, fp.source].filter(Boolean) };
  const user = source.username || 'root';
  const srcHost = source.syncHost || source.host;
  const srcPort = source.syncPort || source.port || 22;
  const [s, t] = await Promise.all([sideCheck([source], 'nguồn', log), sideCheck([target, asTarget(source, target)], 'đích', log)]);
  const hints = [s.hint, t.hint].filter(Boolean);
  const tools = {
    source: { rsync: s.has.has('rsync') },
    target: { rsync: t.has.has('rsync'), ssh: t.has.has('ssh'), sshKeygen: t.has.has('ssh-keygen') },
  };
  const link = { ok: false, latencyMs: null, bandwidthMBps: null };
  let runningJobs = [];
  try {
    if (t.res.ok) runningJobs = parseRunningJobs((await t.c.exec(RUNNING_JOBS_SH).catch(() => ({ stdout: '' }))).stdout);
    for (const j of runningJobs) log(`! VPS đích đang có job rsync ${j.id} chạy từ ${j.startedAt} — bấm "Tiếp tục theo dõi" để theo dõi; Clone/Cutover sẽ DỪNG job này`);
    if (!s.res.ok || !t.res.ok) link.error = 'chưa kiểm tra — cần đăng nhập root (hoặc sudo không mật khẩu) trên cả 2 VPS';
    else if (!tools.target.ssh || !tools.target.sshKeygen) {
      link.error = 'VPS đích thiếu ssh / ssh-keygen';
      hints.push('VPS đích chưa có ssh / ssh-keygen — Clone sẽ tự cài (openssh-client); muốn kiểm tra trước thì cài tay rồi chạy lại');
    } else {
      await linkTest(s.c, t.c, { user, srcHost, srcPort, targetIp: await hostIp(target.host) }, link, hints, log);
    }
  } finally {
    s.c?.close();
    t.c?.close();
  }
  if (s.res.ok && !tools.source.rsync) hints.push('VPS nguồn chưa có rsync — Clone sẽ tự cài');
  if (t.res.ok && !tools.target.rsync) hints.push('VPS đích chưa có rsync — Clone sẽ tự cài');
  const ok = s.res.ok && t.res.ok && link.ok;
  log(ok ? 'Kết nối OK — có thể Clone.' : `Kết nối chưa đạt: ${hints.join(' | ') || link.error || 'xem log'}`);
  return { ok, source: s.res, target: t.res, link, tools, hints, runningJobs };
}
