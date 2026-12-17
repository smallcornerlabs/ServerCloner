// Read-only checks after Clone/Cutover: file diff per folder, folder drill-down, one config file side by side.
// Nothing here writes on either VPS except the temp SSH key (same pattern as connectCheck's linkTest).
import { isIP } from 'node:net';
import { posix } from 'node:path';
import {
  open, run, soft, openTarget, addKeySh, removeKeySh, sourceHostKeys, sshTransport, EXCLUDES, TMP, MARK, dec,
  normSelPath, shellQuote as q, RUNNING_JOBS_SH, parseRunningJobs,
} from './migrate.js';

const noop = () => {};
const VF_KEY = `${TMP}/vf`; // own files: never touch the k / known_hosts of a sync job or cc of connectCheck
const VF_KH = `${TMP}/vf_known_hosts`;
const VF_EX = `${TMP}/vf_excludes`;
const SAMPLE_MAX = 50;
// Change by design once apps run on the target (DB, containers, logs, caches): comparing them is noise.
const VOLATILE = ['/proc', '/sys', '/dev', '/run', '/tmp', '/var/log', '/var/cache',
  ...['mysql', 'postgresql', 'mongodb', 'redis', 'docker', 'containerd'].map((d) => `/var/lib/${d}`)];
const under = (p, root) => p === root || p.startsWith(`${root}/`);
export const SPECIAL = /^\/(proc|sys|dev|run)(\/|$)/; // pseudo filesystems: nothing to compare or size

function pin(source, target, fp) {
  if (!fp?.source || !fp?.target) throw new Error('expectedFingerprints cần cả source và target');
  // after pass 1 the target serves the source's host keys (copied /etc/ssh)
  return { source: { ...source, expectedFingerprint: fp.source }, target: { ...target, expectedFingerprint: [fp.target, fp.source] } };
}

// rsync -i lines (dry run) -> counts + first SAMPLE_MAX entries. Attribute-only lines ('.f...p.....',
// '.d..t......') and summary lines are ignored: only content that is missing, different or extra counts.
export function parseItemize(text) {
  const res = { missing: 0, changed: 0, extra: 0, sample: [] };
  for (const line of String(text ?? '').split('\n')) {
    let kind = null;
    if (line.startsWith('*deleting ')) kind = 'extra';
    else {
      const m = /^([>c])([fdLDS])([.+?a-zA-Z]{9}) /.exec(line);
      if (!m) continue;
      if (m[3] === '+++++++++') kind = 'missing';
      else if (m[1] === '>' || m[2] === 'L') kind = 'changed'; // 'cL' with flags = symlink target differs
      else continue;
    }
    const file = line.slice(12);
    if (!file) continue;
    res[kind]++;
    if (res.sample.length < SAMPLE_MAX) res.sample.push({ kind, file });
  }
  return res;
}

// rsync only treats '\' as an escape when the pattern has a wildcard (same as migrate.js litPat).
const litPat = (s) => (/[*?[]/.test(s) ? s.replace(/[*?[\\]/g, '\\$&') : s);
// Filter file for one verified dir: EXCLUDES + VOLATILE + user-unticked paths below it, made relative to the transfer root.
export function verifyExcludes(path, excludePaths = []) {
  const all = [...EXCLUDES, ...VOLATILE, ...excludePaths.map(litPat)];
  if (path === '/') return all;
  return all.filter((e) => e.startsWith(`${path}/`)).map((e) => e.slice(path.length));
}

export function filesMatch(paths) {
  return paths.every((path) => !path.missing && !path.changed && !path.error && !path.timedOut);
}

export async function verifyFiles({ source, target, expectedFingerprints, paths = [], excludePaths = [], checksum = false } = {}, log = noop) {
  ({ source, target } = pin(source, target, expectedFingerprints));
  const want = [...new Set(paths.map((p) => normSelPath(p)))];
  const skipped = want.filter((p) => VOLATILE.some((v) => under(p, v)));
  if (skipped.length) log(`Bỏ qua (DB / Docker / log / cache, thay đổi liên tục khi app chạy): ${skipped.join(', ')}`);
  const user = source.username || 'root';
  const srcHost = source.syncHost || source.host;
  const srcPort = source.syncPort || source.port || 22;
  const src = await open(source, log, 'nguồn');
  let dst = null;
  let added = false;
  try {
    const ex = (await run(src, want.filter((p) => !skipped.includes(p)).map((p) => `[ -d ${q(p)} ] && printf '%s\\n' ${q(p)}`).join('; ') + '; true', 'kiểm tra thư mục nguồn'))
      .split('\n').filter(Boolean);
    const gone = want.filter((p) => !skipped.includes(p) && !ex.includes(p));
    if (gone.length) log(`Bỏ qua (không có trên nguồn): ${gone.join(', ')}`);
    if (!ex.length) throw new Error('Không còn thư mục nào để kiểm tra');
    dst = await openTarget(source, target, log, true);
    const jobs = parseRunningJobs((await dst.exec(RUNNING_JOBS_SH).catch(() => ({ stdout: '' }))).stdout);
    if (jobs.length) throw new Error(`VPS đích đang có job rsync ${jobs[0].id} chạy — chờ xong rồi kiểm tra`);

    log('Tạo key SSH tạm trên đích (đích → nguồn, chỉ đọc)...');
    const pub = (await run(dst, `umask 077; mkdir -p ${TMP} && rm -f ${VF_KEY} ${VF_KEY}.pub && ssh-keygen -q -t ed25519 -N '' -C ${MARK} -f ${VF_KEY} && cat ${VF_KEY}.pub`, 'tạo key tạm')).trim();
    added = true;
    await run(src, addKeySh(user, pub), 'thêm key tạm vào nguồn');
    const hostKeys = await sourceHostKeys(src);
    if (hostKeys.length) await run(dst, `umask 077; cat > ${VF_KH}`, 'ghi known_hosts', hostKeys.join('\n') + '\n');
    const ssh = sshTransport({ srcHost, srcPort, srcUser: user, keyPath: VF_KEY, knownHostsFile: hostKeys.length ? VF_KH : undefined });
    const host = isIP(srcHost) === 6 ? `[${srcHost}]` : srcHost;

    const out = [];
    for (const path of ex) {
      log(`Kiểm tra ${path}${checksum ? ' (so sánh nội dung)' : ''}...`);
      await run(dst, `umask 077; cat > ${VF_EX}`, 'ghi danh sách exclude', verifyExcludes(path, excludePaths).join('\n') + '\n');
      const p = path === '/' ? '/' : `${path}/`;
      const cmd = [
        `timeout 600 rsync -n -rlptgoDi${checksum ? 'c' : ''} --numeric-ids --delete --exclude-from=${q(VF_EX)}`,
        ...(user !== 'root' ? ['--rsync-path="sudo rsync"'] : []),
        `-e ${q(ssh)}`, q(`${user}@${host}:${p}`), q(p),
      ].join(' ');
      // ponytail: huge diffs exceed ssh.js STDOUT_CAP (8 MB, tail kept) -> counts become a lower bound; count on the target if that matters
      const r = await dst.exec(cmd);
      const it = parseItemize(r.stdout);
      const row = { path, missing: it.missing, changed: it.changed, extra: it.extra, sample: it.sample.map((s) => ({ kind: s.kind, file: posix.join(path, s.file) })), timedOut: r.code === 124 };
      if (r.code !== 0 && r.code !== 24 && r.code !== 124) row.error = `rsync exit ${r.code}: ${r.stderr.trim().split('\n').pop() || ''}`.slice(0, 500); // 24 = files vanished, normal on a live source
      log(`  ${path}: thiếu ${row.missing}, khác ${row.changed}, thừa ${row.extra}${row.timedOut ? ' — quá 10 phút, kết quả chưa đủ' : ''}${row.error ? ` — ! ${row.error}` : ''}`);
      out.push(row);
    }
    const ok = filesMatch(out);
    if (out.some((path) => path.timedOut || path.error)) log('Kiểm tra chưa hoàn tất. Xem trạng thái từng thư mục.');
    else log(ok ? 'Không thiếu / khác file nào.' : 'Có khác biệt — sau Clone app nguồn vẫn chạy nên khác biệt là bình thường; sau Cutover cần xem kỹ.');
    return { ok, checksum, paths: out };
  } finally {
    if (added) await soft(src, removeKeySh(user), log, 'xoá key tạm khỏi nguồn');
    if (dst) await soft(dst, `rm -f ${VF_KEY} ${VF_KEY}.pub ${VF_KH} ${VF_EX}`, log, 'xoá key tạm trên đích');
    src.close();
    dst?.close();
  }
}

// du output of DU_SH -> { path, bytes, children (largest first, ≤ 50), timedOut }. On timeout du never
// printed the total line: bytes falls back to the sum of the children it did finish (a lower bound).
export function parseDu(text, path) {
  let rc = 0;
  let bytes = null;
  const children = [];
  for (const line of String(text ?? '').split('\n')) {
    const [tag, a, b] = line.trim().split(' ');
    if (tag === 'RC') rc = Number(a);
    else if (tag === 'S' && /^\d+$/.test(a) && b) {
      const p = dec(b);
      if (p === path) bytes = Number(a) * 1024;
      else children.push({ path: p, bytes: Number(a) * 1024 });
    }
  }
  children.sort((x, y) => y.bytes - x.bytes);
  return { path, bytes: bytes ?? children.reduce((s, c) => s + c.bytes, 0), children: children.slice(0, 50), timedOut: rc === 124 };
}

// Paths base64-encoded like SCAN_SH so odd file names survive the line-based output.
const DU_SH = (p) => String.raw`p=${q(p)}; [ -d "$p" ] || { echo NODIR; exit 0; }
o=$(timeout 120 du -xk --max-depth=1 -- "$p" 2>/dev/null); echo "RC $?"
printf '%s\n' "$o" | sort -rn | head -n 51 | while IFS=$(printf '\t') read -r s d; do [ -n "$d" ] && echo "S $s $(printf %s "$d" | base64 | tr -d '\n')"; done; true`;

export async function scanDir({ source, expectedFingerprints, path } = {}, log = noop) {
  const p = normSelPath(path);
  if (SPECIAL.test(p)) throw new Error(`Không quét được ${p} (filesystem ảo)`);
  if (expectedFingerprints?.source) source = { ...source, expectedFingerprint: expectedFingerprints.source };
  const src = await open(source, log, 'nguồn');
  try {
    log(`Đang đo thư mục con của ${p} (tối đa 2 phút)...`);
    const out = await run(src, DU_SH(p), 'đo thư mục');
    if (/^NODIR$/m.test(out)) throw new Error(`Không có thư mục ${p} trên nguồn`);
    const res = parseDu(out, p);
    log(`${p}: ${res.children.length} thư mục con${res.timedOut ? ' — du quá 2 phút, số liệu chưa đủ' : ''}`);
    return res;
  } finally {
    src.close();
  }
}

export const DIFF_MAX_LINES = 2000;
// diff -u exit code + output -> { same, diff (≤ DIFF_MAX_LINES lines), lines (+/- lines, headers excluded) }.
export function diffResult(code, stdout = '', stderr = '') {
  if (code === 0) return { same: true, diff: '', lines: 0 };
  if (code !== 1) throw new Error(`diff lỗi (exit ${code}): ${String(stderr).trim().slice(-300)}`);
  const all = String(stdout).replace(/\n$/, '').split('\n');
  const lines = all.slice(2).filter((l) => l[0] === '+' || l[0] === '-').length; // first 2 = '--- source' / '+++ target'
  const diff = all.length > DIFF_MAX_LINES
    ? [...all.slice(0, DIFF_MAX_LINES), `… (cắt bớt ${all.length - DIFF_MAX_LINES} dòng)`].join('\n')
    : all.join('\n');
  return { same: false, diff, lines };
}

const MAX_FILE = 256 * 1024;
// One line: MISSING | BIG <bytes> | BIN <bytes> | OK <bytes>. grep -I '' = text (empty pattern matches blank lines too).
const FILE_SH = (p) => `p=${q(p)}; if [ ! -f "$p" ]; then echo MISSING; else s=$(stat -c %s -- "$p")
if [ "$s" -gt ${MAX_FILE} ]; then echo "BIG $s"; elif [ "$s" -gt 0 ] && ! grep -Iq '' -- "$p"; then echo "BIN $s"; else echo "OK $s"; fi; fi`;
const fileInfo = (out) => {
  const [kind, n] = out.trim().split(' ');
  return { kind, bytes: kind === 'MISSING' ? 0 : Number(n) || 0 };
};

// File contents may hold secrets (.env): they go only into the result (SSE to the local page), never into log lines.
export async function configDiff({ source, target, expectedFingerprints, path } = {}, log = noop) {
  const p = normSelPath(path);
  if (SPECIAL.test(p)) throw new Error(`Không so sánh được file trong /proc, /sys, /dev, /run: ${p}`);
  ({ source, target } = pin(source, target, expectedFingerprints));
  const src = await open(source, log, 'nguồn');
  let dst = null;
  try {
    dst = await openTarget(source, target, log, true);
    const si = fileInfo(await run(src, FILE_SH(p), 'kiểm tra file nguồn'));
    const ti = fileInfo(await run(dst, FILE_SH(p), 'kiểm tra file đích'));
    for (const [label, i] of [['nguồn', si], ['đích', ti]]) {
      if (i.kind === 'BIG') throw new Error(`${p} trên ${label} quá lớn (${i.bytes} byte > 256 KiB) — chỉ so sánh file cấu hình nhỏ`);
      if (i.kind === 'BIN') throw new Error(`${p} trên ${label} là file nhị phân — chỉ so sánh file văn bản`);
    }
    const side = (i) => ({ exists: i.kind === 'OK', bytes: i.bytes });
    if (si.kind !== 'OK' || ti.kind !== 'OK') {
      log(`So sánh ${p}: không có trên ${[si.kind !== 'OK' && 'nguồn', ti.kind !== 'OK' && 'đích'].filter(Boolean).join(' và ')}`);
      return { path: p, same: false, diff: '', source: side(si), target: side(ti) };
    }
    const content = await run(src, `cat -- ${q(p)}`, 'đọc file nguồn');
    // diff exits 1 when the files differ: c.exec, not run(), so that is not an error
    const r = await dst.exec(`diff -u --label source --label target -- - ${q(p)}`, undefined, content);
    const { same, diff, lines } = diffResult(r.code, r.stdout, r.stderr);
    log(`So sánh ${p}: ${same ? 'giống' : `khác ${lines} dòng`}`);
    return { path: p, same, diff, source: side(si), target: side(ti) };
  } finally {
    src.close();
    dst?.close();
  }
}
