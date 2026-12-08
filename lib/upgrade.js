// Mode 'upgrade': move a server to a NEWER release of the same distro. Software is reinstalled with
// the target's apt; only data/config paths are rsynced; DBs go through dump/restore (on-disk formats
// differ between major versions). Everything here is pure: shell text + parsers, no I/O.
import { shellQuote as q } from './ssh.js';

// Directories copied from source to target. Never the OS itself (/, /usr, /lib, /bin, /sbin, /etc)
// nor DB data/config of engines that change on-disk format (handled by dump/restore instead).
export const UPGRADE_PATHS = [
  '/home', '/root', '/opt', '/srv', '/var/www', '/usr/local', '/var/spool/cron', '/etc/cron.d',
  '/etc/nginx', '/etc/apache2', '/etc/letsencrypt', '/etc/ssh', '/etc/sudoers.d', '/etc/systemd/system',
  '/etc/docker', '/var/lib/docker', '/var/lib/redis', '/etc/redis',
  '/etc/crontab', '/etc/cron.hourly', '/etc/cron.daily', '/etc/cron.weekly', '/etc/cron.monthly', '/etc/logrotate.d',
  '/etc/supervisor', '/etc/fail2ban', '/etc/ufw', '/etc/ufw/user.rules', '/etc/ufw/user6.rules', '/etc/ufw/ufw.conf',
];
// rsync filter rules (relative to the path) for paths copied only partially.
export const PATH_FILTERS = { '/etc/ssh': ['+ /ssh_host_*', '- *'] }; // host keys only, keep the new sshd_config
// Dirs where only user-added files come over (rsync --ignore-existing): package-shipped files keep the new
// release's version. The ufw rule files and ufw.conf are separate single-file entries above (copied over).
// ponytail: a user file changed between pass 1 and cutover is not updated (it exists on the target by then).
export const KEEP_NEW = ['/etc/cron.hourly', '/etc/cron.daily', '/etc/cron.weekly', '/etc/cron.monthly', '/etc/logrotate.d',
  '/etc/supervisor', '/etc/fail2ban', '/etc/ufw'];

export const ENGINES = ['mysql', 'postgresql', 'mongodb', 'redis'];
export const APT = 'DEBIAN_FRONTEND=noninteractive apt-get install -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold --no-remove';

export function versionGte(a, b) {
  const x = String(a).split('.').map(Number);
  const y = String(b).split('.').map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] || 0) - (y[i] || 0);
    if (d) return d > 0;
  }
  return true;
}

const VER = /^\d+(\.\d+)*$/;
export function canUpgrade(src, dst) {
  const s = src || {};
  const d = dst || {};
  if (!s.id || s.id !== d.id) return { ok: false, reason: `Khác distro: nguồn ${s.id || '?'} ≠ đích ${d.id || '?'} — chỉ hỗ trợ nâng cấp trong cùng distro` };
  if (!s.arch || s.arch !== d.arch) return { ok: false, reason: `Khác kiến trúc CPU: nguồn ${s.arch || '?'} ≠ đích ${d.arch || '?'}` };
  if (!VER.test(s.versionId) || !VER.test(d.versionId)) return { ok: false, reason: `Không đọc được VERSION_ID (nguồn "${s.versionId}", đích "${d.versionId}")` };
  if (!versionGte(d.versionId, s.versionId)) return { ok: false, reason: `Đích ${d.id} ${d.versionId} cũ hơn nguồn ${s.versionId} — không hỗ trợ hạ version` };
  return { ok: true, reason: '' };
}

// Extra user paths (API input): absolute, no '.'/'..'/newline, never system or package-manager dirs. rsync
// runs with --delete outside /etc, so anything here becomes the master copy on the target.
const DENY_EXTRA = /^\/(usr|lib|lib32|lib64|libx32|bin|sbin|boot|proc|sys|dev|run|tmp|etc|snap|var\/cache|var\/lib\/(dpkg|apt|sync-clouds|systemd|mysql|postgresql|mongodb))(\/|$)/;
// Any user-selected path (extraPaths, includePaths, excludePaths): absolute, no '.'/'..'/newline/NUL -> normalized.
export function normSelPath(p, what = 'path') {
  if (typeof p !== 'string' || !p.startsWith('/') || p.length > 4096 || /[\0\r\n]/.test(p)) {
    throw new Error(`${what} không hợp lệ (cần đường dẫn tuyệt đối, không xuống dòng): ${JSON.stringify(String(p).slice(0, 100))}`);
  }
  const segs = p.split('/').filter(Boolean);
  if (segs.some((x) => x === '.' || x === '..')) throw new Error(`${what} không được chứa '.' hoặc '..': ${JSON.stringify(p)}`);
  return `/${segs.join('/')}`;
}
export function normExtraPath(p) {
  const n = normSelPath(p, 'extraPath');
  if (n === '/' || n === '/var' || n === '/var/lib' || DENY_EXTRA.test(n)) {
    throw new Error(`extraPath không được phép (thư mục hệ thống/gói/DB, /etc chỉ copy theo danh sách mặc định): ${n}`);
  }
  return n;
}
// Shared validator (lib + server): array of extra paths -> normalized, deduped list; throws on bad input.
export function validateExtraPaths(paths) {
  if (!Array.isArray(paths) || paths.length > 50) throw new Error('extraPaths phải là mảng tối đa 50 path');
  return [...new Set(paths.map(normExtraPath))];
}

export function parseShowManual(text) {
  return [...new Set(String(text ?? '').split('\n').map((s) => s.trim()).filter((s) => s && !/\s/.test(s)))];
}

// ---------- source inventory ----------

const D = '$'; // keeps dpkg-query's ${Status} out of JS interpolation
export const INVENTORY_SH = String.raw`. /etc/os-release 2>/dev/null; echo "CODENAME $VERSION_CODENAME"
dpkg-query -W -f='${D}{Status} ${D}{Package}\n' 2>/dev/null | awk '$3=="installed"{print "PKG " $4}'
apt-mark showmanual 2>/dev/null | sed 's/^/MANUAL /'
# dockerd may already be stopped (retried cutover): fall back to the driver named in the image store
command -v docker >/dev/null 2>&1 && { DRV=$(docker info --format '{{.Driver}}' 2>/dev/null); [ -n "$DRV" ] || DRV=$(ls /var/lib/docker/image 2>/dev/null | head -n 1); echo "DOCKER $DRV"; }
command -v node >/dev/null 2>&1 && echo "NODE $(node -v 2>/dev/null)"
ls /etc/apt/sources.list.d 2>/dev/null | grep -qi nodesource && echo NODESOURCE
[ -d /usr/lib/node_modules/pm2 ] && echo PM2
command -v mongod >/dev/null 2>&1 && echo "MONGO $(mongod --version 2>/dev/null | sed -n 's/^db version v\([0-9]*\.[0-9]*\).*/\1/p')"
true`;

export function parseInventory(text) {
  const inv = { codename: '', pkgs: [], manual: [], docker: null, nodeMajor: '', nodesource: false, pm2: false, mongo: '' };
  const manual = [];
  for (const line of String(text).split('\n')) {
    const [tag, ...rest] = line.trim().split(' ');
    const arg = rest.join(' ').trim();
    if (tag === 'CODENAME' && /^[a-z]+$/.test(arg)) inv.codename = arg;
    else if (tag === 'PKG' && arg) inv.pkgs.push(arg);
    else if (tag === 'MANUAL') manual.push(arg);
    else if (tag === 'DOCKER') inv.docker = { driver: /^[a-z0-9_-]+$/.test(arg) ? arg : '' };
    else if (tag === 'NODE') inv.nodeMajor = (arg.match(/^v(\d+)\./) || [])[1] || '';
    else if (tag === 'NODESOURCE') inv.nodesource = true;
    else if (tag === 'PM2') inv.pm2 = true;
    else if (tag === 'MONGO' && /^\d+\.\d+$/.test(arg)) inv.mongo = arg;
  }
  inv.manual = parseShowManual(manual.join('\n'));
  return inv;
}

const hasPkg = (inv, re) => inv.pkgs.some((p) => re.test(p));
export function dbEnginesOf(inv) {
  return ENGINES.filter((e) => ({
    mysql: hasPkg(inv, /^(mysql|mariadb|percona-server)-server/),
    postgresql: hasPkg(inv, /^postgresql-\d+$/),
    mongodb: hasPkg(inv, /^mongodb-org-server$/) || !!inv.mongo,
    redis: hasPkg(inv, /^redis-server$/),
  })[e]);
}

// Handled by the stack step (or meaningless on another release): never in the bulk apt list.
const SKIP_MANUAL = /^(docker(\.io|-ce|-ce-cli|-ce-rootless-extras|-buildx-plugin|-compose-plugin)|containerd(\.io)?|runc|mysql-.*|mariadb-.*|percona-.*|postgresql(-\d+|-client-\d+)|mongodb-.*|redis-server|linux-(image|headers|modules)(-extra)?-\d.*)$/;
const PKG_RE = /^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?$/;

// Download, then run: `curl | sh` would report success when curl fails (sh gets empty stdin, exits 0).
const CURL = "curl --proto '=https' --tlsv1.2 -fsSL";
const fetchRun = (url, shell) => `{ f=$(mktemp) && ${CURL} -o "$f" ${url} && ${shell} "$f"; rc=$?; rm -f "$f"; [ $rc -eq 0 ]; }`;

// -> { stack: [{ name, sh, required }], manual: string[] }. `to` = target os {id, codename}.
export function planInstall(inv, to = {}) {
  const stack = [];
  const add = (name, sh, required = false) => stack.push({ name, sh, required });
  if (hasPkg(inv, /^nginx(-core|-full|-light|-extras)?$/)) {
    // dynamic modules enabled in the copied /etc/nginx/modules-enabled (best-effort each)
    const mods = inv.pkgs.filter((p) => /^libnginx-mod-[a-z0-9-]+$/.test(p));
    add('nginx', `${APT} nginx${mods.map((m) => `; ${APT} ${m} >/dev/null 2>&1`).join('')}; command -v nginx >/dev/null`);
  }
  if (hasPkg(inv, /^apache2$/)) add('apache2', `${APT} apache2`);
  // their config is copied (KEEP_NEW): install them even when apt-mark lists them as auto
  for (const p of ['cron', 'logrotate', 'supervisor', 'fail2ban', 'ufw']) if (inv.pkgs.includes(p)) add(p, `${APT} ${p}`);
  if (inv.docker) {
    const distro = hasPkg(inv, /^docker\.io$/);
    add(distro ? 'docker.io' : 'docker (get.docker.com)',
      `{ command -v docker >/dev/null 2>&1 || ${distro ? `${APT} docker.io` : fetchRun('https://get.docker.com', 'sh')}; } && command -v docker >/dev/null`, true);
  }
  const m = inv.nodeMajor;
  if (inv.nodesource && m) {
    const isM = `[ "$(node -v 2>/dev/null | cut -d. -f1)" = v${m} ]`;
    add(`nodejs ${m} (NodeSource)`, `${isM} || { ${fetchRun(`https://deb.nodesource.com/setup_${m}.x`, 'bash')} && ${APT} nodejs; }; ${isM}`);
  }
  if (inv.pm2) add('pm2', 'command -v pm2 >/dev/null 2>&1 || npm i -g pm2');
  const eng = dbEnginesOf(inv);
  if (eng.includes('mysql')) {
    const p = hasPkg(inv, /^mariadb-server/) ? 'mariadb-server' : 'mysql-server';
    add(p, `${APT} ${p}`, true);
  }
  if (eng.includes('postgresql')) add('postgresql', `${APT} postgresql`, true);
  if (eng.includes('mongodb')) {
    const v = inv.mongo || '7.0';
    const id = to.id === 'debian' ? 'debian' : 'ubuntu';
    const kr = `/usr/share/keyrings/mongodb-server-${v}.gpg`;
    add(`mongodb-org ${v}`, `{ command -v mongod >/dev/null 2>&1 || { ${fetchRun(`https://www.mongodb.org/static/pgp/server-${v}.asc`, `gpg --batch --yes -o ${kr} --dearmor`)} \
&& echo "deb [ signed-by=${kr} ] https://repo.mongodb.org/apt/${id} ${to.codename || 'stable'}/mongodb-org/${v} ${id === 'debian' ? 'main' : 'multiverse'}" > /etc/apt/sources.list.d/mongodb-org-${v}.list \
&& apt-get update -qq && ${APT} mongodb-org; }; } && command -v mongod >/dev/null`, true);
  }
  if (eng.includes('redis')) add('redis-server', `${APT} redis-server`, true);

  const manual = [...new Set(inv.manual
    .filter((p) => !SKIP_MANUAL.test(p) && !(inv.nodesource && p === 'nodejs'))
    .map((p) => p.replace(/^php\d+\.\d+(?=-|$)/, 'php')) // php8.1-fpm -> php-fpm (target's default php)
    .filter((p) => PKG_RE.test(p)))];
  return { stack, manual };
}

// Bulk install; on failure retry one by one. Prints "OK <pkg>" / "FAIL <pkg>".
export function buildManualInstallCmd(pkgs) {
  return `export DEBIAN_FRONTEND=noninteractive
A=; for p in ${pkgs.map(q).join(' ')}; do if apt-cache show "$p" >/dev/null 2>&1; then A="$A $p"; else echo "FAIL $p"; fi; done
[ -n "$A" ] || exit 0
if ${APT} $A >/dev/null 2>&1; then for p in $A; do echo "OK $p"; done
else for p in $A; do if ${APT} "$p" >/dev/null 2>&1; then echo "OK $p"; else echo "FAIL $p"; fi; done; fi`;
}

// ---------- config NOT migrated in upgrade mode: read-only audit -> Preflight warnings ----------

export const TZ_SH = String.raw`T=$(readlink /etc/localtime 2>/dev/null | sed 's|.*zoneinfo/||'); [ -n "$T" ] || T=$(cat /etc/timezone 2>/dev/null); echo "TZ $T"`;
export const CONFIG_AUDIT_SH = String.raw`[ -d /etc/php ] && echo PHP
for f in /etc/php/*/fpm/pool.d/*.conf; do [ -f "$f" ] && echo "POOL $f"; done
[ -r /etc/fstab ] && awk '$1 !~ /^#/ && NF >= 3 {print "FSTAB " $1 " " $2 " " $3}' /etc/fstab
[ -r /proc/swaps ] && awk 'NR > 1 {print "SWAP " $1}' /proc/swaps
sed 's/#.*//' /etc/hosts 2>/dev/null | awk 'NF >= 2 {print "HOSTS " $0}'
echo "HOSTNAME $(hostname 2>/dev/null)"
grep -qiE '^[[:space:]]*ENABLED[[:space:]]*=[[:space:]]*yes' /etc/ufw/ufw.conf 2>/dev/null && echo UFW
sshd -T 2>/dev/null | awk '$1 == "port" {print "SSHPORT " $2}'
${TZ_SH}
true`;

const FSTAB_DEFAULT = new Set(['/', '/boot', '/boot/efi']);
const HOSTS_DEFAULT = new Set(['localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback', 'ip6-localnet',
  'ip6-mcastprefix', 'ip6-allnodes', 'ip6-allrouters', 'ip6-allhosts']);
const capList = (a, n, sep = ', ') => a.slice(0, n).join(sep) + (a.length > n ? `${sep}… (+${a.length - n})` : '');

// CONFIG_AUDIT_SH output of the source (+ TZ_SH output of the target) -> Vietnamese warnings.
export function configWarnings(srcText, dstText = '') {
  const tags = (text) => {
    const m = {};
    for (const line of String(text ?? '').split('\n')) {
      const [t, ...rest] = line.trim().split(/\s+/);
      if (t) (m[t] ||= []).push(rest);
    }
    return m;
  };
  const s = tags(srcText);
  const d = tags(dstText);
  const out = [];
  if (s.PHP) {
    const pools = (s.POOL || []).map((r) => r.join(' ')).filter((f) => !f.endsWith('/www.conf'));
    out.push(`Chưa chuyển /etc/php (php.ini, pool PHP-FPM): bản mới dùng cấu hình mặc định — kiểm tra tay${pools.length ? `; pool riêng: ${capList(pools, 10)}` : ''}`);
  }
  const fs = [...new Set([
    ...(s.FSTAB || []).filter(([, mp]) => !FSTAB_DEFAULT.has(mp)).map(([dev, mp, type]) => (type === 'swap' ? `swap ${dev}` : `${mp} (${type})`)),
    ...(s.SWAP || []).filter(([f]) => f).map(([f]) => `swap ${f}`),
  ])];
  if (fs.length) out.push(`Chưa chuyển /etc/fstab và swap — kiểm tra tay, tạo lại trên đích nếu cần: ${capList(fs, 10)}`);
  const tz = (m) => (m.TZ[0][0] || 'UTC').replace(/^Etc\//, '');
  if (s.TZ && d.TZ && tz(s) !== tz(d)) out.push(`Chưa chuyển múi giờ: nguồn ${tz(s)}, đích ${tz(d)} — kiểm tra tay (timedatectl set-timezone ${tz(s)})`);
  const host = ((s.HOSTNAME || [[]])[0][0] || '').split('.')[0];
  const isDefault = (n) => HOSTS_DEFAULT.has(n) || (host && (n === host || n.startsWith(`${host}.`)));
  const hosts = (s.HOSTS || []).filter(([, ...names]) => !names.every(isDefault)).map((r) => r.join(' '));
  if (hosts.length) out.push(`Chưa chuyển ${hosts.length} dòng tự thêm trong /etc/hosts — kiểm tra tay: ${capList(hosts, 5, '; ')}`);
  // ufw rules + ENABLED=yes are copied, but sshd_config keeps the new release's default (port 22).
  if (s.UFW) {
    const ports = (s.SSHPORT || []).map(([p]) => p).filter((p) => p && p !== '22');
    out.push(`ufw đang bật trên nguồn: luật ufw được chép sang và ufw sẽ BẬT trên đích sau reboot, còn sshd đích dùng cấu hình mặc định (cổng 22)${ports.length ? `, trong khi nguồn dùng cổng SSH ${ports.join(', ')}` : ''} — kiểm tra luật cho phép cổng SSH của đích (ufw allow 22/tcp) trước Cutover, nếu không có thể mất SSH vào đích`);
  }
  return out;
}

// ---------- DB engines: start/stop (systemd, init.d, or direct daemon), dump, restore ----------

const PRELUDE = String.raw`pids_of() { for p in /proc/[0-9]*; do c=$(cat "$p/comm" 2>/dev/null) || continue; for n in "$@"; do [ "$c" = "$n" ] && echo "${D}{p#/proc/}"; done; done; }
gone() { [ -z "$(pids_of "$@")" ]; }
svc() { a=$1; shift; for n in "$@"; do
  if [ -d /run/systemd/system ]; then systemctl "$a" "$n" >/dev/null 2>&1 && return 0
  elif [ -x "/etc/init.d/$n" ]; then "/etc/init.d/$n" "$a" >/dev/null 2>&1 && return 0; fi
done; return 1; }
waitfor() { i=0; while [ $i -lt 90 ]; do "$@" && return 0; sleep 1; i=$((i+1)); done; return 1; }
myauth() { MY=; mysql -e 'SELECT 1' </dev/null >/dev/null 2>&1 || { [ -r /etc/mysql/debian.cnf ] && MY=--defaults-file=/etc/mysql/debian.cnf; }; true; }
ready_mysql() { mysqladmin ping >/dev/null 2>&1 || mariadb-admin ping >/dev/null 2>&1 || { myauth; mysql $MY -e 'SELECT 1' </dev/null >/dev/null 2>&1; }; }
start_mysql() { ready_mysql && return 0; svc start mysql mariadb || { mkdir -p /run/mysqld; chown mysql:mysql /run/mysqld 2>/dev/null; (setsid mysqld_safe </dev/null >/dev/null 2>&1 &); }; waitfor ready_mysql; }
stop_mysql() { gone mysqld mariadbd && return 0; myauth; svc stop mysql mariadb; gone mysqld mariadbd || mysqladmin $MY shutdown >/dev/null 2>&1; waitfor gone mysqld mariadbd; }
ready_postgresql() { (cd / && su -s /bin/sh postgres -c 'psql -X -q -t -c "select 1"') >/dev/null 2>&1; }
pg_all() { pg_lsclusters -h 2>/dev/null | while read -r v c _; do pg_ctlcluster "$v" "$c" "$1"; done; }
start_postgresql() { ready_postgresql && return 0; svc start postgresql || pg_all start >/dev/null 2>&1; waitfor ready_postgresql; }
stop_postgresql() { gone postgres && return 0; svc stop postgresql; gone postgres || pg_all stop >/dev/null 2>&1; waitfor gone postgres; }
ready_mongodb() { mongosh --quiet --eval 1 >/dev/null 2>&1 || mongo --quiet --eval 1 >/dev/null 2>&1; }
start_mongodb() { ready_mongodb && return 0; svc start mongod mongodb || su -s /bin/sh mongodb -c 'mongod --config /etc/mongod.conf --fork' >/dev/null 2>&1; waitfor ready_mongodb; }
stop_mongodb() { gone mongod && return 0; svc stop mongod mongodb; gone mongod || su -s /bin/sh mongodb -c 'mongod --config /etc/mongod.conf --shutdown' >/dev/null 2>&1; waitfor gone mongod; }
redisauth() { R=$(awk '$1=="requirepass"{print $2; exit}' /etc/redis/redis.conf 2>/dev/null | tr -d '"'); [ -n "$R" ] && export REDISCLI_AUTH="$R"; true; }
ready_redis() { [ "$(redis-cli ping 2>/dev/null)" = PONG ]; }
start_redis() { redisauth; ready_redis && return 0; svc start redis-server redis || { mkdir -p /run/redis; chown redis:redis /run/redis 2>/dev/null
  if id redis >/dev/null 2>&1; then su -s /bin/sh redis -c 'redis-server /etc/redis/redis.conf --daemonize yes'; else redis-server /etc/redis/redis.conf --daemonize yes; fi >/dev/null 2>&1; }; waitfor ready_redis; }
stop_redis() { gone redis-server && return 0; redisauth; svc stop redis-server redis; gone redis-server || redis-cli shutdown >/dev/null 2>&1; waitfor gone redis-server; }
redisfile() { RD=$(awk '$1=="dir"{print $2; exit}' /etc/redis/redis.conf 2>/dev/null | tr -d '"'); RF=$(awk '$1=="dbfilename"{print $2; exit}' /etc/redis/redis.conf 2>/dev/null | tr -d '"'); RD=${D}{RD:-/var/lib/redis}; RF=${D}{RF:-dump.rdb}; }`;

const checkEngines = (engines) => {
  const list = [...new Set(engines || [])];
  for (const e of list) if (!ENGINES.includes(e)) throw new Error(`DB engine không hỗ trợ: ${e}`);
  return list;
};

// action 'start' | 'stop'; fails (exit 1) if any engine does not reach the state within 90s.
export function buildServiceCmd(engines, action) {
  if (action !== 'start' && action !== 'stop') throw new Error(`action không hợp lệ: ${action}`);
  return [PRELUDE, ...checkEngines(engines).map((e) => `${action}_${e} || { echo "${action} ${e} thất bại" >&2; exit 1; }`)].join('\n');
}

const SYS_MYSQL_USERS = "'root','mysql.sys','mysql.session','mysql.infoschema','debian-sys-maint','mariadb.sys',''";
const DUMP = {
  // Never the `mysql` schema (format changes across versions): user DBs + CREATE USER/GRANT statements.
  mysql: (d) => `start_mysql || { echo "không start được MySQL" >&2; exit 1; }; myauth
HEX=; mysql $MY -e 'SET SESSION print_identified_with_as_hex=ON' </dev/null >/dev/null 2>&1 && HEX='SET SESSION print_identified_with_as_hex=ON;'
L=$(mysql $MY -N -B -r -e 'SHOW DATABASES' </dev/null) || exit 1
: > ${d}/mysql-data.sql
printf '%s\\n' "$L" | grep -Exv 'mysql|information_schema|performance_schema|sys' | tr '\\n' '\\0' \\
  | xargs -0 -r mysqldump $MY --single-transaction --routines --events --triggers --databases > ${d}/mysql-data.sql || exit 1
mysql $MY -N -B -r -e "SELECT CONCAT(QUOTE(user),'@',QUOTE(host)) FROM mysql.user WHERE user NOT IN (${SYS_MYSQL_USERS})" </dev/null > ${d}/mysql-accounts || exit 1
: > ${d}/mysql-users.sql
while IFS= read -r u; do
  c=$(mysql $MY -N -B -r -e "$HEX SHOW CREATE USER $u" </dev/null) || continue # e.g. MariaDB roles
  printf '%s;\\n' "$c" | sed 's/^CREATE USER /CREATE USER IF NOT EXISTS /' >> ${d}/mysql-users.sql
  mysql $MY -N -B -r -e "SHOW GRANTS FOR $u" </dev/null | sed 's/$/;/' >> ${d}/mysql-users.sql
done < ${d}/mysql-accounts
# root with a password plugin (mysql_secure_installation, panels): keep its credentials (ALTER, the target root exists)
mysql $MY -N -B -r -e "SELECT CONCAT(QUOTE(user),'@',QUOTE(host)) FROM mysql.user WHERE user='root' AND plugin NOT IN ('auth_socket','unix_socket')" </dev/null > ${d}/mysql-accounts 2>/dev/null || : > ${d}/mysql-accounts
while IFS= read -r u; do
  c=$(mysql $MY -N -B -r -e "$HEX SHOW CREATE USER $u" </dev/null) || continue
  printf '%s;\n' "$c" | sed 's/^CREATE USER /CREATE USER IF NOT EXISTS /' >> ${d}/mysql-users.sql
  printf '%s;\n' "$c" | sed 's/^CREATE USER /ALTER USER /' >> ${d}/mysql-users.sql
  mysql $MY -N -B -r -e "SHOW GRANTS FOR $u" </dev/null | sed 's/$/;/' >> ${d}/mysql-users.sql
done < ${d}/mysql-accounts
rm -f ${d}/mysql-accounts`,
  postgresql: (d) => `start_postgresql || { echo "không start được PostgreSQL" >&2; exit 1; }
cd / && su -s /bin/sh postgres -c 'pg_dumpall --clean --if-exists' > ${d}/postgresql.sql`,
  mongodb: (d) => `start_mongodb || { echo "không start được MongoDB" >&2; exit 1; }
mongodump --quiet --archive=${d}/mongodb.archive.gz --gzip`,
  redis: (d) => `start_redis || { echo "không start được Redis" >&2; exit 1; }
[ "$(redis-cli SAVE 2>/dev/null)" = OK ] || { echo "redis-cli SAVE thất bại" >&2; exit 1; }
RD=$(redis-cli --raw CONFIG GET dir 2>/dev/null | sed -n 2p); RF=$(redis-cli --raw CONFIG GET dbfilename 2>/dev/null | sed -n 2p)
cp "${D}{RD:-/var/lib/redis}/${D}{RF:-dump.rdb}" ${d}/redis.rdb`,
};

// first error lines only, statement excerpts cut (they could quote a password hash)
const REDACT = `sed -e "s/ near '.*//" -e 's/ at or near .*//' | cut -c1-200 | head -n 5 | sed 's/^/!   /'`;
const RESTORE = {
  mysql: (d) => `start_mysql || { echo "không start được MySQL trên đích" >&2; exit 1; }; myauth
mysql $MY < ${d}/mysql-data.sql || exit 1
# users/grants AFTER the data: table/routine-level GRANTs need the objects to exist
E=$(mysql $MY --force < ${d}/mysql-users.sql 2>&1 >/dev/null)
[ -z "$E" ] || { echo "! Một số user/quyền MySQL không tạo lại được — kiểm tra tay:"; printf '%s\n' "$E" | grep ERROR | ${REDACT}; }`,
  postgresql: (d) => `start_postgresql || { echo "không start được PostgreSQL trên đích" >&2; exit 1; }
E=$(cd / && su -s /bin/sh postgres -c 'psql -X -q -d postgres' < ${d}/postgresql.sql 2>&1 >/dev/null); rc=$?
E=$(printf '%s\n' "$E" | grep 'ERROR:' | grep -v -e 'current user cannot be dropped' -e 'role "postgres" already exists' -e 'cannot drop the currently open database')
[ -z "$E" ] || { echo "! PostgreSQL restore báo lỗi — kiểm tra tay:"; printf '%s\n' "$E" | ${REDACT}; }
exit $rc`,
  mongodb: (d) => `start_mongodb || { echo "không start được MongoDB trên đích" >&2; exit 1; }
mongorestore --quiet --archive=${d}/mongodb.archive.gz --gzip --drop`,
  redis: (d) => `stop_redis || { echo "không dừng được Redis trên đích" >&2; exit 1; }
redisfile; mkdir -p "$RD" && cp ${d}/redis.rdb "$RD/$RF" || exit 1
chown redis:redis "$RD/$RF" 2>/dev/null
start_redis || { echo "không start được Redis trên đích" >&2; exit 1; }`,
};

const build = (table) => (engines, dir) => {
  const d = q(dir);
  return Object.fromEntries(checkEngines(engines).map((e) => [e, `${PRELUDE}\n${table[e](d)}`]));
};
export const buildDumpCmds = build(DUMP);
export const buildRestoreCmds = build(RESTORE);
