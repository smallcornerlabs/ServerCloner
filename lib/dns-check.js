// "Check after DNS switch": runs from the user's machine over the public internet (no SSH, no credentials).
import { Resolver } from 'node:dns/promises';
import { isIP } from 'node:net';
import { HOSTNAME_RE } from './migrate.js';

const MAX = 20, CONCURRENCY = 5, TIMEOUT_MS = 10_000;
const TLS_ERR = /CERT|SSL|TLS|SELF_SIGNED|UNABLE_TO_VERIFY|ALTNAME|HANDSHAKE/i;

const resolver = new Resolver({ timeout: 5000, tries: 2 });
const defaults = { resolve4: (d) => resolver.resolve4(d), fetch: (...a) => globalThis.fetch(...a) };

// Request body -> { domains, sourceIp, targetIp, baseline }; throws Error with a user-facing message.
export function validDnsCheck(b) {
  if (!Array.isArray(b.domains) || !b.domains.length || b.domains.length > MAX) throw new Error(`domains phải là mảng 1–${MAX} tên miền`);
  const domains = [...new Set(b.domains.map((d) => {
    const s = typeof d === 'string' ? d.toLowerCase() : '';
    if (!HOSTNAME_RE.test(s)) throw new Error(`Tên miền không hợp lệ: ${String(d).slice(0, 80)}`);
    return s;
  }))];
  const ip = (x, name, optional) => {
    if (optional && (x === undefined || x === null || x === '')) return null;
    if (typeof x !== 'string' || !isIP(x)) throw new Error(`${name} không hợp lệ`);
    return x;
  };
  const targetIp = ip(b.targetIp, 'targetIp'), sourceIp = ip(b.sourceIp, 'sourceIp', true);
  let baseline = null;
  if (b.baseline !== undefined && b.baseline !== null) {
    if (typeof b.baseline !== 'object' || Array.isArray(b.baseline)) throw new Error('baseline phải là object');
    baseline = {};
    for (const [d, v] of Object.entries(b.baseline)) {
      if (!domains.includes(d)) throw new Error(`baseline.${d.slice(0, 80)} không có trong domains`);
      if (!v || typeof v !== 'object' || Array.isArray(v) || Object.keys(v).some((k) => k !== 'https')) throw new Error(`baseline.${d} phải là { https }`);
      const c = v.https ?? null;
      if (c !== null && !(Number.isInteger(c) && c >= 100 && c <= 599)) throw new Error(`baseline.${d}.https phải là mã HTTP hoặc null`);
      baseline[d] = { https: c };
    }
  }
  return { domains, sourceIp, targetIp, baseline };
}

// hint is a code the UI translates: ttl | resolve | proxy_tls | cert | conn | mismatch | server_error | proxy | mixed | null
async function checkOne(domain, { sourceIp, targetIp, baseline }, { resolve4, fetch }) {
  let dns, addresses = [];
  try {
    addresses = await resolve4(domain);
    dns = addresses.includes(targetIp) ? 'target' : sourceIp && addresses.includes(sourceIp) ? 'source' : 'other';
  } catch (e) {
    dns = 'error';
    addresses = [e.code || e.message];
  }
  let https;
  try {
    const r = await fetch(`https://${domain}/`, { redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS) });
    https = r.status;
    r.body?.cancel().catch(() => {});
  } catch (e) {
    https = e.name === 'TimeoutError' || e.name === 'AbortError' ? 'timeout' : String(e.cause?.code || e.cause?.message || e.message);
  }
  const expected = baseline?.[domain]?.https ?? null;
  const status = typeof https === 'number';
  const httpOk = status && (expected !== null ? https === expected : https < 500);
  const mixed = dns === 'target' && !!sourceIp && addresses.includes(sourceIp);
  const hint = dns === 'source' ? 'ttl'
    : dns === 'error' ? 'resolve'
    : status && https >= 520 && https <= 530 ? 'proxy_tls'
    : !status && TLS_ERR.test(https) ? 'cert'
    : !status ? 'conn'
    : expected !== null && https !== expected ? 'mismatch'
    : https >= 500 ? 'server_error'
    : mixed ? 'mixed'
    : dns === 'other' ? 'proxy'
    : null;
  // 'other' (proxy/CDN) can be ok: DNS alone cannot confirm it, HTTPS through the proxy can.
  return { domain, dns, addresses, https, expected, ok: (dns === 'target' || dns === 'other') && httpOk && !mixed, hint };
}

export async function dnsCheck({ domains, sourceIp = null, targetIp, baseline = null }, deps = {}) {
  const d = { ...defaults, ...deps };
  const list = domains.slice(0, MAX), results = new Array(list.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, list.length) }, async () => {
    while (next < list.length) {
      const i = next++;
      results[i] = await checkOne(list[i], { sourceIp, targetIp, baseline }, d);
      d.log?.(`${results[i].ok ? '✓' : '!'} ${list[i]}: DNS ${results[i].dns} (${results[i].addresses.join(', ') || '-'}), HTTPS ${results[i].https}${results[i].expected !== null ? ` (VPS cũ ${results[i].expected})` : ''}`);
    }
  }));
  // Overall ok only when DNS itself confirms the switch: a proxied domain (dns "other") can pass per row but not here.
  return { results, ok: results.every((r) => r.ok && r.dns === 'target') };
}
