import { assetsSubdomains, dnsRegistration, emailHygiene, netExposure } from './wide';
import { tlsBasics, webHeaders, webExposure } from './web';
import { hasMx, txtValues } from './dns';
import type { Doh } from './dns';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export interface Finding { id: string; severity: Severity; target: string; evidence: string }
export type Check = (domain: string, doh: Doh) => Promise<Finding[]>;

const f = (id: string, severity: Severity, target: string, evidence = ''): Finding =>
  ({ id, severity, target, evidence });

// ---- Surface 1: domain and DNS ----
const dns: Check = async (d, doh) => {
  const [ns, ds, caa] = await Promise.all([doh(d, 'NS'), doh(d, 'DS'), doh(d, 'CAA')]);
  const out: Finding[] = [];
  const count = ns.filter((a) => a.type === 2).length;
  if (count < 2) out.push(f('dns.ns.redundancy', 'medium', d, count + ' nameserver(s) found'));
  if (!ds.some((a) => a.type === 43)) out.push(f('dns.dnssec.missing', 'low', d, 'No DS record at the parent zone'));
  if (!caa.some((a) => a.type === 257)) out.push(f('dns.caa.missing', 'low', d, 'No CAA records'));
  return out;
};

// ---- Surface 2: email (SPF) ----
const isSpf = (v: string) => /^v=spf1( |$)/i.test(v);

// Approximates the SPF limit of 10 DNS lookups (recursion capped at 12 includes).
async function lookupCount(doh: Doh, record: string, seen: Set<string>): Promise<number> {
  let n = 0;
  for (const term of record.toLowerCase().split(' ').filter(Boolean).slice(1)) {
    const t = term.replace(/^[+~?-]/, '');
    if (t.startsWith('include:') || t.startsWith('redirect=')) {
      n++;
      const target = t.slice(t.startsWith('include:') ? 8 : 9);
      if (!seen.has(target) && seen.size < 12) {
        seen.add(target);
        const rec = txtValues(await doh(target, 'TXT')).find(isSpf);
        if (rec) n += await lookupCount(doh, rec, seen);
      }
    } else if (/^(a|mx|ptr|exists)([:/]|$)/.test(t)) {
      n++;
    }
  }
  return n;
}

const spf: Check = async (d, doh) => {
  const out: Finding[] = [];
  const sends = await hasMx(doh, d);
  const records = txtValues(await doh(d, 'TXT')).filter(isSpf);
  if (records.length === 0) return [f('email.spf.missing', sends ? 'high' : 'medium', d, 'No SPF record found')];
  if (records.length > 1) out.push(f('email.spf.multiple', 'medium', d, records.length + ' SPF records found'));

  const record = records[0];
  const terms = record.toLowerCase().split(' ').filter(Boolean);
  const all = terms.map((t) => /^([+~?-]?)all$/.exec(t)).find(Boolean);
  const redirects = terms.some((t) => t.startsWith('redirect='));
  if (!all && !redirects) out.push(f('email.spf.no_all', 'medium', d, record));
  if (all) {
    const q = all[1] || '+';
    if (q === '+') out.push(f('email.spf.permissive', 'high', d, record));
    else if (q === '?') out.push(f('email.spf.permissive', 'medium', d, record));
    else if (q === '~') out.push(f('email.spf.softfail', 'low', d, record));
  }
  const n = await lookupCount(doh, record, new Set([d]));
  if (n > 10) out.push(f('email.spf.lookups', 'medium', d, n + ' DNS lookups (limit is 10)'));
  return out;
};

// ---- Surface 2: email (DMARC + MTA-STS) ----
const dmarc: Check = async (d, doh) => {
  const out: Finding[] = [];
  const sends = await hasMx(doh, d);
  const rec = txtValues(await doh('_dmarc.' + d, 'TXT')).find((v) => /^v=dmarc1/i.test(v));
  if (!rec) {
    out.push(f('email.dmarc.missing', sends ? 'high' : 'medium', d, 'No DMARC record at _dmarc.' + d));
  } else {
    const tags: Record<string, string> = {};
    for (const part of rec.split(';')) {
      const i = part.indexOf('=');
      if (i > 0) tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
    }
    const p = (tags.p ?? '').toLowerCase();
    const pct = tags.pct ? Number(tags.pct) : 100;
    if (p === 'none') out.push(f('email.dmarc.monitor_only', 'medium', d, rec));
    if (p !== 'none' && pct < 100) out.push(f('email.dmarc.partial', 'low', d, 'pct=' + pct));
    if (!tags.rua) out.push(f('email.dmarc.no_reports', 'low', d, rec));
  }
  if (sends) {
    const sts = txtValues(await doh('_mta-sts.' + d, 'TXT')).some((v) => /^v=stsv1/i.test(v));
    if (!sts) out.push(f('email.mtasts.missing', 'low', d, 'No MTA-STS record'));
  }
  return out;
};

// ---- Surface 2: email (DKIM) ----
// DKIM selectors are arbitrary, so we can only probe common ones.
const SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'k2', 's1', 's2', 'mail', 'dkim', 'smtp', 'zoho'];

const dkim: Check = async (d, doh) => {
  if (!(await hasMx(doh, d))) return [];
  const probes = await Promise.all(SELECTORS.map(async (sel) => {
    const rec = txtValues(await doh(sel + '._domainkey.' + d, 'TXT')).find((v) => /(^|;) *p=/i.test(v));
    return rec ? { sel, rec } : null;
  }));
  const found = probes.filter((x) => x !== null) as { sel: string; rec: string }[];
  if (found.length === 0) {
    return [f('email.dkim.not_detected', 'info', d, 'Tried ' + SELECTORS.length + ' common selectors')];
  }
  const out: Finding[] = [];
  for (const { sel, rec } of found) {
    if (/(^|;) *k=ed25519/i.test(rec)) continue; // short keys are normal for Ed25519
    const key = /(^|;) *p=([A-Za-z0-9+/= ]*)/i.exec(rec)?.[2]?.split(' ').join('');
    if (!key) continue; // empty p= means the key was revoked
    try {
      const bytes = atob(key).length; // 2048-bit RSA is about 294 bytes, 1024-bit about 162
      if (bytes < 200) {
        out.push(f('email.dkim.weak_key', 'medium', sel + '._domainkey.' + d, 'Public key is ' + bytes + ' bytes (about 1024-bit or less)'));
      }
    } catch { /* malformed key: ignore */ }
  }
  return out;
};

// Adding a new check later = write a function above and add one line here.
export const checks: Record<string, Check> = {
  'dns': dns,
  'dns-registration': dnsRegistration,
  'email-spf': spf,
  'email-dmarc': dmarc,
  'email-dkim': dkim,
  'email-hygiene': emailHygiene,
  'web-tls': tlsBasics,
  'web-headers': webHeaders,
  'web-exposure': webExposure,
  'assets-subdomains': assetsSubdomains,
  'net-exposure': netExposure,
};