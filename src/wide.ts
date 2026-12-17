import { txtValues } from './dns';
import type { Doh } from './dns';
import { makeSafeFetch, readLimited } from './safe-fetch';
import { ctSubdomains, rdapDomain, internetDb } from './intel';
import type { Check, Finding, Severity } from './checks';

const f = (id: string, severity: Severity, target: string, evidence = ''): Finding =>
  ({ id, severity, target, evidence });

const MAX_RESOLVE = 30;
const NONPROD = ['dev', 'staging', 'stage', 'test', 'qa', 'uat', 'admin', 'internal', 'vpn', 'jenkins', 'git', 'gitlab', 'grafana', 'kibana', 'phpmyadmin'];

export const assetsSubdomains: Check = async (d, doh) => {
  const names = await ctSubdomains(d);
  if (names === null) {
    return [f('assets.source_unavailable', 'info', d, 'No certificate log source answered')];
  }
  if (names.length === 0) return [];

  const batch = names.slice(0, MAX_RESOLVE);
  const looked = await Promise.all(
    batch.map(async (name) => {
      try {
        return { name, answers: await doh(name, 'A') };
      } catch {
        return { name, answers: null };
      }
    }),
  );

  const out: Finding[] = [];
  const live: string[] = [];
  for (const { name, answers } of looked) {
    if (!answers) continue;
    if (answers.some((r) => r.type === 1)) {
      live.push(name);
      continue;
    }
    const cnames = answers.filter((r) => r.type === 5);
    if (cnames.length > 0 && answers.rcode === 3) {
      const target = cnames[cnames.length - 1].data.replace(/\.$/, '');
      out.push(f('assets.dangling_cname', 'high', name, 'CNAME points to ' + target + ', which does not exist'));
    }
  }

  const nonprod = live.filter((name) => {
    const first = name.slice(0, name.length - d.length - 1).split('.')[0];
    return NONPROD.some((p) => first === p || first.startsWith(p + '-'));
  });
  if (nonprod.length > 0) {
    out.push(f('assets.nonprod_host', 'low', nonprod[0], nonprod.slice(0, 8).join(', ')));
  }

  const note = names.length > batch.length ? ' Only the first ' + batch.length + ' were checked.' : '';
  out.push(
    f(
      'assets.inventory',
      'info',
      d,
      names.length + ' subdomain' + (names.length === 1 ? '' : 's') + ' in certificate logs, ' + live.length + ' resolving.' + note + ' ' + names.slice(0, 25).join(', ') + (names.length > 25 ? ', and ' + (names.length - 25) + ' more' : ''),
    ),
  );
  return out;
};

export const dnsRegistration: Check = async (d) => {
  const r = await rdapDomain(d);
  if (!r) return [f('dns.rdap_unavailable', 'info', d, 'No registration data could be retrieved for this domain ending')];

  const out: Finding[] = [];
  if (r.expires !== null) {
    const days = Math.floor((r.expires - Date.now()) / 86400000);
    const when = new Date(r.expires).toISOString().slice(0, 10);
    if (days < 0) out.push(f('dns.domain.expiring', 'critical', d, 'Registration expired on ' + when));
    else if (days <= 30) out.push(f('dns.domain.expiring', 'high', d, 'Expires on ' + when + ' (' + days + ' days)'));
    else if (days <= 60) out.push(f('dns.domain.expiring', 'medium', d, 'Expires on ' + when + ' (' + days + ' days)'));
  }
  if (r.statuses.length > 0 && !r.statuses.some((s) => s.includes('transfer prohibited'))) {
    out.push(f('dns.domain.no_lock', 'low', d, 'Registry status: ' + r.statuses.slice(0, 5).join(', ')));
  }
  return out;
};

const isSpf = (v: string) => /^v=spf1( |$)/i.test(v);

const spfTargets = (terms: string[]) =>
  terms
    .map((t) => t.replace(/^[+~?-]/, ''))
    .map((t) => (t.startsWith('include:') ? t.slice(8) : t.startsWith('redirect=') ? t.slice(9) : ''))
    .filter((t) => t && !t.includes('%'));

function parseTags(record: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of record.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
  }
  return out;
}

function parsePolicy(text: string) {
  const mx: string[] = [];
  let mode = '';
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    const i = line.indexOf(':');
    if (i < 1) continue;
    const key = line.slice(0, i).trim().toLowerCase();
    const value = line.slice(i + 1).trim().toLowerCase();
    if (key === 'mode') mode = value;
    else if (key === 'mx') mx.push(value);
  }
  return { mode, mx };
}

function mxMatches(pattern: string, host: string): boolean {
  if (!pattern.startsWith('*.')) return host === pattern;
  const suffix = pattern.slice(1);
  return host.length > suffix.length && host.endsWith(suffix) && !host.slice(0, host.length - suffix.length).includes('.');
}

async function checkMtaSts(d: string, doh: Doh, mxHosts: string[]): Promise<Finding[]> {
  const host = 'mta-sts.' + d;
  const url = 'https://' + host + '/.well-known/mta-sts.txt';
  const [a, aaaa] = await Promise.all([doh(host, 'A'), doh(host, 'AAAA')]);
  if (!a.some((r) => r.type === 1) && !aaaa.some((r) => r.type === 28)) {
    return [f('email.mtasts.fetch_failed', 'medium', url, host + ' has no address record')];
  }

  let text = '';
  try {
    const { res } = await makeSafeFetch(doh)(url, { follow: false, timeoutMs: 5000 });
    if (res.status !== 200) {
      void res.body?.cancel();
      return [f('email.mtasts.fetch_failed', 'medium', url, 'The policy file answered with HTTP ' + res.status)];
    }
    text = new TextDecoder().decode(await readLimited(res, 4096));
  } catch (e) {
    if (e instanceof Error && e.message.startsWith('blocked')) return [];
    return [f('email.mtasts.fetch_failed', 'medium', url, 'The policy file could not be fetched over HTTPS')];
  }

  const p = parsePolicy(text);
  const out: Finding[] = [];
  if (p.mode !== 'enforce') out.push(f('email.mtasts.not_enforcing', 'low', url, 'mode: ' + (p.mode || 'missing')));
  const unlisted = mxHosts.filter((h) => !p.mx.some((pattern) => mxMatches(pattern, h)));
  if (p.mx.length > 0 && unlisted.length > 0) {
    out.push(f('email.mtasts.mx_mismatch', 'medium', url, 'Not covered by the policy: ' + unlisted.join(', ')));
  }
  return out;
}

export const emailHygiene: Check = async (d, doh) => {
  const mxAnswers = await doh(d, 'MX');
  const hosts = mxAnswers
    .filter((a) => a.type === 15)
    .map((a) => (a.data.trim().split(' ')[1] ?? '').replace(/\.$/, '').toLowerCase())
    .filter(Boolean);
  if (hosts.length === 0) return [];

  const out: Finding[] = [];
  if (hosts.length === 1) out.push(f('email.mx.single', 'low', d, 'Only ' + hosts[0] + ' is listed'));

  for (const host of hosts.slice(0, 5)) {
    const [a, aaaa] = await Promise.all([doh(host, 'A'), doh(host, 'AAAA')]);
    if (a.some((r) => r.type === 5)) out.push(f('email.mx.cname', 'low', d, host + ' is an alias, not a real host'));
    if (!a.some((r) => r.type === 1) && !aaaa.some((r) => r.type === 28)) {
      out.push(f('email.mx.unresolvable', 'medium', d, host + ' has no address record'));
    }
  }

  const spf = txtValues(await doh(d, 'TXT')).find(isSpf);
  if (spf) {
    const terms = spf.toLowerCase().split(' ').filter(Boolean).slice(1);
    if (terms.some((t) => /^(ptr)([:/]|$)/.test(t.replace(/^[+~?-]/, '')))) out.push(f('email.spf.ptr', 'low', d, spf));
    const seen = new Set<string>([d]);
    const queue = spfTargets(terms);
    let checked = 0;
    while (queue.length > 0 && checked < 10) {
      const target = queue.shift() as string;
      if (seen.has(target)) continue;
      seen.add(target);
      checked++;
      const record = txtValues(await doh(target, 'TXT')).find(isSpf);
      if (!record) {
        out.push(f('email.spf.broken_include', 'medium', d, target + ' has no SPF record'));
        continue;
      }
      queue.push(...spfTargets(record.toLowerCase().split(' ').filter(Boolean).slice(1)));
    }
  }

  const dmarc = txtValues(await doh('_dmarc.' + d, 'TXT')).find((v) => /^v=dmarc1/i.test(v));
  if (dmarc) {
    const tags = parseTags(dmarc);
    const p = (tags.p ?? '').toLowerCase();
    if ((p === 'reject' || p === 'quarantine') && (tags.sp ?? '').toLowerCase() === 'none') {
      out.push(f('email.dmarc.subdomain_none', 'low', d, dmarc));
    }
  }

  const hasSts = txtValues(await doh('_mta-sts.' + d, 'TXT')).some((v) => /^v=stsv1/i.test(v));
  if (hasSts) {
    const hasRpt = txtValues(await doh('_smtp._tls.' + d, 'TXT')).some((v) => /^v=tlsrptv1/i.test(v));
    if (!hasRpt) out.push(f('email.tlsrpt.missing', 'info', d, 'No TLS-RPT record'));
    out.push(...(await checkMtaSts(d, doh, hosts)));
  }
  return out;
};

const RISKY: Record<number, { name: string; severity: Severity }> = {
  21: { name: 'FTP', severity: 'medium' },
  23: { name: 'Telnet', severity: 'high' },
  445: { name: 'SMB file sharing', severity: 'high' },
  1433: { name: 'SQL Server', severity: 'high' },
  2375: { name: 'Docker API', severity: 'critical' },
  3306: { name: 'MySQL', severity: 'high' },
  3389: { name: 'Remote Desktop', severity: 'high' },
  5432: { name: 'PostgreSQL', severity: 'high' },
  5900: { name: 'VNC', severity: 'high' },
  6379: { name: 'Redis', severity: 'high' },
  9200: { name: 'Elasticsearch', severity: 'high' },
  11211: { name: 'Memcached', severity: 'high' },
  27017: { name: 'MongoDB', severity: 'high' },
};

export const netExposure: Check = async (d, doh) => {
  const ips = new Set<string>();
  for (const host of [d, 'www.' + d]) {
    const answers = await doh(host, 'A');
    answers.filter((r) => r.type === 1).forEach((r) => ips.add(r.data));
  }
  const list = [...ips].slice(0, 6);
  if (list.length === 0) return [];

  const results = await Promise.all(list.map(async (ip) => ({ ip, db: await internetDb(ip) })));
  const out: Finding[] = [];
  let answered = 0;
  for (const { ip, db } of results) {
    if (!db) continue;
    answered++;
    if (db.tags.includes('cdn')) continue;
    for (const port of db.ports) {
      const risky = RISKY[port];
      if (risky) {
        out.push(f('net.exposed_service', risky.severity, ip + ':' + port, risky.name + ' reported open by Shodan InternetDB, whose data is refreshed weekly'));
      }
    }
    if (db.vulns.length > 0) {
      out.push(f('net.known_vulns', 'medium', ip, db.vulns.length + ' CVE' + (db.vulns.length === 1 ? '' : 's') + ' associated: ' + db.vulns.slice(0, 8).join(', ')));
    }
  }
  if (answered === 0) out.push(f('net.source_unavailable', 'info', d, 'The exposure data source did not answer'));
  return out;
};