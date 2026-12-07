import { makeSafeFetch, readLimited } from './safe-fetch';
import type { SafeFetch, FetchOptions } from './safe-fetch';
import type { Doh } from './dns';
import type { Check, Finding, Severity } from './checks';

const f = (id: string, severity: Severity, target: string, evidence = ''): Finding =>
  ({ id, severity, target, evidence });

const guard = (run: Check): Check => async (d, doh) => {
  try {
    return await run(d, doh);
  } catch (e) {
    if (e instanceof Error && e.message.startsWith('blocked')) return [];
    throw e;
  }
};

async function attempt(sf: SafeFetch, url: string, opts: FetchOptions = {}) {
  try {
    return await sf(url, opts);
  } catch (e) {
    if (e instanceof Error && e.message.startsWith('blocked')) throw e;
    return null;
  }
}

async function siteHost(doh: Doh, d: string): Promise<string | null> {
  for (const h of [d, 'www.' + d]) {
    const [a, aaaa] = await Promise.all([doh(h, 'A'), doh(h, 'AAAA')]);
    if (a.some((r) => r.type === 1) || aaaa.some((r) => r.type === 28)) return h;
  }
  return null;
}

export const tlsBasics: Check = guard(async (d, doh) => {
  const host = await siteHost(doh, d);
  if (!host) return [];
  const sf = makeSafeFetch(doh);
  const https = await attempt(sf, 'https://' + host + '/');
  const http = await attempt(sf, 'http://' + host + '/');
  void https?.res.body?.cancel();
  void http?.res.body?.cancel();

  if (!https && !http) return [];
  if (!https && http) {
    return [f('tls.https.unavailable', 'high', host, 'No trusted HTTPS connection; plain HTTP answered with status ' + http.res.status)];
  }

  const out: Finding[] = [];
  if (https && https.url.protocol !== 'https:') {
    out.push(f('tls.https.downgrade', 'medium', host, 'An HTTPS request ended up on ' + https.url.origin));
  }
  if (https && http && http.url.protocol !== 'https:' && http.res.status < 400) {
    out.push(f('tls.http.no_redirect', 'medium', http.url.origin, 'HTTP answered with status ' + http.res.status + ' and did not move to HTTPS'));
  }
  return out;
});

export const webHeaders: Check = guard(async (d, doh) => {
  const host = await siteHost(doh, d);
  if (!host) return [];
  const sf = makeSafeFetch(doh);
  const home = await attempt(sf, 'https://' + host + '/', { headers: { origin: 'https://example.org' } });
  if (!home) return [];
  const { res, url } = home;
  void res.body?.cancel();
  const target = url.origin;

  if (res.status >= 400) return [f('web.homepage.blocked', 'info', target, 'Homepage answered with HTTP ' + res.status)];
  if (url.protocol !== 'https:') return [];

  const h = res.headers;
  const out: Finding[] = [];

  const hsts = h.get('strict-transport-security');
  if (!hsts) {
    out.push(f('web.hsts.missing', 'medium', target, 'No Strict-Transport-Security header'));
  } else {
    const part = hsts.toLowerCase().split(';').map((s) => s.trim()).find((s) => s.startsWith('max-age='));
    const age = part ? Number(part.slice(8)) : 0;
    if (!(age >= 15552000)) out.push(f('web.hsts.weak', 'low', target, hsts));
  }

  const csp = h.get('content-security-policy');
  if (!csp) out.push(f('web.csp.missing', 'medium', target, 'No Content-Security-Policy header'));

  if ((h.get('x-content-type-options') ?? '').toLowerCase() !== 'nosniff') {
    out.push(f('web.nosniff.missing', 'low', target, 'No X-Content-Type-Options: nosniff header'));
  }

  const framed = (h.get('x-frame-options') ?? '') !== '' || (csp ?? '').toLowerCase().includes('frame-ancestors');
  if (!framed) out.push(f('web.framing.missing', 'low', target, 'No X-Frame-Options or frame-ancestors rule'));

  const banner = [h.get('server'), h.get('x-powered-by')].filter(Boolean).join(' ');
  if (/[0-9]+[.][0-9]/.test(banner)) out.push(f('web.server.version_disclosure', 'low', target, banner.slice(0, 100)));

  const cookies: string[] = (h as unknown as { getSetCookie?: () => string[] }).getSetCookie?.() ?? [];
  const lacks = (flag: string) =>
    cookies.filter((c) => !c.toLowerCase().split(';').some((p) => p.trim() === flag));
  const names = (list: string[]) => list.map((c) => c.split('=')[0].trim()).slice(0, 5).join(', ');
  const noSecure = lacks('secure');
  const noHttpOnly = lacks('httponly');
  if (noSecure.length) out.push(f('web.cookie.no_secure', 'medium', target, 'Cookies without Secure: ' + names(noSecure)));
  if (noHttpOnly.length) out.push(f('web.cookie.no_httponly', 'low', target, 'Cookies without HttpOnly: ' + names(noHttpOnly)));

  if (h.get('access-control-allow-origin') === 'https://example.org') {
    const creds = (h.get('access-control-allow-credentials') ?? '').toLowerCase() === 'true';
    out.push(f('web.cors.reflects_origin', creds ? 'high' : 'low', target, creds ? 'Reflects any Origin and allows credentials' : 'Reflects any Origin'));
  }
  return out;
});

interface Probe {
  path: string;
  id: string;
  severity: Severity;
  match: (bytes: Uint8Array, text: string) => boolean;
}

const sqlLike = (_b: Uint8Array, t: string) => t.includes('CREATE TABLE') || t.includes('INSERT INTO');

const PROBES: Probe[] = [
  { path: '/.git/HEAD', id: 'web.exposed.git', severity: 'critical', match: (_b, t) => t.startsWith('ref: refs/') },
  { path: '/.env', id: 'web.exposed.env', severity: 'critical', match: (_b, t) => !t.toLowerCase().includes('<html') && /^[A-Z][A-Z0-9_]{2,}=.+/m.test(t) },
  { path: '/wp-config.php.bak', id: 'web.exposed.backup', severity: 'critical', match: (_b, t) => t.includes('DB_PASSWORD') },
  { path: '/backup.sql', id: 'web.exposed.backup', severity: 'critical', match: sqlLike },
  { path: '/dump.sql', id: 'web.exposed.backup', severity: 'critical', match: sqlLike },
  { path: '/backup.zip', id: 'web.exposed.backup', severity: 'high', match: (b) => b[0] === 0x50 && b[1] === 0x4b },
  { path: '/phpinfo.php', id: 'web.exposed.phpinfo', severity: 'high', match: (_b, t) => t.includes('phpinfo()') || t.includes('PHP Version') },
  { path: '/server-status', id: 'web.exposed.server_status', severity: 'medium', match: (_b, t) => t.includes('Apache Server Status') },
  { path: '/.DS_Store', id: 'web.exposed.ds_store', severity: 'low', match: (b) => b[4] === 0x42 && b[5] === 0x75 && b[6] === 0x64 && b[7] === 0x31 },
];

export const webExposure: Check = guard(async (d, doh) => {
  const host = await siteHost(doh, d);
  if (!host) return [];
  const sf = makeSafeFetch(doh);
  const home = (await attempt(sf, 'https://' + host + '/')) ?? (await attempt(sf, 'http://' + host + '/'));
  if (!home) return [];
  void home.res.body?.cancel();
  const origin = home.url.origin;

  const hits = await Promise.all(
    PROBES.map(async (p) => {
      try {
        const { res } = await sf(origin + p.path, { follow: false, timeoutMs: 4000, headers: { range: 'bytes=0-2047' } });
        if (res.status !== 200 && res.status !== 206) {
          void res.body?.cancel();
          return null;
        }
        const bytes = await readLimited(res, 2048);
        const text = new TextDecoder().decode(bytes);
        return p.match(bytes, text) ? f(p.id, p.severity, origin + p.path, 'Publicly readable (HTTP ' + res.status + ')') : null;
      } catch {
        return null;
      }
    }),
  );
  const out = hits.filter((x): x is Finding => x !== null);

  const sec = await attempt(sf, origin + '/.well-known/security.txt');
  let hasSecurityTxt = false;
  if (sec && sec.res.status === 200) {
    const bytes = await readLimited(sec.res, 2048);
    hasSecurityTxt = new TextDecoder().decode(bytes).toLowerCase().includes('contact:');
  } else {
    void sec?.res.body?.cancel();
  }
  if (!hasSecurityTxt) out.push(f('web.securitytxt.missing', 'info', origin, 'No security.txt with a Contact field'));
  return out;
});