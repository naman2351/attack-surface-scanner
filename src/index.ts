import { makeDoh } from './dns';
import type { Doh } from './dns';
import { checks } from './checks';
import { KB } from './kb';

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  });

const BLOCKED = ['.local', '.localhost', '.internal', '.lan', '.home', '.corp', '.intranet', '.test', '.invalid', '.example', '.onion', '.arpa'];
const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD = /^[a-z][a-z0-9-]{1,62}$/;

function normalizeDomain(input: string): string | null {
  let raw = input.trim().toLowerCase();
  if (raw.endsWith('.')) raw = raw.slice(0, -1);
  if (!raw || raw.length > 253) return null;
  let u: URL;
  try {
    u = new URL('http://' + raw);
  } catch {
    return null;
  }
  if (u.pathname !== '/' || u.search || u.hash || u.username || u.password || u.port) return null;
  const host = u.hostname;
  const labels = host.split('.');
  if (labels.length < 2 || labels.length > 10) return null;
  if (!labels.slice(0, -1).every((l) => LABEL.test(l)) || !TLD.test(labels[labels.length - 1])) return null;
  if (BLOCKED.some((s) => host.endsWith(s))) return null;
  return host;
}

async function findApex(doh: Doh, host: string): Promise<string | null> {
  const labels = host.split('.');
  for (let i = 0; i <= labels.length - 2 && i < 4; i++) {
    const candidate = labels.slice(i).join('.');
    if ((await doh(candidate, 'NS')).some((a) => a.type === 2)) return candidate;
  }
  return null;
}

export default {
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);

    if (url.pathname === '/api/checks' && req.method === 'GET') {
      return json({ checks: Object.keys(checks) });
    }

    if (url.pathname === '/api/check' && req.method === 'POST') {
      const body = (await req.json().catch(() => null)) as { domain?: string; check?: string } | null;
      const host = normalizeDomain(String(body?.domain ?? ''));
      const run = Object.hasOwn(checks, String(body?.check)) ? checks[String(body?.check)] : undefined;
      if (!host) return json({ error: 'Enter a domain like example.com' }, 400);
      if (!run) return json({ error: 'Unknown check' }, 400);

      try {
        const doh = makeDoh();
        const domain = await findApex(doh, host);
        if (!domain) return json({ error: 'We could not find DNS records for that domain.' }, 400);
        const findings = await run(domain, doh);
        const fallback = { title: 'Finding', risk: '', fix: '' };
        return json({ domain, findings: findings.map((x) => ({ ...x, ...(KB[x.id] ?? fallback) })) });
      } catch (e) {
        console.error('check failed', e instanceof Error ? e.message : e);
        return json({ error: 'The lookup failed. Please try again.' }, 502);
      }
    }

    return json({ error: 'Not found' }, 404);
  },
};