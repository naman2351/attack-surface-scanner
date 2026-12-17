import { makeDoh } from './dns';
import { checks } from './checks';
import type { Finding } from './checks';
import { KB } from './kb';
import { KB_WEB } from './kb-web';
import { KB_WIDE } from './kb-wide';
import { useCache } from './intel';
import { score } from './score';
import { QUESTIONS } from './questionnaire';
import type { Answer } from './questionnaire';
import { buildReport } from './report';
import { REGULATORY_NOTES, FRAMEWORK_NOTE } from './frameworks';
import { normalizeDomain, findApex, verifyTurnstile, hashIp } from './security';
import { handleDeep, cleanupDeep } from './deep';

export interface Env {
  DB: D1Database;
  TURNSTILE_SECRET: string;
  TURNSTILE_SITEKEY: string;
  IP_SALT: string;
  RUNNER_TOKEN?: string; 
  OPTOUT_DOMAINS?: string;
  HOURLY_LIMIT?: string;
  DAILY_LIMIT?: string;
  GLOBAL_DAILY_LIMIT?: string;
}

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  });

const ID_RE = /^[0-9a-f-]{36}$/;
const HOUR = 3600000;
const DAY = 86400000;
const STALE_MS = 60000;
const RETENTION_DAYS = 30;
const MAX_BODY = 10000;

const ALL_KB: Record<string, { title: string; risk: string; fix: string }> = { ...KB, ...KB_WEB, ...KB_WIDE };
const FALLBACK = { title: 'Finding', risk: '', fix: '' };
const withKb = (f: Finding) => ({ ...f, ...(ALL_KB[f.id] ?? FALLBACK) });

const limit = (value: string | undefined, fallback: number) => {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : fallback;
};

const optedOut = (domain: string, list: string | undefined) =>
  (list ?? '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
    .some((d) => domain === d || domain.endsWith('.' + d));

async function createScan(req: Request, env: Env): Promise<Response> {
  if (!env.TURNSTILE_SECRET || !env.IP_SALT) {
    console.error('missing config', { turnstileSecret: !!env.TURNSTILE_SECRET, ipSalt: !!env.IP_SALT, db: !!env.DB });
    return json({ error: 'The server is not configured yet.' }, 500);
  }

  const body = (await req.json().catch(() => null)) as { domain?: string; token?: string; authorized?: boolean } | null;
  const host = normalizeDomain(String(body?.domain ?? ''));
  if (!host) return json({ error: 'Enter a domain like example.com' }, 400);
  if (body?.authorized !== true) {
    return json({ error: 'Please confirm that you own this domain or have permission to scan it.' }, 400);
  }

  const ip = req.headers.get('cf-connecting-ip') ?? 'unknown';
  const human = await verifyTurnstile(env.TURNSTILE_SECRET, String(body?.token ?? ''), ip);
  if (!human) return json({ error: 'The bot check failed. Please try again.' }, 403);

  const now = Date.now();
  const ipHash = await hashIp(ip, env.IP_SALT);

  const perIp = await env.DB
    .prepare('SELECT COALESCE(SUM(created_at > ?), 0) AS hour, COUNT(*) AS day FROM scans WHERE ip_hash = ? AND created_at > ?')
    .bind(now - HOUR, ipHash, now - DAY)
    .first<{ hour: number; day: number }>();
  if ((perIp?.hour ?? 0) >= limit(env.HOURLY_LIMIT, 10) || (perIp?.day ?? 0) >= limit(env.DAILY_LIMIT, 30)) {
    return json({ error: 'You have reached the scan limit. Please try again later.' }, 429);
  }

  const all = await env.DB
    .prepare('SELECT COUNT(*) AS n FROM scans WHERE created_at > ?')
    .bind(now - DAY)
    .first<{ n: number }>();
  if ((all?.n ?? 0) >= limit(env.GLOBAL_DAILY_LIMIT, 500)) {
    return json({ error: 'Daily scan capacity reached. Please try again tomorrow.' }, 503);
  }

  const domain = await findApex(makeDoh(), host);
  if (!domain) return json({ error: 'We could not find DNS records for that domain.' }, 400);
  if (optedOut(host, env.OPTOUT_DOMAINS) || optedOut(domain, env.OPTOUT_DOMAINS)) {
    return json({ error: 'This domain has asked not to be scanned.' }, 403);
  }

  const scanId = crypto.randomUUID();
  await env.DB
    .prepare('INSERT INTO scans (id, domain, ip_hash, created_at) VALUES (?, ?, ?, ?)')
    .bind(scanId, domain, ipHash, now)
    .run();
  return json({ scanId, domain, checks: Object.keys(checks) }, 201);
}

async function runCheck(env: Env, scanId: string, name: string): Promise<Response> {
  if (!ID_RE.test(scanId) || !Object.hasOwn(checks, name)) return json({ error: 'Not found' }, 404);

  const scan = await env.DB
    .prepare('SELECT domain FROM scans WHERE id = ?')
    .bind(scanId)
    .first<{ domain: string }>();
  if (!scan) return json({ error: 'Not found' }, 404);

  const claim = await env.DB
    .prepare("INSERT OR IGNORE INTO check_results (scan_id, check_id, status, created_at) VALUES (?, ?, 'running', ?)")
    .bind(scanId, name, Date.now())
    .run();
  if (claim.meta.changes === 0) return json({ status: 'already_run' });

  let findings: Finding[] = [];
  let error: string | null = null;
  try {
    useCache(env.DB);
    findings = await checks[name](scan.domain, makeDoh());
  } catch (e) {
    error = e instanceof Error ? e.message.slice(0, 200) : 'unknown error';
    console.error('check failed', name, error);
  }

  await env.DB
    .prepare('UPDATE check_results SET status = ?, findings = ?, error = ? WHERE scan_id = ? AND check_id = ?')
    .bind(error ? 'error' : 'ok', JSON.stringify(findings), error, scanId, name)
    .run();
  return json({ status: error ? 'error' : 'ok' });
}

async function saveQuestionnaire(req: Request, env: Env, scanId: string): Promise<Response> {
  if (!ID_RE.test(scanId)) return json({ error: 'Not found' }, 404);
  if (Number(req.headers.get('content-length') ?? 0) > MAX_BODY) return json({ error: 'Request too large' }, 413);

  const scan = await env.DB.prepare('SELECT id FROM scans WHERE id = ?').bind(scanId).first();
  if (!scan) return json({ error: 'Not found' }, 404);

  const body = (await req.json().catch(() => null)) as { answers?: Record<string, string> } | null;
  const clean: Record<string, Answer> = {};
  for (const q of QUESTIONS) {
    const value = body?.answers?.[q.id];
    if (value === 'yes' || value === 'no' || value === 'unsure') clean[q.id] = value;
  }

  await env.DB
    .prepare('INSERT OR REPLACE INTO questionnaires (scan_id, answers, updated_at) VALUES (?, ?, ?)')
    .bind(scanId, JSON.stringify(clean), Date.now())
    .run();
  return json({ saved: Object.keys(clean).length });
}

async function getScan(env: Env, scanId: string): Promise<Response> {
  if (!ID_RE.test(scanId)) return json({ error: 'Report not found' }, 404);

  const scan = await env.DB
    .prepare('SELECT id, domain, created_at FROM scans WHERE id = ?')
    .bind(scanId)
    .first<{ id: string; domain: string; created_at: number }>();
  if (!scan) return json({ error: 'Report not found' }, 404);

  const { results } = await env.DB
    .prepare('SELECT check_id, status, findings, created_at FROM check_results WHERE scan_id = ?')
    .bind(scanId)
    .all<{ check_id: string; status: string; findings: string | null; created_at: number }>();

  const total = Object.keys(checks).length;
  const now = Date.now();
  const findings: Finding[] = [];
  const failed: string[] = [];
  let done = 0;

  for (const r of results) {
    if (r.status === 'ok') {
      done++;
      findings.push(...(JSON.parse(r.findings ?? '[]') as Finding[]));
    } else if (r.status === 'error' || (r.status === 'running' && now - r.created_at > STALE_MS)) {
      done++;
      failed.push(r.check_id);
    }
  }

  const header = { id: scan.id, domain: scan.domain, createdAt: scan.created_at };
  if (done < total) return json({ scan: header, complete: false, done, total, failed });

  const explained = findings.map(withKb);
  const result = score(findings);
  const row = await env.DB
    .prepare('SELECT answers FROM questionnaires WHERE scan_id = ?')
    .bind(scanId)
    .first<{ answers: string }>();
  const answers = row ? (JSON.parse(row.answers) as Record<string, Answer>) : null;
  const report = buildReport({ domain: scan.domain, findings: explained, failed, answers, result });

  return json({
    scan: header,
    complete: true,
    done,
    total,
    failed,
    ...result,
    findings: explained,
    answers,
    questions: QUESTIONS.map((q) => ({ id: q.id, text: q.text })),
    ...report,
    regulatory: REGULATORY_NOTES,
    frameworkNote: FRAMEWORK_NOTE,
    coverage: { surfacesChecked: 6, surfacesTotal: 12 },
  });
}

async function cleanup(env: Env): Promise<void> {
  const cutoff = Date.now() - RETENTION_DAYS * DAY;
  await env.DB.batch([
    env.DB.prepare('DELETE FROM check_results WHERE scan_id IN (SELECT id FROM scans WHERE created_at < ?)').bind(cutoff),
    env.DB.prepare('DELETE FROM questionnaires WHERE scan_id IN (SELECT id FROM scans WHERE created_at < ?)').bind(cutoff),
    env.DB.prepare('DELETE FROM scans WHERE created_at < ?').bind(cutoff),
    env.DB.prepare('DELETE FROM intel_cache WHERE expires_at < ?').bind(Date.now()),
  ]);
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    const parts = url.pathname.split('/').filter(Boolean);
    try {
      if (url.pathname === '/api/config' && req.method === 'GET') {
        return json({ siteKey: env.TURNSTILE_SITEKEY });
      }
      if (url.pathname === '/api/scans' && req.method === 'POST') {
        return await createScan(req, env);
      }
      if (parts[0] === 'api' && parts[1] === 'scans' && parts.length === 3 && req.method === 'GET') {
        return await getScan(env, parts[2]);
      }
      if (parts[0] === 'api' && parts[1] === 'scans' && parts[3] === 'checks' && parts.length === 5 && req.method === 'POST') {
        return await runCheck(env, parts[2], parts[4]);
      }
      if (parts[0] === 'api' && parts[1] === 'scans' && parts[3] === 'questionnaire' && parts.length === 4 && req.method === 'PUT') {
        return await saveQuestionnaire(req, env, parts[2]);
      }
      const deep = await handleDeep(req, env, url, parts);
      if (deep) return deep;
    } catch (e) {
      console.error('request failed', e instanceof Error ? e.message : e);
      return json({ error: 'Something went wrong. Please try again.' }, 502);
    }
    return json({ error: 'Not found' }, 404);
  },

  async scheduled(_event: unknown, env: Env, ctx: { waitUntil(promise: Promise<unknown>): void }) {
    ctx.waitUntil(Promise.all([cleanup(env), cleanupDeep(env)]));
  },
};