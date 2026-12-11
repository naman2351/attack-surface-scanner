import { makeDoh, txtValues } from './dns';
import { normalizeDomain, verifyTurnstile } from './security';
import type { Env } from './index';

const RECORD_PREFIX = '_attack-surface-verify.';
const VALUE_PREFIX = 'attack-surface-verify=';
const DAY = 86400000;
const MIN_VERIFY_GAP_MS = 10000;
const STALE_RUNNING_MS = 45 * 60000;
const MAX_HOSTS = 10;
const MAX_JOBS_PER_DAY = 5;
const MAX_QUEUED = 20;
const MAX_DOMAINS_PER_DAY = 100;
const MAX_ASSETS = 30;
const MAX_FINDINGS = 200;
const MAX_RESULT_BYTES = 1000000;
const JOB_RETENTION_DAYS = 30;
const DOMAIN_RETENTION_DAYS = 90;
const ID_RE = /^[0-9a-f-]{36}$/;
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const CONFIDENCES = ['confirmed', 'likely', 'possible'];
const SOURCES = ['httpx', 'nuclei'];

interface DomainRow {
  id: string;
  domain: string;
  token: string;
  owner_key_hash: string;
  status: string;
  verified_at: number | null;
  last_check_at: number | null;
}

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  });

const clip = (value: unknown, max: number) => String(value ?? '').slice(0, max);

const randomHex = (bytes: number) => {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return [...buf].map((b) => b.toString(16).padStart(2, '0')).join('');
};

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function safeEqual(a: string, b: string): Promise<boolean> {
  const [ha, hb] = await Promise.all([sha256Hex(a), sha256Hex(b)]);
  let diff = 0;
  for (let i = 0; i < ha.length; i++) diff |= ha.charCodeAt(i) ^ hb.charCodeAt(i);
  return diff === 0;
}

const optedOut = (domain: string, list: string | undefined) =>
  (list ?? '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
    .some((d) => domain === d || domain.endsWith('.' + d));

function hostOf(value: string): string | null {
  try {
    return new URL(value.includes('://') ? value : 'http://' + value).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function buildScope(domain: string, extra: unknown): string[] | null {
  const scope = new Set<string>([domain]);
  if (!domain.startsWith('www.')) scope.add('www.' + domain);
  if (extra !== undefined && extra !== null) {
    if (!Array.isArray(extra) || extra.length > MAX_HOSTS) return null;
    for (const item of extra) {
      const host = normalizeDomain(String(item));
      if (!host || !(host === domain || host.endsWith('.' + domain))) return null;
      scope.add(host);
    }
  }
  return [...scope];
}

async function proofPresent(domain: string, token: string): Promise<boolean> {
  try {
    const answers = await makeDoh()(RECORD_PREFIX + domain, 'TXT');
    return txtValues(answers).some((v) => v.trim() === VALUE_PREFIX + token);
  } catch {
    return false;
  }
}

const getDomain = (env: Env, id: string) =>
  env.DB
    .prepare('SELECT id, domain, token, owner_key_hash, status, verified_at, last_check_at FROM domains WHERE id = ?')
    .bind(id)
    .first<DomainRow>();

async function ownerOk(row: DomainRow, key: string): Promise<boolean> {
  if (!key || key.length > 200) return false;
  return safeEqual(await sha256Hex(key), row.owner_key_hash);
}

async function createDomain(req: Request, env: Env): Promise<Response> {
  if (!env.TURNSTILE_SECRET) return json({ error: 'The server is not configured yet.' }, 500);
  const body = (await req.json().catch(() => null)) as { domain?: string; token?: string } | null;
  const domain = normalizeDomain(String(body?.domain ?? ''));
  if (!domain) return json({ error: 'Enter a domain like example.com' }, 400);

  const ip = req.headers.get('cf-connecting-ip') ?? 'unknown';
  const human = await verifyTurnstile(env.TURNSTILE_SECRET, String(body?.token ?? ''), ip);
  if (!human) return json({ error: 'The bot check failed. Please try again.' }, 403);

  const recent = await env.DB
    .prepare('SELECT COUNT(*) AS n FROM domains WHERE created_at > ?')
    .bind(Date.now() - DAY)
    .first<{ n: number }>();
  if ((recent?.n ?? 0) >= MAX_DOMAINS_PER_DAY) {
    return json({ error: 'Too many verification requests today. Please try again tomorrow.' }, 503);
  }

  const id = crypto.randomUUID();
  const token = randomHex(16);
  const ownerKey = randomHex(24);
  await env.DB
    .prepare('INSERT INTO domains (id, domain, token, owner_key_hash, created_at) VALUES (?, ?, ?, ?, ?)')
    .bind(id, domain, token, await sha256Hex(ownerKey), Date.now())
    .run();

  return json(
    {
      domainId: id,
      domain,
      ownerKey,
      record: { type: 'TXT', name: RECORD_PREFIX + domain, value: VALUE_PREFIX + token },
    },
    201,
  );
}

async function verifyDomain(req: Request, env: Env, id: string): Promise<Response> {
  if (!ID_RE.test(id)) return json({ error: 'Not found' }, 404);
  const body = (await req.json().catch(() => null)) as { ownerKey?: string } | null;
  const row = await getDomain(env, id);
  if (!row || !(await ownerOk(row, String(body?.ownerKey ?? '')))) return json({ error: 'Not found' }, 404);

  const now = Date.now();
  if (row.last_check_at && now - row.last_check_at < MIN_VERIFY_GAP_MS) {
    return json({ error: 'Please wait a few seconds between checks.' }, 429);
  }

  const found = await proofPresent(row.domain, row.token);
  await env.DB
    .prepare('UPDATE domains SET last_check_at = ?, status = ?, verified_at = ? WHERE id = ?')
    .bind(now, found ? 'verified' : row.status, found ? now : row.verified_at, id)
    .run();

  return json({
    verified: found,
    message: found
      ? 'Ownership proven. You can queue a deep scan.'
      : 'The record was not found yet. DNS changes can take a few minutes, so wait and try again.',
  });
}

async function createJob(req: Request, env: Env, id: string): Promise<Response> {
  if (!ID_RE.test(id)) return json({ error: 'Not found' }, 404);
  const body = (await req.json().catch(() => null)) as { ownerKey?: string; hosts?: unknown; authorized?: boolean } | null;
  const row = await getDomain(env, id);
  if (!row || !(await ownerOk(row, String(body?.ownerKey ?? '')))) return json({ error: 'Not found' }, 404);

  if (body?.authorized !== true) {
    return json({ error: 'Please confirm that you are authorized to test these hosts.' }, 400);
  }
  if (optedOut(row.domain, env.OPTOUT_DOMAINS)) {
    return json({ error: 'This domain has asked not to be scanned.' }, 403);
  }
  if (!(await proofPresent(row.domain, row.token))) {
    return json({ error: 'The verification record was not found. Add it and check verification first.' }, 403);
  }

  const scope = buildScope(row.domain, body?.hosts);
  if (!scope) {
    return json({ error: 'Extra hosts must be subdomains of ' + row.domain + ', at most ' + MAX_HOSTS + ' of them.' }, 400);
  }

  const now = Date.now();
  const counts = await env.DB
    .prepare("SELECT SUM(status IN ('queued', 'running')) AS active, SUM(created_at > ?) AS today FROM deep_jobs WHERE domain_id = ?")
    .bind(now - DAY, id)
    .first<{ active: number | null; today: number | null }>();
  if ((counts?.active ?? 0) > 0) return json({ error: 'A deep scan for this domain is already queued or running.' }, 409);
  if ((counts?.today ?? 0) >= MAX_JOBS_PER_DAY) return json({ error: 'The daily deep scan limit for this domain was reached.' }, 429);

  const queued = await env.DB
    .prepare("SELECT COUNT(*) AS n FROM deep_jobs WHERE status = 'queued'")
    .first<{ n: number }>();
  if ((queued?.n ?? 0) >= MAX_QUEUED) return json({ error: 'The scan queue is full. Please try again later.' }, 503);

  const jobId = crypto.randomUUID();
  await env.DB.batch([
    env.DB.prepare("UPDATE domains SET status = 'verified', verified_at = ? WHERE id = ?").bind(now, id),
    env.DB
      .prepare('INSERT INTO deep_jobs (id, domain_id, domain, scope, created_at) VALUES (?, ?, ?, ?, ?)')
      .bind(jobId, id, row.domain, JSON.stringify(scope), now),
  ]);
  return json({ jobId, scope, status: 'queued' }, 201);
}

async function listJobs(req: Request, env: Env, id: string): Promise<Response> {
  if (!ID_RE.test(id)) return json({ error: 'Not found' }, 404);
  const row = await getDomain(env, id);
  if (!row || !(await ownerOk(row, req.headers.get('x-owner-key') ?? ''))) return json({ error: 'Not found' }, 404);
  const { results } = await env.DB
    .prepare('SELECT id, status, created_at, finished_at FROM deep_jobs WHERE domain_id = ? ORDER BY created_at DESC LIMIT 20')
    .bind(id)
    .all();
  return json({ jobs: results });
}

async function getJob(env: Env, id: string): Promise<Response> {
  if (!ID_RE.test(id)) return json({ error: 'Report not found' }, 404);
  const job = await env.DB
    .prepare('SELECT id, domain, scope, status, assets, findings, error, created_at, started_at, finished_at FROM deep_jobs WHERE id = ?')
    .bind(id)
    .first<{
      id: string;
      domain: string;
      scope: string;
      status: string;
      assets: string | null;
      findings: string | null;
      error: string | null;
      created_at: number;
      started_at: number | null;
      finished_at: number | null;
    }>();
  if (!job) return json({ error: 'Report not found' }, 404);
  return json({
    job: {
      id: job.id,
      domain: job.domain,
      status: job.status,
      error: job.error,
      createdAt: job.created_at,
      startedAt: job.started_at,
      finishedAt: job.finished_at,
      scope: JSON.parse(job.scope),
    },
    assets: JSON.parse(job.assets ?? '[]'),
    findings: JSON.parse(job.findings ?? '[]'),
  });
}

async function runnerAuthorized(req: Request, env: Env): Promise<boolean> {
  const header = req.headers.get('authorization') ?? '';
  if (!env.RUNNER_TOKEN || !header.startsWith('Bearer ')) return false;
  return safeEqual(header.slice(7), env.RUNNER_TOKEN);
}

async function claimJob(req: Request, env: Env): Promise<Response> {
  const now = Date.now();
  await env.DB
    .prepare("UPDATE deep_jobs SET status = 'failed', error = 'The runner timed out', finished_at = ? WHERE status = 'running' AND started_at < ?")
    .bind(now, now - STALE_RUNNING_MS)
    .run();

  const body = (await req.json().catch(() => null)) as { runner?: string } | null;
  const runner = clip(body?.runner ?? 'runner', 60);

  for (let attempt = 0; attempt < 3; attempt++) {
    const next = await env.DB
      .prepare("SELECT j.id AS id, j.domain AS domain, j.scope AS scope, d.token AS token FROM deep_jobs j JOIN domains d ON d.id = j.domain_id WHERE j.status = 'queued' ORDER BY j.created_at LIMIT 1")
      .first<{ id: string; domain: string; scope: string; token: string }>();
    if (!next) return json({ job: null });

    const claimed = await env.DB
      .prepare("UPDATE deep_jobs SET status = 'running', started_at = ?, runner = ? WHERE id = ? AND status = 'queued'")
      .bind(now, runner, next.id)
      .run();
    if (claimed.meta.changes !== 1) continue;

    if (!(await proofPresent(next.domain, next.token))) {
      await env.DB
        .prepare("UPDATE deep_jobs SET status = 'failed', error = ?, finished_at = ? WHERE id = ?")
        .bind('The ownership record was not found when the scan was about to start', Date.now(), next.id)
        .run();
      continue;
    }
    return json({ job: { id: next.id, domain: next.domain, scope: JSON.parse(next.scope) } });
  }
  return json({ job: null });
}

function cleanList(value: unknown): string[] {
  return Array.isArray(value) ? value.slice(0, 20).map((x) => clip(x, 60)) : [];
}

function cleanEvidence(value: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>).slice(0, 8)) {
      out[clip(k, 40)] = clip(v, 300);
    }
  }
  return out;
}

function cleanAssets(input: unknown, scope: Set<string>) {
  if (!Array.isArray(input)) return [];
  const out: Record<string, unknown>[] = [];
  for (const raw of input.slice(0, MAX_ASSETS)) {
    const a = raw as Record<string, unknown>;
    const url = clip(a?.url, 300);
    const host = hostOf(url);
    if (!host || !scope.has(host)) continue;
    out.push({
      host,
      url,
      statusCode: Number(a.statusCode) || 0,
      title: clip(a.title, 200),
      webserver: clip(a.webserver, 100),
      tech: cleanList(a.tech),
    });
  }
  return out;
}

function cleanFindings(input: unknown, scope: Set<string>) {
  if (!Array.isArray(input)) return [];
  const out: Record<string, unknown>[] = [];
  for (const raw of input.slice(0, MAX_FINDINGS)) {
    const f = raw as Record<string, unknown>;
    const target = clip(f?.target, 300);
    const host = hostOf(target);
    if (!host || !scope.has(host)) continue;
    out.push({
      kbId: clip(f.kbId, 120),
      severity: SEVERITIES.includes(String(f.severity)) ? String(f.severity) : 'info',
      confidence: CONFIDENCES.includes(String(f.confidence)) ? String(f.confidence) : 'possible',
      source: SOURCES.includes(String(f.source)) ? String(f.source) : 'nuclei',
      target,
      title: clip(f.title, 200),
      detail: clip(f.detail, 1200),
      evidence: cleanEvidence(f.evidence),
    });
  }
  return out;
}

async function submitResult(req: Request, env: Env, id: string): Promise<Response> {
  if (!ID_RE.test(id)) return json({ error: 'Not found' }, 404);
  const job = await env.DB
    .prepare('SELECT id, status, scope FROM deep_jobs WHERE id = ?')
    .bind(id)
    .first<{ id: string; status: string; scope: string }>();
  if (!job) return json({ error: 'Not found' }, 404);
  if (job.status !== 'running') return json({ error: 'Job is not running' }, 409);

  const raw = await req.text();
  if (raw.length > MAX_RESULT_BYTES) return json({ error: 'Result too large' }, 413);
  let body: { assets?: unknown; findings?: unknown; error?: unknown };
  try {
    body = JSON.parse(raw);
  } catch {
    return json({ error: 'Invalid JSON' }, 400);
  }

  const scope = new Set<string>(JSON.parse(job.scope) as string[]);
  const assets = cleanAssets(body.assets, scope);
  const findings = cleanFindings(body.findings, scope);
  const error = body.error ? clip(body.error, 500) : null;

  await env.DB
    .prepare("UPDATE deep_jobs SET status = ?, assets = ?, findings = ?, error = ?, finished_at = ? WHERE id = ? AND status = 'running'")
    .bind(error ? 'failed' : 'complete', JSON.stringify(assets), JSON.stringify(findings), error, Date.now(), id)
    .run();
  return json({ stored: { assets: assets.length, findings: findings.length } });
}

export async function handleDeep(req: Request, env: Env, url: URL, parts: string[]): Promise<Response | null> {
  const m = req.method;

  if (parts[0] === 'api' && parts[1] === 'domains') {
    if (parts.length === 2 && m === 'POST') return createDomain(req, env);
    if (parts.length === 4 && parts[3] === 'verify' && m === 'POST') return verifyDomain(req, env, parts[2]);
    if (parts.length === 4 && parts[3] === 'jobs' && m === 'POST') return createJob(req, env, parts[2]);
    if (parts.length === 4 && parts[3] === 'jobs' && m === 'GET') return listJobs(req, env, parts[2]);
  }

  if (parts[0] === 'api' && parts[1] === 'jobs' && parts.length === 3 && m === 'GET') {
    return getJob(env, parts[2]);
  }

  if (parts[0] === 'api' && parts[1] === 'runner') {
    if (!(await runnerAuthorized(req, env))) return json({ error: 'Unauthorized' }, 401);
    if (parts.length === 3 && parts[2] === 'claim' && m === 'POST') return claimJob(req, env);
    if (parts.length === 5 && parts[2] === 'jobs' && parts[4] === 'result' && m === 'POST') {
      return submitResult(req, env, parts[3]);
    }
  }

  return null;
}

export async function cleanupDeep(env: Env): Promise<void> {
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM deep_jobs WHERE created_at < ?').bind(now - JOB_RETENTION_DAYS * DAY),
    env.DB
      .prepare('DELETE FROM domains WHERE created_at < ? AND id NOT IN (SELECT domain_id FROM deep_jobs)')
      .bind(now - DOMAIN_RETENTION_DAYS * DAY),
  ]);
}