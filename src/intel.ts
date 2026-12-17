const UA = 'AttackSurfaceScanner/0.3 (+https://attack-surface-scanner.namanbhardwajnavyaa.workers.dev/)';
const HOUR = 3600000;
const DAY = 24 * HOUR;

let cacheDb: D1Database | null = null;

export function useCache(db: D1Database | null): void {
  cacheDb = db;
}

async function readCache<T>(key: string): Promise<T | undefined> {
  if (!cacheDb) return undefined;
  try {
    const row = await cacheDb
      .prepare('SELECT value FROM intel_cache WHERE key = ? AND expires_at > ?')
      .bind(key, Date.now())
      .first<{ value: string }>();
    return row ? (JSON.parse(row.value) as T) : undefined;
  } catch {
    return undefined;
  }
}

async function writeCache(key: string, value: unknown, ttlMs: number): Promise<void> {
  if (!cacheDb) return;
  try {
    const now = Date.now();
    await cacheDb
      .prepare('INSERT OR REPLACE INTO intel_cache (key, value, fetched_at, expires_at) VALUES (?, ?, ?, ?)')
      .bind(key, JSON.stringify(value), now, now + ttlMs)
      .run();
  } catch {
    return;
  }
}

async function readCapped(res: Response, max: number): Promise<string> {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let out = '';
  let size = 0;
  while (size < max) {
    const { done, value } = await reader.read();
    if (done || !value) break;
    size += value.length;
    out += decoder.decode(value, { stream: true });
  }
  reader.cancel().catch(() => {});
  return out;
}

async function getText(url: string, timeoutMs: number, maxBytes: number): Promise<{ status: number; text: string }> {
  const res = await fetch(url, {
    headers: { 'user-agent': UA, accept: 'application/json' },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (res.status !== 200) {
    void res.body?.cancel();
    return { status: res.status, text: '' };
  }
  return { status: 200, text: await readCapped(res, maxBytes) };
}

export function extractNames(text: string, domain: string): string[] {
  const suffix = '.' + domain;
  const found = new Set<string>();
  const cleaned = text.toLowerCase().replace(/\\n/g, ' ');
  for (const token of cleaned.split(/[^a-z0-9*._-]+/)) {
    const name = token.startsWith('*.') ? token.slice(2) : token;
    if (name.length > 253 || !name.endsWith(suffix)) continue;
    if (name.startsWith('.') || name.includes('*') || name.includes('..')) continue;
    found.add(name);
  }
  return [...found].sort();
}

export async function ctSubdomains(domain: string): Promise<string[] | null> {
  const key = 'ct:' + domain;
  const hit = await readCache<string[]>(key);
  if (hit !== undefined) return hit;

  const sources = [
    'https://api.certspotter.com/v1/issuances?domain=' + encodeURIComponent(domain) + '&include_subdomains=true&expand=dns_names',
    'https://crt.sh/?q=' + encodeURIComponent('%.' + domain) + '&output=json',
  ];
  let answered = false;
  for (const url of sources) {
    try {
      const { status, text } = await getText(url, 6000, 250000);
      if (status !== 200) continue;
      answered = true;
      const names = extractNames(text, domain);
      if (names.length > 0) {
        await writeCache(key, names, DAY);
        return names;
      }
    } catch {
      continue;
    }
  }
  if (answered) {
    await writeCache(key, [], 3 * HOUR);
    return [];
  }
  return null;
}

export interface Rdap {
  expires: number | null;
  statuses: string[];
}

export async function rdapDomain(domain: string): Promise<Rdap | null> {
  const key = 'rdap:' + domain;
  const hit = await readCache<Rdap | { none: true }>(key);
  if (hit !== undefined) return 'none' in hit ? null : hit;

  try {
    const res = await fetch('https://rdap.org/domain/' + encodeURIComponent(domain), {
      headers: { 'user-agent': UA, accept: 'application/rdap+json, application/json' },
      signal: AbortSignal.timeout(6000),
    });
    if (res.status === 404) {
      void res.body?.cancel();
      await writeCache(key, { none: true }, DAY);
      return null;
    }
    if (res.status !== 200) {
      void res.body?.cancel();
      return null;
    }
    const j = JSON.parse(await readCapped(res, 200000)) as { status?: unknown; events?: unknown };
    const events = Array.isArray(j.events) ? (j.events as { eventAction?: string; eventDate?: string }[]) : [];
    const expiry = events.find((e) => String(e.eventAction).toLowerCase() === 'expiration');
    const parsed = expiry?.eventDate ? Date.parse(expiry.eventDate) : NaN;
    const result: Rdap = {
      expires: Number.isFinite(parsed) ? parsed : null,
      statuses: Array.isArray(j.status) ? (j.status as unknown[]).map((s) => String(s).toLowerCase()) : [],
    };
    await writeCache(key, result, 12 * HOUR);
    return result;
  } catch {
    return null;
  }
}

export interface InternetDb {
  ports: number[];
  vulns: string[];
  tags: string[];
}

export async function internetDb(ip: string): Promise<InternetDb | null> {
  if (!/^[0-9.]{7,15}$/.test(ip)) return null;
  const key = 'idb:' + ip;
  const hit = await readCache<InternetDb>(key);
  if (hit !== undefined) return hit;

  try {
    const res = await fetch('https://internetdb.shodan.io/' + encodeURIComponent(ip), {
      headers: { 'user-agent': UA },
      signal: AbortSignal.timeout(5000),
    });
    if (res.status === 404) {
      void res.body?.cancel();
      const empty: InternetDb = { ports: [], vulns: [], tags: [] };
      await writeCache(key, empty, DAY);
      return empty;
    }
    if (res.status !== 200) {
      void res.body?.cancel();
      return null;
    }
    const j = JSON.parse(await readCapped(res, 100000)) as { ports?: unknown; vulns?: unknown; tags?: unknown };
    const list = (v: unknown) => (Array.isArray(v) ? v : []);
    const result: InternetDb = {
      ports: list(j.ports).map(Number).filter((n) => Number.isInteger(n)),
      vulns: list(j.vulns).map((v) => String(v).slice(0, 30)),
      tags: list(j.tags).map((t) => String(t).toLowerCase()),
    };
    await writeCache(key, result, DAY);
    return result;
  } catch {
    return null;
  }
}