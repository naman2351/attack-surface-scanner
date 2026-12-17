const UA = 'AttackSurfaceScanner/0.3 (+https://attack-surface-scanner.namanbhardwajnavyaa.workers.dev/)';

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
      if (names.length > 0) return names;
    } catch {
      continue;
    }
  }
  return answered ? [] : null;
}

export interface Rdap {
  expires: number | null;
  statuses: string[];
}

export async function rdapDomain(domain: string): Promise<Rdap | null> {
  try {
    const res = await fetch('https://rdap.org/domain/' + encodeURIComponent(domain), {
      headers: { 'user-agent': UA, accept: 'application/rdap+json, application/json' },
      signal: AbortSignal.timeout(6000),
    });
    if (res.status !== 200) {
      void res.body?.cancel();
      return null;
    }
    const j = JSON.parse(await readCapped(res, 200000)) as { status?: unknown; events?: unknown };
    const events = Array.isArray(j.events) ? (j.events as { eventAction?: string; eventDate?: string }[]) : [];
    const expiry = events.find((e) => String(e.eventAction).toLowerCase() === 'expiration');
    const parsed = expiry?.eventDate ? Date.parse(expiry.eventDate) : NaN;
    return {
      expires: Number.isFinite(parsed) ? parsed : null,
      statuses: Array.isArray(j.status) ? (j.status as unknown[]).map((s) => String(s).toLowerCase()) : [],
    };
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
  try {
    const res = await fetch('https://internetdb.shodan.io/' + encodeURIComponent(ip), {
      headers: { 'user-agent': UA },
      signal: AbortSignal.timeout(5000),
    });
    if (res.status === 404) {
      void res.body?.cancel();
      return { ports: [], vulns: [], tags: [] };
    }
    if (res.status !== 200) {
      void res.body?.cancel();
      return null;
    }
    const j = JSON.parse(await readCapped(res, 100000)) as { ports?: unknown; vulns?: unknown; tags?: unknown };
    const list = (v: unknown) => (Array.isArray(v) ? v : []);
    return {
      ports: list(j.ports).map(Number).filter((n) => Number.isInteger(n)),
      vulns: list(j.vulns).map((v) => String(v).slice(0, 30)),
      tags: list(j.tags).map((t) => String(t).toLowerCase()),
    };
  } catch {
    return null;
  }
}