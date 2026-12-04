import type { Doh } from './dns';

const BLOCKED = ['.local', '.localhost', '.internal', '.lan', '.home', '.corp', '.intranet', '.test', '.invalid', '.example', '.onion', '.arpa'];
const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD = /^[a-z][a-z0-9-]{1,62}$/;

export function normalizeDomain(input: string): string | null {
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

export async function findApex(doh: Doh, host: string): Promise<string | null> {
  const labels = host.split('.');
  for (let i = 0; i <= labels.length - 2 && i < 4; i++) {
    const candidate = labels.slice(i).join('.');
    if ((await doh(candidate, 'NS')).some((a) => a.type === 2)) return candidate;
  }
  return null;
}

export async function verifyTurnstile(secret: string, token: string, ip: string): Promise<boolean> {
  if (!secret || !token || token.length > 2048) return false;
  try {
    const form = new FormData();
    form.append('secret', secret);
    form.append('response', token);
    if (ip !== 'unknown') form.append('remoteip', ip);
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: form,
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) return false;
    const out = (await res.json()) as { success?: boolean };
    return out.success === true;
  } catch {
    return false;
  }
}

export async function hashIp(ip: string, salt: string): Promise<string> {
  const data = new TextEncoder().encode(salt + '|' + ip);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}