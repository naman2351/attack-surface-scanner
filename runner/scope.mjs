import { promises as dns } from 'node:dns';

export function isPublicV4(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b, c] = p;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

export function isPublicV6(ip) {
  const s = ip.toLowerCase();
  if (s.startsWith('2001:db8') || s.startsWith('2002:')) return false;
  return s.startsWith('2') || s.startsWith('3');
}

export async function resolvePublic(host) {
  const ips = [];
  for (const kind of ['resolve4', 'resolve6']) {
    try {
      ips.push(...(await dns[kind](host)));
    } catch (e) {
      continue;
    }
  }
  if (ips.length === 0) return { ok: false, reason: 'no address records' };
  const bad = ips.filter((ip) => (ip.includes(':') ? !isPublicV6(ip) : !isPublicV4(ip)));
  if (bad.length > 0) return { ok: false, reason: 'resolves to a non-public address' };
  return { ok: true, ips };
}