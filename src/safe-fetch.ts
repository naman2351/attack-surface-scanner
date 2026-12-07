import type { Doh } from './dns';

const UA = 'AttackSurfaceScanner/0.2 (+attack-surface-scanner.namanbhardwajnavyaa.workers.dev; security check requested by a site visitor)';
const MAX_HOPS = 3;

function publicV4(ip: string): boolean {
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

function publicV6(ip: string): boolean {
  const s = ip.toLowerCase();
  if (s.startsWith('2001:db8') || s.startsWith('2002:')) return false;
  return s.startsWith('2') || s.startsWith('3');
}

async function hostIsPublic(doh: Doh, host: string): Promise<boolean> {
  const [a, aaaa] = await Promise.all([doh(host, 'A'), doh(host, 'AAAA')]);
  const ips = [...a.filter((r) => r.type === 1), ...aaaa.filter((r) => r.type === 28)].map((r) => r.data);
  return ips.length > 0 && ips.every((ip) => (ip.includes(':') ? publicV6(ip) : publicV4(ip)));
}

export interface FetchOptions {
  follow?: boolean;
  method?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
}

export interface FetchResult {
  res: Response;
  url: URL;
}

export function makeSafeFetch(doh: Doh) {
  return async (startUrl: string, opts: FetchOptions = {}): Promise<FetchResult> => {
    let current = new URL(startUrl);
    const maxHops = opts.follow === false ? 0 : MAX_HOPS;
    for (let hop = 0; ; hop++) {
      const host = current.hostname;
      const badUrl = Boolean(
        !['http:', 'https:'].includes(current.protocol) ||
          current.username ||
          current.password ||
          current.port ||
          host.startsWith('[') ||
          /^[0-9.]+$/.test(host),
      );
      if (badUrl) throw new Error('blocked: url not allowed');
      if (!(await hostIsPublic(doh, host))) throw new Error('blocked: host is not public');

      const res = await fetch(current.toString(), {
        method: opts.method ?? 'GET',
        redirect: 'manual',
        headers: { 'user-agent': UA, accept: '*/*', ...(opts.headers ?? {}) },
        signal: AbortSignal.timeout(opts.timeoutMs ?? 5000),
      });

      const location = res.headers.get('location');
      if (res.status >= 300 && res.status < 400 && location && hop < maxHops) {
        void res.body?.cancel();
        current = new URL(location, current);
        continue;
      }
      return { res, url: current };
    }
  };
}

export type SafeFetch = ReturnType<typeof makeSafeFetch>;

export async function readLimited(res: Response, max = 2048): Promise<Uint8Array> {
  if (!res.body) return new Uint8Array();
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (size < max) {
    const { done, value } = await reader.read();
    if (done || !value) break;
    chunks.push(value);
    size += value.length;
  }
  reader.cancel().catch(() => {});
  const out = new Uint8Array(Math.min(size, max));
  let offset = 0;
  for (const chunk of chunks) {
    const take = Math.min(chunk.length, out.length - offset);
    if (take <= 0) break;
    out.set(chunk.subarray(0, take), offset);
    offset += take;
  }
  return out;
}