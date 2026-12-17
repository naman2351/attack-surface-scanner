export interface Answer { type: number; data: string }
export type Answers = Answer[] & { rcode: number };
export type Doh = (name: string, type: string) => Promise<Answers>;

export function makeDoh(): Doh {
  const cache = new Map<string, Answers>();
  let used = 0;
  return async (name, type) => {
    const key = name + '|' + type;
    const hit = cache.get(key);
    if (hit) return hit;
    if (++used > 40) throw new Error('DNS lookup budget exceeded');
    const url = 'https://cloudflare-dns.com/dns-query?name=' + encodeURIComponent(name) + '&type=' + type;
    const res = await fetch(url, { headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(4000) });
    if (!res.ok) throw new Error('DNS lookup failed (' + res.status + ')');
    const body = (await res.json()) as { Status?: number; Answer?: Answer[] };
    const answers = Object.assign(
      (body.Answer ?? []).map((a) => ({ type: a.type, data: a.data })),
      { rcode: Number(body.Status ?? 0) },
    );
    cache.set(key, answers);
    return answers;
  };
}

export function txtValues(answers: Answer[]): string[] {
  return answers
    .filter((a) => a.type === 16)
    .map((a) => a.data.split('" "').join('').replace(/^"|"$/g, ''));
}

export async function hasMx(doh: Doh, domain: string): Promise<boolean> {
  const mx = (await doh(domain, 'MX')).filter((a) => a.type === 15).map((a) => a.data.trim());
  return mx.length > 0 && !mx.every((m) => m === '0 .' || m === '0');
}