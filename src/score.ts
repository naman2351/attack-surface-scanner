import type { Severity } from './checks';

const COST: Record<Severity, number> = { critical: 25, high: 15, medium: 8, low: 3, info: 0 };

export function score(findings: { id: string; severity: Severity }[]) {
  const worst = new Map<string, Severity>();
  for (const f of findings) {
    const current = worst.get(f.id);
    if (!current || COST[f.severity] > COST[current]) worst.set(f.id, f.severity);
  }
  let total = 100;
  for (const severity of worst.values()) total -= COST[severity];
  const value = Math.max(0, total);
  const grade = value >= 90 ? 'A' : value >= 80 ? 'B' : value >= 70 ? 'C' : value >= 60 ? 'D' : 'F';
  return { score: value, grade };
}