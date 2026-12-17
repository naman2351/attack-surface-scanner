import type { Finding, Severity } from './checks';
import { score } from './score';
import { QUESTIONS } from './questionnaire';
import type { Answer } from './questionnaire';
import { effortOf, bucketOf } from './priority';
import type { Effort, Bucket } from './priority';
import { CIS, EXTERNAL_CONTROLS } from './frameworks';

export type Explained = Finding & { title: string; risk: string; fix: string };
export type Answers = Record<string, Answer>;
type Status = 'pass' | 'gap' | 'unknown';

export interface RoadmapItem {
  title: string;
  severity: Severity;
  effort: Effort;
  risk: string;
  fix: string;
  source: 'scan' | 'self-reported';
  bucket: Bucket;
  where: string;
}

const RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const NOT_ACTIONABLE = new Set(['web.homepage.blocked', 'assets.source_unavailable', 'dns.rdap_unavailable', 'net.source_unavailable']);
const CATEGORIES = ['Domain and DNS', 'Email', 'Website', 'HTTPS and TLS', 'Assets and exposure'];
const PREFIXES: [string, string][] = [
  ['dns.', 'Domain and DNS'],
  ['email.', 'Email'],
  ['web.', 'Website'],
  ['tls.', 'HTTPS and TLS'],
  ['assets.', 'Assets and exposure'],
  ['net.', 'Assets and exposure'],
];
const CHECK_CATEGORY: Record<string, string> = {
  'dns': 'Domain and DNS',
  'email-spf': 'Email',
  'email-dmarc': 'Email',
  'email-dkim': 'Email',
  'web-headers': 'Website',
  'web-exposure': 'Website',
  'web-tls': 'HTTPS and TLS',
  'dns-registration': 'Domain and DNS',
  'email-hygiene': 'Email',
  'assets-subdomains': 'Assets and exposure',
  'net-exposure': 'Assets and exposure',
};

const LIMITS = [
  `This is an outside-in review. It cannot see inside your network, devices or accounts.`,
  `Certificate expiry and internal systems are not checked.`,
  `A good grade means no issues were found in what we checked. It does not mean the business is secure.`,
  `Answers in the practices section are self-reported and have not been verified.`,
  `Website checks request the homepage and a short list of well-known file paths. They never log in or attempt to break in.`,
  `Data from certificate logs, domain registries and Shodan can be up to a day old, and Shodan refreshes its own data weekly.`,
];

const categoryOf = (id: string) => PREFIXES.find(([prefix]) => id.startsWith(prefix))?.[1] ?? 'Other';

const order = (a: string, b: string) => {
  const [a1, a2] = a.split('.').map(Number);
  const [b1, b2] = b.split('.').map(Number);
  return a1 - b1 || a2 - b2;
};

function distinctIssues(findings: Explained[]): Explained[] {
  const worst = new Map<string, Explained>();
  for (const f of findings) {
    const current = worst.get(f.id);
    if (!current || RANK[f.severity] < RANK[current.severity]) worst.set(f.id, f);
  }
  return [...worst.values()]
    .filter((f) => f.severity !== 'info')
    .sort((a, b) => RANK[a.severity] - RANK[b.severity] || a.id.localeCompare(b.id));
}

function buildCategories(findings: Explained[], failed: string[]) {
  const incomplete = new Set(failed.map((c) => CHECK_CATEGORY[c]).filter(Boolean));
  return CATEGORIES.map((name) => {
    const own = findings.filter((f) => categoryOf(f.id) === name);
    const result = score(own);
    return {
      name,
      score: result.score,
      grade: result.grade,
      issues: distinctIssues(own).length,
      incomplete: incomplete.has(name) || own.some((f) => f.id.endsWith('_unavailable')),
    };
  });
}

function buildSummary(
  domain: string,
  result: { score: number; grade: string },
  issues: Explained[],
  categories: { name: string; issues: number; incomplete: boolean }[],
) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of issues) {
    if (f.severity !== 'info') counts[f.severity]++;
  }
  const parts = (['critical', 'high', 'medium', 'low'] as const)
    .filter((k) => counts[k] > 0)
    .map((k) => counts[k] + ' ' + k);
  const n = issues.length;
  const lead = domain + ' scored ' + result.score + '/100 (grade ' + result.grade + '). ';
  const headline =
    n === 0
      ? lead + 'No issues were found in the areas we checked.'
      : lead + 'We found ' + n + ' issue' + (n === 1 ? '' : 's') + ' to fix: ' + parts.join(', ') + '.';
  return {
    headline,
    counts,
    topRisks: issues.slice(0, 3).map((f) => ({ title: f.title, risk: f.risk, severity: f.severity })),
    strengths: categories
      .filter((c) => !c.incomplete && c.issues === 0)
      .map((c) => c.name + ': no issues found.'),
  };
}

function buildRoadmap(findings: Explained[], answers: Answers | null): RoadmapItem[] {
  const byId = new Map<string, RoadmapItem>();
  for (const f of findings) {
    if (NOT_ACTIONABLE.has(f.id)) continue;
    const effort = effortOf(f.id);
    const existing = byId.get(f.id);
    if (existing) {
      if (RANK[f.severity] < RANK[existing.severity]) {
        existing.severity = f.severity;
        existing.bucket = bucketOf(f.severity, effort);
      }
      continue;
    }
    byId.set(f.id, {
      title: f.title,
      severity: f.severity,
      effort,
      risk: f.risk,
      fix: f.fix,
      source: 'scan',
      bucket: bucketOf(f.severity, effort),
      where: f.target,
    });
  }
  const items = [...byId.values()];
  for (const q of QUESTIONS) {
    const answer = answers?.[q.id];
    if (answer === 'no') {
      items.push({
        title: q.gap,
        severity: q.severity,
        effort: q.effort,
        risk: q.risk,
        fix: q.fix,
        source: 'self-reported',
        bucket: bucketOf(q.severity, q.effort),
        where: 'Your answer',
      });
    } else if (answer === 'unsure') {
      items.push({
        title: 'Find out: ' + q.gap,
        severity: 'low',
        effort: 'quick',
        risk: q.risk,
        fix: 'Check whether this is in place, then update your answer. If it is not: ' + q.fix,
        source: 'self-reported',
        bucket: 60,
        where: 'Your answer',
      });
    }
  }
  return items.sort((a, b) => a.bucket - b.bucket || RANK[a.severity] - RANK[b.severity]);
}

function buildPractices(answers: Answers | null) {
  const total = QUESTIONS.length;
  if (!answers) return { answered: 0, inPlace: 0, total };
  const values = QUESTIONS.map((q) => answers[q.id]);
  return {
    answered: values.filter(Boolean).length,
    inPlace: values.filter((v) => v === 'yes').length,
    total,
  };
}

function buildCompliance(findings: Explained[], failed: string[], answers: Answers | null) {
  const states = new Map<string, Status[]>();
  const add = (cis: string, status: Status) => states.set(cis, [...(states.get(cis) ?? []), status]);

  for (const q of QUESTIONS) {
    const answer = answers?.[q.id];
    const status: Status = answer === 'yes' ? 'pass' : answer === 'no' ? 'gap' : 'unknown';
    for (const cis of q.cis) add(cis, status);
  }

  const ids = new Set(findings.map((f) => f.id));
  for (const control of EXTERNAL_CONTROLS) {
    const hit = control.ids.some((id) => ids.has(id));
    add(control.cis, hit ? 'gap' : failed.includes('web-exposure') ? 'unknown' : 'pass');
  }

  return [...states.entries()]
    .sort((a, b) => order(a[0], b[0]))
    .map(([cis, list]) => ({
      cis,
      title: CIS[cis]?.title ?? '',
      ig: CIS[cis]?.ig ?? 0,
      status: (list.includes('gap') ? 'gap' : list.includes('unknown') ? 'unknown' : 'pass') as Status,
    }));
}

export function buildReport(input: {
  domain: string;
  findings: Explained[];
  failed: string[];
  answers: Answers | null;
  result: { score: number; grade: string };
}) {
  const { domain, findings, failed, answers, result } = input;
  const categories = buildCategories(findings, failed);
  return {
    summary: buildSummary(domain, result, distinctIssues(findings), categories),
    categories,
    roadmap: buildRoadmap(findings, answers),
    practices: buildPractices(answers),
    compliance: buildCompliance(findings, failed, answers),
    limits: LIMITS,
  };
}