import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';

const INCLUDE_TAGS = 'exposure,misconfig,misconfiguration,takeover';
const EXCLUDE_TAGS = 'intrusive,dos,fuzz,fuzzing,bruteforce,brute-force,default-login,rce,sqli,xss,lfi,ssrf,oast,exploit,dast';
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);

function runLines(cmd, args, { timeoutMs, onLine }) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let stderr = '';
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    createInterface({ input: child.stdout }).on('line', (line) => {
      try {
        onLine(line);
      } catch (e) {
        console.error('could not read a line of output:', e.message);
      }
    });
    child.stderr.on('data', (chunk) => {
      stderr = (stderr + chunk).slice(-2000);
    });
    child.on('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ code, stderr });
    });
  });
}

export async function updateTemplates() {
  try {
    const r = await runLines('nuclei', ['-ut', '-silent', '-nc'], { timeoutMs: 300000, onLine: () => {} });
    console.log('template update finished with exit code', r.code);
  } catch (e) {
    console.error('template update failed:', e.message);
  }
}

export async function runHttpx(hosts, rate) {
  const args = ['-silent', '-nc', '-duc', '-json', '-td', '-sc', '-title', '-ip', '-cname', '-rl', String(rate), '-timeout', '10', '-retries', '1'];
  for (const host of hosts) args.push('-u', host);
  const results = [];
  const r = await runLines('httpx', args, {
    timeoutMs: 180000,
    onLine: (line) => {
      if (!line.startsWith('{')) return;
      const j = JSON.parse(line);
      results.push({
        url: String(j.url ?? ''),
        statusCode: Number(j.status_code) || 0,
        title: String(j.title ?? ''),
        webserver: String(j.webserver ?? ''),
        tech: Array.isArray(j.tech) ? j.tech.map(String) : [],
      });
    },
  });
  if (r.code !== 0 && results.length === 0) {
    throw new Error('httpx failed: ' + r.stderr.trim().slice(-300));
  }
  return results;
}

export async function runNuclei(urls, rate, maxFindings = 200) {
  const args = [
    '-silent', '-nc', '-duc', '-jsonl', '-omit-raw', '-ni',
    '-pt', 'http',
    '-tags', INCLUDE_TAGS,
    '-etags', EXCLUDE_TAGS,
    '-rl', String(rate), '-c', '10', '-timeout', '10', '-retries', '1',
  ];
  for (const url of urls) args.push('-u', url);
  const findings = [];
  const r = await runLines('nuclei', args, {
    timeoutMs: 25 * 60000,
    onLine: (line) => {
      if (findings.length >= maxFindings || !line.startsWith('{')) return;
      const j = JSON.parse(line);
      const id = String(j['template-id'] ?? 'unknown').toLowerCase().replace(/[^a-z0-9._-]/g, '-').slice(0, 100);
      const severity = String(j.info?.severity ?? 'info').toLowerCase();
      const remediation = j.info?.remediation ? 'Fix: ' + j.info.remediation : '';
      findings.push({
        kbId: 'nuclei.' + id,
        severity: SEVERITIES.has(severity) ? severity : 'info',
        confidence: 'likely',
        source: 'nuclei',
        target: String(j['matched-at'] ?? j.host ?? ''),
        title: String(j.info?.name ?? id).slice(0, 200),
        detail: [j.info?.description, remediation].filter(Boolean).join(' ').slice(0, 1200),
        evidence: { template: id, matcher: String(j['matcher-name'] ?? ''), type: String(j.type ?? '') },
      });
    },
  });
  if (r.code !== 0 && findings.length === 0) {
    throw new Error('nuclei failed: ' + r.stderr.trim().slice(-300));
  }
  return findings;
}