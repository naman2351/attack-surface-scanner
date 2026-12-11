import { resolvePublic } from './scope.mjs';
import { runHttpx, runNuclei, updateTemplates } from './tools.mjs';

const API = (process.env.API_BASE ?? '').replace(/\/$/, '');
const TOKEN = process.env.RUNNER_TOKEN ?? '';
const NAME = process.env.RUNNER_NAME ?? 'runner-1';
const POLL_MS = Number(process.env.POLL_SECONDS ?? 15) * 1000;
const HTTPX_RATE = Number(process.env.HTTPX_RATE ?? 20);
const NUCLEI_RATE = Number(process.env.NUCLEI_RATE ?? 20);

if (!API || !TOKEN) {
  console.error('Set API_BASE and RUNNER_TOKEN in runner/.env');
  process.exit(1);
}

let stopping = false;
process.on('SIGINT', () => { stopping = true; });
process.on('SIGTERM', () => { stopping = true; });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function api(path, body) {
  const res = await fetch(API + path, {
    method: 'POST',
    headers: { authorization: 'Bearer ' + TOKEN, 'content-type': 'application/json' },
    body: JSON.stringify(body ?? {}),
  });
  if (!res.ok) throw new Error(path + ' answered ' + res.status);
  return res.json();
}

function hostOf(value) {
  try {
    return new URL(value).hostname.toLowerCase();
  } catch (e) {
    return null;
  }
}

function originOf(value) {
  try {
    return new URL(value).origin;
  } catch (e) {
    return null;
  }
}

async function processJob(job) {
  console.log('claimed job', job.id, 'for', job.domain);
  const result = { assets: [], findings: [] };
  try {
    const domain = String(job.domain).toLowerCase();
    const scope = (Array.isArray(job.scope) ? job.scope : []).map((h) => String(h).toLowerCase());
    const allowed = scope.filter((h) => h === domain || h.endsWith('.' + domain));
    if (allowed.length === 0 || allowed.length !== scope.length) {
      throw new Error('the scope contains hosts outside the verified domain');
    }

    const reachable = [];
    for (const host of allowed) {
      const r = await resolvePublic(host);
      console.log('scope check:', host, r.ok ? 'ok' : 'skipped (' + r.reason + ')');
      if (r.ok) reachable.push(host);
    }
    if (reachable.length === 0) throw new Error('none of the in-scope hosts resolve to public addresses');
    const inScope = new Set(reachable);

    const probed = await runHttpx(reachable, HTTPX_RATE);
    const seen = new Set();
    for (const asset of probed) {
      const host = hostOf(asset.url);
      if (!host || !inScope.has(host) || seen.has(asset.url)) continue;
      seen.add(asset.url);
      result.assets.push({ ...asset, host });
    }
    console.log('live web assets:', result.assets.length);

    const urls = [...new Set(result.assets.map((a) => originOf(a.url)).filter(Boolean))].slice(0, 12);
    if (urls.length > 0) {
      const found = await runNuclei(urls, NUCLEI_RATE);
      result.findings = found.filter((f) => {
        const host = hostOf(f.target);
        return host && inScope.has(host);
      });
      console.log('findings kept:', result.findings.length, 'of', found.length);
    }
  } catch (e) {
    result.error = String(e.message ?? e).slice(0, 500);
    console.error('job failed:', result.error);
  }
  await api('/api/runner/jobs/' + job.id + '/result', result);
  console.log('result posted for', job.id);
}

async function main() {
  console.log('runner', NAME, 'starting. Updating nuclei templates first (this can take a minute)...');
  await updateTemplates();
  console.log('waiting for jobs from', API);
  while (!stopping) {
    try {
      const { job } = await api('/api/runner/claim', { runner: NAME });
      if (job) {
        await processJob(job);
        continue;
      }
    } catch (e) {
      console.error('poll error:', e.message);
    }
    await sleep(POLL_MS);
  }
  console.log('runner stopped');
}

main();