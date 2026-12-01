// Start a scan from CI with a scan token and fail the build on findings:
//   BREAKAPI_SCAN_TOKEN=bapi_… npm run scan -- --url https://breakapi.example.com --project prj_… [--fail-on high] [--sarif out.sarif] [--previous scan_…]
// Exit codes: 0 no untriaged finding at or above --fail-on · 1 there is one · 2 the scan did not complete, the
// token or server refused, or the input was wrong. Zero dependencies. The token is read only from the
// environment (so it stays out of shell history and CI logs) and is sent only in the Authorization header.
import { writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { looksLikeScanToken } from './scantokens.js';
import { SEVERITIES } from './util.js';

const ACTIVE = ['queued', 'running', 'paused'];
const VALUE_FLAGS = ['--url', '--project', '--fail-on', '--sarif', '--previous', '--timeout-minutes'];
const LOOPBACK = ['localhost', '127.0.0.1', '[::1]'];
const USAGE = 'Usage: BREAKAPI_SCAN_TOKEN=bapi_… npm run scan -- --url <https://breakapi.example.com> --project <project id> [--fail-on critical|high|medium|low|info] [--sarif <file>] [--previous <scan id>] [--timeout-minutes 30]\nThe server address may also come from BREAKAPI_URL.';

class CliError extends Error {}

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--token' || a.startsWith('--token=')) throw new CliError('Do not pass the token as an argument: set BREAKAPI_SCAN_TOKEN in the environment, so it stays out of shell history and CI logs.');
    if (!VALUE_FLAGS.includes(a)) throw new CliError(`Unknown option "${a.slice(0, 40)}".\n${USAGE}`);
    if (i + 1 >= argv.length) throw new CliError(`${a} needs a value.`);
    opts[a.slice(2)] = argv[++i];
  }
  return opts;
}

/** Validates everything before any request is sent. */
function settings(argv, env) {
  const opts = parseArgs(argv);
  const token = env.BREAKAPI_SCAN_TOKEN || '';
  if (!looksLikeScanToken(token)) throw new CliError('Set BREAKAPI_SCAN_TOKEN to a scan token (it starts with "bapi_"). The project owner creates one in the project’s Settings.');
  let url;
  try {
    url = new URL(opts.url || env.BREAKAPI_URL || '');
  } catch {
    throw new CliError(`Give the server address with --url or BREAKAPI_URL.\n${USAGE}`);
  }
  if (url.username || url.password) throw new CliError('Do not put credentials in the server address.');
  const local = url.protocol === 'http:' && LOOPBACK.includes(url.hostname);
  if (url.protocol !== 'https:' && !local) throw new CliError('The server address must use https:// (plain http is only allowed for localhost), or the token would travel unencrypted.');
  if (!/^\w+$/.test(opts.project || '')) throw new CliError(`Give the project id with --project.\n${USAGE}`);
  const failOn = opts['fail-on'] ?? 'high';
  if (!SEVERITIES.includes(failOn)) throw new CliError(`--fail-on must be one of ${SEVERITIES.join(', ')}.`);
  if (opts.previous !== undefined && !/^\w+$/.test(opts.previous)) throw new CliError('--previous must be a scan id.');
  const minutes = opts['timeout-minutes'] === undefined ? 30 : Number(opts['timeout-minutes']);
  if (!(minutes >= 1 && minutes <= 240)) throw new CliError('--timeout-minutes must be from 1 to 240.');
  return { token, base: url.origin + url.pathname.replace(/\/$/, ''), project: opts.project, failOn, sarif: opts.sarif, previous: opts.previous, minutes };
}

const wait = (ms, signal) => new Promise((resolve) => {
  if (signal?.aborted) return resolve();
  const t = setTimeout(done, ms);
  function done() {
    clearTimeout(t);
    signal?.removeEventListener('abort', done);
    resolve();
  }
  signal?.addEventListener('abort', done, { once: true });
});

/** Returns the exit code. `out`, `err`, `fetchFn`, `pollMs` and `signal` are injectable for tests. */
export async function runScanCli({ argv = [], env = {}, fetchFn = fetch, out = (s) => process.stdout.write(`${s}\n`), err = (s) => process.stderr.write(`${s}\n`), pollMs = 3000, signal, write = writeFileSync } = {}) {
  try {
    const cfg = settings(argv, env);
    const call = async (method, path, body) => {
      let res;
      try {
        res = await fetchFn(cfg.base + path, {
          method,
          headers: { authorization: `Bearer ${cfg.token}`, accept: 'application/json', ...(body ? { 'content-type': 'application/json' } : {}) },
          body: body ? JSON.stringify(body) : undefined,
          // Never follow a redirect: it would carry the token to wherever it points.
          redirect: 'error',
          signal: AbortSignal.timeout(30_000),
        });
      } catch (e) {
        const why = e.cause?.code || e.cause?.errors?.[0]?.code || (e.name === 'TimeoutError' ? 'timed out' : 'network error');
        throw new CliError(`Could not reach ${new URL(cfg.base).host}: ${why}.`);
      }
      const text = await res.text();
      let json = null;
      try { json = JSON.parse(text); } catch { /* not JSON */ }
      if (!res.ok) throw new CliError(`${method} ${path.replace(/^\/api/, '')} failed: HTTP ${res.status}${json?.error ? `, ${json.error}` : ''}`);
      return { json, text };
    };

    const started = await call('POST', `/api/projects/${cfg.project}/scans`, cfg.previous ? { previousScanId: cfg.previous } : {});
    const scanId = started.json.id;
    out(`Scan ${scanId} started on ${cfg.project}.`);

    const deadline = Date.now() + cfg.minutes * 60_000;
    let scan;
    for (;;) {
      if (signal?.aborted) {
        await call('POST', `/api/scans/${scanId}/stop`, {}).catch(() => {});
        err(`Interrupted: asked the server to stop scan ${scanId}.`);
        return 2;
      }
      scan = (await call('GET', `/api/scans/${scanId}`)).json;
      if (!ACTIVE.includes(scan.status)) break;
      if (Date.now() > deadline) {
        await call('POST', `/api/scans/${scanId}/stop`, {}).catch(() => {});
        err(`Timed out after ${cfg.minutes} minutes: asked the server to stop scan ${scanId}.`);
        return 2;
      }
      await wait(pollMs, signal);
    }

    if (cfg.sarif) {
      const sarif = await call('GET', `/api/scans/${scanId}/report.sarif`);
      write(cfg.sarif, sarif.text);
      out(`SARIF written to ${cfg.sarif}.`);
    }

    const findings = scan.findings || [];
    const triaged = findings.filter((f) => f.triage);
    const open = findings.filter((f) => !f.triage);
    const counts = Object.fromEntries(SEVERITIES.map((s) => [s, open.filter((f) => f.severity === s).length]));
    out(`Scan ${scanId} ${scan.status}: ${scan.requestsSent} requests, ${findings.length} findings (${triaged.length} triaged, not counted).`);
    out(SEVERITIES.map((s) => `${s} ${counts[s]}`).join(' · '));

    if (scan.status !== 'completed') {
      err(`The scan did not complete (${scan.status}): ${scan.stopReason || scan.error || (scan.problems || []).join(' ') || 'no reason given'}. That is not a pass.`);
      return 2;
    }
    const limit = SEVERITIES.indexOf(cfg.failOn);
    const failing = open.filter((f) => SEVERITIES.indexOf(f.severity) <= limit);
    if (failing.length) {
      err(`${failing.length} finding${failing.length === 1 ? '' : 's'} at or above ${cfg.failOn}:`);
      for (const f of failing.slice(0, 10)) err(`  [${f.severity}] ${f.title} @ ${f.endpoint}`);
      if (failing.length > 10) err(`  … and ${failing.length - 10} more (see the report).`);
      return 1;
    }
    out(`No untriaged findings at or above ${cfg.failOn}. This is not proof the API is secure; absence of findings never is.`);
    return 0;
  } catch (e) {
    if (!(e instanceof CliError)) throw e;
    err(e.message);
    return 2;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const stop = new AbortController();
  for (const sig of ['SIGINT', 'SIGTERM']) process.once(sig, () => stop.abort());
  runScanCli({ argv: process.argv.slice(2), env: process.env, signal: stop.signal }).then((code) => process.exit(code));
}
