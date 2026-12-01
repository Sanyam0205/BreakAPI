// `npm run scan` (src/cli-scan.js): exit codes, token handling, SARIF output, stopping on interrupt.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApp } from '../src/server.js';
import { loadConfig } from '../src/config.js';
import { createDemoServer } from '../demo/vulnerable-api.js';
import { runScanCli } from '../src/cli-scan.js';
import { sleep } from '../src/util.js';

const PASSWORD = 'a-long-test-passphrase';
let app, demo, base, demoHost, dataDir, SID, outDir;

const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
async function session(method, path, body) {
  const r = await fetch(base + path, { method, headers: { 'content-type': 'application/json', 'x-breakapi': '1', cookie: `bp_sid=${SID}` }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, body: await r.json().catch(() => null) };
}
const authorization = (tests) => ({
  authorizerName: 'Test Owner', authorizerEmail: 'owner@example.com', relationship: 'owner', allowedHosts: [demoHost], allowedTests: tests, allowWriteMethods: false,
  expiresAt: new Date(Date.now() + 7 * 86400_000).toISOString(), attestations: { ownsOrAuthorized: true, scopeAccurate: true, acceptsImpact: true }, undertaking: { accepted: true, typedName: 'Test Owner' },
});
/** A project that runs only `tests`, so its findings are few and known. */
async function makeProject(name, tests, { slow = false } = {}) {
  const { body: p } = await session('POST', '/api/projects', { name });
  await session('PUT', `/api/projects/${p.id}/authorization`, authorization(tests));
  await session('POST', `/api/projects/${p.id}/import`, { format: 'openapi', content: readFileSync(new URL('../demo/openapi.json', import.meta.url), 'utf8') });
  await session('PUT', `/api/projects/${p.id}/target`, { baseUrl: `http://${demoHost}` });
  await session('PUT', `/api/projects/${p.id}/controls`, { maxRequests: 1000, rps: slow ? 2 : 50, burstRps: 100, rateLimitBurst: 10, timeoutMs: 5000, stopOnErrorStreak: 10 });
  const t = await session('POST', `/api/projects/${p.id}/tokens`, { name: 'cli', password: PASSWORD });
  assert.equal(t.status, 200, JSON.stringify(t.body));
  return { id: p.id, token: t.body.token };
}

/** Runs the CLI in-process, collecting what it prints and every request it makes. */
async function cli(args, { token, url = base, extraEnv = {}, signal, fetchFn } = {}) {
  const lines = [];
  const calls = [];
  const wrapped = fetchFn || (async (u, init) => { calls.push({ url: String(u), init }); return fetch(u, init); });
  const code = await runScanCli({
    argv: args, env: { ...(token ? { BREAKAPI_SCAN_TOKEN: token } : {}), BREAKAPI_URL: url, ...extraEnv }, fetchFn: wrapped,
    out: (s) => lines.push(s), err: (s) => lines.push(s), pollMs: 40, signal,
  });
  return { code, text: lines.join('\n'), calls };
}

before(async () => {
  dataDir = mkdtempSync(join(tmpdir(), 'breakapi-cli-'));
  outDir = mkdtempSync(join(tmpdir(), 'breakapi-cli-out-'));
  demo = createDemoServer();
  demoHost = `localhost:${await listen(demo)}`;
  app = createApp({ config: loadConfig({}, { dataDir, quiet: true }), log: { info() {}, error() {} } });
  base = `http://127.0.0.1:${await listen(app.server)}`;
  const r = await fetch(`${base}/api/auth/setup`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-breakapi': '1' }, body: JSON.stringify({ setupToken: app.setupToken(), name: 'Test Owner', email: 'owner@example.com', password: PASSWORD }) });
  SID = r.headers.get('set-cookie').match(/bp_sid=([^;]+)/)[1];
});
after(async () => {
  await app.shutdown();
  app.server.close();
  demo.close();
  rmSync(dataDir, { recursive: true, force: true });
  rmSync(outDir, { recursive: true, force: true });
});

test('exit 0 below the threshold, exit 1 at it, and the SARIF file is written either way', async () => {
  const p = await makeProject('cli-threshold', ['ratelimit']); // the demo has no rate limit: one medium finding
  const sarif = join(outDir, 'out.sarif');
  const ok = await cli(['--project', p.id, '--fail-on', 'high', '--sarif', sarif], { token: p.token });
  assert.equal(ok.code, 0, ok.text);
  assert.match(ok.text, /medium 1/);
  assert.match(ok.text, /not proof/i, 'an empty or low result is never called secure');
  const written = JSON.parse(readFileSync(sarif, 'utf8'));
  assert.equal(written.version, '2.1.0');
  assert.equal(written.runs[0].results.length, 1);

  const bad = await cli(['--project', p.id, '--fail-on', 'medium', '--sarif', sarif], { token: p.token });
  assert.equal(bad.code, 1, bad.text);
  assert.match(bad.text, /No rate limiting observed/);
  assert.match(bad.text, /1 finding/);
  const defaultLevel = await cli(['--project', p.id], { token: p.token });
  assert.equal(defaultLevel.code, 0, 'the default threshold is high');
});

test('a triaged finding is not counted, and stays in the SARIF as a suppression', async () => {
  const p = await makeProject('cli-triage', ['ratelimit']);
  const first = await cli(['--project', p.id, '--fail-on', 'medium'], { token: p.token });
  assert.equal(first.code, 1, first.text);
  const scanId = Object.values(app.store.data.scans).find((s) => s.projectId === p.id).id;
  const key = (await session('GET', `/api/scans/${scanId}`)).body.findings[0].key;
  assert.equal((await session('PUT', `/api/projects/${p.id}/triage`, { key, state: 'accepted-risk', reason: 'Limited at the gateway in production.' })).status, 200);
  const sarif = join(outDir, 'triaged.sarif');
  const again = await cli(['--project', p.id, '--fail-on', 'medium', '--sarif', sarif, '--previous', scanId], { token: p.token });
  assert.equal(again.code, 0, again.text);
  assert.match(again.text, /1 triaged/);
  const z = JSON.parse(readFileSync(sarif, 'utf8'));
  assert.equal(z.runs[0].results.length, 1, 'still reported');
  assert.equal(z.runs[0].results[0].suppressions[0].justification, 'Limited at the gateway in production.');
});

test('exit 2 when the scan could not run, the token is refused or the input is wrong', async () => {
  const p = await makeProject('cli-exit2', ['ratelimit']);
  const sendsNothing = async (args, opts, why) => {
    const r = await cli(args, { ...opts, fetchFn: async () => { throw new Error('no request should be sent'); } });
    assert.equal(r.code, 2, `${why}: ${r.text}`);
    return r;
  };
  await sendsNothing(['--project', p.id], { token: undefined }, 'no token in the environment');
  await sendsNothing(['--project', p.id], { token: 'bapi_x_short' }, 'a malformed token');
  await sendsNothing([], { token: p.token }, 'no project');
  await sendsNothing(['--project', 'bad id!'], { token: p.token }, 'a malformed project id');
  await sendsNothing(['--project', p.id, '--fail-on', 'urgent'], { token: p.token }, 'an unknown severity');
  await sendsNothing(['--project', p.id, '--nope'], { token: p.token }, 'an unknown option');
  await sendsNothing(['--project', p.id], { token: p.token, url: 'http://ci.example.com' }, 'plain http to a remote host');
  await sendsNothing(['--project', p.id], { token: p.token, url: 'https://user:pass@ci.example.com' }, 'credentials in the URL');
  await sendsNothing(['--project', p.id], { token: p.token, url: 'ftp://ci.example.com' }, 'another scheme');

  const refused = await cli(['--project', p.id], { token: `bapi_abcdef_${'z'.repeat(43)}` });
  assert.equal(refused.code, 2, refused.text);
  assert.match(refused.text, /401/);

  // A scan the server refuses to start (authorization ended) is not a pass.
  app.store.data.projects[p.id].authorization.expiresAt = new Date(Date.now() - 1000).toISOString();
  const blocked = await cli(['--project', p.id], { token: p.token });
  assert.equal(blocked.code, 2, blocked.text);
  assert.match(blocked.text, /Scan blocked/);
  const unreachable = await cli(['--project', p.id], { token: p.token, url: 'http://127.0.0.1:9' });
  assert.equal(unreachable.code, 2);
  assert.match(unreachable.text, /reach/i);
});

test('the token comes only from the environment, goes only in the Authorization header, and is never printed', async () => {
  const p = await makeProject('cli-secret', ['ratelimit']);
  const asArg = await cli(['--project', p.id, '--token', p.token], { token: p.token, fetchFn: async () => { throw new Error('no request should be sent'); } });
  assert.equal(asArg.code, 2);
  assert.match(asArg.text, /BREAKAPI_SCAN_TOKEN/);
  assert.ok(!asArg.text.includes(p.token), 'refusing a --token argument does not echo it');

  const sarif = join(outDir, 'secret.sarif');
  const run = await cli(['--project', p.id, '--sarif', sarif], { token: p.token });
  assert.equal(run.code, 0, run.text);
  assert.ok(!run.text.includes(p.token));
  assert.ok(!readFileSync(sarif, 'utf8').includes(p.token));
  assert.ok(run.calls.length >= 3, 'start, poll, export');
  for (const c of run.calls) {
    assert.equal(c.init.headers.authorization, `Bearer ${p.token}`);
    assert.equal(c.init.redirect, 'error', 'a redirect must never carry the token elsewhere');
    assert.ok(!c.url.includes(p.token), 'never in a URL');
    assert.equal(c.init.headers.cookie, undefined);
  }
  assert.equal(new Set(run.calls.map((c) => new URL(c.url).origin)).size, 1, 'one server only');
});

test('an interrupted run asks the server to stop the scan it started', async () => {
  const p = await makeProject('cli-interrupt', ['config', 'exposure', 'authn', 'authz', 'input'], { slow: true });
  const ac = new AbortController();
  const running = cli(['--project', p.id], { token: p.token, signal: ac.signal });
  for (let i = 0; i < 100 && !Object.values(app.store.data.scans).some((s) => s.projectId === p.id); i++) await sleep(20);
  await sleep(150);
  ac.abort();
  const r = await running;
  assert.equal(r.code, 2, r.text);
  assert.match(r.text, /stop/i);
  const scan = Object.values(app.store.data.scans).find((s) => s.projectId === p.id);
  for (let i = 0; i < 100 && ['queued', 'running', 'paused'].includes(scan.status); i++) await sleep(50);
  assert.equal(scan.status, 'stopped');
  assert.match(scan.stopReason, /token "cli"/);
});
