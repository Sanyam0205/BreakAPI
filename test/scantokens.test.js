// Scan tokens for CI (docs/plans.md P9): scope, storage, expiry, revocation, allow-list, audit, rate limits, secrecy.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApp } from '../src/server.js';
import { loadConfig } from '../src/config.js';
import { createDemoServer } from '../demo/vulnerable-api.js';
import { sha256 } from '../src/auth.js';
import { sleep } from '../src/util.js';
import {
  TOKEN_DEFAULT_DAYS, TOKEN_MAX_DAYS, TOKEN_MAX_LIVE_PER_PROJECT, TOKEN_SCAN_STARTS_PER_HOUR, TOKEN_CALLS_PER_MINUTE,
  looksLikeScanToken, newScanToken, parseDays, tokenProblem,
} from '../src/scantokens.js';

const PASSWORD = 'a-long-test-passphrase';
const logs = [];
let app, demo, base, demoHost, dataDir, SID;

const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
const inDays = (d) => new Date(Date.now() + d * 86400_000).toISOString();

async function session(method, path, body, cookie = SID) {
  const r = await fetch(base + path, { method, headers: { 'content-type': 'application/json', 'x-breakapi': '1', cookie: `bp_sid=${cookie}` }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, body: await r.json().catch(() => null) };
}
/** A request as the CI client sends it: Bearer token, no cookie, no CSRF header. */
async function bearer(token, method, path, body, extra = {}) {
  const r = await fetch(base + path, { method, headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}), ...extra }, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* not JSON */ }
  return { status: r.status, body: json, text, headers: r.headers };
}

const authorization = (overrides = {}) => ({
  authorizerName: 'Test Owner', authorizerEmail: 'owner@example.com', authorizerRole: 'Engineering lead', relationship: 'owner',
  allowedHosts: [demoHost], allowedTests: ['config', 'exposure', 'authn', 'authz', 'input', 'ratelimit'], allowWriteMethods: false, expiresAt: inDays(7),
  attestations: { ownsOrAuthorized: true, scopeAccurate: true, acceptsImpact: true }, undertaking: { accepted: true, typedName: 'Test Owner' }, ...overrides,
});

/** A configured project. `slow` makes a scan last long enough to stop it. */
async function makeProject(name, { slow = false, authOverrides } = {}) {
  const { body: p } = await session('POST', '/api/projects', { name });
  assert.equal((await session('PUT', `/api/projects/${p.id}/authorization`, authorization(authOverrides))).status, 200);
  await session('POST', `/api/projects/${p.id}/import`, { format: 'openapi', content: readFileSync(new URL('../demo/openapi.json', import.meta.url), 'utf8') });
  await session('PUT', `/api/projects/${p.id}/target`, { baseUrl: `http://${demoHost}` });
  await session('PUT', `/api/projects/${p.id}/controls`, { maxRequests: 1000, rps: slow ? 2 : 50, burstRps: 100, rateLimitBurst: 10, timeoutMs: 5000, stopOnErrorStreak: 10 });
  return p.id;
}
async function makeToken(projectId, extra = {}) {
  const r = await session('POST', `/api/projects/${projectId}/tokens`, { name: 'ci', password: PASSWORD, ...extra });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  return r.body;
}
const waitDone = async (token, scanId) => {
  for (let i = 0; i < 300; i++) {
    const r = await bearer(token, 'GET', `/api/scans/${scanId}`);
    assert.equal(r.status, 200, r.text);
    if (!['queued', 'running', 'paused'].includes(r.body.status)) return r.body;
    await sleep(100);
  }
  throw new Error('scan did not finish');
};
const audit = async (projectId, event) => (await session('GET', `/api/projects/${projectId}/audit`)).body.filter((e) => !event || e.event === event);
const stored = (projectId) => JSON.stringify({ ...app.store.data.projects[projectId], audit: undefined });

before(async () => {
  dataDir = mkdtempSync(join(tmpdir(), 'breakapi-scantokens-'));
  demo = createDemoServer();
  demoHost = `localhost:${await listen(demo)}`;
  const log = { info: (l) => logs.push(String(l)), error: (...a) => logs.push(a.map(String).join(' ')) };
  app = createApp({ config: loadConfig({}, { dataDir, quiet: false }), log });
  base = `http://127.0.0.1:${await listen(app.server)}`;
  const r = await fetch(`${base}/api/auth/setup`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-breakapi': '1' }, body: JSON.stringify({ setupToken: app.setupToken(), name: 'Test Owner', email: 'owner@example.com', password: PASSWORD }) });
  assert.equal(r.status, 200);
  SID = r.headers.get('set-cookie').match(/bp_sid=([^;]+)/)[1];
});
after(async () => {
  await app.shutdown();
  app.server.close();
  demo.close();
  rmSync(dataDir, { recursive: true, force: true });
});

// ---------- pure helpers ----------

test('the format, the day limits and the validity rules are one small module', () => {
  assert.deepEqual([TOKEN_DEFAULT_DAYS, TOKEN_MAX_DAYS, TOKEN_MAX_LIVE_PER_PROJECT, TOKEN_SCAN_STARTS_PER_HOUR, TOKEN_CALLS_PER_MINUTE], [30, 90, 5, 10, 120]);
  const t = newScanToken('prj_0123456789ab');
  assert.ok(looksLikeScanToken(t), t);
  assert.notEqual(t, newScanToken('prj_0123456789ab'));
  for (const bad of ['', 'bapi_', 'bapi_x_short', `${t}x`, t.replace('bapi_', 'xapi_'), `${t} `]) assert.equal(looksLikeScanToken(bad), false, bad);
  assert.equal(parseDays(undefined), 30);
  assert.equal(parseDays('45'), 45);
  assert.equal(parseDays(90), 90);
  for (const bad of [0, 91, -1, 1.5, 'x', '', null, true, [], {}, '9e1']) assert.throws(() => parseDays(bad), /days/i, String(bad));

  const now = Date.now();
  const project = { authorization: { id: 'a1', revokedAt: null }, members: [{ userId: 'u1', role: 'owner' }] };
  const rec = { createdBy: 'u1', authorizationId: 'a1', expiresAt: new Date(now + 1000).toISOString(), revokedAt: null };
  const ctx = { project, creator: { id: 'u1' }, accessEnded: () => null, now };
  assert.equal(tokenProblem(rec, ctx), null);
  assert.match(tokenProblem({ ...rec, revokedAt: 'x' }, ctx), /revoked/);
  assert.match(tokenProblem({ ...rec, expiresAt: new Date(now - 1).toISOString() }, ctx), /expired/);
  assert.match(tokenProblem(rec, { ...ctx, project: null }), /project/);
  assert.match(tokenProblem(rec, { ...ctx, project: { ...project, authorization: { id: 'a2' } } }), /authorization/);
  assert.match(tokenProblem(rec, { ...ctx, project: { ...project, authorization: { id: 'a1', revokedAt: 'x' } } }), /authorization/);
  assert.match(tokenProblem(rec, { ...ctx, creator: null }), /creator/);
  assert.match(tokenProblem(rec, { ...ctx, creator: { id: 'u1', disabledAt: 'x' } }), /creator/);
  assert.match(tokenProblem(rec, { ...ctx, accessEnded: () => 'ended' }), /creator/);
  assert.match(tokenProblem(rec, { ...ctx, project: { ...project, members: [{ userId: 'u1', role: 'member' }] } }), /owner/);
});

// ---------- creating, listing, storing ----------

test('only the owner creates tokens: a password, a name and a sane lifetime are required', async () => {
  const id = await makeProject('create');
  const url = `/api/projects/${id}/tokens`;
  for (const [bad, status] of [
    [{ name: 'ci' }, 403], [{ name: 'ci', password: 'not-the-password' }, 403], [{ password: PASSWORD }, 400], [{ name: '   ', password: PASSWORD }, 400],
    [{ name: 'x'.repeat(61), password: PASSWORD }, 400], [{ name: 'ci', password: PASSWORD, days: 91 }, 400], [{ name: 'ci', password: PASSWORD, days: 0 }, 400],
    [{ name: 'ci', password: PASSWORD, days: 'soon' }, 400], [{ name: { $ne: 1 }, password: PASSWORD }, 400],
  ]) assert.equal((await session('POST', url, bad)).status, status, JSON.stringify(bad));
  assert.equal(Object.keys(app.store.data.scanTokens || {}).length, 0, 'every refusal left nothing behind');
  assert.equal((await session('POST', url, { name: 'ci', password: PASSWORD }, 'no-such-session')).status, 401);

  // A second person who is only a member of the project cannot create, list or revoke.
  const issued = await session('POST', '/api/admin/users', { email: 'member@example.com', name: 'Member', password: 'another-long-passphrase-9' });
  const c = issued.body.credentials;
  const login = await fetch(`${base}/api/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-breakapi': '1' }, body: JSON.stringify({ email: c.email, password: c.password, setupToken: c.setupToken }) });
  const memberSid = login.headers.get('set-cookie').match(/bp_sid=([^;]+)/)[1];
  assert.equal((await session('POST', `/api/projects/${id}/members`, { email: 'member@example.com' })).status, 200);
  const made = await makeToken(id);
  assert.equal((await session('POST', url, { name: 'ci2', password: 'another-long-passphrase-9' }, memberSid)).status, 403);
  assert.equal((await session('GET', url, undefined, memberSid)).status, 403);
  assert.equal((await session('DELETE', `${url}/${made.id}`, undefined, memberSid)).status, 403);
  assert.equal((await bearer(made.token, 'GET', '/api/scans/scan_000000000000')).status, 404, 'the token itself is untouched');
});

test('a token is shown once, stored only as a hash, expires in 30 days by default, never after its authorization', async () => {
  const id = await makeProject('shown-once');
  const a = app.store.data.projects[id].authorization;
  const made = await makeToken(id, { name: 'release pipeline' });
  assert.ok(looksLikeScanToken(made.token));
  assert.equal(made.name, 'release pipeline');
  assert.match(made.id, /^stk_/);
  // The authorization here lasts 7 days, so the default 30 is limited to it.
  assert.equal(made.expiresAt, a.expiresAt);
  assert.equal(made.limitedByAuthorization, true);

  // Under a longer authorization (89 days; the most a person can record is 90) the default really is 30 days.
  // 90 days is the most a token may ask for, and an 89-day authorization still caps it.
  const long = await makeProject('long-auth', { authOverrides: { expiresAt: inDays(89) } });
  const d30 = await makeToken(long);
  assert.ok(Math.abs(Date.parse(d30.expiresAt) - (Date.now() + 30 * 86400_000)) < 60_000);
  assert.equal(d30.limitedByAuthorization, false);
  const d90 = await makeToken(long, { name: 'max', days: 90 });
  assert.equal(d90.expiresAt, app.store.data.projects[long].authorization.expiresAt);
  assert.equal(d90.limitedByAuthorization, true);
  const d60 = await makeToken(long, { name: 'sixty', days: 60 });
  assert.ok(Math.abs(Date.parse(d60.expiresAt) - (Date.now() + 60 * 86400_000)) < 60_000);

  const rec = app.store.data.scanTokens[sha256(made.token)];
  assert.equal(rec.id, made.id);
  assert.equal(rec.projectId, id);
  assert.equal(rec.authorizationId, a.id);
  assert.ok(!JSON.stringify(app.store.data).includes(made.token), 'the plaintext is nowhere in the store');
  const listed = await session('GET', `/api/projects/${id}/tokens`);
  assert.equal(listed.status, 200);
  assert.equal(listed.body.length, 1);
  assert.equal(listed.body[0].state, 'active');
  assert.ok(!JSON.stringify(listed.body).includes(made.token) && !JSON.stringify(listed.body).includes(sha256(made.token)), 'a listing shows neither the token nor its hash');
  assert.equal(listed.body[0].createdBy, 'owner@example.com');
});

test('a project needs an active authorization, and holds at most 5 live tokens', async () => {
  const { body: bare } = await session('POST', '/api/projects', { name: 'no authorization' });
  assert.equal((await session('POST', `/api/projects/${bare.id}/tokens`, { name: 'ci', password: PASSWORD })).status, 422);
  const id = await makeProject('cap');
  const tokens = [];
  for (let i = 0; i < TOKEN_MAX_LIVE_PER_PROJECT; i++) tokens.push(await makeToken(id, { name: `t${i}` }));
  assert.equal((await session('POST', `/api/projects/${id}/tokens`, { name: 'one too many', password: PASSWORD })).status, 409);
  // Revoking one frees a slot.
  assert.equal((await session('DELETE', `/api/projects/${id}/tokens/${tokens[0].id}`)).status, 200);
  await makeToken(id, { name: 'replacement' });
});

// ---------- using ----------

test('a token starts a scan on its project, reads it and its exports, and the scan records the token', async () => {
  const id = await makeProject('use');
  const { token, id: tokenId } = await makeToken(id, { name: 'pipeline' });
  const started = await bearer(token, 'POST', `/api/projects/${id}/scans`, {});
  assert.equal(started.status, 200, started.text);
  const done = await waitDone(token, started.body.id);
  assert.equal(done.status, 'completed');
  assert.ok(done.findings.length > 0);
  assert.equal(done.startedBy.tokenId, tokenId);
  assert.equal(done.startedBy.tokenName, 'pipeline');
  assert.equal(done.log, undefined, 'a token gets the status and findings, not the request log');
  assert.equal(done.authorizationSnapshot, undefined);

  const json = await bearer(token, 'GET', `/api/scans/${started.body.id}/report.json`);
  assert.equal(json.status, 200);
  assert.equal(json.body.scan.findings.length, done.findings.length);
  const sarif = await bearer(token, 'GET', `/api/scans/${started.body.id}/report.sarif`);
  assert.equal(sarif.status, 200);
  assert.equal(sarif.body.version, '2.1.0');
  assert.equal(sarif.body.runs[0].results.length, done.findings.length);

  // A retest names a scan of the same project.
  const again = await bearer(token, 'POST', `/api/projects/${id}/scans`, { previousScanId: started.body.id });
  assert.equal(again.status, 200, again.text);
  const second = await waitDone(token, again.body.id);
  assert.equal(second.previousScanId, started.body.id);
  assert.ok(second.comparison);
  assert.notEqual(app.store.data.scanTokens[sha256(token)].lastUsedAt, null);
});

test('preflight still decides: the token cannot start a scan once the authorization has expired', async () => {
  const id = await makeProject('expired-authorization');
  const { token } = await makeToken(id);
  // The authorization ends before the token does (as if it had been shortened by hand in the store).
  app.store.data.projects[id].authorization.expiresAt = new Date(Date.now() - 1000).toISOString();
  const r = await bearer(token, 'POST', `/api/projects/${id}/scans`, {});
  assert.equal(r.status, 422);
  assert.match(r.body.error, /Scan blocked/);
  assert.equal(Object.values(app.store.data.scans).filter((s) => s.projectId === id).length, 0, 'no scan was created');
});

test('revoking, replacing or deleting the authorization ends its tokens at once', async () => {
  const revokedId = await makeProject('authorization-revoked');
  const { token: t1, id: tid1 } = await makeToken(revokedId);
  assert.equal((await bearer(t1, 'GET', '/api/scans/scan_000000000000')).status, 404);
  assert.equal((await session('POST', `/api/projects/${revokedId}/authorization/revoke`)).status, 200);
  const after = await bearer(t1, 'POST', `/api/projects/${revokedId}/scans`, {});
  assert.equal(after.status, 401);
  assert.match(after.body.error, /revoked/);
  assert.equal(Object.values(app.store.data.scans).filter((s) => s.projectId === revokedId).length, 0);
  assert.equal(app.store.data.scanTokens[sha256(t1)].revokedReason, 'authorization revoked');
  assert.ok((await audit(revokedId, 'token.revoked')).some((e) => e.tokenId === tid1 && /authorization revoked/.test(e.reason)));

  const replacedId = await makeProject('authorization-replaced');
  const { token: t2 } = await makeToken(replacedId);
  assert.equal((await session('PUT', `/api/projects/${replacedId}/authorization`, authorization())).status, 200);
  assert.equal((await bearer(t2, 'POST', `/api/projects/${replacedId}/scans`, {})).status, 401, 'a new authorization needs a new token');
  assert.equal(app.store.data.scanTokens[sha256(t2)].revokedReason, 'authorization replaced');
  const fresh = await makeToken(replacedId, { name: 'second' });
  assert.equal((await bearer(fresh.token, 'GET', '/api/scans/scan_000000000000')).status, 404, 'the new token works');

  const deletedId = await makeProject('project-deleted');
  const { token: t3 } = await makeToken(deletedId);
  assert.equal((await session('DELETE', `/api/projects/${deletedId}`)).status, 200);
  assert.equal((await bearer(t3, 'GET', '/api/scans/scan_000000000000')).status, 401);
  assert.equal(app.store.data.scanTokens[sha256(t3)], undefined, 'the record is gone with its project');
});

test('a revoked or expired token stops working on the next request', async () => {
  const id = await makeProject('revoke-expire');
  const a = await makeToken(id, { name: 'a' });
  const b = await makeToken(id, { name: 'b' });
  assert.equal((await bearer(a.token, 'GET', '/api/scans/scan_000000000000')).status, 404);
  assert.equal((await session('DELETE', `/api/projects/${id}/tokens/${a.id}`)).status, 200);
  for (const [method, path] of [['GET', '/api/scans/scan_000000000000'], ['POST', `/api/projects/${id}/scans`]]) {
    const r = await bearer(a.token, method, path, method === 'POST' ? {} : undefined);
    assert.equal(r.status, 401, `${method} ${path}`);
    assert.match(r.body.error, /revoked/);
  }
  assert.equal((await session('DELETE', `/api/projects/${id}/tokens/${a.id}`)).status, 404, 'revoking twice is a plain "not found"');
  assert.equal((await session('DELETE', `/api/projects/${id}/tokens/stk_000000000000`)).status, 404);

  app.store.data.scanTokens[sha256(b.token)].expiresAt = new Date(Date.now() - 1000).toISOString();
  const expired = await bearer(b.token, 'GET', '/api/scans/scan_000000000000');
  assert.equal(expired.status, 401);
  assert.match(expired.body.error, /expired/);
  const states = Object.fromEntries((await session('GET', `/api/projects/${id}/tokens`)).body.map((t) => [t.name, t.state]));
  assert.match(states.a, /revoked/);
  assert.match(states.b, /expired/);
  assert.equal(Object.values(app.store.data.scans).filter((s) => s.projectId === id).length, 0);
});

test('a token dies with its creator: a disabled account, or someone no longer the owner', async () => {
  const id = await makeProject('creator');
  const { token } = await makeToken(id);
  const owner = Object.values(app.store.data.users).find((u) => u.email === 'owner@example.com');
  owner.disabledAt = new Date().toISOString();
  try {
    const r = await bearer(token, 'POST', `/api/projects/${id}/scans`, {});
    assert.equal(r.status, 401);
    assert.match(r.body.error, /creator/);
  } finally {
    delete owner.disabledAt;
  }
  assert.equal((await bearer(token, 'GET', '/api/scans/scan_000000000000')).status, 404, 'works again once the account is back');
  const member = app.store.data.projects[id].members.find((m) => m.userId === owner.id);
  member.role = 'member';
  try {
    assert.equal((await bearer(token, 'GET', '/api/scans/scan_000000000000')).status, 401);
  } finally {
    member.role = 'owner';
  }
});

// ---------- what a token cannot reach ----------

test('a token cannot reach another project, even one its creator also owns', async () => {
  const a = await makeProject('project-a');
  const b = await makeProject('project-b', { slow: true });
  const { token: tb } = await makeToken(b, { name: 'b-token' });
  const other = (await session('POST', `/api/projects/${b}/scans`, {})).body; // a scan of B started by the owner's session
  const { token: ta } = await makeToken(a, { name: 'a-token' });
  const scansBefore = Object.keys(app.store.data.scans).length;
  const stateB = stored(b);

  assert.equal((await bearer(ta, 'POST', `/api/projects/${b}/scans`, {})).status, 404);
  assert.equal((await bearer(ta, 'GET', `/api/scans/${other.id}`)).status, 404);
  assert.equal((await bearer(ta, 'GET', `/api/scans/${other.id}/report.json`)).status, 404);
  assert.equal((await bearer(ta, 'GET', `/api/scans/${other.id}/report.sarif`)).status, 404);
  assert.equal((await bearer(ta, 'POST', `/api/scans/${other.id}/stop`, {})).status, 404);
  assert.equal(Object.keys(app.store.data.scans).length, scansBefore, 'no scan was started');
  assert.equal(stored(b), stateB, 'project B is unchanged');
  const refusals = await audit(a, 'token.refused');
  assert.ok(refusals.length >= 1 && refusals.every((e) => e.by === 'token "a-token"'), JSON.stringify(refusals));
  assert.equal((await audit(b)).filter((e) => e.tokenId).length, 1, 'only the creation of B’s own token is in B’s audit');

  // A retest may only name a scan of its own project.
  assert.equal((await bearer(ta, 'POST', `/api/projects/${a}/scans`, { previousScanId: other.id })).status, 400);
  await session('POST', `/api/scans/${other.id}/stop`, {}); // let B's scan end
  void tb;
});

test('a token cannot change authorization, scope, target, accounts, controls, members, triage or tokens', async () => {
  const id = await makeProject('allow-list');
  const { token } = await makeToken(id);
  const before = stored(id);
  const attempts = [
    ['PUT', `/api/projects/${id}/authorization`, authorization({ allowedHosts: ['evil.example.com'] })],
    ['POST', `/api/projects/${id}/authorization/revoke`, {}],
    ['PUT', `/api/projects/${id}/target`, { baseUrl: 'http://evil.example.com' }],
    ['POST', `/api/projects/${id}/import`, { format: 'manual', content: 'GET /x' }],
    ['POST', `/api/projects/${id}/accounts`, { label: 'x', role: 'user', authType: 'bearer', secret: 'secret-value-123' }],
    ['PUT', `/api/projects/${id}/controls`, { maxRequests: 20000 }],
    ['POST', `/api/projects/${id}/members`, { email: 'owner@example.com' }],
    ['PUT', `/api/projects/${id}/triage`, { key: 'x', state: 'false-positive', reason: 'r' }],
    ['POST', `/api/projects/${id}/tokens`, { name: 'child', password: PASSWORD }],
    ['GET', `/api/projects/${id}/tokens`],
    ['DELETE', `/api/projects/${id}/tokens/stk_000000000000`],
    ['GET', `/api/projects/${id}`],
    ['GET', '/api/projects'],
    ['GET', `/api/projects/${id}/audit`],
    ['DELETE', `/api/projects/${id}`],
    ['POST', '/api/admin/users', { email: 'x@example.com', name: 'x' }],
    ['GET', '/api/admin/users'],
    ['POST', '/api/lab/runs', { exampleId: 'config' }],
    ['GET', '/api/lab'],
    ['POST', '/api/auth/login', { email: 'owner@example.com', password: PASSWORD }],
  ];
  for (const [method, path, body] of attempts) {
    const r = await bearer(token, method, path, body);
    assert.equal(r.status, 403, `${method} ${path} → ${r.status} ${r.text.slice(0, 120)}`);
  }
  assert.equal(stored(id), before, 'nothing about the project changed');
  assert.equal(Object.values(app.store.data.scanTokens).filter((t) => t.projectId === id).length, 1, 'and no child token was made');
  assert.equal((await bearer(token, 'GET', '/api/nothing-here')).status, 404);
  assert.ok((await audit(id, 'token.refused')).length >= 1, 'forbidden attempts are in the audit log');
});

test('a token is not a session: it cannot be used as a cookie, and a Bearer header does not borrow one', async () => {
  const id = await makeProject('not-a-session');
  const { token } = await makeToken(id);
  const asCookie = await fetch(`${base}/api/projects`, { headers: { cookie: `bp_sid=${token}` } });
  assert.equal(asCookie.status, 401);
  // A valid session cookie next to a Bearer token: the token wins, so session-only routes stay closed.
  const both = await fetch(`${base}/api/projects`, { headers: { cookie: `bp_sid=${SID}`, authorization: `Bearer ${token}` } });
  assert.equal(both.status, 403);
  // Any other Bearer value is not ours: the session behaves exactly as before.
  const other = await fetch(`${base}/api/projects`, { headers: { cookie: `bp_sid=${SID}`, authorization: 'Bearer not-a-breakapi-token' } });
  assert.equal(other.status, 200);
  // No CSRF header is needed for a token (it is not ambient), but a session still needs one.
  assert.equal((await fetch(`${base}/api/projects/${id}/tokens`, { method: 'POST', headers: { cookie: `bp_sid=${SID}`, 'content-type': 'application/json' }, body: '{}' })).status, 403);
});

test('a token stops only scans it started, and only while they run', async () => {
  const id = await makeProject('stop', { slow: true });
  const { token } = await makeToken(id, { name: 'stopper' });
  const mine = await bearer(token, 'POST', `/api/projects/${id}/scans`, {});
  assert.equal(mine.status, 200, mine.text);
  assert.equal((await bearer(token, 'POST', `/api/projects/${id}/scans`, {})).status, 409, 'one scan at a time');
  const stopped = await bearer(token, 'POST', `/api/scans/${mine.body.id}/stop`, {});
  assert.equal(stopped.status, 200, stopped.text);
  const end = await waitDone(token, mine.body.id);
  assert.equal(end.status, 'stopped');
  assert.match(end.stopReason, /token "stopper"/);
  assert.equal((await bearer(token, 'POST', `/api/scans/${mine.body.id}/stop`, {})).status, 409, 'already over');

  // A scan the owner started in the browser is not the token's to stop.
  const theirs = await session('POST', `/api/projects/${id}/scans`, {});
  assert.equal(theirs.status, 200, JSON.stringify(theirs.body));
  const refused = await bearer(token, 'POST', `/api/scans/${theirs.body.id}/stop`, {});
  assert.equal(refused.status, 403);
  assert.match(refused.body.error, /started/);
  assert.ok(['queued', 'running'].includes((await session('GET', `/api/scans/${theirs.body.id}`)).body.status), 'it kept running');
  assert.equal((await session('POST', `/api/scans/${theirs.body.id}/stop`, {})).status, 200);
});

test('revoking a token stops the scan that token started', async () => {
  const id = await makeProject('revoke-stops', { slow: true });
  const { token, id: tokenId } = await makeToken(id, { name: 'leaked' });
  const started = await bearer(token, 'POST', `/api/projects/${id}/scans`, {});
  assert.equal(started.status, 200, started.text);
  assert.equal((await session('DELETE', `/api/projects/${id}/tokens/${tokenId}`)).status, 200);
  for (let i = 0; i < 100; i++) {
    const v = (await session('GET', `/api/scans/${started.body.id}`)).body;
    if (!['queued', 'running', 'paused'].includes(v.status)) {
      assert.equal(v.status, 'stopped');
      assert.match(v.stopReason, /scan token "leaked" was revoked/);
      return;
    }
    await sleep(100);
  }
  assert.fail('the scan kept running after its token was revoked');
});

// ---------- audit, limits, secrecy ----------

test('every use is audited, status polls coalesce into one counted entry, nothing holds the token', async () => {
  const id = await makeProject('audited');
  const { token, id: tokenId } = await makeToken(id, { name: 'audit-me' });
  const started = await bearer(token, 'POST', `/api/projects/${id}/scans`, {});
  const done = await waitDone(token, started.body.id);
  await bearer(token, 'GET', `/api/scans/${done.id}`);
  await bearer(token, 'GET', `/api/scans/${done.id}/report.json`);
  await bearer(token, 'GET', `/api/scans/${done.id}/report.sarif`);
  await bearer(token, 'POST', `/api/projects/${id}/authorization/revoke`, {}); // refused
  await session('DELETE', `/api/projects/${id}/tokens/${tokenId}`);

  const events = await audit(id);
  const used = events.filter((e) => e.event === 'token.used');
  const actions = used.map((e) => e.action);
  for (const a of ['scan.start', 'scan.status', 'report.json', 'report.sarif']) assert.ok(actions.includes(a), `${a} in ${actions}`);
  const polls = used.filter((e) => e.action === 'scan.status' && e.scanId === done.id);
  assert.ok(polls.length >= 1 && polls.length < 20, `polls were coalesced into ${polls.length} entries`);
  assert.ok(polls.reduce((n, e) => n + (e.count || 1), 0) >= 2, 'with a count of the polls they stand for');
  assert.ok(used.every((e) => e.tokenId === tokenId && e.by === 'token "audit-me"'));
  assert.ok(used.some((e) => e.action === 'scan.start' && e.scanId === started.body.id));
  assert.deepEqual([...new Set(events.filter((e) => /^token\./.test(e.event)).map((e) => e.event))].sort(), ['token.created', 'token.refused', 'token.revoked', 'token.used']);
  const created = events.find((e) => e.event === 'token.created');
  assert.equal(created.by, 'owner@example.com');
  assert.ok(created.expiresAt && created.tokenId === tokenId);
  assert.ok(!JSON.stringify(events).includes(token), 'the audit log never holds the token');
});

test('per-token limits: 10 scan starts an hour and 120 requests a minute', async () => {
  const startsId = await makeProject('limit-starts');
  const { token: t1 } = await makeToken(startsId);
  app.store.data.projects[startsId].authorization.expiresAt = new Date(Date.now() - 1000).toISOString(); // every attempt is refused by preflight; none reaches the network
  for (let i = 0; i < TOKEN_SCAN_STARTS_PER_HOUR; i++) assert.equal((await bearer(t1, 'POST', `/api/projects/${startsId}/scans`, {})).status, 422, `attempt ${i + 1}`);
  const limited = await bearer(t1, 'POST', `/api/projects/${startsId}/scans`, {});
  assert.equal(limited.status, 429);
  assert.ok(Number(limited.headers.get('retry-after')) > 0);
  assert.match(limited.body.error, /10 scan starts/);
  // Another token on the same project has its own allowance.
  app.store.data.projects[startsId].authorization.expiresAt = inDays(7);
  const { token: t2 } = await makeToken(startsId, { name: 'other' });
  app.store.data.projects[startsId].authorization.expiresAt = new Date(Date.now() - 1000).toISOString();
  assert.equal((await bearer(t2, 'POST', `/api/projects/${startsId}/scans`, {})).status, 422);

  const callsId = await makeProject('limit-calls');
  const { token: t3 } = await makeToken(callsId);
  for (let i = 0; i < TOKEN_CALLS_PER_MINUTE; i++) assert.equal((await bearer(t3, 'GET', '/api/scans/scan_000000000000')).status, 404, `call ${i + 1}`);
  const over = await bearer(t3, 'GET', '/api/scans/scan_000000000000');
  assert.equal(over.status, 429);
  assert.ok(Number(over.headers.get('retry-after')) > 0);
  assert.match(over.body.error, /120 requests/);
});

test('the token never appears in a log line, an export, the report, the store or an error', async () => {
  const id = await makeProject('secrecy');
  const { token } = await makeToken(id, { name: 'secret-keeper' });
  const started = await bearer(token, 'POST', `/api/projects/${id}/scans`, {});
  const done = await waitDone(token, started.body.id);
  const seen = [JSON.stringify(done)];
  for (const path of [`/api/scans/${done.id}/report.json`, `/api/scans/${done.id}/report.sarif`]) seen.push((await bearer(token, 'GET', path)).text);
  seen.push(await (await fetch(`${base}/reports/${done.id}`, { headers: { cookie: `bp_sid=${SID}` } })).text());
  seen.push(JSON.stringify((await session('GET', `/api/scans/${done.id}`)).body));
  seen.push((await bearer(token, 'GET', '/api/projects')).text, (await bearer(`bapi_x_${'y'.repeat(43)}`, 'GET', '/api/scans/x')).text);
  seen.push(JSON.stringify(app.store.data), JSON.stringify(await audit(id)));
  await session('DELETE', `/api/projects/${id}/tokens/${(await session('GET', `/api/projects/${id}/tokens`)).body[0].id}`);
  seen.push((await bearer(token, 'GET', `/api/scans/${done.id}`)).text); // a refused use after revocation
  seen.push(logs.join('\n'));
  for (const text of seen) assert.ok(!text.includes(token), 'the token is in a place it must not be');
  assert.ok(!logs.join('\n').includes(sha256(token)), 'nor its hash');
  assert.ok(logs.some((l) => l.includes('"path":"/api/scans/')), 'requests were logged, without credentials');
  assert.ok(logs.some((l) => l.includes('token:stk_')), 'the log names the token by id');
});

test('unknown tokens are refused alike and limited per address (last, because it uses up the allowance)', async () => {
  const fake = `bapi_abcdef_${'z'.repeat(43)}`;
  const first = await bearer(fake, 'GET', '/api/scans/scan_000000000000');
  assert.equal(first.status, 401);
  const malformed = await bearer('bapi_nonsense', 'GET', '/api/scans/scan_000000000000');
  assert.equal(malformed.status, 401);
  assert.equal(first.body.error, malformed.body.error, 'malformed and unknown look the same');
  let limited = null;
  for (let i = 0; i < 40 && !limited; i++) {
    const r = await bearer(fake, 'GET', '/api/scans/scan_000000000000');
    if (r.status === 429) limited = r;
  }
  assert.ok(limited, 'repeated bad tokens from one address are rate limited');
  assert.ok(Number(limited.headers.get('retry-after')) > 0);
});
