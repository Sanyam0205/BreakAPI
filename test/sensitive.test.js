// Passive detection of sensitive fields (passwords, hashes, keys, SSNs) in JSON responses.
// The value itself must never reach stored evidence.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeResponse } from '../src/checks/passive.js';
import { evidence } from '../src/checks/common.js';

const TITLE = 'Sensitive data exposed in response';
const BCRYPT = `$2b$10$${'FakeBcryptHashForTests'.padEnd(53, '0')}`;
const res = (body, extra = {}) => ({
  method: 'GET', url: 'http://api.test/users/1', endpoint: 'GET /users/{id}', status: 200,
  contentType: 'application/json', headers: { 'content-type': 'application/json' }, setCookies: [],
  body: typeof body === 'string' ? body : JSON.stringify(body), ...extra,
});
const sensitive = (r) => analyzeResponse(r).filter((f) => f.title === TITLE);
const stored = (f) => JSON.stringify(f);

test('a password hash is reported with high confidence, and its value is masked everywhere', () => {
  const r = res({ id: 1, name: 'Alice', passwordHash: BCRYPT });
  const [f, ...rest] = sensitive(r);
  assert.equal(rest.length, 0);
  assert.equal(f.severity, 'high');
  assert.equal(f.confidence, 'high');
  assert.match(f.description, /passwordHash/);
  assert.ok(!stored(f).includes(BCRYPT), 'the finding never holds the hash');
  assert.ok(!stored(f).includes(BCRYPT.slice(7, 30)), 'not even part of it');
  // Every other finding built from the same response is masked too.
  assert.ok(r.evidenceBody && !r.evidenceBody.includes(BCRYPT));
  assert.ok(!JSON.stringify(evidence(r)).includes(BCRYPT));
  assert.equal(JSON.parse(r.evidenceBody).name, 'Alice', 'the rest of the body is kept');
  assert.deepEqual(f.secretValues, [BCRYPT], 'the scanner gets the value to scrub elsewhere');
});

test('values that look like keys, hex digests, PEM keys or SSNs are high confidence', () => {
  const cases = [
    { apiKey: 'Zx9Qw2Er7Ty4Ui1Op6As3Df8Gh5Jk0LmNbVcXz' },
    { password_hash: 'a'.repeat(32).replace(/a/g, (_, i) => '0123456789abcdef'[i % 16]) },
    { privateKey: '-----BEGIN PRIVATE KEY-----\nMIIfake\n-----END PRIVATE KEY-----' },
    { ssn: '123-45-6789' },
  ];
  for (const body of cases) {
    const [f] = sensitive(res(body));
    assert.ok(f, JSON.stringify(Object.keys(body)));
    assert.equal(f.confidence, 'high', Object.keys(body)[0]);
    assert.ok(!stored(f).includes(Object.values(body)[0]), Object.keys(body)[0]);
  }
});

test('a plain value under a sensitive name is low confidence, and short values are masked too', () => {
  const r = res({ user: { password: 'hunter2' }, secret: 'remember the alamo' });
  const found = sensitive(r);
  assert.equal(found.length, 2);
  for (const f of found) assert.equal(f.confidence, 'low');
  assert.equal(found.find((f) => /password/.test(f.description)).severity, 'high');
  assert.equal(found.find((f) => /"secret"/.test(f.description)).severity, 'medium');
  assert.ok(!r.evidenceBody.includes('hunter2') && !r.evidenceBody.includes('remember the alamo'));
  for (const f of found) assert.ok(!stored(f).includes('hunter2') && !stored(f).includes('alamo'));
});

test('hardened: empty, masked, boolean or non-sensitive fields report nothing and leave the body alone', () => {
  const quiet = [
    { password: '' }, { password: '   ' }, { password: null }, { passwordHash: false }, { password: '********' },
    { password: '[REDACTED]' }, { apiKey: '••••' }, { passwordSet: true }, { passwordUpdatedAt: '2026-01-01T00:00:00Z' },
    { accessToken: 'eyJhbGciOiJIUzI1NiJ9.e30.ZmFrZQ', tokenType: 'Bearer' }, { secretary: 'Dana' }, { hasSecret: true },
  ];
  for (const body of quiet) {
    const r = res(body);
    assert.deepEqual(sensitive(r), [], JSON.stringify(body));
    assert.equal(r.evidenceBody, undefined, JSON.stringify(body));
  }
  assert.deepEqual(sensitive(res('password=hunter2', { contentType: 'text/plain' })), [], 'only JSON is read');
  assert.deepEqual(sensitive(res({ passwordHash: BCRYPT }, { status: 404 })), [], 'only successful responses');
});

test('one finding per endpoint and kind of field', () => {
  const found = sensitive(res({ data: [{ passwordHash: BCRYPT }, { passwordHash: BCRYPT.replace('0', '1') }], meta: { apiKey: 'Zx9Qw2Er7Ty4Ui1Op6As3Df8Gh5Jk0LmNbVcXz' } }));
  assert.equal(found.length, 2);
  assert.equal(new Set(found.map((f) => f.key)).size, 2);
  assert.match(found.find((f) => /hash/i.test(f.description)).description, /data\.0\.passwordHash.*data\.1\.passwordHash/);
});
