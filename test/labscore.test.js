// Scoring of lab playground runs: planted vs detected, without a simulation backend.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scoreRun, resolvePlayground, LabConfigError } from '../src/labscore.js';

const catalog = {
  version: 't',
  vulns: [
    { id: 'authn.a', test: 'authn', title: 'A', severity: 'high', detects: [{ title: 'Finding A' }] },
    { id: 'input.b', test: 'input', title: 'B', severity: 'low', detects: [{ title: 'Finding B', endpoint: 'GET /b' }] },
    { id: 'passive.c', test: 'passive', title: 'C', severity: 'low', detects: [{ title: 'Trace' }, { title: 'Server error' }] },
  ],
  presets: [{ id: 'hardened', vulns: [] }, { id: 'all', vulns: ['authn.a', 'input.b', 'passive.c'] }],
};
const finding = (id, title, endpoint = 'GET /x') => ({ id, title, endpoint, severity: 'low' });

test('a planted flaw that is found is a hit; a patched one that is found anyway is a false alarm', () => {
  const s = scoreRun(catalog, { planted: ['authn.a'], findings: [finding('f1', 'Finding A'), finding('f2', 'Finding B', 'GET /b')], tests: ['authn', 'input'] });
  assert.deepEqual(s.rows.map((r) => [r.id, r.outcome]), [['authn.a', 'hit'], ['input.b', 'false-alarm'], ['passive.c', 'clean']]);
  assert.equal(s.recall, 1);
  assert.equal(s.falseAlarms, 1);
});

test('passive entries are scored even though passive is never an authorized test', () => {
  const s = scoreRun(catalog, { planted: ['passive.c'], findings: [finding('f1', 'Trace'), finding('f2', 'Server error')], tests: ['authn'] });
  const row = s.rows.find((r) => r.id === 'passive.c');
  assert.equal(row.outcome, 'hit');
  assert.deepEqual(row.findings, ['f1', 'f2']);
  assert.deepEqual(s.unexplained, []);
  assert.equal(s.rows.some((r) => r.id === 'input.b'), false, 'a category that did not run is not scored');
});

test('hardened: nothing planted and nothing found is all clean, with no recall to report', () => {
  const s = scoreRun(catalog, { planted: [], findings: [], tests: ['authn', 'input'] });
  assert.ok(s.rows.every((r) => r.outcome === 'clean'));
  assert.equal(s.recall, null);
  assert.equal(s.falseAlarms, 0);
});

test('a finding no catalog entry explains is listed as unexplained', () => {
  const s = scoreRun(catalog, { planted: [], findings: [finding('f9', 'Something else')], tests: ['authn'] });
  assert.deepEqual(s.unexplained.map((u) => u.id), ['f9']);
});

test('an endpoint-pinned signature only matches that endpoint', () => {
  const s = scoreRun(catalog, { planted: ['input.b'], findings: [finding('f1', 'Finding B', 'GET /other')], tests: ['input'] });
  assert.equal(s.rows.find((r) => r.id === 'input.b').outcome, 'miss');
});

test('playground input resolves presets and ids, and refuses anything unknown', () => {
  assert.deepEqual(resolvePlayground(catalog, { preset: 'all' }), ['authn.a', 'input.b', 'passive.c']);
  assert.deepEqual(resolvePlayground(catalog, { vulns: ['input.b', 'authn.a', 'input.b'] }), ['authn.a', 'input.b']);
  for (const bad of [{ preset: 'nope' }, { vulns: ['nope.x'] }, { vulns: [{}] }, {}, { vulns: ['a', 'b', 'c', 'd'] }]) {
    assert.throws(() => resolvePlayground(catalog, bad), LabConfigError, JSON.stringify(bad));
  }
});
