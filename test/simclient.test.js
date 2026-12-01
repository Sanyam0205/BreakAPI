// The playground only runs against a simulation catalog version this breakAPI knows how to score.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApp } from '../src/server.js';
import { loadConfig } from '../src/config.js';
import { createSimClient, SUPPORTED_CATALOG_VERSIONS, CatalogVersionError } from '../src/simclient.js';

const KEY = 'stub-control-key-0123456789-abcdef';
const quiet = { info() {}, warn() {}, error() {} };
const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));

// A stand-in control API that serves only a catalog with the given version.
async function stubSim(version) {
  const server = createServer((req, res) => {
    if (req.url !== '/_control/catalog' || req.headers.authorization !== `Bearer ${KEY}`) {
      res.writeHead(404, { 'content-type': 'application/json' }).end('{}');
      return;
    }
    const catalog = { version, vulns: [{ id: 'config.cors-reflect', test: 'config', title: 'CORS', severity: 'high', summary: 's', patched: 'p', detects: [{ title: 'x' }] }], presets: [{ id: 'hardened', title: 'H', summary: 's', vulns: [] }] };
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(catalog));
  });
  return { server, url: `http://127.0.0.1:${await listen(server)}` };
}

const cleanup = [];
after(async () => { for (const f of cleanup) await f(); });

async function appAgainst(simUrl) {
  const dataDir = mkdtempSync(join(tmpdir(), 'breakapi-simclient-'));
  const app = createApp({ config: loadConfig({}, { dataDir, quiet: true, allowLocalTargets: true, simUrl, simControlKey: KEY }), log: quiet });
  const base = `http://127.0.0.1:${await listen(app.server)}`;
  cleanup.push(async () => { await app.lab.shutdown(); app.server.close(); rmSync(dataDir, { recursive: true, force: true }); });
  return base;
}
const call = async (base, method, path, body) => {
  const r = await fetch(base + path, { method, headers: { 'content-type': 'application/json', 'x-breakapi': '1' }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, body: await r.json().catch(() => null) };
};

test('the supported catalog versions are one explicit list of strings', () => {
  assert.ok(Array.isArray(SUPPORTED_CATALOG_VERSIONS) && SUPPORTED_CATALOG_VERSIONS.length > 0);
  for (const v of SUPPORTED_CATALOG_VERSIONS) assert.equal(typeof v, 'string');
});

test('a listed catalog version is accepted', async () => {
  const sim = await stubSim(SUPPORTED_CATALOG_VERSIONS.at(-1));
  cleanup.push(() => sim.server.close());
  const c = await createSimClient({ url: sim.url, key: KEY }).catalog();
  assert.equal(c.version, SUPPORTED_CATALOG_VERSIONS.at(-1));
  const lab = (await call(await appAgainst(sim.url), 'GET', '/api/lab')).body;
  assert.equal(lab.playground.available, true);
});

test('an unlisted catalog version turns the playground off with a clear reason, and runs are refused', async () => {
  for (const version of ['999', 1, undefined]) {
    const sim = await stubSim(version);
    cleanup.push(() => sim.server.close());
    await assert.rejects(createSimClient({ url: sim.url, key: KEY }).catalog(), (err) => {
      assert.ok(err instanceof CatalogVersionError);
      assert.match(err.message, /catalog version/i);
      for (const v of SUPPORTED_CATALOG_VERSIONS) assert.ok(err.message.includes(v), err.message);
      return true;
    });
    const base = await appAgainst(sim.url);
    const lab = (await call(base, 'GET', '/api/lab')).body;
    assert.equal(lab.playground.available, false);
    assert.match(lab.playground.reason, /catalog version/i);
    const r = await call(base, 'POST', '/api/lab/runs', { preset: 'hardened' });
    assert.equal(r.status, 503);
    assert.match(r.body.error, /catalog version/i);
    assert.ok(!JSON.stringify(r.body).includes(KEY));
  }
});
