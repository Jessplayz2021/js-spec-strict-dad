import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { createServer, start, APP } from '../server.mjs';
import { normalizeConfig } from '../lib/config.mjs';
import { makeMarker } from '../lib/marker.mjs';
import { silentLog } from './helpers.mjs';

function request(port, path, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path, method, headers: { Host: `127.0.0.1:${port}`, ...headers } }, (res) => {
      let data = '';
      res.on('data', (d) => { data += d; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: data, json: (() => { try { return JSON.parse(data); } catch { return null; } })() }));
    });
    req.on('error', reject);
    if (body) req.end(JSON.stringify(body)); else req.end();
  });
}

const KEY = crypto.randomBytes(32);
async function serve(t, overrides = {}) {
  const calls = [];
  const reviewer = {
    counts: () => ({ queued: 2, reviewedToday: 3, passedToday: 2, failedToday: 1 }),
    snapshot: () => ({ paused: false, capped: false, queue: [{ repo: 'js-spec-hub', number: 1, sha: 'a'.repeat(40), title: 'Secret project' }], running: null, recent: [], reviewsToday: 3, dailyCap: 20 }),
    poll: () => calls.push('poll'), pause: () => calls.push('pause'), resume: () => calls.push('resume'), retry: () => { calls.push('retry'); return true; },
  };
  const auth = { status: () => ({ state: 'ok', login: 'Jessplayz2021', message: '' }), connect: async () => ({ state: 'ok' }) };
  const server = createServer({ auth, reviewer, config: normalizeConfig({}), signingKey: () => KEY, log: silentLog, ...overrides });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => server.close(r)));
  return { port: server.address().port, calls };
}

test('/health answers with the app name; CORS only for local origins', async (t) => {
  const { port } = await serve(t);
  const r = await request(port, '/health', { headers: { Origin: 'http://127.0.0.1:4173' } });
  assert.deepEqual(r.json, { ok: true, app: APP });
  assert.equal(r.headers['access-control-allow-origin'], 'http://127.0.0.1:4173');
  const evil = await request(port, '/health', { headers: { Origin: 'https://evil.example' } });
  assert.equal(evil.headers['access-control-allow-origin'], undefined);
});

test('/api/summary: generic counts for the hub, no repo names or titles', async (t) => {
  const { port } = await serve(t);
  const r = await request(port, '/api/summary');
  assert.equal(r.json.connected, true);
  assert.deepEqual(r.json.items.map((i) => i.label), ['Queued', 'Reviewed today', 'Passed today', 'Failed today']);
  assert.equal(r.json.items[1].value, '3/20');
  assert.doesNotMatch(r.text, /js-spec-hub|Secret project/);
});

test('Host guard: a foreign Host (DNS rebinding) gets 421', async (t) => {
  const { port } = await serve(t);
  assert.equal((await request(port, '/api/state', { headers: { Host: `evil.example:${port}` } })).status, 421);
});

test('actions need the app header; strict CSP on the page', async (t) => {
  const { port, calls } = await serve(t);
  assert.equal((await request(port, '/api/poll', { method: 'POST' })).status, 403);
  assert.equal((await request(port, '/api/poll', { method: 'POST', headers: { 'X-Strict-Dad': '1' } })).status, 202);
  assert.deepEqual(calls, ['poll']);
  const page = await request(port, '/');
  assert.equal(page.status, 200);
  assert.match(page.headers['content-security-policy'], /script-src 'self'/);
  assert.equal((await request(port, '/../server.mjs')).status, 404);
});

test('/api/verify: checks a marker for IDM (local, app header), never signs anything', async (t) => {
  const { port } = await serve(t);
  const sha = 'c'.repeat(40);
  const body = `review\n\n${makeMarker({ key: KEY, repo: 'Jessplayz2021/js-spec-hub', pr: 4, sha, verdict: 'pass' })}`;
  const ok = await request(port, '/api/verify', { method: 'POST', headers: { 'X-Strict-Dad': '1' }, body: { body, repo: 'Jessplayz2021/js-spec-hub', pr: 4, sha } });
  assert.deepEqual(ok.json, { valid: true, verdict: 'pass', repo: 'Jessplayz2021/js-spec-hub', pr: 4, sha });
  const tampered = await request(port, '/api/verify', { method: 'POST', headers: { 'X-Strict-Dad': '1' }, body: { body: body.replace('verdict=pass', 'verdict=fail') } });
  assert.deepEqual(tampered.json, { valid: false, reason: 'bad-mac' });
  const wrongSha = await request(port, '/api/verify', { method: 'POST', headers: { 'X-Strict-Dad': '1' }, body: { body, sha: 'd'.repeat(40) } });
  assert.equal(wrongSha.json.reason, 'wrong-sha');
  assert.equal((await request(port, '/api/verify', { method: 'POST', body: { body } })).status, 403, 'needs the app header');
  assert.equal((await request(port, '/api/verify', { method: 'GET' })).status, 404);
  assert.doesNotMatch(ok.text + tampered.text, new RegExp(KEY.toString('hex')));
});

test('/api/verify with no key loaded says so', async (t) => {
  const { port } = await serve(t, { signingKey: () => null });
  const r = await request(port, '/api/verify', { method: 'POST', headers: { 'X-Strict-Dad': '1' }, body: { body: 'x' } });
  assert.deepEqual(r.json, { valid: false, reason: 'no-key' });
});

test('actions are refused over the tailnet (remote), even with the header', async (t) => {
  const remote = { enabled: true, hosts: ['pc.tail.ts.net'], allowedLogins: ['me@example.com'] };
  const { port } = await serve(t, { remote });
  const r = await request(port, '/api/verify', { method: 'POST', headers: { Host: `pc.tail.ts.net:${port}`, 'Tailscale-User-Login': 'me@example.com', 'X-Strict-Dad': '1' }, body: { body: 'x' } });
  assert.equal(r.status, 403);
});

test('demo mode starts on its own port, reviews made-up PRs and sends nothing anywhere', async () => {
  const s = await start({ demo: true, port: 0, log: silentLog });
  try {
    const port = s.server.address().port;
    const r = await request(port, '/api/state');
    assert.equal(r.json.demo, true);
    for (let i = 0; i < 100 && s.reviewer.snapshot().recent.length < 3; i += 1) await new Promise((res) => setTimeout(res, 100));
    const states = s.reviewer.snapshot().recent.map((x) => `${x.repo}:${x.state}`).sort();
    assert.deepEqual(states, ['js-spec-hub:success', 'js-spec-matsumi:success', 'js-spec-radar:failure']);
  } finally {
    await s.close();
  }
});
