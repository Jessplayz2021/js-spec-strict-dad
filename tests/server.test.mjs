import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import fsp from 'node:fs/promises';
import { createServer, start, APP, githubBanner } from '../server.mjs';
import { normalizeConfig } from '../lib/config.mjs';
import { makeMarker } from '../lib/marker.mjs';
import { Ledger, ledgerKey } from '../lib/ledger.mjs';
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
    reviewNext: (ids, opts) => { calls.push(['reviewNext', ids, opts]); return ids.number === 1 ? { ok: true, moved: true } : ids.number === 2 ? { ok: false, reason: 'running' } : ids.number === 3 ? { ok: false, reason: 'audit-failed' } : { ok: false, reason: 'not-queued' }; },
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

const H = 'c'.repeat(40);
const BS = 'b'.repeat(40);
const WF = 'e'.repeat(40);
const F = { repo: 'Jessplayz2021/js-spec-hub', pr: 4, head: H, base: 'main', basesha: BS, verdict: 'pass', ci: 'pass', cireason: 'none', wf: WF };
const LK = ledgerKey(F.repo, 4, H, 'main');
const req = (marker, over = {}) => ({ repo: F.repo, pr: 4, head: H, base: 'main', marker, ...over });
const post = (port, body, headers = { 'X-Strict-Dad': '1' }) => request(port, '/api/verify', { method: 'POST', headers, body });
const tuple = (f) => ({ verdict: f.verdict, ci: f.ci, cireason: f.cireason, wf: f.wf, basesha: f.basesha });
const V3 = { reviewers: null, version: 3 };

test('/api/verify v3: valid only with a good MAC, matching fields and the exact ledger tuple; returns cireason', async (t) => {
  const ledger = new Ledger(null);
  const { port } = await serve(t, { ledger });
  const marker = `review

${makeMarker({ key: KEY, ...F })}`;
  assert.deepEqual((await post(port, req(marker))).json, { valid: false, reason: 'not-in-ledger', ...tuple(F), ...V3 }, 'a correct marker the reviewer never recorded');
  ledger.record(LK, tuple(F));
  const ok = await post(port, req(marker));
  assert.deepEqual(ok.json, { valid: true, ...tuple(F), ...V3 });
  assert.equal((await post(port, req(marker.replace('verdict=pass', 'verdict=fail')))).json.reason, 'bad-mac');
  assert.equal((await post(port, req(marker, { head: 'd'.repeat(40) }))).json.reason, 'wrong-head');
  assert.equal((await post(port, req(marker, { base: 'release' }))).json.reason, 'wrong-base');
  assert.equal((await post(port, req(marker, { pr: 5 }))).json.reason, 'wrong-pr');
  assert.equal((await post(port, req(`${marker}
${marker}`))).json.reason, 'duplicate-marker');
  assert.equal((await post(port, req('no marker'))).json.reason, 'no-marker');
  assert.doesNotMatch(ok.text, new RegExp(KEY.toString('hex')));
});

test('/api/verify v3: a self-change or failed tuple is valid (authentic) when the ledger holds exactly it; IDM decides mergeability', async (t) => {
  const ledger = new Ledger(null);
  const { port } = await serve(t, { ledger });
  const self = { ...F, ci: 'fail', cireason: 'self-change' };
  ledger.record(LK, tuple(self));
  assert.deepEqual((await post(port, req(makeMarker({ key: KEY, ...self })))).json, { valid: true, ...tuple(self), ...V3 });
  // A marker for any other tuple of the same pair (e.g. a forged "none") is never valid.
  assert.equal((await post(port, req(makeMarker({ key: KEY, ...F })))).json.reason, 'ledger-mismatch');
  assert.equal((await post(port, req(makeMarker({ key: KEY, ...self, verdict: 'fail' })))).json.reason, 'ledger-mismatch');
  ledger.entries[LK] = [{ result: 'pass', ...tuple(F), wf: 'f'.repeat(40) }];
  assert.equal((await post(port, req(makeMarker({ key: KEY, ...F })))).json.reason, 'ledger-mismatch');
});

test('/api/verify v3: strict request types, 400 otherwise; 413 when too big; header and method guards', async (t) => {
  const { port } = await serve(t, { ledger: new Ledger(null) });
  const m = makeMarker({ key: KEY, ...F });
  for (const bad of [{}, req(m, { pr: '4' }), req(m, { pr: 4.5 }), req(m, { head: 'abc' }), req(m, { head: H.toUpperCase() }), req(m, { base: '' }), req(m, { base: 5 }), req(m, { repo: 7 }), req(42), { ...req(m), extra: 1 }, [req(m)]]) {
    const r = await post(port, bad);
    assert.equal(r.status, 400, JSON.stringify(bad).slice(0, 80));
    assert.equal(r.json.valid, false);
  }
  const huge = await post(port, req(`${'x'.repeat(200 * 1024)}${m}`));
  assert.equal(huge.status, 413);
  assert.equal((await post(port, req(m), {})).status, 403, 'needs the app header');
  assert.equal((await request(port, '/api/verify', { method: 'GET' })).status, 404);
});

test('/api/verify v4: returns reviewers and version; the ledger must hold exactly those reviewers', async (t) => {
  const ledger = new Ledger(null);
  const { port } = await serve(t, { ledger });
  const F4 = { ...F, version: 4, reviewers: 'claude:pass,codex:pass' };
  const marker = `review\n\n${makeMarker({ key: KEY, ...F4 })}`;
  ledger.record(LK, { ...tuple(F), version: 4, reviewers: 'claude:pass,codex:pass' });
  assert.deepEqual((await post(port, req(marker))).json, { valid: true, ...tuple(F), reviewers: 'claude:pass,codex:pass', version: 4 });
  // Signed with other reviewers than the ledger holds: no.
  assert.equal((await post(port, req(makeMarker({ key: KEY, ...F, version: 4, reviewers: 'claude:pass' })))).json.reason, 'ledger-mismatch');
  // A v4 marker whose ledger entry has no reviewers (a v3 entry): no. And a v3 marker against a v4 entry: no.
  const v3ledger = new Ledger(null);
  v3ledger.record(LK, tuple(F));
  const s2 = await serve(t, { ledger: v3ledger });
  assert.equal((await post(s2.port, req(marker))).json.reason, 'ledger-mismatch');
  assert.equal((await post(port, req(makeMarker({ key: KEY, ...F })))).json.reason, 'ledger-mismatch');
  // v3 is still accepted (until IDM's switch): reviewers null, version 3.
  assert.deepEqual((await post(s2.port, req(makeMarker({ key: KEY, ...F })))).json, { valid: true, ...tuple(F), ...V3 });
});

test('/api/verify with no key loaded says so (valid:false)', async (t) => {
  const { port } = await serve(t, { signingKey: () => null, ledger: new Ledger(null) });
  assert.deepEqual((await post(port, req('x'))).json, { valid: false, reason: 'no-key' });
});

test('/api/ledger/clear: needs the header AND a one-time token that only the page (same-origin) gets', async (t) => {
  const ledger = new Ledger(null);
  ledger.record(LK, { verdict: 'fail', ci: 'pass', cireason: 'none', wf: WF, basesha: BS });
  const { port } = await serve(t, { ledger });
  const ids = { repo: 'js-spec-hub', pr: 4, head: H, base: 'main' };
  const hdr = { 'X-Strict-Dad': '1' };
  const page = { ...hdr, 'Sec-Fetch-Site': 'same-origin' };
  assert.equal((await request(port, '/api/ledger/clear', { method: 'POST', body: ids })).status, 403, 'no header');
  assert.equal((await request(port, '/api/ledger/clear', { method: 'POST', headers: hdr, body: ids })).status, 403, 'header alone is not enough');
  assert.equal((await request(port, '/api/ledger/token', { method: 'POST', headers: hdr, body: ids })).status, 403, 'a token only for the page itself');
  assert.equal((await request(port, '/api/ledger/token', { method: 'POST', headers: { ...page, 'Sec-Fetch-Site': 'cross-site' }, body: ids })).status, 403);
  const tok = (await request(port, '/api/ledger/token', { method: 'POST', headers: page, body: ids })).json.token;
  assert.match(tok, /^[0-9a-f]{32}$/);
  assert.equal((await request(port, '/api/ledger/clear', { method: 'POST', headers: hdr, body: { ...ids, pr: 5, token: tok } })).status, 403, 'a token is bound to one entry (and is used up)');
  assert.equal(ledger.has(LK), true);
  const tok2 = (await request(port, '/api/ledger/token', { method: 'POST', headers: page, body: ids })).json.token;
  assert.equal((await request(port, '/api/ledger/clear', { method: 'POST', headers: hdr, body: { ...ids, token: tok2 } })).status, 200);
  assert.equal(ledger.has(LK), false);
  assert.equal((await request(port, '/api/ledger/clear', { method: 'POST', headers: hdr, body: { ...ids, token: tok2 } })).status, 403, 'one-time');
});

test('#83 /api/queue/next (Review next): the page on this PC only; app header and same-origin needed; passes who', async (t) => {
  const { port, calls } = await serve(t);
  const ids = { repo: 'js-spec-hub', number: 1, head: H, base: 'main' };
  const page = { 'X-Strict-Dad': '1', 'Sec-Fetch-Site': 'same-origin' };
  const next = (body, headers = page) => request(port, '/api/queue/next', { method: 'POST', headers, body });
  assert.equal((await next(ids, {})).status, 403, 'no app header');
  assert.equal((await next(ids, { 'X-Strict-Dad': '1' })).status, 403, 'an API caller without the page\'s same-origin fetch');
  assert.equal((await next(ids, { ...page, 'Sec-Fetch-Site': 'cross-site' })).status, 403);
  assert.equal((await next(ids, { ...page, 'Sec-Fetch-Site': 'none' })).status, 403);
  assert.deepEqual(calls, [], 'nothing reached the reviewer');
  const ok = await next(ids);
  assert.equal(ok.status, 200);
  assert.deepEqual(ok.json, { ok: true, moved: true });
  assert.deepEqual(calls, [['reviewNext', { name: 'js-spec-hub', number: 1, head: H, base: 'main' }, { who: 'local page' }]]);
  assert.equal((await next({ ...ids, number: 2 })).status, 409, 'running: never skipped');
  assert.equal((await next({ ...ids, number: 3 })).status, 500, 'not audited, not moved');
  assert.equal((await next({ ...ids, number: 4 })).status, 404);
  assert.equal((await request(port, '/api/queue/next', { method: 'GET', headers: page })).status, 404);
});

test('#83 /api/queue/next from the phone (tailnet) is 403, even with the header and same-origin', async (t) => {
  const remote = { enabled: true, hosts: ['pc.tail.ts.net'], allowedLogins: ['me@example.com'] };
  const { port, calls } = await serve(t, { remote });
  const r = await request(port, '/api/queue/next', { method: 'POST', headers: { Host: `pc.tail.ts.net:${port}`, 'Tailscale-User-Login': 'me@example.com', 'X-Strict-Dad': '1', 'Sec-Fetch-Site': 'same-origin' }, body: { repo: 'js-spec-hub', number: 1, head: H, base: 'main' } });
  assert.equal(r.status, 403);
  assert.deepEqual(calls, []);
  // The phone can still read the page's state (read-only), with the concurrency in it.
  const state = await request(port, '/api/state', { headers: { Host: `pc.tail.ts.net:${port}`, 'Tailscale-User-Login': 'me@example.com' } });
  assert.equal(state.status, 200);
  assert.equal(state.json.config.concurrency, 1);
});

test('actions are refused over the tailnet (remote), even with the header', async (t) => {
  const remote = { enabled: true, hosts: ['pc.tail.ts.net'], allowedLogins: ['me@example.com'] };
  const { port } = await serve(t, { remote });
  const r = await request(port, '/api/verify', { method: 'POST', headers: { Host: `pc.tail.ts.net:${port}`, 'Tailscale-User-Login': 'me@example.com', 'X-Strict-Dad': '1' }, body: { body: 'x' } });
  assert.equal(r.status, 403);
});

test('round 4: every request from a socket that isn\'t this PC is refused, whatever its Host header says', async (t) => {
  const server = createServer({ auth: { status: () => ({ state: 'ok' }) }, reviewer: { counts: () => ({}) }, config: normalizeConfig({}), log: silentLog });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => server.close(r)));
  const port = server.address().port;
  const ask = (remoteAddress) => new Promise((resolve) => {
    const req = Object.assign(new (class extends EventTarget {})(), { url: '/health', method: 'GET', headers: { host: `127.0.0.1:${port}` }, socket: { remoteAddress }, on() { return this; } });
    const res = { status: 0, writeHead(s) { this.status = s; return this; }, setHeader() {}, end() { resolve(this.status); } };
    server.emit('request', req, res);
  });
  for (const peer of ['192.168.1.20', '100.64.0.7', '::ffff:10.0.0.1', undefined]) assert.equal(await ask(peer), 403, String(peer));
  for (const peer of ['127.0.0.1', '::1', '::ffff:127.0.0.1']) assert.equal(await ask(peer), 200, peer);
});

test('demo mode starts on its own port, reviews made-up PRs and sends nothing anywhere', async () => {
  const s = await start({ demo: true, port: 0, log: silentLog });
  try {
    const port = s.server.address().port;
    const r = await request(port, '/api/state');
    assert.equal(r.json.demo, true);
    assert.deepEqual(r.json.github, { banner: null }, 'the demo never reads the hub');
    for (let i = 0; i < 100 && s.reviewer.snapshot().recent.length < 4; i += 1) await new Promise((res) => setTimeout(res, 100));
    const states = s.reviewer.snapshot().recent.map((x) => `${x.repo}:${x.state}`).sort();
    assert.deepEqual(states, ['js-spec-council:success', 'js-spec-hub:success', 'js-spec-matsumi:success', 'js-spec-radar:failure']);
    // The demo runs marker v4 with a made-up Codex; the agent-built PR got both reviews.
    assert.match(r.json.claude.reviewers.line, /Codex \(on\)\. Marker v4/);
    const council = s.reviewer.snapshot().recent.find((x) => x.repo === 'js-spec-council');
    assert.equal(council.reviewers, 'claude:pass,codex:pass');
  } finally {
    await s.close();
  }
});

// ---------- GitHub banner (js-spec-idm#85) ----------

const GH = {
  actionsDown: { state: 'outage', components: [{ name: 'Actions', status: 'outage' }], affected: ['Actions'], incidents: [{ name: 'Incident with Actions', impact: 'major' }] },
  actionsSlow: { state: 'degraded', components: [{ name: 'Actions', status: 'degraded' }], affected: ['Actions'], incidents: [] },
  webhooksDown: { state: 'degraded', components: [{ name: 'Actions', status: 'operational' }, { name: 'Webhooks', status: 'degraded' }], affected: ['Webhooks'], incidents: [] },
  later: { state: 'maintenance', components: [], affected: [], incidents: [] },
  recovering: { state: 'recovering', components: [{ name: 'Actions', status: 'operational' }], affected: [], incidents: [{ name: 'Incident with Actions', impact: 'critical' }] },
  ok: { state: 'ok', components: [{ name: 'Actions', status: 'operational' }], affected: [], incidents: [] },
  unknown: { state: 'unknown', components: [], affected: [], incidents: [] },
};
const ACTIONS_BANNER = 'GitHub Actions is having problems: reviews may wait. Strict Dad won\'t fail a PR for missing CI during the outage (up to 6 h).';
const SLOW_BANNER = 'GitHub is having problems: reviews may be slow.';

test('#85 /api/state: a GitHub banner only while GitHub is degraded or down', async (t) => {
  const cases = [
    [GH.actionsDown, ACTIONS_BANNER], [GH.actionsSlow, ACTIONS_BANNER],
    [GH.webhooksDown, SLOW_BANNER], [GH.later, SLOW_BANNER],
    [GH.recovering, null], [GH.ok, null], [GH.unknown, null],
  ];
  for (const [status, banner] of cases) {
    const { port } = await serve(t, { githubStatus: async () => status });
    const r = await request(port, '/api/state');
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.github, { banner }, status.state);
  }
  // No reader, a reader that throws or answers nonsense: no banner, and the page still loads.
  for (const githubStatus of [undefined, async () => { throw new Error('hub down'); }, async () => 'outage', async () => null]) {
    const { port } = await serve(t, githubStatus ? { githubStatus } : {});
    const r = await request(port, '/api/state');
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.github, { banner: null });
  }
});

test('#85 the banner names the configured ceiling, and says nothing about waiting when the wait is off', () => {
  assert.match(githubBanner(GH.actionsDown, 12), /\(up to 12 h\)\.$/);
  assert.equal(githubBanner(GH.actionsDown, 0), SLOW_BANNER);
  assert.equal(githubBanner(GH.ok, 6), null);
  assert.equal(githubBanner(null, 6), null);
});

test('#85 /api/state keeps its gates: a foreign Host gets 421 and GitHub\'s status isn\'t even read', async (t) => {
  let reads = 0;
  const { port } = await serve(t, { githubStatus: async () => { reads += 1; return GH.actionsDown; } });
  assert.equal((await request(port, '/api/state', { headers: { Host: `evil.example:${port}` } })).status, 421);
  assert.equal(reads, 0);
});

test('#85 the page shows the banner with textContent only, in a role=status line', async () => {
  const html = await fsp.readFile(new URL('../public/index.html', import.meta.url), 'utf8');
  const js = await fsp.readFile(new URL('../public/app.js', import.meta.url), 'utf8');
  assert.match(html, /<p id="gh-banner" class="gh-banner" role="status"><\/p>/);
  assert.match(js, /\$\('#gh-banner'\)\.textContent = banner/);
  assert.doesNotMatch(js, /\.innerHTML\s*=/);
});

test('#230 every file the page asks for is served, as what it is, and nothing else in public/', async (t) => {
  const { port } = await serve(t);
  const page = (f) => fsp.readFile(new URL(`../public/${f}`, import.meta.url), 'utf8');
  const wanted = [...`${await page('index.html')} ${await page('app.css')}`.matchAll(/(?:src|href)="(\/[^"]+)"|url\("([^"]+)"\)/g)].map((m) => m[1] ?? m[2]);
  assert.equal(wanted.length, 7);
  const type = { js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', svg: 'image/svg+xml', woff2: 'font/woff2' };
  for (const url of [...wanted, '/marks.js']) {
    const r = await request(port, url);
    assert.equal(r.status, 200, url);
    assert.equal(r.headers['content-type'], type[url.split('.').pop()], url);
  }
  for (const url of ['/fonts/', '/fonts/LICENCE.txt', '/fonts/../../server.mjs', '/public/app.js']) assert.equal((await request(port, url)).status, 404, url);
});

test('emergency stop (js-spec-idm#4): the page can be read and says so, and nothing it asks is done', async (t) => {
  let stop = { since: null };
  const { port, calls } = await serve(t, { stopped: () => stop });
  const headers = { 'x-strict-dad': '1', 'sec-fetch-site': 'same-origin' };
  for (const route of ['poll', 'pause', 'resume', 'auth/retry', 'verify', 'retry', 'chat/send', 'chat/clear', 'queue/next', 'ledger/token', 'ledger/clear']) {
    const r = await request(port, `/api/${route}`, { method: 'POST', headers, body: {} });
    assert.equal(r.status, 503, route);
    assert.equal(r.json.reason, 'js-spec-stopped', route);
  }
  assert.deepEqual(calls, []);
  assert.equal((await request(port, '/health')).status, 200);
  assert.equal((await request(port, '/api/summary')).json.headline, 'Stopped');
  assert.match((await request(port, '/api/state')).json.github.banner, /JS Spec is stopped/);
  stop = null;
  assert.equal((await request(port, '/api/poll', { method: 'POST', headers })).status, 202);
  assert.deepEqual(calls, ['poll']);
});
