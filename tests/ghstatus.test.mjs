// lib/ghstatus.mjs: reading the JS SPEC hub's GitHub status light (js-spec-idm#85). Shared test
// file, like the lib: the same copy is in js-spec-strict-dad and js-spec-radar. No real hub and no
// network: a fake `get`, a fake clock, or a throwaway server on 127.0.0.1 port 0.

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { hubPort, parseStatus, actionsDown, showBanner, incidentName, getHubJson, createGitHubStatusReader, UNKNOWN, HUB_PORT, HUB_PATH } from '../lib/ghstatus.mjs';

const status = (state, components = [], extra = {}) => ({ source: 'https://www.githubstatus.com/', enabled: true, state, components, affected: components.filter((c) => c.status !== 'operational').map((c) => c.name), incidents: [{ name: 'Incident with Actions', impact: 'major' }], updatedAt: 1796230000000, checkedAt: 1796230012000, ...extra });
const comp = (name, s) => ({ name, status: s });

test('hubPort: 4180 by default; JSSPEC_HUB_URL only as exactly http://127.0.0.1:<port>/', () => {
  assert.equal(hubPort({}), HUB_PORT);
  assert.equal(hubPort({ JSSPEC_HUB_URL: '' }), HUB_PORT);
  assert.equal(hubPort({ JSSPEC_HUB_URL: 'http://127.0.0.1:4500/' }), 4500);
  assert.equal(hubPort({ JSSPEC_HUB_URL: 'http://127.0.0.1:65535/' }), 65535);
  for (const bad of [
    'http://localhost:4180/', 'https://127.0.0.1:4180/', 'http://127.0.0.1:4180', 'http://127.0.0.1/', 'http://127.0.0.1:4180/api',
    'http://127.0.0.1:4180/?x=1', 'http://user:pw@127.0.0.1:4180/', 'http://127.0.0.1.evil.example:4180/', 'http://evil.example/',
    'http://[::1]:4180/', 'http://127.0.0.2:4180/', 'http://127.0.0.1:0/', 'http://127.0.0.1:65536/', 'http://127.0.0.1:04180/', ' http://127.0.0.1:4180/',
    'http://127.0.0.1:4180/\n', 'file:///C:/x',
  ]) assert.equal(hubPort({ JSSPEC_HUB_URL: bad }), null, bad);
});

test('a rejected JSSPEC_HUB_URL never reads anything: the status stays unknown', async () => {
  let calls = 0;
  const r = createGitHubStatusReader({ env: { JSSPEC_HUB_URL: 'http://evil.example:4180/' }, get: async () => { calls += 1; return status('outage'); } });
  assert.equal(r.port, null);
  assert.match(r.problem, /JSSPEC_HUB_URL/);
  assert.equal((await r.read()).state, 'unknown');
  assert.equal(calls, 0);
});

test('parseStatus: the hub\'s shape, strictly; anything odd is unknown', () => {
  const ok = parseStatus(status('degraded', [comp('Actions', 'degraded'), comp('Git Operations', 'operational')]));
  assert.equal(ok.state, 'degraded');
  assert.deepEqual(ok.components, [{ name: 'Actions', status: 'degraded' }, { name: 'Git Operations', status: 'operational' }]);
  assert.deepEqual(ok.affected, ['Actions']);
  assert.deepEqual(ok.incidents, [{ name: 'Incident with Actions', impact: 'major' }]);
  assert.equal(ok.checkedAt, 1796230012000);
  for (const odd of [null, undefined, 'outage', 42, [], [status('outage')], {}, { state: 7 }, { state: 'OUTAGE' }, { state: '' }, { state: 'x'.repeat(41) },
    { state: 'outage', components: 'Actions' }, { state: 'outage', incidents: {} }, { state: 'outage', affected: 'Actions' },
    { state: 'unknown', reason: 'no answer' }, status('outage', [comp('Actions', 'outage')], { enabled: false })]) {
    assert.equal(parseStatus(odd), UNKNOWN, JSON.stringify(odd));
  }
  // Bad entries are dropped, text is cleaned and clipped.
  const messy = parseStatus({ state: 'outage', components: [null, 1, { name: 'Actions' }, { name: 5, status: 'outage' }, { name: 'Act\u0000ions\n', status: 'outage' }, { name: 'Pages', status: 'Bad Status' }], incidents: [{ name: 'x'.repeat(500) }, { impact: 'major' }], affected: ['Actions', 3, null] });
  assert.deepEqual(messy.components, [{ name: 'Act ions', status: 'outage' }]);
  assert.equal(messy.incidents.length, 1);
  assert.equal(messy.incidents[0].name.length, 200);
  assert.equal(messy.incidents[0].impact, '');
  assert.deepEqual(messy.affected, ['Actions']);
  // A state the hub adds later is kept (not OK for banners), never turned into ok.
  assert.equal(parseStatus({ state: 'maintenance' }).state, 'maintenance');
});

test('actionsDown: only degraded/outage with the Actions part down or slow; unknown and the rest are false', () => {
  for (const s of ['degraded', 'outage', 'degraded_performance', 'partial_outage', 'major_outage']) {
    assert.equal(actionsDown(parseStatus(status('outage', [comp('Actions', s)]))), true, s);
    assert.equal(actionsDown(parseStatus(status('degraded', [comp('Actions', s)]))), true, s);
  }
  assert.equal(actionsDown(parseStatus(status('degraded', [comp('Webhooks', 'degraded'), comp('Actions', 'operational')], { affected: ['Webhooks'] }))), false, 'another part only');
  assert.equal(actionsDown(parseStatus(status('degraded', [comp('Actions', 'maintenance')], { affected: [] }))), false, 'maintenance is not down');
  assert.equal(actionsDown(parseStatus(status('outage', [], { affected: ['Actions'] }))), true, 'listed as affected');
  assert.equal(actionsDown(parseStatus(status('outage', [comp('actions ', 'outage')]))), true, 'name case and spaces');
  assert.equal(actionsDown(parseStatus(status('outage', [comp('GitHub Actions runners', 'outage')], { affected: [] }))), false, 'exact name only');
  for (const s of ['ok', 'recovering', 'unknown', 'maintenance']) assert.equal(actionsDown(parseStatus(status(s, [comp('Actions', 'outage')]))), false, s);
  assert.equal(actionsDown(UNKNOWN), false);
  assert.equal(actionsDown(null), false);
  assert.equal(actionsDown(undefined), false);
});

test('showBanner: degraded, outage or a state it doesn\'t know; never ok, recovering or unknown', () => {
  assert.equal(showBanner(parseStatus(status('degraded'))), true);
  assert.equal(showBanner(parseStatus(status('outage'))), true);
  assert.equal(showBanner(parseStatus(status('maintenance'))), true);
  for (const s of ['ok', 'recovering', 'unknown']) assert.equal(showBanner(parseStatus(status(s))), false, s);
  assert.equal(showBanner(UNKNOWN), false);
  assert.equal(showBanner(null), false);
  assert.equal(incidentName(parseStatus(status('outage'))), 'Incident with Actions');
  assert.equal(incidentName(parseStatus(status('outage', [], { incidents: [] }))), '');
  assert.equal(incidentName(UNKNOWN), '');
});

test('the reader: cached for 60 s (fake clock), one request at a time, any error is unknown', async () => {
  let clock = 1_000_000;
  let calls = 0;
  let answer = () => status('outage', [comp('Actions', 'outage')]);
  const seen = [];
  const r = createGitHubStatusReader({ env: {}, now: () => clock, get: async (opts) => { calls += 1; seen.push(opts); return answer(); } });
  const [a, b] = await Promise.all([r.read(), r.read()]);
  assert.equal(calls, 1, 'two reads at once share one request');
  assert.equal(a.state, 'outage');
  assert.equal(b, a);
  assert.deepEqual(seen[0], { port: 4180, timeoutMs: 2000, maxBytes: 1024 * 1024 });
  clock += 59_000;
  await r.read();
  assert.equal(calls, 1, 'still cached');
  clock += 2_000;
  answer = () => { throw new Error('ECONNREFUSED'); };
  assert.equal((await r.read()).state, 'unknown', 'hub down: unknown, never the old answer');
  assert.equal(calls, 2);
  answer = () => 'not an object';
  clock += 61_000;
  assert.equal((await r.read()).state, 'unknown');
  answer = async () => { throw Object.assign(new Error('timed out'), { code: 'ETIMEDOUT' }); };
  clock += 61_000;
  assert.equal((await r.read()).state, 'unknown');
  // A clock that goes backwards doesn't keep an old answer forever.
  answer = () => status('ok', [comp('Actions', 'operational')], { incidents: [] });
  clock -= 3_600_000;
  assert.equal((await r.read()).state, 'ok');
});

/** A throwaway "hub" on 127.0.0.1, port 0. handler(req, res). */
async function fakeHub(t, handler) {
  const hits = [];
  const server = http.createServer((req, res) => { hits.push({ url: req.url, method: req.method, headers: req.headers }); handler(req, res); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }));
  return { port: server.address().port, hits };
}
const json = (res, body, status = 200, type = 'application/json; charset=utf-8') => { res.writeHead(status, { 'Content-Type': type }); res.end(typeof body === 'string' ? body : JSON.stringify(body)); };

test('getHubJson: a plain GET of /api/github-status on 127.0.0.1, no credentials', async (t) => {
  const hub = await fakeHub(t, (req, res) => json(res, status('outage', [comp('Actions', 'outage')])));
  const body = await getHubJson({ port: hub.port });
  assert.equal(body.state, 'outage');
  assert.equal(hub.hits.length, 1);
  const h = hub.hits[0];
  assert.equal(h.method, 'GET');
  assert.equal(h.url, HUB_PATH);
  assert.equal(h.headers.host, `127.0.0.1:${hub.port}`);
  assert.equal(h.headers.authorization, undefined);
  assert.equal(h.headers.cookie, undefined);
  // Through the reader, pointed at the fake hub with JSSPEC_HUB_URL.
  const r = createGitHubStatusReader({ env: { JSSPEC_HUB_URL: `http://127.0.0.1:${hub.port}/` } });
  const s = await r.read();
  assert.equal(s.state, 'outage');
  assert.equal(actionsDown(s), true);
});

test('getHubJson: redirects aren\'t followed; errors, non-JSON, bad JSON, too big and timeouts all reject (and read as unknown)', async (t) => {
  let other = 0;
  const elsewhere = await fakeHub(t, (req, res) => { other += 1; json(res, status('ok')); });
  const cases = {
    redirect: (req, res) => { res.writeHead(302, { Location: `http://127.0.0.1:${elsewhere.port}/api/github-status` }); res.end(); },
    error: (req, res) => json(res, { error: 'nope' }, 500),
    html: (req, res) => json(res, '<html>hub</html>', 200, 'text/html'),
    badJson: (req, res) => json(res, '{"state": "outage"'),
    tooBig: (req, res) => json(res, { state: 'outage', pad: 'x'.repeat(4096) }),
    tooBigChunked: (req, res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.write('{"state":"outage","pad":"'); res.write('x'.repeat(4096)); res.end('"}'); },
    hang: () => { /* never answers */ },
    cutOff: (req, res) => { res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': '1000' }); res.write('{"state":'); setTimeout(() => res.destroy(), 20); },
  };
  for (const [name, handler] of Object.entries(cases)) {
    const hub = await fakeHub(t, handler);
    const started = Date.now();
    await assert.rejects(getHubJson({ port: hub.port, timeoutMs: 300, maxBytes: 1024 }), name);
    assert.ok(Date.now() - started < 2000, `${name} gave up in time`);
    const r = createGitHubStatusReader({ env: { JSSPEC_HUB_URL: `http://127.0.0.1:${hub.port}/` }, get: (o) => getHubJson({ ...o, timeoutMs: 300, maxBytes: 1024 }) });
    assert.equal((await r.read()).state, 'unknown', name);
  }
  assert.equal(other, 0, 'the redirect was never followed');
  // Nothing listening (a port that was just freed): refused.
  const free = await new Promise((r) => { const s = http.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
  await assert.rejects(getHubJson({ port: free, timeoutMs: 500 }));
  await assert.rejects(getHubJson({ port: 0 }), /bad hub port/);
});
