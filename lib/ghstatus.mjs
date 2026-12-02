// GitHub's status, as the JS SPEC hub reads it (js-spec-idm#85). The hub asks githubstatus.com
// every few minutes and serves its "status light" at GET http://127.0.0.1:4180/api/github-status
// (js-spec-hub README, "GitHub status light"). This file only ever asks the hub, on this PC.
//
// Shared file: the same copy lives in js-spec-strict-dad and js-spec-radar (first written for
// js-spec-idm#85, like the family's lib/remote.mjs). Change it in both.
//
// The rules:
//   - One address: http://127.0.0.1:<port>/api/github-status. The port is 4180, or the one in
//     JSSPEC_HUB_URL, which must be exactly http://127.0.0.1:<port>/ (anything else: the light is
//     never read, so it stays unknown).
//   - A plain GET: no token, no cookies, no credentials of any kind. Redirects aren't followed,
//     the answer is capped at 1 MB and the try gives up after 2 s.
//   - The answer is cached for 60 s, and parsed strictly. Any error, timeout, status other than
//     200, non-JSON or odd shape reads as { state: 'unknown' }: "don't know", never "fine".

import http from 'node:http';

export const HUB_PORT = 4180;
export const HUB_PATH = '/api/github-status';
export const LIMITS = Object.freeze({ timeoutMs: 2000, maxBytes: 1024 * 1024, cacheMs: 60_000 });
export const UNKNOWN = Object.freeze({ state: 'unknown', components: Object.freeze([]), incidents: Object.freeze([]), affected: Object.freeze([]), checkedAt: null });
/** The states the hub sends today. Another one (it may add more) is kept, and counts as "not OK". */
export const KNOWN_STATES = Object.freeze(['ok', 'degraded', 'outage', 'recovering', 'unknown']);

const clip = (s, n) => String(s).replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, n);

/**
 * The hub's port from JSSPEC_HUB_URL (unset or empty = 4180), or null when it is set to anything
 * but exactly http://127.0.0.1:<port>/ (no other host, scheme, path, user or query).
 */
export function hubPort(env = process.env) {
  const raw = env?.JSSPEC_HUB_URL;
  if (raw === undefined || raw === '') return HUB_PORT;
  const m = /^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})\/$/.exec(typeof raw === 'string' ? raw : '');
  if (!m) return null;
  const port = Number(m[1]);
  return port <= 65535 ? port : null;
}

/** A strict reading of the hub's JSON. Anything unexpected -> UNKNOWN. */
export function parseStatus(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return UNKNOWN;
  if (raw.enabled === false) return UNKNOWN;
  const state = raw.state;
  if (typeof state !== 'string' || !/^[a-z_]{1,40}$/.test(state) || state === 'unknown') return UNKNOWN;
  const list = (v, max) => (v === undefined ? [] : Array.isArray(v) ? v.slice(0, max) : null);
  const comps = list(raw.components, 200);
  const incs = list(raw.incidents, 50);
  const aff = list(raw.affected, 200);
  if (!comps || !incs || !aff) return UNKNOWN;
  const text = (v, n) => (typeof v === 'string' && v.length <= 1000 ? clip(v, n) : null);
  const components = comps.flatMap((c) => {
    const name = text(c?.name, 100);
    const status = typeof c?.status === 'string' && /^[a-z_]{1,40}$/.test(c.status) ? c.status : null;
    return name && status ? [Object.freeze({ name, status })] : [];
  });
  const incidents = incs.flatMap((i) => {
    const name = text(i?.name, 200);
    return name ? [Object.freeze({ name, impact: typeof i?.impact === 'string' && /^[a-z_]{1,20}$/.test(i.impact) ? i.impact : '' })] : [];
  });
  const affected = aff.map((a) => text(a, 100)).filter(Boolean);
  const checkedAt = Number.isFinite(raw.checkedAt) ? raw.checkedAt : null;
  return Object.freeze({ state, components: Object.freeze(components), incidents: Object.freeze(incidents), affected: Object.freeze(affected), checkedAt });
}

const isActions = (name) => typeof name === 'string' && name.trim().toLowerCase() === 'actions';
// The hub's own words for a part (degraded, outage) and githubstatus.com's (the rest).
const DOWN = new Set(['degraded', 'outage', 'degraded_performance', 'partial_outage', 'major_outage']);

/**
 * Is GitHub Actions itself having problems? True only when the light is degraded or outage AND
 * the Actions part is down or slow (or listed as affected). ok, recovering, unknown and any state
 * the hub may add later -> false: not knowing is never a reason to wait longer.
 */
export function actionsDown(status) {
  if (!status || (status.state !== 'degraded' && status.state !== 'outage')) return false;
  const comps = Array.isArray(status.components) ? status.components : [];
  if (comps.some((c) => isActions(c?.name) && DOWN.has(c?.status))) return true;
  return Array.isArray(status.affected) && status.affected.some(isActions);
}

/** Banner-worthy: degraded, outage, or a state this file doesn't know. Not ok, recovering or unknown. */
export function showBanner(status) {
  const state = status?.state;
  return typeof state === 'string' && state !== 'ok' && state !== 'recovering' && state !== 'unknown';
}

/** The first open incident's name, or ''. */
export const incidentName = (status) => (Array.isArray(status?.incidents) && typeof status.incidents[0]?.name === 'string' ? status.incidents[0].name : '');

/**
 * GET http://127.0.0.1:<port>/api/github-status -> the parsed JSON body. Rejects on anything else:
 * a status other than 200 (a redirect included: never followed), a body that isn't JSON, over
 * maxBytes, or no answer within timeoutMs. Sends no credentials.
 */
export function getHubJson({ port, timeoutMs = LIMITS.timeoutMs, maxBytes = LIMITS.maxBytes }) {
  return new Promise((resolve, reject) => {
    let done = false;
    let req = null;
    const finish = (err, value) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (err) { req?.destroy(); reject(err); } else resolve(value);
    };
    const timer = setTimeout(() => finish(new Error(`the hub didn't answer within ${timeoutMs} ms`)), timeoutMs);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return finish(new Error('bad hub port'));
    req = http.get({ host: '127.0.0.1', port, path: HUB_PATH, agent: false, headers: { Host: `127.0.0.1:${port}`, Accept: 'application/json' } }, (res) => {
      if (res.statusCode !== 200) { res.resume(); return finish(new Error(`the hub answered ${res.statusCode}`)); }
      if (!/^application\/json\b/i.test(String(res.headers['content-type'] ?? ''))) { res.resume(); return finish(new Error('the hub answered something other than JSON')); }
      if (Number(res.headers['content-length']) > maxBytes) { res.resume(); return finish(new Error('the hub\'s answer is too big')); }
      const chunks = [];
      let size = 0;
      res.on('data', (c) => {
        size += c.length;
        if (size > maxBytes) finish(new Error('the hub\'s answer is too big'));
        else chunks.push(c);
      });
      res.on('end', () => {
        try { finish(null, JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch { finish(new Error('the hub\'s answer isn\'t valid JSON')); }
      });
      res.on('error', (err) => finish(err));
      res.on('close', () => finish(new Error('the hub closed the connection early')));
    });
    req.on('error', (err) => finish(err));
  });
}

/**
 * The reader: read() -> Promise<status>, never rejects. One request at a time, answers (good or
 * unknown) cached for ttlMs. `get` and `now` are there for the tests (no network, a fake clock).
 */
export function createGitHubStatusReader({ env = process.env, get = getHubJson, now = Date.now, ttlMs = LIMITS.cacheMs } = {}) {
  const port = hubPort(env);
  let cache = null; // { at, value }
  let inflight = null;
  async function read() {
    if (port === null) return UNKNOWN;
    if (cache && now() - cache.at < ttlMs && now() >= cache.at) return cache.value;
    if (!inflight) {
      inflight = (async () => {
        let value;
        try { value = parseStatus(await get({ port, timeoutMs: LIMITS.timeoutMs, maxBytes: LIMITS.maxBytes })); } catch { value = UNKNOWN; }
        cache = { at: now(), value };
        return value;
      })().finally(() => { inflight = null; });
    }
    return inflight;
  }
  return { read, port, problem: port === null ? 'JSSPEC_HUB_URL must be http://127.0.0.1:<port>/ exactly, so the GitHub status light is off (status unknown).' : '' };
}
