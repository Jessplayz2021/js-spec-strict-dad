// GitHub client for the reviewer, only to https://api.github.com.
//
// Reads with GET. Writes go through write(), which takes a request built by lib/writeguard.mjs
// and checks it again (POST, a status or review path in an allowed repo, nothing else). The
// token lives only in this closure and in the Authorization header; it never goes in a URL.
// Redirects are never followed for writes. Paginated reads fail (throw) when they would be
// partial: a list that doesn't fit in maxPages is an error, not a shorter list.
//
// GitHub's search API has its own small limit (30 a minute), shared by every app and builder on
// Jess's token. Search reads go through a per-app gate: when GitHub says search is limited (a 403
// or 429, x-ratelimit-remaining 0, retry-after), Strict Dad stops asking until it may again and
// answers "rate limited" itself, without a request. That is always a temporary condition (an
// error), never an answer.

import { assertWritable } from './writeguard.mjs';
import { refuseWhileStopped } from './stopped.mjs';

export const API = 'https://api.github.com';
const TIMEOUT_MS = 20_000;

export class GitHubError extends Error {
  constructor(message, { status = 502, path = '', tooManyPages = false } = {}) {
    super(message);
    this.name = 'GitHubError';
    this.status = status;
    this.path = path;
    // Set only by getAll() when a list runs past maxPages. Code that treats "too many pages"
    // differently reads this flag, never a status code (GitHub could answer any status itself).
    this.tooManyPages = tooManyPages === true;
  }
}

function apiUrl(p) {
  const url = new URL(p, API);
  if (url.origin !== API || url.username || url.password) throw new GitHubError('Refused a request outside api.github.com.', { status: 400 });
  return url;
}

const nextLink = (value) => {
  for (const part of String(value ?? '').split(',')) {
    const m = part.match(/<([^>]+)>\s*;\s*rel="next"/);
    if (m) return m[1];
  }
  return null;
};

/** Reads a response body as bytes, giving up past `max` bytes. -> { buf, tooLarge, bytes } */
async function readCappedBuffer(res, max) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const buf = Buffer.from(await res.arrayBuffer());
    return buf.length > max ? { buf: Buffer.alloc(0), tooLarge: true, bytes: buf.length } : { buf, tooLarge: false, bytes: buf.length };
  }
  const reader = res.body.getReader();
  const chunks = [];
  let bytes = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    if (bytes > max) {
      try { await reader.cancel(); } catch { /* already closed */ }
      return { buf: Buffer.alloc(0), tooLarge: true, bytes };
    }
    chunks.push(Buffer.from(value));
  }
  return { buf: Buffer.concat(chunks), tooLarge: false, bytes };
}

/** Reads a response body as UTF-8 text, giving up past `max` bytes. -> { text, tooLarge, bytes } */
async function readCapped(res, max) {
  const r = await readCappedBuffer(res, max);
  return { text: r.tooLarge ? '' : r.buf.toString('utf8'), tooLarge: r.tooLarge, bytes: r.bytes };
}

const SEARCH_MIN_WAIT_MS = 1_000;
const SEARCH_FIRST_WAIT_MS = 60_000; // GitHub: "otherwise, wait for at least one minute"
const SEARCH_MAX_WAIT_MS = 60 * 60_000;

/**
 * The search back-off for one app. now() -> ms. Every client made in this process shares the
 * default one (appSearchGate below), so a new token or client doesn't reset it.
 *   blockedUntil() -> ms (0 = may ask now)
 *   limited(headers) after a 403/429 from search: wait as long as GitHub says (retry-after, else
 *     x-ratelimit-reset when remaining is 0), else one minute, doubling with every limited answer
 *     in a row. Any wait is between 1 s and an hour, so a bad header can't stop search for good.
 *   ok(headers) after a good answer: the doubling starts over; remaining 0 still waits for the reset.
 */
export function createSearchGate({ now = Date.now } = {}) {
  let until = 0;
  let strikes = 0;
  const header = (h, name) => (typeof h?.get === 'function' ? h.get(name) : null);
  const clamp = (ms) => Math.min(SEARCH_MAX_WAIT_MS, Math.max(SEARCH_MIN_WAIT_MS, ms));
  const resetWait = (h) => {
    if (header(h, 'x-ratelimit-remaining') !== '0') return null;
    const reset = Number(header(h, 'x-ratelimit-reset'));
    return Number.isFinite(reset) && reset > 0 ? reset * 1000 - now() : null;
  };
  const block = (ms) => { until = Math.max(until, now() + clamp(ms)); };
  return {
    blockedUntil: () => (now() < until ? until : 0),
    limited(h) {
      strikes += 1;
      const retryAfter = Number(header(h, 'retry-after'));
      if (header(h, 'retry-after') !== null && Number.isFinite(retryAfter) && retryAfter >= 0) return block(retryAfter * 1000);
      const reset = resetWait(h);
      if (reset !== null) return block(reset);
      return block(SEARCH_FIRST_WAIT_MS * 2 ** Math.min(strikes - 1, 10));
    },
    ok(h) {
      strikes = 0;
      const reset = resetWait(h);
      if (reset !== null && reset > 0) block(reset);
    },
  };
}

const appSearchGate = createSearchGate();
const clock = (ms) => new Date(ms).toISOString().slice(11, 19);

export function createGitHub({ token, fetchImpl = globalThis.fetch, searchGate = appSearchGate, stopped = null }) {
  const headers = (accept = 'application/vnd.github+json') => ({
    Authorization: `Bearer ${token}`,
    Accept: accept,
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'js-spec-strict-dad',
  });

  async function get(p, { accept } = {}) {
    const url = apiUrl(p);
    const search = url.pathname.startsWith('/search/');
    if (search) {
      const until = searchGate.blockedUntil();
      if (until) throw new GitHubError(`GitHub's search is rate limited: not asking again before ${clock(until)} UTC.`, { status: 429, path: url.pathname });
    }
    const res = await fetchImpl(url.href, { method: 'GET', headers: headers(accept), signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (search && (res.status === 403 || res.status === 429)) {
      searchGate.limited(res.headers);
      throw new GitHubError(`GitHub's search is rate limited (${res.status}): not asking again before ${clock(searchGate.blockedUntil())} UTC.`, { status: 429, path: url.pathname });
    }
    if (!res.ok) throw new GitHubError(`GitHub answered ${res.status} for ${url.pathname}.`, { status: res.status, path: url.pathname });
    if (search) searchGate.ok(res.headers);
    return { data: await res.json(), headers: res.headers };
  }

  /**
   * Every page of a list. `key` picks the list out of an object response (e.g. "jobs").
   * Throws when the list continues past maxPages: a partial list is never returned.
   */
  async function getAll(p, { maxPages = 10, key = null } = {}) {
    const out = [];
    let next = p;
    for (let page = 0; next; page += 1) {
      if (page >= maxPages) throw new GitHubError(`More than ${maxPages} pages for ${apiUrl(p).pathname}: refusing a partial list.`, { status: 502, path: p, tooManyPages: true });
      const { data, headers: h } = await get(next);
      const list = key ? data?.[key] : data;
      if (!Array.isArray(list)) throw new GitHubError(`Unexpected answer for ${apiUrl(p).pathname}.`, { status: 502, path: p });
      out.push(...list);
      next = nextLink(typeof h?.get === 'function' ? h.get('link') : h?.link);
    }
    return out;
  }

  /** A diff (compare or PR), or { tooLarge } when GitHub won't give it or it's over maxBytes. */
  async function diff(p, maxBytes) {
    const url = apiUrl(p);
    const res = await fetchImpl(url.href, { method: 'GET', headers: headers('application/vnd.github.diff'), signal: AbortSignal.timeout(60_000) });
    if (res.status === 406 || res.status === 422) return { text: '', tooLarge: true, bytes: null };
    if (!res.ok) throw new GitHubError(`GitHub answered ${res.status} for the diff.`, { status: res.status, path: url.pathname });
    return readCapped(res, maxBytes);
  }

  /** A file's raw text at a ref, or null if it doesn't exist (404). Anything else throws. */
  async function raw(owner, name, filePath, ref, maxBytes = 2 * 1024 * 1024) {
    const url = apiUrl(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/contents/${filePath.split('/').map(encodeURIComponent).join('/')}?ref=${encodeURIComponent(ref)}`);
    const res = await fetchImpl(url.href, { method: 'GET', headers: headers('application/vnd.github.raw+json'), signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (res.status === 404) return null;
    if (!res.ok) throw new GitHubError(`GitHub answered ${res.status} for ${filePath}.`, { status: res.status, path: url.pathname });
    const r = await readCapped(res, maxBytes);
    if (r.tooLarge) throw new GitHubError(`${filePath} is too large to read.`, { status: 413, path: url.pathname });
    return r.text;
  }

  async function write(req) {
    assertWritable(req);
    refuseWhileStopped(stopped); // the emergency stop (js-spec-idm#4)
    const url = apiUrl(req.path);
    const res = await fetchImpl(url.href, {
      method: 'POST',
      headers: { ...headers(), 'Content-Type': 'application/json' },
      body: JSON.stringify(req.body),
      redirect: 'manual',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (res.status < 200 || res.status >= 300) throw new GitHubError(`GitHub refused the write (${res.status}).`, { status: res.status, path: url.pathname });
    try { return await res.json(); } catch { return {}; }
  }

  /**
   * An artifact's zip. GitHub answers with a redirect to its blob storage: the redirect is followed
   * by hand, only to https *.blob.core.windows.net / *.actions.githubusercontent.com, and WITHOUT
   * the Authorization header (the URL is pre-signed). Size-capped. Throws on anything else.
   */
  async function artifactZip(owner, name, id, maxBytes = 1024 * 1024) {
    if (!Number.isSafeInteger(id) || id < 1) throw new GitHubError('Bad artifact id.', { status: 400 });
    const url = apiUrl(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/actions/artifacts/${id}/zip`);
    const res = await fetchImpl(url.href, { method: 'GET', headers: headers(), redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS) });
    let body = res;
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      let loc;
      try { loc = new URL(res.headers.get('location') ?? ''); } catch { throw new GitHubError('Bad artifact redirect.', { status: 502, path: url.pathname }); }
      const okHost = loc.protocol === 'https:' && !loc.username && !loc.password && (/\.blob\.core\.windows\.net$/i.test(loc.hostname) || /\.actions\.githubusercontent\.com$/i.test(loc.hostname));
      if (!okHost) throw new GitHubError('The artifact redirect went somewhere unexpected.', { status: 502, path: url.pathname });
      body = await fetchImpl(loc.href, { method: 'GET', headers: { 'User-Agent': 'js-spec-strict-dad' }, redirect: 'error', signal: AbortSignal.timeout(60_000) });
    }
    if (!body.ok) throw new GitHubError(`GitHub answered ${body.status} for the artifact.`, { status: body.status, path: url.pathname });
    const r = await readCappedBuffer(body, maxBytes);
    if (r.tooLarge) throw new GitHubError('The artifact is too large.', { status: 413, path: url.pathname });
    return r.buf;
  }

  return { get, getAll, diff, raw, artifactZip, write };
}
