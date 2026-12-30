// Forge (Forgejo) client for the reviewer (F5), only to the Forge on this PC.
//
// The base URL must be exactly http://127.0.0.1:<port> (Forge listens there and nowhere else);
// anything else is refused before a request is made. Reads are GETs to /api/v1. Writes go through
// write(), which takes a request built by lib/forgewrite.mjs and checks it again. The token (the
// Strict Dad Forge account's, from a file Jess made) lives only in this closure and the
// Authorization header, never in a URL. Redirects are never followed: Forge's API answers 401/403
// for a missing sign-in; a redirect means something else is answering. Lists fail when they would
// be partial (past maxPages), as on GitHub.

import fs from 'node:fs';
import { assertForgeWritable } from './forgewrite.mjs';
import { isForgePipeline, FORGE_PIPELINE_PATH } from '../checks/forge-ci.mjs';
import { refuseWhileStopped } from './stopped.mjs';

const TIMEOUT_MS = 20_000;
export const PAGE_LIMIT = 50;
const BASE = /^http:\/\/127\.0\.0\.1:([1-9]\d{0,4})$/;

export class ForgeError extends Error {
  constructor(message, { status = 502, path = '', tooManyPages = false } = {}) {
    super(message);
    this.name = 'ForgeError';
    this.status = status;
    this.path = path;
    this.tooManyPages = tooManyPages === true;
  }
}

// Forgejo's compare is ".../compare/<base>...<head>" (three dots). That one form, at the end of the
// path and with two full commit SHAs, is the only ".." a Forge path may hold (F5-b review fix: the
// ancestor check in checks/forge-ci.mjs needs it). Every other ".." is refused, and so are "." and
// ".." segments and "%2e" in any case (the URL parser would collapse them), and, after parsing, any
// path the parser changed at all (a backslash, a space): what is sent is exactly what was built.
const COMPARE_TAIL = /\/compare\/([0-9a-f]{40})\.\.\.([0-9a-f]{40})$/;

/** May this API path (with its query) be sent to Forge? -> boolean */
export function forgePathOk(p) {
  if (typeof p !== 'string' || !p.startsWith('/') || p.startsWith('//') || /%2e/i.test(p)) return false;
  if (p.split('?')[0].split('/').some((s) => s === '.' || s === '..')) return false;
  return !p.replace(COMPARE_TAIL, '/compare/$1-$2').includes('..');
}

/** A Forge base URL: exactly http://127.0.0.1:<port>, port 1-65535. -> the URL or null. */
export function forgeBase(url) {
  const m = typeof url === 'string' ? BASE.exec(url) : null;
  return m && Number(m[1]) <= 65535 ? url : null;
}

export function createForge({ baseUrl, token, fetchImpl = globalThis.fetch, stopped = null }) {
  const base = forgeBase(baseUrl);
  if (!base) throw new ForgeError('Refused: Forge must be http://127.0.0.1:<port>.', { status: 400 });
  if (typeof token !== 'string' || !/^[0-9a-f]{40}$/.test(token)) throw new ForgeError('Refused: that isn\'t a Forge token.', { status: 400 });
  const origin = new URL(base).origin;
  const headers = (accept = 'application/json') => ({ Authorization: `token ${token}`, Accept: accept, 'User-Agent': 'js-spec-strict-dad' });

  const apiUrl = (p) => {
    if (!forgePathOk(p)) throw new ForgeError('Refused a bad Forge path.', { status: 400 });
    const url = new URL(`/api/v1${p}`, origin);
    if (url.origin !== origin || url.username || url.password) throw new ForgeError('Refused a request outside Forge.', { status: 400 });
    if (!url.pathname.startsWith('/api/v1/') || url.pathname !== `/api/v1${p.split('?')[0]}`) throw new ForgeError('Refused a bad Forge path.', { status: 400 });
    return url;
  };

  async function send(url, init) {
    const res = await fetchImpl(url.href, { ...init, redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (res.status >= 300 && res.status < 400) throw new ForgeError(`Forge answered with a redirect for ${url.pathname}.`, { status: res.status, path: url.pathname });
    return res;
  }

  /** One GET: the JSON and the list total Forgejo reports in X-Total-Count (null if none). */
  async function getPage(p) {
    const url = apiUrl(p);
    const res = await send(url, { method: 'GET', headers: headers() });
    if (!res.ok) throw new ForgeError(`Forge answered ${res.status} for ${url.pathname}.`, { status: res.status, path: url.pathname });
    let data;
    try { data = await res.json(); } catch { throw new ForgeError(`Forge's answer for ${url.pathname} isn't JSON.`, { path: url.pathname }); }
    const t = res.headers?.get?.('x-total-count');
    return { data, total: typeof t === 'string' && /^\d{1,9}$/.test(t) ? Number(t) : null };
  }

  async function get(p) {
    return (await getPage(p)).data;
  }

  /**
   * Every page of a list (Forgejo's page/limit). `key` picks the list out of an object answer.
   * Never partial (F5-b review fix): the list ends at the total Forge reports (X-Total-Count, or
   * total_count next to `key`), or, when Forge reports none, at an empty page. A short page alone
   * never ends it (it would fail open for "no other PR shares this head"). Fewer items than the
   * total, a total that changes between pages, or more than maxPages pages: refused.
   */
  async function getAll(p, { maxPages = 10, key = null } = {}) {
    const out = [];
    let total = null;
    const partial = (why) => new ForgeError(`${why} for ${p.split('?')[0]}: refusing a partial list.`, { path: p });
    for (let page = 1; ; page += 1) {
      if (page > maxPages) throw new ForgeError(`More than ${maxPages} pages for ${p.split('?')[0]}: refusing a partial list.`, { path: p, tooManyPages: true });
      const { data, total: header } = await getPage(`${p}${p.includes('?') ? '&' : '?'}page=${page}&limit=${PAGE_LIMIT}`);
      const list = key ? data?.[key] : data;
      if (!Array.isArray(list)) throw new ForgeError(`Unexpected answer for ${p.split('?')[0]}.`, { path: p });
      const said = header ?? (key && Number.isSafeInteger(data?.total_count) && data.total_count >= 0 ? data.total_count : null);
      if (said !== null) {
        if (total !== null && said !== total) throw partial('The list changed while Strict Dad read it');
        total = said;
      }
      out.push(...list);
      if (total === null) {
        if (!list.length) return out;
      } else if (out.length === total) {
        return out;
      } else if (out.length > total || !list.length) {
        throw partial(`Forge said ${total} but sent ${out.length}`);
      }
    }
  }

  /** A file's text at a commit, or null when it isn't there (404). */
  async function raw(owner, name, filePath, ref, maxBytes = 2 * 1024 * 1024) {
    if (!/^[0-9a-f]{40}$/.test(ref)) throw new ForgeError('Refused: raw files are read at a commit SHA only.', { status: 400 });
    const url = apiUrl(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/raw/${filePath.split('/').map(encodeURIComponent).join('/')}?ref=${ref}`);
    const res = await send(url, { method: 'GET', headers: headers('*/*') });
    if (res.status === 404) return null;
    if (!res.ok) throw new ForgeError(`Forge answered ${res.status} for ${filePath}.`, { status: res.status, path: url.pathname });
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > maxBytes) throw new ForgeError(`${filePath} is too large to read.`, { status: 413, path: url.pathname });
    return buf.toString('utf8');
  }

  /** A pull request's diff as text (F5-b), or { tooLarge } past maxBytes. */
  async function diff(p, maxBytes) {
    const url = apiUrl(p);
    const res = await send(url, { method: 'GET', headers: headers('text/plain') });
    if (!res.ok) throw new ForgeError(`Forge answered ${res.status} for the diff.`, { status: res.status, path: url.pathname });
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > maxBytes) return { text: '', tooLarge: true, bytes: buf.length };
    return { text: buf.toString('utf8'), tooLarge: false, bytes: buf.length };
  }

  async function write(req) {
    assertForgeWritable(req);
    refuseWhileStopped(stopped); // the emergency stop (js-spec-idm#4)
    const url = apiUrl(req.path);
    const res = await send(url, { method: 'POST', headers: { ...headers(), 'Content-Type': 'application/json' }, body: JSON.stringify(req.body) });
    if (res.status < 200 || res.status >= 300) throw new ForgeError(`Forge refused the write (${res.status}).`, { status: res.status, path: url.pathname });
    try { return await res.json(); } catch { return {}; }
  }

  return { get, getAll, raw, diff, write };
}

/**
 * The jsspec-strict-dad Forge token from Jess's token file (F5-b): 40 hex characters, nothing else.
 * -> { token } or { error } (never the file's content).
 */
export function readForgeToken(file, { read = (f) => fs.readFileSync(f, 'utf8') } = {}) {
  if (typeof file !== 'string' || !file) return { error: 'No Forge token file is set (forge.tokenFile).' };
  let text;
  try { text = String(read(file)); } catch (err) { return { error: `Couldn't read the Forge token file (${String(err?.code ?? 'error').slice(0, 20)}).` }; }
  const token = text.replace(/^\uFEFF/, '').trim();
  return /^[0-9a-f]{40}$/.test(token) ? { token } : { error: 'The Forge token file doesn\'t hold a Forge token.' };
}

const forgeCache = new Map(); // pipeline sha -> boolean (a commit never changes)
/**
 * Does js-spec-strict-dad at `sha` have the Forge pipeline? Read from GITHUB (where Strict Dad
 * lives), with the reviewer's GitHub client: the SHA pins the content wherever it is read.
 */
export async function pipelineIsForge(gh, sha) {
  if (forgeCache.has(sha)) return forgeCache.get(sha);
  const ok = isForgePipeline(await gh.raw('Jessplayz2021', 'js-spec-strict-dad', FORGE_PIPELINE_PATH, sha));
  if (forgeCache.size > 200) forgeCache.clear();
  forgeCache.set(sha, ok);
  return ok;
}
