// Forge (Forgejo) client for the reviewer (F5), only to the Forge on this PC.
//
// The base URL must be exactly http://127.0.0.1:<port> (Forge listens there and nowhere else);
// anything else is refused before a request is made. Reads are GETs to /api/v1. Writes go through
// write(), which takes a request built by lib/forgewrite.mjs and checks it again. The token (the
// Strict Dad Forge account's, from a file Jess made) lives only in this closure and the
// Authorization header, never in a URL. Redirects are never followed: Forge's API answers 401/403
// for a missing sign-in; a redirect means something else is answering. Lists fail when they would
// be partial (past maxPages), as on GitHub.

import { assertForgeWritable } from './forgewrite.mjs';
import { isForgePipeline, FORGE_PIPELINE_PATH } from '../checks/forge-ci.mjs';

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

/** A Forge base URL: exactly http://127.0.0.1:<port>, port 1-65535. -> the URL or null. */
export function forgeBase(url) {
  const m = typeof url === 'string' ? BASE.exec(url) : null;
  return m && Number(m[1]) <= 65535 ? url : null;
}

export function createForge({ baseUrl, token, fetchImpl = globalThis.fetch }) {
  const base = forgeBase(baseUrl);
  if (!base) throw new ForgeError('Refused: Forge must be http://127.0.0.1:<port>.', { status: 400 });
  if (typeof token !== 'string' || !/^[0-9a-f]{40}$/.test(token)) throw new ForgeError('Refused: that isn\'t a Forge token.', { status: 400 });
  const origin = new URL(base).origin;
  const headers = (accept = 'application/json') => ({ Authorization: `token ${token}`, Accept: accept, 'User-Agent': 'js-spec-strict-dad' });

  const apiUrl = (p) => {
    if (typeof p !== 'string' || !p.startsWith('/') || p.startsWith('//') || p.includes('..')) throw new ForgeError('Refused a bad Forge path.', { status: 400 });
    const url = new URL(`/api/v1${p}`, origin);
    if (url.origin !== origin || url.username || url.password) throw new ForgeError('Refused a request outside Forge.', { status: 400 });
    return url;
  };

  async function send(url, init) {
    const res = await fetchImpl(url.href, { ...init, redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (res.status >= 300 && res.status < 400) throw new ForgeError(`Forge answered with a redirect for ${url.pathname}.`, { status: res.status, path: url.pathname });
    return res;
  }

  async function get(p) {
    const url = apiUrl(p);
    const res = await send(url, { method: 'GET', headers: headers() });
    if (!res.ok) throw new ForgeError(`Forge answered ${res.status} for ${url.pathname}.`, { status: res.status, path: url.pathname });
    return res.json();
  }

  /** Every page of a list (Forgejo's page/limit). `key` picks the list out of an object answer. */
  async function getAll(p, { maxPages = 10, key = null } = {}) {
    const out = [];
    for (let page = 1; ; page += 1) {
      if (page > maxPages) throw new ForgeError(`More than ${maxPages} pages for ${p.split('?')[0]}: refusing a partial list.`, { path: p, tooManyPages: true });
      const data = await get(`${p}${p.includes('?') ? '&' : '?'}page=${page}&limit=${PAGE_LIMIT}`);
      const list = key ? data?.[key] : data;
      if (!Array.isArray(list)) throw new ForgeError(`Unexpected answer for ${p.split('?')[0]}.`, { path: p });
      out.push(...list);
      if (list.length < PAGE_LIMIT) return out;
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

  async function write(req) {
    assertForgeWritable(req);
    const url = apiUrl(req.path);
    const res = await send(url, { method: 'POST', headers: { ...headers(), 'Content-Type': 'application/json' }, body: JSON.stringify(req.body) });
    if (res.status < 200 || res.status >= 300) throw new ForgeError(`Forge refused the write (${res.status}).`, { status: res.status, path: url.pathname });
    try { return await res.json(); } catch { return {}; }
  }

  return { get, getAll, raw, write };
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
