// GitHub client for the reviewer, only to https://api.github.com.
//
// Reads with GET. Writes go through write(), which takes a request built by lib/writeguard.mjs
// and checks it again (POST, a status or review path in an allowed repo, nothing else). The
// token lives only in this closure and in the Authorization header; it never goes in a URL.
// Redirects are never followed for writes. Paginated reads fail (throw) when they would be
// partial: a list that doesn't fit in maxPages is an error, not a shorter list.

import { assertWritable } from './writeguard.mjs';

export const API = 'https://api.github.com';
const TIMEOUT_MS = 20_000;

export class GitHubError extends Error {
  constructor(message, { status = 502, path = '' } = {}) {
    super(message);
    this.name = 'GitHubError';
    this.status = status;
    this.path = path;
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

/** Reads a response body, giving up past `max` bytes. -> { text, tooLarge, bytes } */
async function readCapped(res, max) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const text = await res.text();
    const bytes = Buffer.byteLength(text);
    return bytes > max ? { text: '', tooLarge: true, bytes } : { text, tooLarge: false, bytes };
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
      return { text: '', tooLarge: true, bytes };
    }
    chunks.push(Buffer.from(value));
  }
  return { text: Buffer.concat(chunks).toString('utf8'), tooLarge: false, bytes };
}

export function createGitHub({ token, fetchImpl = globalThis.fetch }) {
  const headers = (accept = 'application/vnd.github+json') => ({
    Authorization: `Bearer ${token}`,
    Accept: accept,
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'js-spec-strict-dad',
  });

  async function get(p, { accept } = {}) {
    const url = apiUrl(p);
    const res = await fetchImpl(url.href, { method: 'GET', headers: headers(accept), signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (!res.ok) throw new GitHubError(`GitHub answered ${res.status} for ${url.pathname}.`, { status: res.status, path: url.pathname });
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
      if (page >= maxPages) throw new GitHubError(`More than ${maxPages} pages for ${apiUrl(p).pathname}: refusing a partial list.`, { status: 507, path: p });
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

  return { get, getAll, diff, raw, write };
}
