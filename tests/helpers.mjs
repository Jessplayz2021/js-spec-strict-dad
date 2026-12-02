// Shared test helpers: throwaway git repos, a fake GitHub (fetch level), a fake CLI.

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// Token-shaped values are built at runtime, so this repo never holds one (family rule, and
// Strict Dad's own secrets check would rightly flag a literal).
export const FAKE_TOKEN = ['gho', 'StrictDadTest_9f8e7d6c5b4a3210ZYXWV'].join('_');
export const realLookingGithubToken = () => ['ghp', 'R8kq2LmZ7vTn4WcYp1HsX9dJf3BgQ6uEa0Ni'].join('_');

export function tmpDir(t, prefix = 'sd-test-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
  return dir;
}

const git = (dir, args) => execFileSync('git', ['-C', dir, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...args], { encoding: 'utf8', windowsHide: true }).trim();

/** A repo with a base commit and a head commit on top. files: { path: text | null (delete) } */
export function makeRepo(t, base, head) {
  const dir = tmpDir(t, 'sd-repo-');
  git(dir, ['init', '-q', '-b', 'main']);
  const write = (files) => {
    for (const [p, text] of Object.entries(files)) {
      const full = path.join(dir, ...p.split('/'));
      if (text === null) { fs.rmSync(full, { force: true }); continue; }
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, text);
    }
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-q', '--allow-empty', '-m', 'commit']);
    return git(dir, ['rev-parse', 'HEAD']);
  };
  const baseSha = write(base);
  const headSha = write(head);
  return { dir, base: baseSha, head: headSha };
}

/** Fake shell tools for the security check: no bash or shellcheck needed. */
export const fakeShellTools = (issues = {}) => ({
  bashN: (file) => (fs.readFileSync(file, 'utf8').includes('if then') ? { ok: false, output: `${file}: line 2: syntax error near unexpected token 'then'` } : { ok: true }),
  shellcheck: (file) => ({ issues: fs.readFileSync(file, 'utf8').includes('$UNQUOTED') ? [{ line: 3, level: 'warning', message: 'Double quote to prevent globbing and word splitting. [SC2086]' }] : (issues.all ?? []) }),
});

/** A fake api.github.com at the fetch level. routes: [[method, RegExp, handler(req) -> { status, json, text, headers }]] */
export function fakeFetch(routes) {
  const calls = [];
  const fetchImpl = async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    const body = opts.body ? JSON.parse(opts.body) : undefined;
    const call = { method, path: u.pathname, search: u.search, url: u.href, headers: opts.headers, body };
    calls.push(call);
    for (const [m, re, handler] of routes) {
      if (m !== method) continue;
      const match = re.exec(u.pathname + u.search);
      if (!match) continue;
      const r = await handler(call, match);
      const status = r.status ?? 200;
      const text = r.text ?? JSON.stringify(r.json ?? {});
      return new Response(status === 204 ? null : text, { status, headers: r.headers ?? { 'content-type': 'application/json' } });
    }
    return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
  };
  return { fetchImpl, calls };
}

export const silentLog = { info() {}, warn() {}, error() {} };
