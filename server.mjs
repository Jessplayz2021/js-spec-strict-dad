// JS SPEC // STRICT DAD - the local AI reviewer. Plain Node, no dependencies.
//   node server.mjs           then open http://127.0.0.1:4189
//   node server.mjs --demo    made-up PRs and a made-up Claude on http://127.0.0.1:4199
//
// It watches open pull requests in your js-spec-* repos (and JSspec-portfolio), reviews each new
// head commit with the Claude Code CLI (read-only tools, in a throwaway checkout), posts one
// review comment and sets the strict-dad/ai-review status. Your GitHub token comes from the
// GitHub CLI and stays in memory.

import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { readGhToken, makeLogger } from './lib/token.mjs';
import { createGitHub } from './lib/github.mjs';
import { loadConfig, normalizeConfig } from './lib/config.mjs';
import { StateStore } from './lib/state.mjs';
import { createReviewer, defaultFileExists } from './lib/reviewer.mjs';
import { findClaude, runClaude } from './lib/claude.mjs';
import { checkoutCommit, basicHeader } from './lib/checkout.mjs';
import { loadRemote, remoteGate, remoteBanner, PRIVATE_MESSAGE, REMOTE_OFF } from './lib/remote.mjs';
import { demoGitHub, demoRunClaude, demoCheckout } from './lib/demo.mjs';
import { loadOrCreateKey, keyPath, verifyMarker } from './lib/marker.mjs';
import crypto from 'node:crypto';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
export const APP = 'js-spec-strict-dad';
export const VERSION = '1.0';
export const PORT_DEFAULT = 4189;
export const DEMO_PORT_DEFAULT = 4199;

const STATIC = {
  '/': ['public/index.html', 'text/html; charset=utf-8'],
  '/index.html': ['public/index.html', 'text/html; charset=utf-8'],
  '/app.css': ['public/app.css', 'text/css; charset=utf-8'],
  '/app.js': ['public/app.js', 'text/javascript; charset=utf-8'],
  '/favicon.svg': ['public/favicon.svg', 'image/svg+xml'],
};

const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
};
const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]']);

function send(res, status, body, type = 'application/json; charset=utf-8', extra = {}) {
  const payload = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store', ...SECURITY_HEADERS, ...extra });
  res.end(payload);
}

function readJson(req, max = 16 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > max) { reject(Object.assign(new Error('Request too big.'), { status: 413 })); req.destroy(); } else chunks.push(c);
    });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch { reject(Object.assign(new Error('Not JSON.'), { status: 400 })); } });
    req.on('error', reject);
  });
}

export function healthCorsAllowed(origin, remote = REMOTE_OFF) {
  if (/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(origin)) return true;
  const m = /^https:\/\/([^/:]+)(:\d+)?$/.exec(origin);
  return Boolean(m && remote?.enabled && remote.hosts.includes(m[1].toLowerCase()));
}

// ---------- GitHub sign-in (token from the GitHub CLI, memory only) ----------

export function createAuth({ readToken = () => readGhToken(), fetchImpl = globalThis.fetch, makeClient = (token) => createGitHub({ token, fetchImpl }) } = {}) {
  let gh = null;
  let login = null;
  let token = null;
  let state = 'checking';
  let message = '';
  const secrets = [];
  async function connect() {
    state = 'checking';
    const r = await readToken();
    if (r.error) { gh = null; login = null; token = null; state = 'missing'; message = r.message; return status(); }
    token = r.token;
    // The token, and the git header made from it, are redacted from every log line.
    secrets.splice(0, secrets.length, r.token, basicHeader(r.token).split(' ').pop());
    gh = makeClient(r.token);
    try {
      login = (await gh.get('/user')).data.login;
      state = 'ok';
      message = '';
    } catch (err) {
      state = err.status === 401 ? 'missing' : 'error';
      message = err.status === 401 ? 'GitHub rejected the token from the GitHub CLI. Run "gh auth login", then press "Check again".' : err.message;
      if (err.status === 401) gh = null;
    }
    return status();
  }
  const status = () => ({ state, login, message });
  return { connect, status, gh: () => (state === 'ok' ? gh : null), login: () => login, token: () => token, secrets: () => [...secrets] };
}

// ---------- HTTP ----------

export function createServer({ auth, reviewer, config, claudeInfo = () => ({}), signingKey = () => null, guardHost = true, remote = REMOTE_OFF, log = makeLogger(), demo = false }) {
  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://local');
      const port = server.address()?.port;
      let gate = { ok: true, remote: false };
      if (guardHost) {
        const host = String(req.headers.host ?? '');
        const name = host.replace(/:\d+$/, '');
        const loopbackOk = LOOPBACK.has(name) && host === `${name}:${port}`;
        gate = remoteGate({ loopbackOk, headers: req.headers, port, remote });
        if (gate.status === 403) return send(res, 403, PRIVATE_MESSAGE, 'text/plain; charset=utf-8');
        if (!gate.ok) return send(res, 421, { error: 'Unknown host.' });
      }
      if (url.pathname === '/health' && (req.method === 'GET' || req.method === 'HEAD')) {
        const origin = String(req.headers.origin ?? '');
        const cors = healthCorsAllowed(origin, remote) ? { 'Access-Control-Allow-Origin': origin, Vary: 'Origin' } : {};
        return send(res, 200, req.method === 'HEAD' ? '' : { ok: true, app: APP }, 'application/json; charset=utf-8', cors);
      }
      if (url.pathname.startsWith('/api/')) return await api(req, res, url, gate);
      const entry = STATIC[url.pathname];
      if (!entry || (req.method !== 'GET' && req.method !== 'HEAD')) return send(res, 404, 'Not found', 'text/plain; charset=utf-8');
      const body = await fs.readFile(path.join(ROOT, entry[0]));
      return send(res, 200, req.method === 'HEAD' ? '' : body, entry[1]);
    } catch (err) {
      const status = err.status >= 400 && err.status < 600 ? err.status : 500;
      if (status === 500) log.error(err.stack ?? err);
      if (!res.headersSent) send(res, status, { error: status === 500 ? 'Something broke on the server - check the terminal.' : err.message });
    }
  });

  async function api(req, res, url, gate) {
    const { method } = req;
    const route = url.pathname.slice('/api/'.length);
    // Counts only, for the JS SPEC hub: no repo names, titles or anything else from GitHub.
    if (route === 'summary' && method === 'GET') {
      const a = auth.status();
      if (a.state !== 'ok') return send(res, 200, { app: APP, connected: false });
      const c = reviewer.counts();
      const snap = reviewer.snapshot();
      const headline = snap.paused ? 'Paused' : snap.capped ? 'Daily cap reached' : c.queued ? `${c.queued} to review` : 'All caught up';
      return send(res, 200, {
        app: APP, connected: true, headline,
        items: [
          { label: 'Queued', value: String(c.queued) },
          { label: 'Reviewed today', value: `${c.reviewedToday}/${config.dailyCap}` },
          { label: 'Passed today', value: String(c.passedToday) },
          { label: 'Failed today', value: String(c.failedToday) },
        ],
      });
    }
    if (route === 'state' && method === 'GET') {
      return send(res, 200, { app: APP, version: VERSION, demo, auth: auth.status(), claude: claudeInfo(), config: { dailyCap: config.dailyCap, maxDiffKB: config.maxDiffKB, timeoutMinutes: config.timeoutMinutes, pollSeconds: config.pollSeconds, repos: config.repos }, ...reviewer.snapshot() });
    }
    if (method !== 'POST') return send(res, 404, { error: 'Not found.' });
    // Actions: this PC only (not the phone), and only from our own page (custom header, which a
    // browser won't send cross-site without a preflight we never approve).
    if (req.headers['x-strict-dad'] !== '1') return send(res, 403, { error: 'Missing app header.' });
    if (gate.remote) return send(res, 403, { error: 'Actions only work on this PC.' });
    if (route === 'poll') { reviewer.poll(); return send(res, 202, { ok: true }); }
    if (route === 'pause') { reviewer.pause(); return send(res, 200, { ok: true }); }
    if (route === 'resume') { reviewer.resume(); return send(res, 200, { ok: true }); }
    if (route === 'auth/retry') return send(res, 200, { auth: await auth.connect() });
    // For IDM: checks a review comment's signed marker so IDM never has to read the key itself.
    // It only ever verifies; there is no way to get a marker signed through this server.
    if (route === 'verify') {
      const b = await readJson(req, 128 * 1024);
      const expect = {};
      if (typeof b.repo === 'string') expect.repo = b.repo;
      if (Number.isSafeInteger(b.pr)) expect.pr = b.pr;
      if (typeof b.sha === 'string') expect.sha = b.sha;
      const r = verifyMarker(typeof b.body === 'string' ? b.body : '', signingKey(), expect);
      return send(res, 200, r.ok ? { valid: true, verdict: r.verdict, repo: r.repo, pr: r.pr, sha: r.sha } : { valid: false, reason: r.reason });
    }
    if (route === 'retry') {
      const b = await readJson(req);
      const ok = reviewer.retry({ name: b.repo, number: b.number, sha: b.sha });
      return send(res, ok ? 200 : 400, ok ? { ok: true } : { error: 'Couldn\'t queue that one.' });
    }
    return send(res, 404, { error: 'Not found.' });
  }
  return server;
}

// ---------- start-up ----------

function openBrowser(port) {
  const url = `http://127.0.0.1:${port}/`;
  const [cmd, args] = process.platform === 'win32' ? ['rundll32', ['url.dll,FileProtocolHandler', url]] : process.platform === 'darwin' ? ['open', [url]] : ['xdg-open', [url]];
  try { spawn(cmd, args, { stdio: 'ignore', detached: true, windowsHide: true }).unref(); } catch { /* the address is printed anyway */ }
}

export async function start({ demo = false, port, host = '127.0.0.1', open = false, log: baseLog } = {}) {
  let auth;
  let reviewer;
  let config;
  let key = null;
  const log = baseLog ?? makeLogger(() => [...(auth?.secrets() ?? []), ...(key ? [key.toString('hex')] : [])]);
  if (demo) {
    key = crypto.randomBytes(32); // demo only, never saved
    config = normalizeConfig({ pollSeconds: 3600 });
    const gh = demoGitHub();
    auth = createAuth({ readToken: async () => ({ token: 'demo-token-not-real', ghPath: 'demo' }), makeClient: () => gh });
    await auth.connect();
    reviewer = createReviewer({
      config, state: new StateStore(null), log,
      deps: { gh: auth.gh, login: auth.login, token: auth.token, key: () => key, findClaude: () => ({ path: 'demo', version: 'demo' }), runClaude: demoRunClaude, checkout: demoCheckout, fileExists: defaultFileExists },
    });
  } else {
    const loaded = loadConfig(path.join(ROOT, 'config.json'));
    config = loaded.config;
    if (loaded.problem) log.warn(loaded.problem);
    const k = await loadOrCreateKey();
    key = k.key;
    if (k.error) log.error(`  Signing key: ${k.error}`);
    else if (k.created) log.info(`  Signing key: created ${keyPath()}${k.restricted ? ' (only your Windows user can read it)' : ''}`);
    if (k.warning) log.warn(`  ${k.warning}`);
    auth = createAuth();
    await auth.connect();
    reviewer = createReviewer({
      config, state: new StateStore(path.join(ROOT, 'data', 'state.json')), log,
      deps: {
        gh: auth.gh, login: auth.login, token: auth.token, key: () => key,
        findClaude: () => findClaude({ override: config.claudePath }),
        runClaude: (opts) => runClaude(opts),
        checkout: (opts) => checkoutCommit(opts),
        fileExists: defaultFileExists,
      },
    });
  }
  const claudeInfo = () => {
    if (demo) return { version: 'demo', signingKey: true };
    const c = findClaude({ override: config.claudePath });
    return { ...(c.error ? { error: c.error } : { version: c.version }), signingKey: Boolean(key) };
  };
  const remote = demo ? REMOTE_OFF : loadRemote();
  const server = createServer({ auth, reviewer, config, claudeInfo, signingKey: () => key, guardHost: true, remote, log, demo });
  const PORT = port ?? (demo ? DEMO_PORT_DEFAULT : PORT_DEFAULT);
  await new Promise((resolve, reject) => {
    server.once('error', (err) => reject(err.code === 'EADDRINUSE' ? new Error(`Port ${PORT} is busy - Strict Dad is probably already running: http://127.0.0.1:${PORT}`) : err));
    server.listen(PORT, host, resolve);
  });
  reviewer.start();
  const a = auth.status();
  log.info(`\n  JS SPEC // STRICT DAD${demo ? ' (demo)' : ''}`);
  log.info(`  Status page: http://127.0.0.1:${PORT}`);
  log.info(`  GitHub:      ${a.state === 'ok' ? `signed in as ${a.login}` : a.message}`);
  log.info(`  Reviews:     ${config.dailyCap} a day at most, one at a time, diffs up to ${config.maxDiffKB} KB`);
  log.info(`  ${remoteBanner(PORT, remote)}\n`);
  if (open) openBrowser(PORT);
  return { server, reviewer, auth, close: () => { reviewer.stop(); return new Promise((r) => server.close(r)); } };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const demo = process.argv.includes('--demo') || process.env.STRICT_DAD_DEMO === '1';
  const port = process.env.PORT ? Number(process.env.PORT) : undefined;
  start({ demo, port, host: process.env.HOST ?? '127.0.0.1', open: process.argv.includes('--open') }).then((s) => {
    const stop = () => { s.close().then(() => process.exit(0)); };
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
  }, (err) => { console.error(`\n  ${err.message}\n`); process.exitCode = 1; });
}
