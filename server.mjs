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
import { readGhToken, makeLogger, redact, DEFAULT_GH_USER } from './lib/token.mjs';
import { createGitHub } from './lib/github.mjs';
import { loadConfig, normalizeConfig, forgeOptedIn } from './lib/config.mjs';
import { StateStore } from './lib/state.mjs';
import { createReviewer, defaultFileExists } from './lib/reviewer.mjs';
import { findClaude, runClaude } from './lib/claude.mjs';
import { findCodex, runCodex, codexEnv, checkCodexHome } from './lib/codex.mjs';
import { checkoutCommit, basicHeader } from './lib/checkout.mjs';
import { loadRemote, remoteGate, remoteBanner, PRIVATE_MESSAGE, REMOTE_OFF } from './lib/remote.mjs';
import { demoGitHub, demoRunClaude, demoRunChat, demoRunCodex, demoCheckout, DEMO_WORKFLOW_SHA, demoJwks } from './lib/demo.mjs';
import { createJwksCache } from './checks/attest.mjs';
import { readTrustedShas, trustedPipelinePath } from './lib/trust.mjs';
import { loadOrCreateKey, keyPath, verifyMarker, parseCounts, forgeDomain } from './lib/marker.mjs';
import { Ledger, ledgerKey, sameTuple, platformRepo } from './lib/ledger.mjs';
import { createForge, readForgeToken } from './lib/forge.mjs';
import { createChat } from './lib/chat.mjs';
import { createGitHubStatusReader, actionsDown, showBanner } from './lib/ghstatus.mjs';
import crypto from 'node:crypto';
import { isStopped, readStop, refuseWhileStopped, stopFile, STOPPED_MESSAGE, STOPPED_REASON } from './lib/stopped.mjs';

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
  '/marks.js': ['public/marks.js', 'text/javascript; charset=utf-8'],
  '/theme.js': ['public/theme.js', 'text/javascript; charset=utf-8'],
  '/favicon.svg': ['public/favicon.svg', 'image/svg+xml'],
  '/fonts/cabin.woff2': ['public/fonts/cabin.woff2', 'font/woff2'],
  '/fonts/nanum-pen-script.woff2': ['public/fonts/nanum-pen-script.woff2', 'font/woff2'],
  '/fonts/big-shoulders-display.woff2': ['public/fonts/big-shoulders-display.woff2', 'font/woff2'],
};

const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
};
const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]']);
const LOOPBACK_PEERS = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);

function send(res, status, body, type = 'application/json; charset=utf-8', extra = {}) {
  const payload = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store', ...SECURITY_HEADERS, ...extra });
  res.end(payload);
}

function readJson(req, max = 16 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let over = false;
    req.on('data', (c) => {
      size += c.length;
      if (over) { if (size > max * 8) req.destroy(); return; }
      if (size > max) { over = true; reject(Object.assign(new Error('Request too big.'), { status: 413 })); } else chunks.push(c);
    });
    req.on('end', () => { if (over) return; try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch { reject(Object.assign(new Error('Not JSON.'), { status: 400 })); } });
    req.on('error', (err) => { if (!over) reject(err); });
  });
}

const VERIFY_KEYS = ['repo', 'pr', 'head', 'base', 'marker', 'forge'];
/**
 * The signing domain a request asks for (F5-b): none for GitHub; for a Forge PR, `forge` must be
 * exactly Strict Dad's own forge.url and the repo one Jess switched to Forge.
 * -> null (GitHub) | the Forge domain | false (refused)
 */
export function requestDomain(forge, forgeConf, repo) {
  if (forge === undefined) return null;
  if (typeof forge !== 'string' || !forgeConf?.url || forge !== forgeConf.url) return false;
  const name = String(repo).replace(/^Jessplayz2021\//i, '');
  if (!forgeOptedIn({ forge: forgeConf }, name)) return false;
  return forgeDomain(forge) ?? false;
}
/**
 * /api/verify for IDM (marker v3, v4 and v5, whatever markerVersion is). Strict request types;
 * `valid` means the marker is authentic and current: the MAC is right, the fields match the request,
 * and the ledger's final tuple for repo|pr|head|base equals the marker's tuple exactly, including its
 * version, (v4, v5) reviewers and (v5) counts and forced: a marker whose ledger entry lacks any of
 * them is never valid. The answer carries `reviewers` (exactly as in the marker; null for v3) and
 * `version` (3, 4 or 5). A v5 answer also carries the signed `counts` (exactly as in the marker),
 * `forced` (0 or 1) and `perReviewer`: those counts read, per reviewer, as { critical, high, needsjess },
 * or null for a reviewer that gave no readable verdict (js-spec-idm#134; IDM reads the counts from
 * here, never from the ledger's desc). v3 and v4 answers are exactly as before. Whether the tuple
 * is mergeable (verdict, ci, cireason, the routing rule, a sign-off) is IDM's rule. Anything
 * uncertain is { valid: false, reason }. -> { status, body }
 * Forge (F5-b): a request for a Forge PR carries `forge`, the Forge URL. It must be exactly this
 * Strict Dad's forge.url, with the repo switched to Forge (else { valid: false, reason:
 * 'not-on-forge' }). The marker is then checked in Forge's signing domain and against the Forge
 * ledger key; without `forge`, in GitHub's. A marker from one platform is never valid on the other.
 */
export function verifyRequest(b, key, ledger, forgeConf = null) {
  const bad = { status: 400, body: { valid: false, reason: 'bad-request' } };
  if (!b || typeof b !== 'object' || Array.isArray(b)) return bad;
  if (Object.keys(b).some((k) => !VERIFY_KEYS.includes(k))) return bad;
  if (typeof b.repo !== 'string' || b.repo.length > 200 || !Number.isSafeInteger(b.pr) || b.pr < 1
    || typeof b.head !== 'string' || !/^[0-9a-f]{40}$/.test(b.head) || typeof b.base !== 'string' || !b.base || b.base.length > 255
    || typeof b.marker !== 'string') return bad;
  if (b.forge !== undefined && typeof b.forge !== 'string') return bad;
  try {
    const domain = requestDomain(b.forge, forgeConf, b.repo);
    if (domain === false) return { status: 200, body: { valid: false, reason: 'not-on-forge' } };
    const r = verifyMarker(b.marker, key, { repo: b.repo, pr: b.pr, head: b.head, base: b.base, domain });
    if (!r.ok) return { status: 200, body: { valid: false, reason: r.reason } };
    const fields = { verdict: r.verdict, ci: r.ci, cireason: r.cireason, wf: r.wf, basesha: r.basesha, reviewers: r.reviewers, version: r.version, ...(r.version === 5 ? { counts: r.counts, forced: r.forced, perReviewer: parseCounts(r.counts) } : {}) };
    const no = (reason) => ({ status: 200, body: { valid: false, reason, ...fields } });
    if (!ledger) return no('no-ledger');
    const lk = ledgerKey(platformRepo(r.repo, domain), r.pr, r.head, r.base);
    const fin = ledger.final(lk);
    if (!fin) return no('not-in-ledger');
    if (!sameTuple(fin, r)) return no('ledger-mismatch');
    return { status: 200, body: { valid: true, ...fields } };
  } catch {
    return { status: 200, body: { valid: false, reason: 'error' } };
  }
}

/**
 * The reviewer setup for the page and the terminal (js-spec-idm#102): which reviewers are on, the
 * marker version, and who built what. `codex`: findCodex()'s answer when Codex is on, if known.
 */
export function reviewersInfo(config, codex = null) {
  const on = config.reviewers.codex.enabled;
  const codexWord = on ? (codex?.error ? 'on, but not found' : 'on') : 'off';
  const builders = Object.entries(config.builderLogins).map(([l, b]) => `${l} = ${b}`).join(', ') || 'none';
  const line = `Claude${config.reviewers.claude.enabled ? '' : ' (off)'} + Codex (${codexWord}). Marker v${config.markerVersion}${config.markerVersion >= 4 ? `; builders: ${builders}` : '; Claude reviews every PR'}.`;
  return { line, markerVersion: config.markerVersion, claude: config.reviewers.claude.enabled, codex: on, codexError: on && codex?.error ? codex.error : null, builderLogins: config.builderLogins, warnings: [...(config.warnings ?? [])] };
}

export function healthCorsAllowed(origin, remote = REMOTE_OFF) {
  if (/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(origin)) return true;
  const m = /^https:\/\/([^/:]+)(:\d+)?$/.exec(origin);
  return Boolean(m && remote?.enabled && remote.hosts.includes(m[1].toLowerCase()));
}

/**
 * The status page's GitHub banner (js-spec-idm#85), from the hub's GitHub status light: a line for
 * degraded or outage (or a state the hub adds later), null for ok, recovering and unknown. It says
 * Strict Dad waits only when Actions itself is down, because only then does it wait.
 */
export function githubBanner(status, outageWaitHours) {
  if (!showBanner(status)) return null;
  if (actionsDown(status) && outageWaitHours > 0) return `GitHub Actions is having problems: reviews may wait. Strict Dad won't fail a PR for missing CI during the outage (up to ${outageWaitHours} h).`;
  return 'GitHub is having problems: reviews may be slow.';
}

// ---------- GitHub sign-in (token from the GitHub CLI, memory only) ----------

// ghUser: the one account Strict Dad acts as and posts its statuses as (config "ghUser"; IDM checks
// who posted strict-dad/ai-review). The token is read for that account only (`gh auth token
// --user`), and a token GitHub says belongs to anyone else is refused, token and all.
export function createAuth({ ghUser = DEFAULT_GH_USER, readToken = (user) => readGhToken({ user }), fetchImpl = globalThis.fetch, stopped = null, makeClient = (token) => createGitHub({ token, fetchImpl, stopped }) } = {}) {
  let gh = null;
  let login = null;
  let token = null;
  let state = 'checking';
  let message = '';
  const secrets = [];
  async function connect() {
    state = 'checking';
    const r = await readToken(ghUser);
    if (r.error) { gh = null; login = null; token = null; state = 'missing'; message = r.message; return status(); }
    token = r.token;
    // The token, and the git header made from it, are redacted from every log line.
    secrets.splice(0, secrets.length, r.token, basicHeader(r.token).split(' ').pop());
    gh = makeClient(r.token);
    try {
      const who = (await gh.get('/user')).data?.login;
      if (typeof who !== 'string' || who.toLowerCase() !== String(ghUser).toLowerCase()) {
        gh = null; login = null; token = null; state = 'missing';
        message = `GitHub says the GitHub CLI's token isn't ${ghUser}'s, so Strict Dad won't use it. Run "gh auth login" as ${ghUser}, then press "Check again".`;
        return status();
      }
      login = who;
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

export const CLEAR_TOKEN_MS = 120_000;

export function createServer({ auth, reviewer, config, ledger = null, claudeInfo = () => ({}), signingKey = () => null, guardHost = true, remote = REMOTE_OFF, log = makeLogger(), demo = false, githubStatus = null, chat = null, stopped = null }) {
  const clearTokens = new Map(); // one-time ledger-clear tokens: token -> { key, exp }
  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://local');
      const port = server.address()?.port;
      let gate = { ok: true, remote: false };
      // The socket itself must be this PC (Tailscale Serve also connects from loopback): a Host
      // header can be anything, the peer address can't.
      if (!LOOPBACK_PEERS.has(req.socket?.remoteAddress)) return send(res, 403, { error: 'This app only answers this PC.' });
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

  /** Read-only: the hub's light, cached by lib/ghstatus.mjs. No reader, or any problem: no banner. */
  async function githubView() {
    let status = null;
    if (typeof githubStatus === 'function') { try { status = await githubStatus(); } catch { status = null; } }
    // The emergency stop comes first: it's why nothing is happening.
    return { banner: isStopped(stopped) ? STOPPED_MESSAGE : githubBanner(status, config.outageWaitHours) };
  }

  async function api(req, res, url, gate) {
    const { method } = req;
    const route = url.pathname.slice('/api/'.length);
    // Counts only, for the JS SPEC hub: no repo names, titles or anything else from GitHub.
    if (route === 'summary' && method === 'GET') {
      const a = auth.status();
      if (a.state !== 'ok') return send(res, 200, { app: APP, connected: false });
      const c = reviewer.counts();
      const snap = reviewer.snapshot();
      const headline = isStopped(stopped) ? 'Stopped' : snap.paused ? 'Paused' : snap.capped ? 'Daily cap reached' : c.queued ? `${c.queued} to review` : 'All caught up';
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
      const github = await githubView();
      return send(res, 200, { app: APP, version: VERSION, demo, auth: auth.status(), claude: claudeInfo(), config: { dailyCap: config.dailyCap, perRepoDailyCap: config.perRepoDailyCap, concurrency: config.concurrency, maxDiffKB: config.maxDiffKB, timeoutMinutes: config.timeoutMinutes, pollSeconds: config.pollSeconds, outageWaitHours: config.outageWaitHours, repos: config.repos }, github, ...reviewer.snapshot() });
    }
    // The chat (lib/chat.mjs): readable wherever the page is, writable only on this PC (below).
    if (route === 'chat' && method === 'GET') return chat ? send(res, 200, { ...chat.view(), canSend: !gate.remote }) : send(res, 404, { error: 'Not found.' });
    if (method !== 'POST') return send(res, 404, { error: 'Not found.' });
    // The emergency stop (js-spec-idm#4, R3): the page can still be read, and nothing else works.
    if (isStopped(stopped)) return send(res, 503, { error: STOPPED_MESSAGE, reason: STOPPED_REASON });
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
      const r = verifyRequest(await readJson(req, 128 * 1024), signingKey(), ledger, config.forge);
      return send(res, r.status, r.body);
    }
    if (route === 'retry') {
      const b = await readJson(req);
      const ok = reviewer.retry({ name: b.repo, number: b.number, head: b.head, base: b.base, ...(b.platform !== undefined ? { platform: b.platform } : {}) });
      return send(res, ok ? 200 : 400, ok ? { ok: true } : { error: 'Couldn\'t queue that one (a signed result is final: clear it from the ledger first).' });
    }
    // Jess talking to Strict Dad. The chat only answers: it has no way to reach the reviewer, the
    // ledger, the signing key or a GitHub write. Same-origin on top of the gates above, because
    // each question uses Jess's Claude plan: only the page itself may ask one.
    if (chat && (route === 'chat/send' || route === 'chat/clear')) {
      if (req.headers['sec-fetch-site'] !== 'same-origin') return send(res, 403, { error: 'The chat only works from the Strict Dad page on this PC.' });
      const b = await readJson(req);
      const r = route === 'chat/send' ? chat.send({ text: b?.text, about: b?.about }) : chat.clear();
      return send(res, r.ok ? 202 : r.status, r.ok ? { ok: true } : { error: r.error });
    }
    // Jess, on this PC: "Review next" moves ONE queued PR to the front of the queue (js-spec-idm#83).
    // Order only: it never skips a running review, never starts more than `concurrency` and never
    // gets past a cap. Like the Clear token, only the status page itself gets it (same-origin), on
    // top of the app header and this-PC-only gate above; the phone gets 403. Audited (who, when).
    if (route === 'queue/next') {
      if (req.headers['sec-fetch-site'] !== 'same-origin') return send(res, 403, { error: 'Review next only works from the Strict Dad page on this PC.' });
      const b = await readJson(req);
      const r = reviewer.reviewNext({ name: b.repo, number: b.number, head: b.head, base: b.base, ...(b.platform !== undefined ? { platform: b.platform } : {}) }, { who: 'local page' });
      if (r.ok) return send(res, 200, { ok: true, moved: r.moved });
      const why = { 'bad-request': [400, 'Bad request.'], running: [409, 'That one is already being reviewed.'], 'not-queued': [404, 'That one isn\'t in the queue.'], 'audit-failed': [500, 'The audit log couldn\'t be written, so nothing moved.'] }[r.reason] ?? [400, 'Couldn\'t move that one.'];
      return send(res, why[0], { error: why[1] });
    }
    // Jess, on this PC: forget a signed result so the commit is reviewed again. Two steps: the
    // status page asks for a one-time token (only a same-origin browser request gets one), then
    // sends it back with the clear within two minutes. Audited by the ledger.
    if (route === 'ledger/token' || route === 'ledger/clear') {
      const b = await readJson(req);
      if (!ledger || typeof b.repo !== 'string' || !Number.isSafeInteger(b.pr) || typeof b.head !== 'string' || !/^[0-9a-f]{40}$/.test(b.head) || typeof b.base !== 'string') return send(res, 400, { error: 'Bad request.' });
      // platform (F5-b): 'forge' picks the Forge ledger key; anything but 'forge' or 'github' is refused.
      const domain = b.platform === 'forge' ? requestDomain(config.forge?.url ?? '', config.forge, b.repo) : b.platform === undefined || b.platform === 'github' ? null : false;
      if (domain === false) return send(res, 400, { error: 'Bad request.' });
      const lk = ledgerKey(platformRepo(`Jessplayz2021/${b.repo.replace(/^Jessplayz2021\//i, '')}`, domain), b.pr, b.head, b.base);
      if (route === 'ledger/token') {
        if (req.headers['sec-fetch-site'] !== 'same-origin') return send(res, 403, { error: 'Clear tokens are only given to the Strict Dad page itself.' });
        if (!ledger.has(lk)) return send(res, 404, { error: 'Nothing in the ledger for that.' });
        const token = crypto.randomBytes(16).toString('hex');
        for (const [tk, v] of clearTokens) if (v.exp < Date.now()) clearTokens.delete(tk);
        clearTokens.set(token, { key: lk, exp: Date.now() + CLEAR_TOKEN_MS });
        return send(res, 200, { token, expiresInSeconds: CLEAR_TOKEN_MS / 1000 });
      }
      const t = typeof b.token === 'string' ? clearTokens.get(b.token) : null;
      if (t) clearTokens.delete(b.token);
      if (!t || t.key !== lk || t.exp < Date.now()) return send(res, 403, { error: 'Missing, used, expired or mismatched confirmation token. Use the Clear button on the Strict Dad page.' });
      const contents = ledger.contentKeysFor(lk);
      const ok = ledger.clear(lk, { who: 'local page' });
      // The content-keyed fails of that review (tree and patch-id) go too, or the same change could never pass again.
      if (ok) for (const c of contents) ledger.clearContent(c, { who: 'local page' });
      return send(res, ok ? 200 : 404, ok ? { ok: true } : { error: 'Nothing in the ledger for that.' });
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
  let ledger;
  // The emergency stop's marker, read afresh each time. Its place is fixed; the demo has none.
  const stopped = demo ? null : () => readStop(stopFile());
  let githubStatus = null; // the hub's GitHub status light; none in the demo (always unknown)
  // Forge (F5-b): the jsspec-strict-dad account's client and token, only when Jess set Forge up.
  let forgeClient = null;
  let forgeToken = null;
  let forgeProblem = null;
  const log = baseLog ?? makeLogger(() => [...(auth?.secrets() ?? []), ...(key ? [key.toString('hex')] : []), ...(forgeToken ? [forgeToken] : [])]);
  if (demo) {
    key = crypto.randomBytes(32); // demo only, never saved
    ledger = new Ledger(null);
    // The demo shows the dual reviewer (js-spec-idm#102): marker v4, and a made-up Codex.
    config = normalizeConfig({ pollSeconds: 3600, missingCiMinutes: 1, markerVersion: 4, reviewers: { codex: { enabled: true } }, codexHome: path.join(ROOT, 'demo-codex-home-not-used') });
    const gh = demoGitHub();
    auth = createAuth({ readToken: async () => ({ token: 'demo-token-not-real', ghPath: 'demo' }), makeClient: () => gh });
    await auth.connect();
    reviewer = createReviewer({
      config, state: new StateStore(null), ledger, log,
      deps: { gh: auth.gh, login: auth.login, token: auth.token, key: () => key, trustedShas: () => new Set([DEMO_WORKFLOW_SHA]), jwks: () => demoJwks, findClaude: () => ({ path: 'demo', version: 'demo' }), runClaude: demoRunClaude, findCodex: () => ({ path: 'demo', version: 'demo' }), runCodex: demoRunCodex, checkout: demoCheckout, fileExists: defaultFileExists },
    });
  } else {
    const loaded = loadConfig(path.join(ROOT, 'config.json'));
    config = loaded.config;
    if (loaded.problem) for (const line of loaded.problem.split(/\r?\n/)) log.warn(line);
    const k = await loadOrCreateKey();
    key = k.key;
    if (k.error) log.error(`  Signing key: ${k.error}`);
    else if (k.created) log.info(`  Signing key: created ${keyPath()}${k.restricted ? ' (only your Windows user can read it)' : ''}`);
    if (k.warning) log.warn(`  ${k.warning}`);
    // A ledger that can't be read stops start-up: forgetting a signed fail would be failing open.
    ledger = new Ledger(path.join(ROOT, 'data', 'ledger.json'));
    // GitHub's OIDC signing keys, for the pipeline attestations (fetched on first use, cached by kid).
    const jwks = createJwksCache();
    // Only config.ghUser's token (gh auth token --user): Strict Dad posts its statuses as that account.
    auth = createAuth({ ghUser: config.ghUser, stopped });
    await auth.connect();
    // The hub's GitHub status light (js-spec-idm#85): 127.0.0.1 only, no credentials, cached 60 s.
    const gs = createGitHubStatusReader();
    if (gs.problem) log.warn(`  ${gs.problem}`);
    githubStatus = gs.read;
    if (config.forge.url) {
      const t = readForgeToken(config.forge.tokenFile);
      if (t.error) forgeProblem = t.error;
      else {
        forgeToken = t.token;
        try { forgeClient = createForge({ baseUrl: config.forge.url, token: t.token, stopped }); } catch (err) { forgeProblem = err.message; }
      }
      if (forgeProblem) log.warn(`  Forge: ${forgeProblem} Forge PRs aren't reviewed until that is fixed.`);
    }
    reviewer = createReviewer({
      config, state: new StateStore(path.join(ROOT, 'data', 'state.json')), ledger, log,
      deps: {
        gh: auth.gh, login: auth.login, token: auth.token, key: () => key,
        trustedShas: () => readTrustedShas(config.trustedPipelineFile || trustedPipelinePath()),
        jwks: () => jwks,
        findClaude: () => findClaude({ override: config.claudePath }),
        runClaude: async (opts) => { refuseWhileStopped(stopped); return runClaude(opts); },
        // Codex (js-spec-idm#102): the CLI and the reviewer's own CODEX_HOME must both be right.
        findCodex: () => {
          const c = findCodex({ override: config.codexPath });
          if (c.error) return c;
          const h = checkCodexHome(config.codexHome);
          return h.error ? h : c;
        },
        runCodex: async (opts) => { refuseWhileStopped(stopped); return runCodex({ ...opts, env: codexEnv(process.env, { codexHome: config.codexHome }) }); },
        checkout: (opts) => checkoutCommit(opts),
        fileExists: defaultFileExists,
        stopped,
        githubStatus,
        forge: () => forgeClient,
        forgeToken: () => forgeToken,
        forgeProblem: () => forgeProblem,
      },
    });
  }
  const claudeInfo = () => {
    if (demo) return { version: 'demo', signingKey: true, reviewers: reviewersInfo(config, { version: 'demo' }) };
    const c = findClaude({ override: config.claudePath });
    const x = config.reviewers.codex.enabled ? findCodex({ override: config.codexPath }) : null;
    return { ...(c.error ? { error: c.error } : { version: c.version }), signingKey: Boolean(key), reviewers: reviewersInfo(config, x) };
  };
  const remote = demo ? REMOTE_OFF : loadRemote();
  // Read-only parts only: what the page shows, a GitHub GET and the CLI. Nothing here can review or sign.
  const chat = createChat({
    config, log, file: demo ? null : path.join(ROOT, 'data', 'chat.json'),
    deps: {
      snapshot: () => reviewer.snapshot(),
      gh: () => { const gh = auth.gh(); return gh ? { get: (p) => gh.get(p) } : null; },
      findClaude: demo ? () => ({ path: 'demo', version: 'demo' }) : () => findClaude({ override: config.claudePath }),
      runClaude: demo ? demoRunChat : async (opts) => { refuseWhileStopped(stopped); return runClaude(opts); },
      redact: (text) => redact(text, [...auth.secrets(), key?.toString('hex'), forgeToken].filter(Boolean)),
    },
  });
  const server = createServer({ auth, reviewer, config, ledger, claudeInfo, signingKey: () => key, guardHost: true, remote, log, demo, githubStatus, chat, stopped });
  const PORT = port ?? (demo ? DEMO_PORT_DEFAULT : PORT_DEFAULT);
  await new Promise((resolve, reject) => {
    server.once('error', (err) => reject(err.code === 'EADDRINUSE' ? new Error(`Port ${PORT} is busy - Strict Dad is probably already running: http://127.0.0.1:${PORT}`) : err));
    server.listen(PORT, host, resolve);
  });
  reviewer.start();
  const a = auth.status();
  if (isStopped(stopped)) log.warn(`  STOPPED: ${STOPPED_MESSAGE}`);
  log.info(`\n  JS SPEC // STRICT DAD${demo ? ' (demo)' : ''}`);
  log.info(`  Status page: http://127.0.0.1:${PORT}`);
  log.info(`  GitHub:      ${a.state === 'ok' ? `signed in as ${a.login}` : a.message}`);
  log.info(`  Reviews:     ${config.dailyCap} a day at most, ${config.concurrency === 1 ? 'one at a time' : `up to ${config.concurrency} at a time`}, diffs up to ${config.maxDiffKB} KB`);
  log.info(`  Reviewers:   ${reviewersInfo(config).line}`);
  if (config.forge.url) log.info(`  Forge:       ${forgeClient ? `${config.forge.url}, ${config.forge.repos.length} repo(s)${config.forge.postStatus ? ', statuses on' : ''}` : forgeProblem}`);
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
