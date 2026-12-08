// F5-b: Strict Dad reviews Forge pull requests. Markers and ledger keys are kept apart per platform,
// the Forge answer shapes sit behind small adapters (lib/forgehost.mjs), and the reviewer runs the
// same review on Forge as on GitHub, against stand-ins only (nothing listens on 127.0.0.1:9).
// Every path here is built with path.join, so the tests run the same on Windows and Linux.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createReviewer } from '../lib/reviewer.mjs';
import { normalizeConfig, normalizeForge } from '../lib/config.mjs';
import { StateStore } from '../lib/state.mjs';
import { Ledger, ledgerKey, platformRepo } from '../lib/ledger.mjs';
import { makeMarker, verifyMarker, forgeDomain, macFor, FORGE_DOMAIN_RE } from '../lib/marker.mjs';
import { verifyRequest, requestDomain } from '../server.mjs';
import { BEGIN, END } from '../lib/verdict.mjs';
import { createForge, readForgeToken, forgePathOk, PAGE_LIMIT } from '../lib/forge.mjs';
import { assertForgeWritable } from '../lib/forgewrite.mjs';
import { gitEnv, checkoutCommit } from '../lib/checkout.mjs';
import {
  forgePr, forgeSameRepo, forgeTreeSha, forgeChangedFile, gitPath, diffEntries, forgeChanges, forgeInspectionProblems,
  readForgeChange, forgeMoved, forgeRemote, forgeLink, setForgeStatus, postForgeReview, FORGE_FILE_CAP,
} from '../lib/forgehost.mjs';
import { FORGE_SHAPES, forgePipelineState, forgeCallerText, verifyForgeCi, FORGE_CALLER_PATH, FORGE_CALLER_FILE, FORGE_PIPELINE_MARK } from '../checks/forge-ci.mjs';
import { FAKE_TOKEN } from './helpers.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ME = 'Jessplayz2021';
const FURL = 'http://127.0.0.1:9'; // nothing listens there
const DOMAIN = 'forge@127.0.0.1:9';
const sha = (c) => c.repeat(40);
const H = sha('a'); const BS = sha('b'); const WF = sha('c'); const TREE = sha('7');
const FORGE_TOKEN = sha('e');
const KEY = crypto.randomBytes(32);
const NAME = 'js-spec-matsumi';
const FULL = `${ME}/${NAME}`;
const NOON = Date.parse('2026-12-01T12:00:00Z');
const PKG = JSON.stringify({ name: 'x', scripts: { test: 'node --test tests/' } });
const PIPELINE = [FORGE_PIPELINE_MARK, 'on:', '  workflow_call:', 'jobs:', '  tests:', '    name: Tests', '  security:', '    name: Security', ''].join('\n');
const DIFF_OK = 'diff --git a/lib/a.mjs b/lib/a.mjs\nindex 1111111..2222222 100644\n--- a/lib/a.mjs\n+++ b/lib/a.mjs\n@@ -0,0 +1 @@\n+export const a = 1;\n';
const FIELDS = { repo: FULL, pr: 7, head: H, base: 'main', basesha: BS, verdict: 'pass', ci: 'pass', cireason: 'none', wf: WF };

// ---------------------------------------------------------------- markers and ledger keys

test('markers: a GitHub marker never verifies for a Forge PR, and a Forge marker never for GitHub', () => {
  const expect = { repo: FULL, pr: 7, head: H, base: 'main' };
  const gh = makeMarker({ key: KEY, ...FIELDS });
  const fg = makeMarker({ key: KEY, domain: DOMAIN, ...FIELDS });
  assert.equal(verifyMarker(gh, KEY, expect).ok, true, 'GitHub marker on GitHub');
  assert.equal(verifyMarker(gh, KEY, { ...expect, domain: null }).ok, true, 'domain null is GitHub');
  assert.equal(verifyMarker(fg, KEY, { ...expect, domain: DOMAIN }).ok, true, 'Forge marker on Forge');
  assert.deepEqual(verifyMarker(gh, KEY, { ...expect, domain: DOMAIN }), { ok: false, reason: 'bad-mac' }, 'GitHub marker refused for a Forge PR');
  assert.deepEqual(verifyMarker(fg, KEY, expect), { ok: false, reason: 'bad-mac' }, 'Forge marker refused for a GitHub PR');
  assert.deepEqual(verifyMarker(fg, KEY, { ...expect, domain: 'forge@127.0.0.1:4210' }), { ok: false, reason: 'bad-mac' }, 'another Forge host');
  // The marker text is the same on both platforms; only the MAC differs.
  assert.equal(gh.replace(/mac=[0-9a-f]+/, ''), fg.replace(/mac=[0-9a-f]+/, ''));
  assert.notEqual(gh, fg);
  for (const version of [4, 5]) {
    const extra = version === 5 ? { reviewers: 'claude:pass', counts: 'claude:c0h0j0', forced: 0 } : { reviewers: 'claude:pass' };
    const g = makeMarker({ key: KEY, version, ...FIELDS, ...extra });
    const f = makeMarker({ key: KEY, version, domain: DOMAIN, ...FIELDS, ...extra });
    assert.equal(verifyMarker(f, KEY, { ...expect, domain: DOMAIN }).ok, true, `v${version} Forge`);
    assert.equal(verifyMarker(g, KEY, { ...expect, domain: DOMAIN }).reason, 'bad-mac', `v${version} GitHub on Forge`);
    assert.equal(verifyMarker(f, KEY, expect).reason, 'bad-mac', `v${version} Forge on GitHub`);
  }
});

test('markers: the GitHub MAC is exactly as before F5-b; the Forge MAC has the platform and host first', () => {
  const plain = ['v3', FULL.toLowerCase(), 7, H, 'main', BS, 'pass', 'pass', 'none', WF].join('|');
  assert.equal(macFor(KEY, { ...FIELDS, repo: FULL.toLowerCase() }), crypto.createHmac('sha256', KEY).update(plain).digest('hex'));
  assert.equal(macFor(KEY, { ...FIELDS, repo: FULL.toLowerCase() }, DOMAIN), crypto.createHmac('sha256', KEY).update(`${DOMAIN}|${plain}`).digest('hex'));
});

test('markers: only a well-formed Forge domain is accepted', () => {
  assert.equal(forgeDomain('http://127.0.0.1:4210'), 'forge@127.0.0.1:4210');
  for (const bad of ['http://localhost:4210', 'https://127.0.0.1:4210', 'http://127.0.0.1:4210/', 'http://127.0.0.1:70000', '', null]) assert.equal(forgeDomain(bad), null, String(bad));
  for (const bad of ['forge@localhost:1', 'github', 'forge@127.0.0.1:0', 'forge@127.0.0.1:99999', 'forge@127.0.0.1:9|v3', 5]) {
    assert.throws(() => makeMarker({ key: KEY, domain: bad, ...FIELDS }), /domain/, String(bad));
    assert.deepEqual(verifyMarker(makeMarker({ key: KEY, ...FIELDS }), KEY, { repo: FULL, pr: 7, head: H, base: 'main', domain: bad }), { ok: false, reason: 'bad-expectation' }, String(bad));
  }
  assert.ok(FORGE_DOMAIN_RE.test(DOMAIN));
});

test('ledger keys: a Forge PR has its own key, apart from the same PR on GitHub', () => {
  const g = ledgerKey(platformRepo(FULL), 7, H, 'main');
  const f = ledgerKey(platformRepo(FULL, DOMAIN), 7, H, 'main');
  assert.equal(g, `${FULL.toLowerCase()}|7|${H}|main`);
  assert.equal(f, `${DOMAIN}/${FULL.toLowerCase()}|7|${H}|main`);
  const ledger = new Ledger(null);
  ledger.record(g, { verdict: 'pass', ci: 'pass', cireason: 'none', wf: WF, basesha: BS, posted: true });
  assert.equal(ledger.has(g), true);
  assert.equal(ledger.has(f), false, 'a GitHub result is not a Forge result');
});

/** A ledger with the signed tuple for one key. */
function ledgerWith(key) {
  const ledger = new Ledger(null);
  ledger.record(key, { verdict: 'pass', ci: 'pass', cireason: 'none', wf: WF, basesha: BS, posted: true });
  return ledger;
}
const FORGE_CONF = Object.freeze({ url: FURL, repos: Object.freeze([NAME]), tokenFile: path.join(ROOT, 'forge.token'), postStatus: false });

test('/api/verify: a GitHub marker is refused for a Forge PR and a Forge marker for a GitHub PR', () => {
  const gKey = ledgerKey(FULL, 7, H, 'main');
  const fKey = ledgerKey(platformRepo(FULL, DOMAIN), 7, H, 'main');
  const both = new Ledger(null);
  for (const k of [gKey, fKey]) both.record(k, { verdict: 'pass', ci: 'pass', cireason: 'none', wf: WF, basesha: BS, posted: true });
  const gh = makeMarker({ key: KEY, ...FIELDS });
  const fg = makeMarker({ key: KEY, domain: DOMAIN, ...FIELDS });
  const req = (marker, extra = {}) => ({ repo: FULL, pr: 7, head: H, base: 'main', marker, ...extra });
  assert.equal(verifyRequest(req(gh), KEY, both, FORGE_CONF).body.valid, true, 'GitHub on GitHub');
  assert.equal(verifyRequest(req(fg, { forge: FURL }), KEY, both, FORGE_CONF).body.valid, true, 'Forge on Forge');
  assert.deepEqual(verifyRequest(req(gh, { forge: FURL }), KEY, both, FORGE_CONF).body, { valid: false, reason: 'bad-mac' }, 'GitHub marker for a Forge PR');
  assert.deepEqual(verifyRequest(req(fg), KEY, both, FORGE_CONF).body, { valid: false, reason: 'bad-mac' }, 'Forge marker for a GitHub PR');
  // Even with a good Forge MAC, only the Forge ledger entry counts.
  assert.equal(verifyRequest(req(fg, { forge: FURL }), KEY, ledgerWith(gKey), FORGE_CONF).body.reason, 'not-in-ledger');
  assert.equal(verifyRequest(req(gh), KEY, ledgerWith(fKey), FORGE_CONF).body.reason, 'not-in-ledger');
});

test('/api/verify: the forge field must be Strict Dad\'s own Forge and a repo switched to Forge', () => {
  const ledger = ledgerWith(ledgerKey(platformRepo(FULL, DOMAIN), 7, H, 'main'));
  const fg = makeMarker({ key: KEY, domain: DOMAIN, ...FIELDS });
  const req = (extra) => ({ repo: FULL, pr: 7, head: H, base: 'main', marker: fg, ...extra });
  assert.deepEqual(verifyRequest(req({ forge: 'http://127.0.0.1:4210' }), KEY, ledger, FORGE_CONF).body, { valid: false, reason: 'not-on-forge' });
  assert.deepEqual(verifyRequest(req({ forge: FURL }), KEY, ledger, { ...FORGE_CONF, repos: ['js-spec-hub'] }).body, { valid: false, reason: 'not-on-forge' });
  assert.deepEqual(verifyRequest(req({ forge: FURL }), KEY, ledger, null).body, { valid: false, reason: 'not-on-forge' }, 'Forge off');
  assert.equal(verifyRequest(req({ forge: 5 }), KEY, ledger, FORGE_CONF).status, 400);
  assert.equal(verifyRequest(req({ forge: FURL, other: 1 }), KEY, ledger, FORGE_CONF).status, 400);
  assert.equal(requestDomain(undefined, FORGE_CONF, FULL), null);
  assert.equal(requestDomain(FURL, FORGE_CONF, FULL), DOMAIN);
  assert.equal(requestDomain(FURL, FORGE_CONF, NAME), DOMAIN);
  assert.equal(requestDomain(`${FURL}/`, FORGE_CONF, FULL), false);
});

// ---------------------------------------------------------------- config

test('config: forge.postStatus is off unless exactly true', () => {
  const tokenFile = path.join(ROOT, 'forge.token');
  assert.equal(normalizeConfig({}).forge.postStatus, false);
  assert.equal(normalizeForge({ url: FURL, repos: [NAME], tokenFile }).forge.postStatus, false);
  assert.equal(normalizeForge({ url: FURL, repos: [NAME], tokenFile, postStatus: true }).forge.postStatus, true);
  const bad = normalizeForge({ url: FURL, repos: [NAME], tokenFile, postStatus: 'yes' });
  assert.equal(bad.forge.url, '', 'a malformed postStatus switches Forge off');
  assert.match(bad.warning, /postStatus/);
});

// ---------------------------------------------------------------- Forge's answer shapes (adapters)

test('adapters: forgePr, forgeSameRepo, forgeTreeSha and the changed-file list', () => {
  const raw = { number: 7, state: 'open', draft: true, title: 't', body: 'b', user: { login: ME }, labels: [{ name: 'agent:x' }], merge_base: BS, head: { sha: H, ref: 'f', repo: { full_name: FULL } }, base: { sha: BS, ref: 'main', repo: { full_name: FULL } } };
  const pr = forgePr(raw);
  assert.equal(pr.mergeBase, BS);
  assert.equal(pr.draft, true);
  assert.equal(pr.head.sha, H);
  assert.equal(forgePr(null), null);
  assert.equal(forgePr([]), null);
  assert.equal(forgeSameRepo(pr, NAME), true);
  assert.equal(forgeSameRepo(forgePr({ ...raw, head: { ...raw.head, repo: { full_name: `someone/${NAME}` } } }), NAME), false, 'a fork');
  assert.equal(forgeSameRepo(forgePr({ ...raw, head: { sha: H, ref: 'f' } }), NAME), false, 'no head repo: refused');
  assert.equal(forgeTreeSha({ commit: { tree: { sha: TREE } } }), TREE);
  for (const bad of [{ tree: { sha: TREE } }, {}, null, { commit: { tree: { sha: 'abc' } } }]) assert.equal(forgeTreeSha(bad), null);
  assert.deepEqual(forgeChangedFile({ filename: 'a.js', status: 'added', additions: 2 }), { filename: 'a.js', previous_filename: undefined, status: 'added', additions: 2, deletions: 0 });
  assert.throws(() => forgeChangedFile({ name: 'a.js' }), /unexpected shape/);
});

const MIXED = [
  'diff --git a/lib/a.mjs b/lib/a.mjs', 'index 1111111..2222222 100644', '--- a/lib/a.mjs', '+++ b/lib/a.mjs', '@@ -1 +1,2 @@', '+export const a = 1;',
  '+++ b/not-a-file-header.txt',
  'diff --git a/run.sh b/run.sh', 'new file mode 100755', 'index 0000000..3333333', '--- /dev/null', '+++ b/run.sh', '@@ -0,0 +1 @@', '+echo hi',
  'diff --git a/old.txt b/new.txt', 'similarity index 100%', 'rename from old.txt', 'rename to new.txt',
  'diff --git a/gone.md b/gone.md', 'deleted file mode 100644', 'index 4444444..0000000', '--- a/gone.md', '+++ /dev/null', '@@ -1 +0,0 @@', '-bye',
  'diff --git a/img.png b/img.png', 'new file mode 100644', 'index 0000000..5555555', 'Binary files /dev/null and b/img.png differ',
  'diff --git "a/sp\\303\\244ce.txt" "b/sp\\303\\244ce.txt"', 'index 6666666..7777777 100644', '--- "a/sp\\303\\244ce.txt"', '+++ "b/sp\\303\\244ce.txt"', '@@ -1 +1 @@', '-x', '+y',
  'diff --git a/tool b/tool', 'old mode 100644', 'new mode 100755', '',
].join('\n');

test('adapters: git\'s diff format gives every file, its mode, renames, deletions and binaries', () => {
  assert.equal(gitPath('"a/sp\\303\\244ce.txt"'), 'a/späce.txt');
  assert.equal(gitPath('"a/tab\\there"'), 'a/tab\there');
  assert.equal(gitPath('"a/bad\\q"'), null);
  assert.equal(gitPath('plain/path'), 'plain/path');
  const e = diffEntries(MIXED);
  assert.deepEqual(e.map((x) => [x.path, x.from, x.deleted, x.binary, x.mode]), [
    ['lib/a.mjs', 'lib/a.mjs', false, false, '100644'],
    ['run.sh', 'run.sh', false, false, '100755'],
    ['new.txt', 'old.txt', false, false, null],
    ['gone.md', 'gone.md', true, false, '100644'],
    ['img.png', 'img.png', false, true, '100644'],
    ['späce.txt', 'späce.txt', false, false, '100644'],
    ['tool', 'tool', false, false, '100755'],
  ]);
  const changes = forgeChanges(e);
  assert.deepEqual(changes.find((c) => c.path === 'new.txt'), { path: 'new.txt', from: 'old.txt', deleted: false, mode: '100755' }, 'a mode git didn\'t print counts as executable');
  assert.equal(changes.find((c) => c.path === 'gone.md').mode, undefined);
  assert.equal(changes.find((c) => c.path === 'run.sh').mode, '100755');
  assert.equal(changes.find((c) => c.path === 'lib/a.mjs').mode, '100644');
});

test('adapters: anything that couldn\'t be inspected is listed (a signed fail), like GitHub', () => {
  const files = ['lib/a.mjs', 'run.sh', 'new.txt', 'gone.md', 'img.png', 'späce.txt', 'tool'].map((filename) => ({ filename }));
  const entries = diffEntries(MIXED);
  const d = { text: MIXED, tooLarge: false, bytes: MIXED.length };
  assert.deepEqual(forgeInspectionProblems(files, entries, d, { maxDiffKB: 500 }), []);
  assert.match(forgeInspectionProblems([...files, { filename: 'lib/b.mjs' }], entries, d, { maxDiffKB: 500 }).join(' '), /lib\/b\.mjs is a text file but Forge gave no readable diff/);
  assert.match(forgeInspectionProblems(files.slice(1), entries, d, { maxDiffKB: 500 }).join(' '), /doesn't include lib\/a\.mjs/);
  const binText = diffEntries('diff --git a/notes.md b/notes.md\nBinary files a/notes.md and b/notes.md differ\n');
  assert.match(forgeInspectionProblems([{ filename: 'notes.md' }], binText, { text: 'x', bytes: 1 }, { maxDiffKB: 500 }).join(' '), /notes\.md is a text file/);
  assert.match(forgeInspectionProblems(files, [], { text: '', tooLarge: true, bytes: 900 * 1024 }, { maxDiffKB: 500 }).join(' '), /900 KB\+; the limit is 500 KB/);
  const many = Array.from({ length: FORGE_FILE_CAP }, (_, i) => ({ filename: `f${i}.bin` }));
  assert.match(forgeInspectionProblems(many, [], { text: '', bytes: 0 }, { maxDiffKB: 500 }).join(' '), /checks at most 300/);
});

test('adapters: the frozen change waits (signs nothing) until Forge\'s merge base is the base head', async () => {
  const calls = [];
  const forge = { async diff(p) { calls.push(p); return { text: DIFF_OK, bytes: 10 }; }, async getAll() { return [{ filename: 'lib/a.mjs' }]; }, async get() { return { commit: { tree: { sha: TREE } } }; } };
  const pr = { mergeBase: sha('9') };
  const w = await readForgeChange(forge, { name: NAME, number: 7, H, BS, B: 'main', pr, maxDiffKB: 500 });
  assert.match(w.wait, /merge base/);
  assert.equal(calls.length, 0, 'nothing read');
  const ok = await readForgeChange(forge, { name: NAME, number: 7, H, BS, B: 'main', pr: { mergeBase: BS }, maxDiffKB: 500 });
  assert.equal(ok.tree, TREE);
  assert.deepEqual(ok.inspect, []);
  assert.deepEqual(calls, [`/repos/${FULL}/pulls/7.diff`]);
  const noTree = { ...forge, get: async () => ({ tree: { sha: TREE } }) };
  await assert.rejects(readForgeChange(noTree, { name: NAME, number: 7, H, BS, B: 'main', pr: { mergeBase: BS }, maxDiffKB: 500 }), /no tree/);
  const H2 = sha('f');
  const base = { head: { sha: H }, base: { ref: 'main', sha: BS }, mergeBase: BS };
  assert.equal(forgeMoved(base, { H, B: 'main', BS }), false);
  for (const moved of [{ ...base, head: { sha: H2 } }, { ...base, base: { ref: 'dev', sha: BS } }, { ...base, base: { ref: 'main', sha: H2 } }, { ...base, mergeBase: H2 }, null]) assert.equal(forgeMoved(moved, { H, B: 'main', BS }), true);
});

test('adapters: the Forge checkout remote is 127.0.0.1 only, with the token in a header for that origin', () => {
  const r = forgeRemote(FURL, NAME, FORGE_TOKEN);
  assert.equal(r.url, `${FURL}/${FULL}.git`);
  assert.equal(r.headerKey, `http.${FURL}/.extraheader`);
  assert.ok(!r.url.includes(FORGE_TOKEN));
  assert.equal(Buffer.from(r.header.replace('AUTHORIZATION: basic ', ''), 'base64').toString(), `jsspec-strict-dad:${FORGE_TOKEN}`);
  assert.throws(() => forgeRemote('http://localhost:9', NAME, FORGE_TOKEN), /127\.0\.0\.1/);
  assert.throws(() => forgeRemote(FURL, NAME, ''), /token/);
  const env = gitEnv(null, { base: {}, emptyConfig: path.join(os.tmpdir(), 'empty.gitconfig'), extraHeader: { key: r.headerKey, value: r.header } });
  assert.equal(env.GIT_CONFIG_KEY_0, r.headerKey);
  assert.equal(env.GIT_CONFIG_VALUE_0, r.header);
  assert.equal(gitEnv(FAKE_TOKEN, { base: {} }).GIT_CONFIG_KEY_0, 'http.https://github.com/.extraheader', 'GitHub unchanged');
  assert.equal(forgeLink(`${FURL}/${FULL}/pulls/7#issuecomment-1`, FURL), `${FURL}/${FULL}/pulls/7#issuecomment-1`);
  assert.equal(forgeLink('https://evil.example/x', FURL), null);
});

test('checkout: a Forge remote must be exactly that repo on 127.0.0.1, and git gets it', async () => {
  const seen = [];
  const run = async (file, args, opts) => { seen.push([args, opts.env]); if (args[0] === 'rev-parse') return `${H}\n`; return ''; };
  const r = forgeRemote(FURL, NAME, FORGE_TOKEN);
  const co = await checkoutCommit({ owner: ME, name: NAME, sha: H, remote: r, run });
  await co.cleanup();
  const add = seen.find(([a]) => a[0] === 'remote');
  assert.deepEqual(add[0], ['remote', 'add', 'origin', r.url]);
  assert.equal(add[1].GIT_CONFIG_KEY_0, r.headerKey);
  for (const bad of [{ ...r, url: `${FURL}/${ME}/js-spec-hub.git` }, { ...r, headerKey: 'http.https://github.com/.extraheader' }, { ...r, url: `http://evil.example/${FULL}.git` }, { ...r, header: 'x' }]) {
    await assert.rejects(checkoutCommit({ owner: ME, name: NAME, sha: H, remote: bad, run }), /Bad Forge remote/);
  }
});

test('adapters: Forge statuses are never posted unless Jess switched them on', async () => {
  const writes = [];
  const forge = { async write(req) { assertForgeWritable(req); writes.push(req); return {}; } };
  assert.equal(await setForgeStatus(forge, { name: NAME, sha: H, state: 'success', description: 'ok' }), false);
  assert.equal(await setForgeStatus(forge, { name: NAME, sha: H, state: 'success', description: 'ok', postStatus: 'true' }), false);
  assert.equal(writes.length, 0);
  assert.equal(await setForgeStatus(forge, { name: NAME, sha: H, state: 'success', description: 'ok', postStatus: true }), true);
  assert.equal(writes[0].path, `/repos/${FULL}/statuses/${H}`);
});

test('client: diff() reads the PR diff as text and stops past the size limit; the token file', async () => {
  const text = DIFF_OK.repeat(3);
  const fetchImpl = async (url, init) => {
    assert.equal(init.headers.Authorization, `token ${FORGE_TOKEN}`);
    return new Response(url.endsWith('.diff') ? text : '{}', { status: url.includes('missing') ? 404 : 200 });
  };
  const forge = createForge({ baseUrl: FURL, token: FORGE_TOKEN, fetchImpl });
  assert.deepEqual(await forge.diff(`/repos/${FULL}/pulls/7.diff`, 10_000), { text, tooLarge: false, bytes: Buffer.byteLength(text) });
  assert.deepEqual(await forge.diff(`/repos/${FULL}/pulls/7.diff`, 10), { text: '', tooLarge: true, bytes: Buffer.byteLength(text) });
  await assert.rejects(forge.diff(`/repos/${FULL}/pulls/missing.diff`, 10), /404/);
  assert.deepEqual(readForgeToken('x', { read: () => `﻿${FORGE_TOKEN}\r\n` }), { token: FORGE_TOKEN });
  assert.match(readForgeToken('x', { read: () => 'not a token' }).error, /doesn't hold/);
  assert.match(readForgeToken('x', { read: () => { throw Object.assign(new Error('x'), { code: 'ENOENT' }); } }).error, /ENOENT/);
  assert.ok(!JSON.stringify(readForgeToken('x', { read: () => 'secret-ish' })).includes('secret-ish'), 'never the file\'s content');
  assert.match(readForgeToken('').error, /No Forge token file/);
});

test('FORGE_SHAPES and forgePipelineState: running, missing or done for exactly this head', async () => {
  assert.equal(FORGE_SHAPES.runsKey, 'workflow_runs');
  assert.equal(FORGE_SHAPES.jobsKey, 'jobs');
  assert.equal(FORGE_SHAPES.success, 'success');
  assert.ok(Object.isFrozen(FORGE_SHAPES) && Object.isFrozen(FORGE_SHAPES.running));
  const run = (over) => ({ workflow_id: FORGE_CALLER_FILE, commit_sha: H, trigger_event: 'pull_request', status: 'success', ...over });
  const state = async (runs) => {
    const seen = [];
    const forge = { async getAll(p, opts) { seen.push([p, opts.key]); return runs; } };
    const s = await forgePipelineState(forge, ME, NAME, H);
    assert.deepEqual(seen, [[`/repos/${FULL}/actions/runs?event=pull_request&head_sha=${H}`, 'workflow_runs']]);
    return s;
  };
  assert.equal(await state([]), 'missing');
  assert.equal(await state([run({ workflow_id: 'other.yml' }), run({ commit_sha: BS }), run({ trigger_event: 'push' })]), 'missing', 'only the caller\'s PR runs for this head count');
  assert.equal(await state([run({}), run({ status: 'running' })]), 'running');
  for (const s of FORGE_SHAPES.running) assert.equal(await state([run({ status: s })]), 'running', s);
  assert.equal(await state([run({ status: 7 })]), 'running', 'an odd status waits');
  assert.equal(await state([run({ status: 'failure' })]), 'done');
  await assert.rejects(forgePipelineState({ getAll: async () => [] }, ME, NAME, 'main'), /bad head/);
});

// ---------------------------------------------------------------- the reviewer on Forge

const prRaw = (over = {}) => ({ number: 7, state: 'open', draft: false, title: 'Add a thing', body: 'Does a thing.', user: { login: ME }, labels: [], merge_base: BS, head: { sha: H, ref: 'feature/x', repo: { full_name: FULL } }, base: { sha: BS, ref: 'main', repo: { full_name: FULL } }, ...over });
const frun = (id, over = {}) => ({ id, workflow_id: FORGE_CALLER_FILE, commit_sha: H, trigger_event: 'pull_request', is_fork_pull_request: false, status: 'success', repository: { full_name: FULL }, event_payload: JSON.stringify({ pull_request: { number: 7, head: { sha: H }, base: { ref: 'main' } } }), ...over });
const fjob = (name) => ({ name, status: 'success', runs_on: ['docker'] });

/** A stand-in Forge with one open PR (#7 of js-spec-matsumi), and a GitHub that holds only Strict Dad's pipeline. */
function forgeWorld(over = {}) {
  const w = {
    open: null, pr: prRaw(), runs: [frun(5)], jobs: [fjob('strict-dad / Tests'), fjob('strict-dad / Security')], diff: DIFF_OK,
    changed: [{ filename: 'lib/a.mjs', status: 'modified', additions: 1, deletions: 0 }],
    files: { [FORGE_CALLER_PATH]: forgeCallerText(WF), 'package.json': PKG },
    writes: [], ghWrites: [], ghReads: [], calls: [],
    ...over,
  };
  w.forge = {
    async get(p) {
      w.calls.push(['get', p]);
      if (p === `/repos/${FULL}/pulls/7`) return typeof w.pr === 'function' ? w.pr(w.calls.filter((c) => c[1] === p).length) : w.pr;
      if (p.startsWith(`/repos/${FULL}/compare/`)) return { commits: [], total_commits: 0 };
      if (p.startsWith(`/repos/${FULL}/git/commits/${H}`)) return { sha: H, commit: { tree: { sha: TREE } } };
      throw new Error(`unexpected Forge read ${p}`);
    },
    async getAll(p) {
      w.calls.push(['getAll', p]);
      if (p === `/repos/${FULL}/pulls?state=open`) return w.open ?? [typeof w.pr === 'function' ? w.pr(0) : w.pr];
      if (p.startsWith(`/repos/${FULL}/pulls?state=all`)) return [typeof w.pr === 'function' ? w.pr(0) : w.pr];
      if (p === `/repos/${FULL}/pulls/7/files`) return w.changed;
      if (p.startsWith(`/repos/${FULL}/actions/runs?`)) return w.runs;
      if (/\/actions\/runs\/\d+\/jobs$/.test(p)) return w.jobs;
      throw new Error(`unexpected Forge list ${p}`);
    },
    async raw(owner, name, file, ref) { w.calls.push(['raw', file, ref]); return Object.hasOwn(w.files, file) ? w.files[file] : null; },
    async diff(p, max) { w.calls.push(['diff', p]); return Buffer.byteLength(w.diff) > max ? { text: '', tooLarge: true, bytes: Buffer.byteLength(w.diff) } : { text: w.diff, tooLarge: false, bytes: Buffer.byteLength(w.diff) }; },
    async write(req) { assertForgeWritable(req); w.writes.push(req); return req.path.endsWith('/comments') ? { html_url: `${FURL}/${FULL}/pulls/7#issuecomment-${w.writes.length}` } : {}; },
  };
  w.gh = {
    async get(p) { w.ghReads.push(p); throw new Error(`unexpected GitHub read ${p}`); },
    async getAll(p) { w.ghReads.push(p); return []; },
    async raw(owner, name, file, ref) { w.ghReads.push(`${owner}/${name}/${file}@${ref}`); return name === 'js-spec-strict-dad' && ref === WF ? PIPELINE : null; },
    async write(req) { w.ghWrites.push(req); return {}; },
  };
  return w;
}

const PASS = { verdict: 'PASS', summary: 'Tidy.', findings: [] };
const verdictRun = (verdict) => async ({ prompt }) => {
  const nonce = new RegExp(`^${BEGIN} ([0-9a-f]+)$`, 'm').exec(prompt)?.[1];
  const result = `Done.\n${BEGIN} ${nonce}\n${JSON.stringify(verdict)}\n${END} ${nonce}`;
  return { code: 0, stdout: JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result, total_cost_usd: 0.01, num_turns: 2 }), timedOut: false };
};

function setup(t, { w = forgeWorld(), forgeConfig = {}, config = {}, now = () => NOON, ledger = new Ledger(null), githubStatus } = {}) {
  const cfg = normalizeConfig({ repos: ['js-spec-hub'], forge: { url: FURL, repos: [NAME], tokenFile: path.join(ROOT, 'forge.token'), ...forgeConfig }, ...config });
  const checkouts = [];
  const prompts = [];
  const statusAsks = { n: 0 };
  const reviewer = createReviewer({
    config: cfg, state: new StateStore(null), ledger, now, log: { info() {}, warn() {}, error() {} },
    deps: {
      gh: () => w.gh, login: () => ME, token: () => FAKE_TOKEN, key: () => KEY, trustedShas: () => new Set([WF]), jwks: () => null,
      findClaude: () => ({ path: 'fake-claude', version: '9.9.9' }),
      runClaude: async (opts) => { prompts.push(opts.prompt); return verdictRun(PASS)(opts); },
      checkout: async (opts) => { checkouts.push(opts); return { dir: path.join(os.tmpdir(), 'strict-dad-fake-checkout'), removed: [], cleanup: async () => {} }; },
      fileExists: () => true,
      forge: () => w.forge, forgeToken: () => FORGE_TOKEN,
      githubStatus: githubStatus ?? (async () => { statusAsks.n += 1; return { state: 'outage', components: [{ name: 'Actions', status: 'major_outage' }], incidents: [], affected: ['Actions'] }; }),
    },
  });
  t.after(() => reviewer.stop());
  return { reviewer, w, checkouts, prompts, ledger, statusAsks, cfg };
}
async function settle(reviewer) {
  for (let i = 0; i < 300; i += 1) {
    const s = reviewer.snapshot();
    if (!s.running && !s.queue.length) return s;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error('reviewer never settled');
}
const FKEY = ledgerKey(platformRepo(FULL, DOMAIN), 7, H, 'main');
const GKEY = ledgerKey(FULL, 7, H, 'main');

test('reviewer: a Forge PR gets the same review, one signed comment in Forge\'s domain, no status, a Forge ledger key', async (t) => {
  const ctx = setup(t);
  const p = await ctx.reviewer.poll();
  assert.deepEqual(p.forge, { repos: 1, prs: 1, added: 1 });
  const s = await settle(ctx.reviewer);
  const { w } = ctx;
  assert.equal(ctx.prompts.length, 1, 'the AI reviewed it');
  assert.deepEqual(w.writes.map((r) => r.path), [`/repos/${FULL}/issues/7/comments`], 'one comment, no status (postStatus is off)');
  assert.deepEqual(w.ghWrites, [], 'nothing is written to GitHub for a Forge PR');
  const body = w.writes[0].body.body;
  const expect = { repo: FULL, pr: 7, head: H, base: 'main' };
  const v = verifyMarker(body, KEY, { ...expect, domain: DOMAIN });
  assert.equal(v.ok, true);
  assert.equal(v.verdict, 'pass');
  assert.equal(v.ci, 'pass');
  assert.equal(v.wf, WF);
  assert.equal(verifyMarker(body, KEY, expect).reason, 'bad-mac', 'never valid as a GitHub marker');
  assert.equal(ctx.ledger.has(FKEY), true);
  assert.equal(ctx.ledger.has(GKEY), false);
  assert.equal(ctx.ledger.final(FKEY).posted, true);
  assert.equal(ctx.ledger.final(FKEY).url, `${FURL}/${FULL}/pulls/7#issuecomment-1`);
  // The same request through /api/verify: valid with forge, not without.
  const req = { repo: FULL, pr: 7, head: H, base: 'main', marker: body };
  assert.equal(verifyRequest({ ...req, forge: FURL }, KEY, ctx.ledger, ctx.cfg.forge).body.valid, true);
  assert.equal(verifyRequest(req, KEY, ctx.ledger, ctx.cfg.forge).body.valid, false);
  // The checkout came from Forge, with the token in a header only.
  assert.equal(ctx.checkouts.length, 1);
  assert.equal(ctx.checkouts[0].remote.url, `${FURL}/${FULL}.git`);
  assert.equal(ctx.checkouts[0].token, undefined);
  assert.equal(ctx.checkouts[0].sha, H);
  // Strict Dad's pipeline was read from GitHub at the pinned commit, nothing else.
  assert.deepEqual([...new Set(w.ghReads.filter((r) => !r.includes('pulls?')))], [`${ME}/js-spec-strict-dad/.forgejo/workflows/strict-dad.yml@${WF}`]);
  assert.equal(s.recent[0].platform, 'forge');
  assert.equal(s.recent[0].state, 'success');
  assert.equal(ctx.statusAsks.n, 0, 'GitHub\'s status light is never asked about a Forge PR');
  // Polling again changes nothing: the signed result is final.
  await ctx.reviewer.poll();
  await settle(ctx.reviewer);
  assert.equal(w.writes.length, 1);
});

test('reviewer: forge.postStatus=true also sets pending and the final status on Forge', async (t) => {
  const ctx = setup(t, { forgeConfig: { postStatus: true } });
  await ctx.reviewer.poll();
  await settle(ctx.reviewer);
  const statuses = ctx.w.writes.filter((r) => r.path.includes('/statuses/'));
  assert.deepEqual(statuses.map((r) => r.body.state), ['pending', 'success']);
  assert.ok(statuses.every((r) => r.path === `/repos/${FULL}/statuses/${H}` && r.body.context === 'strict-dad/ai-review'));
  assert.equal(ctx.w.writes.filter((r) => r.path.endsWith('/comments')).length, 1);
});

test('reviewer: forks, drafts and repos not switched to Forge are never reviewed on Forge', async (t) => {
  const fork = prRaw({ number: 8, head: { sha: sha('8'), ref: 'x', repo: { full_name: `someone/${NAME}` } } });
  const draft = prRaw({ number: 9, draft: true, head: { sha: sha('9'), ref: 'y', repo: { full_name: FULL } } });
  const noRepo = prRaw({ number: 10, head: { sha: sha('1'), ref: 'z' } });
  const closed = prRaw({ number: 11, state: 'closed', head: { sha: sha('2'), ref: 'w', repo: { full_name: FULL } } });
  const ctx = setup(t, { w: forgeWorld({ open: [fork, draft, noRepo, closed] }) });
  ctx.reviewer.pause();
  const p = await ctx.reviewer.poll();
  assert.deepEqual(p.forge, { repos: 1, prs: 0, added: 0 });
  const off = setup(t, { forgeConfig: { repos: ['js-spec-hub'] } });
  off.reviewer.pause();
  await off.reviewer.poll();
  assert.ok(!off.w.calls.some((c) => String(c[1]).includes(NAME)), 'a repo Jess didn\'t list is never read on Forge');
  const none = setup(t, { forgeConfig: { url: 'http://localhost:9' } });
  assert.equal((await none.reviewer.poll()).forge, undefined, 'Forge off: no Forge poll at all');
});

test('reviewer: no Strict Dad run on Forge waits missingCiMinutes, then a signed CI fail (no GitHub outage wait)', async (t) => {
  let clock = NOON;
  const ctx = setup(t, { w: forgeWorld({ runs: [] }), now: () => clock, config: { missingCiMinutes: 20, outageWaitHours: 6 } });
  await ctx.reviewer.poll();
  assert.equal(ctx.reviewer.snapshot().queue.length, 0);
  assert.match(ctx.reviewer.snapshot().waiting[0].reason, /no Strict Dad CI run on Forge yet/);
  assert.equal(ctx.reviewer.snapshot().waiting[0].key, FKEY);
  clock += 21 * 60_000;
  await ctx.reviewer.poll();
  await settle(ctx.reviewer);
  // As on GitHub, the review itself counts missingCiMinutes again from its own first look.
  assert.equal(ctx.w.writes.length, 0, 'still nothing signed');
  assert.equal(ctx.ledger.has(FKEY), false);
  clock += 21 * 60_000;
  await ctx.reviewer.poll();
  await settle(ctx.reviewer);
  const v = verifyMarker(ctx.w.writes.at(-1).body.body, KEY, { repo: FULL, pr: 7, head: H, base: 'main', domain: DOMAIN });
  assert.equal(v.ok, true);
  assert.equal(v.ci, 'fail');
  assert.equal(v.cireason, 'failed');
  assert.equal(v.wf, 'none');
  assert.equal(ctx.prompts.length, 0, 'no AI run without CI');
  assert.equal(ctx.statusAsks.n, 0, 'the GitHub Actions outage rule is GitHub\'s only');
});

test('reviewer: a running pipeline, an old merge base or an untrusted pipeline signs nothing', async (t) => {
  const running = setup(t, { w: forgeWorld({ runs: [frun(5, { status: 'running' })] }) });
  await running.reviewer.poll();
  assert.match(running.reviewer.snapshot().waiting[0].reason, /still running/);
  assert.equal(running.ledger.has(FKEY), false);

  const stale = setup(t, { w: forgeWorld({ pr: prRaw({ merge_base: sha('9') }) }) });
  await stale.reviewer.poll();
  const s = await settle(stale.reviewer);
  assert.equal(stale.ledger.has(FKEY), false);
  assert.match(s.waiting[0].reason, /merge base/);
  assert.equal(stale.prompts.length, 0);
  assert.deepEqual(stale.w.writes, [], 'nothing written (no statuses by default either)');

  const untrusted = setup(t, { w: forgeWorld({ files: { [FORGE_CALLER_PATH]: forgeCallerText(sha('d')), 'package.json': PKG } }) });
  await untrusted.reviewer.poll();
  await settle(untrusted.reviewer);
  assert.equal(untrusted.ledger.has(FKEY), false, 'a pipeline that isn\'t trusted is never signed (wait)');
  assert.match(untrusted.reviewer.snapshot().waiting[0].reason, /trusted-pipeline/);
});

test('reviewer: a Forge diff Strict Dad can\'t fully read is a signed fail, like on GitHub', async (t) => {
  const ctx = setup(t, { w: forgeWorld({ changed: [{ filename: 'lib/a.mjs' }, { filename: 'lib/hidden.mjs' }] }) });
  await ctx.reviewer.poll();
  await settle(ctx.reviewer);
  const body = ctx.w.writes.at(-1).body.body;
  assert.match(body, /lib\/hidden\.mjs is a text file but Forge gave no readable diff/);
  assert.equal(verifyMarker(body, KEY, { repo: FULL, pr: 7, head: H, base: 'main', domain: DOMAIN }).verdict, 'fail');
  assert.equal(ctx.prompts.length, 0);
});

test('reviewer: a Forge PR that changes its own checks is flagged (cireason self-change)', async (t) => {
  const diff = `${DIFF_OK}diff --git a/.forgejo/workflows/x.yml b/.forgejo/workflows/x.yml\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/.forgejo/workflows/x.yml\n@@ -0,0 +1 @@\n+on: push\n`;
  const ctx = setup(t, { w: forgeWorld({ diff, changed: [{ filename: 'lib/a.mjs' }, { filename: '.forgejo/workflows/x.yml', status: 'added' }] }) });
  await ctx.reviewer.poll();
  await settle(ctx.reviewer);
  const v = verifyMarker(ctx.w.writes.at(-1).body.body, KEY, { repo: FULL, pr: 7, head: H, base: 'main', domain: DOMAIN });
  assert.equal(v.cireason, 'self-change');
  assert.equal(v.ci, 'fail');
});

test('reviewer: the PR moving on Forge during the review signs nothing', async (t) => {
  const w = forgeWorld();
  w.pr = (n) => (n >= 2 ? prRaw({ head: { sha: sha('f'), ref: 'feature/x', repo: { full_name: FULL } } }) : prRaw());
  const ctx = setup(t, { w });
  await ctx.reviewer.poll();
  const s = await settle(ctx.reviewer);
  assert.equal(ctx.ledger.has(FKEY), false);
  assert.match(s.recent[0].reason, /moved/);
});

test('reviewer: retry and Review next know the platform; Forge requests for other repos are refused', async (t) => {
  const ctx = setup(t);
  ctx.reviewer.pause();
  assert.equal(ctx.reviewer.retry({ name: NAME, number: 7, head: H, base: 'main', platform: 'forge' }), true);
  assert.deepEqual(ctx.reviewer.snapshot().queue.map((j) => [j.repo, j.platform]), [[NAME, 'forge']]);
  assert.equal(ctx.reviewer.retry({ name: 'js-spec-hub', number: 7, head: H, base: 'main', platform: 'forge' }), false, 'not switched to Forge');
  assert.equal(ctx.reviewer.retry({ name: NAME, number: 7, head: H, base: 'main', platform: 'gitlab' }), false);
  assert.equal(ctx.reviewer.retry({ name: NAME, number: 7, head: H, base: 'main' }), true, 'the GitHub PR is another job');
  assert.deepEqual(ctx.reviewer.reviewNext({ name: NAME, number: 7, head: H, base: 'main', platform: 'forge' }), { ok: true, moved: false });
  assert.deepEqual(ctx.reviewer.reviewNext({ name: NAME, number: 7, head: H, base: 'main' }), { ok: true, moved: true }, 'no platform: the GitHub job');
  assert.deepEqual(ctx.reviewer.snapshot().queue.map((j) => j.platform), ['github', 'forge']);
  assert.equal(ctx.reviewer.reviewNext({ name: NAME, number: 7, head: H, base: 'main', platform: 'other' }).reason, 'bad-request');
  assert.deepEqual(ctx.reviewer.snapshot().forge, { url: FURL, repos: [NAME], postStatus: false });
});

// ---------------------------------------------------------------- the real client, only fetch faked
// Review of PR #20: the client refused every path with "..", so Forgejo's compare
// (".../compare/<base>...<head>") never left IDM or Strict Dad, and the stand-in Forge objects above
// hid it. These tests send every read and write the Forge code makes through the REAL client
// (createForge: its path check and URL building), with only fetch replaced.

/** A stand-in Forge HTTP API: route(url, init) -> { status, body } | null (404). */
function forgeHttp(route) {
  const seen = [];
  const fetchImpl = async (href, init) => {
    const url = new URL(href);
    seen.push(`${init.method} ${url.pathname}`);
    // Past page 1 a list is empty (each list here fits one page, and no total is sent).
    const later = Number(url.searchParams.get('page') ?? 1) > 1;
    const r = route(url, init);
    if (!r) return new Response('{"message":"not found"}', { status: 404 });
    if (later && Array.isArray(r.body)) return new Response('[]');
    if (later && r.body && typeof r.body === 'object') return new Response(JSON.stringify(Object.fromEntries(Object.entries(r.body).map(([k, v]) => [k, Array.isArray(v) ? [] : v]))));
    return new Response(typeof r.body === 'string' ? r.body : JSON.stringify(r.body ?? {}), { status: r.status ?? 200 });
  };
  return { seen, forge: createForge({ baseUrl: FURL, token: FORGE_TOKEN, fetchImpl }) };
}

test('Forge paths: the compare form with two full SHAs is the only ".." that goes out', () => {
  for (const ok of [
    `/repos/${FULL}/compare/${BS}...${H}`, `/repos/${FULL}/pulls/7.diff`, `/repos/${FULL}/pulls?state=open&page=1&limit=50`,
    `/repos/${FULL}/raw/.forgejo/workflows/strict-dad-forge.yml?ref=${H}`, `/repos/${FULL}/git/commits/${H}?stat=false`,
  ]) assert.equal(forgePathOk(ok), true, ok);
  for (const bad of [
    `/repos/${ME}/../x`, `/repos/${FULL}/compare/main...${H}`, `/repos/${FULL}/compare/${BS}..${H}`, `/repos/${FULL}/compare/${BS}....${H}`,
    `/repos/../${NAME}/compare/${BS}...${H}`, `/repos/${FULL}/compare/${BS}...${H}?x=..`, `/repos/${FULL}/compare/${BS}...${H}/..`,
    `/repos/${FULL}/compare/${BS}...${H}/compare/${BS}...${H}`.replace(`${H}/compare`, `${H}/../compare`), '//127.0.0.1:9/x', 'repos/x', '', null,
    `/repos/${ME}/./x`, `/repos/${ME}/.`, `/repos/${ME}/%2e%2e/x`, `/repos/${ME}/%2E/x`, `/repos/${ME}/a%2eb`, `/repos/${FULL}/pulls?q=%2E`,
  ]) assert.equal(forgePathOk(bad), false, String(bad));
});

test('Forge client: lists are never partial (X-Total-Count, total_count, or an empty page; a short page alone is not the end)', async () => {
  const pageOf = (url) => Number(new URL(url).searchParams.get('page'));
  const client = (answer) => createForge({ baseUrl: FURL, token: FORGE_TOKEN, fetchImpl: async (url) => { const a = answer(pageOf(url)); return new Response(JSON.stringify(a.body), { status: 200, headers: a.total === undefined ? {} : { 'X-Total-Count': String(a.total) } }); } });
  const items = (n, from = 0) => Array.from({ length: n }, (_, i) => ({ i: from + i }));
  // A short first page with no total: Strict Dad still asks for the next one, and only an empty page ends it.
  let asked = 0;
  const shortThenMore = client((page) => { asked = Math.max(asked, page); return { body: page === 1 ? items(3) : page === 2 ? items(2, 3) : [] }; });
  assert.equal((await shortThenMore.getAll('/repos/o/n/pulls?state=all')).length, 5);
  assert.equal(asked, 3);
  // With a total, the list ends exactly there; fewer items than the total, or a total that changes, is refused.
  assert.equal((await client(() => ({ body: items(3), total: 3 })).getAll('/repos/o/n/pulls')).length, 3);
  await assert.rejects(client((page) => ({ body: page === 1 ? items(3) : [], total: 5 })).getAll('/repos/o/n/pulls'), /refusing a partial list/);
  await assert.rejects(client((page) => ({ body: items(PAGE_LIMIT, page * 100), total: page === 1 ? 60 : 61 })).getAll('/repos/o/n/pulls'), /changed while/);
  await assert.rejects(client(() => ({ body: items(4), total: 3 })).getAll('/repos/o/n/pulls'), /refusing a partial list/);
  // total_count next to the list counts too.
  assert.equal((await client(() => ({ body: { total_count: 2, workflow_runs: items(2) } })).getAll('/repos/o/n/actions/runs', { key: 'workflow_runs' })).length, 2);
  await assert.rejects(client((page) => ({ body: { total_count: 9, workflow_runs: page === 1 ? items(2) : [] } })).getAll('/repos/o/n/actions/runs', { key: 'workflow_runs' }), /refusing a partial list/);
});

test('Forge client: errors, bad JSON and raw files fail closed, and never carry the token', async () => {
  const seen = [];
  const forge = createForge({ baseUrl: FURL, token: FORGE_TOKEN, fetchImpl: async (url) => {
    seen.push(url);
    const p = new URL(url).pathname;
    if (p.endsWith('/broken')) return new Response('not json', { status: 200 });
    if (p.endsWith('/denied')) return new Response('{}', { status: 403 });
    if (p.includes('/raw/missing')) return new Response('', { status: 404 });
    if (p.includes('/raw/big')) return new Response('x'.repeat(20));
    if (p.includes('/raw/')) return new Response(decodeURIComponent(p.split('/raw/')[1]));
    return new Response('{}');
  } });
  const errors = [];
  const catchIt = async (pr) => { try { await pr; } catch (err) { errors.push(err); return err; } assert.fail('expected a refusal'); };
  assert.equal((await catchIt(forge.get(`/repos/${FULL}/denied`))).status, 403);
  assert.match((await catchIt(forge.get(`/repos/${FULL}/broken`))).message, /isn't JSON/);
  assert.equal(await forge.raw(ME, NAME, 'missing.txt', H), null, '404: not there');
  assert.equal((await catchIt(forge.raw(ME, NAME, 'big.txt', H, 10))).status, 413);
  await catchIt(forge.raw(ME, NAME, 'a.txt', 'main'));
  const before = seen.length;
  assert.equal(await forge.raw(ME, NAME, 'dir with space/a+b.txt', H), 'dir with space/a+b.txt', 'each part of the path is encoded');
  assert.match(seen[before], /\/raw\/dir%20with%20space\/a%2Bb\.txt\?ref=a{40}$/);
  for (const err of errors) assert.ok(!String(err.message).includes(FORGE_TOKEN) && !JSON.stringify(err).includes(FORGE_TOKEN), 'no token in an error');
  for (const url of seen) assert.ok(!url.includes(FORGE_TOKEN), 'no token in a URL');
});

test('Forge paths: the real client refuses anything the URL parser would rewrite, before any request', async () => {
  const { seen, forge } = forgeHttp(() => ({ body: {} }));
  for (const bad of [`/repos/${ME}/%2e%2e/x`, `/repos/${ME}/%2E%2e/x`, `/repos/${ME}/./x`, `/repos/${ME}\\x`, `/repos/${ME}/a b`, `/repos/${FULL}/compare/${BS}..${H}`]) {
    await assert.rejects(forge.get(bad), /Refused a bad Forge path/, bad);
  }
  assert.deepEqual(seen, []);
  assert.deepEqual(await forge.get(`/repos/${FULL}/compare/${BS}...${H}`), {});
  assert.deepEqual(seen, [`GET /api/v1/repos/${FULL}/compare/${BS}...${H}`]);
});

test('Forge CI through the real client: the ancestor check (compare) and every other read go out and pass', async () => {
  const base = `/api/v1/repos/${FULL}`;
  const runs = [{ id: 5, workflow_id: FORGE_CALLER_FILE, commit_sha: H, trigger_event: 'pull_request', is_fork_pull_request: false, status: 'success', repository: { full_name: FULL }, event_payload: JSON.stringify({ pull_request: { number: 7, head: { sha: H }, base: { ref: 'main' } } }) }];
  let contains = true;
  const { seen, forge } = forgeHttp((url) => {
    const p = url.pathname;
    if (p === `${base}/compare/${H}...${BS}`) return { body: contains ? { commits: [], total_commits: 0 } : { commits: [{ sha: BS }], total_commits: 1 } };
    if (p === `${base}/pulls` && url.searchParams.get('state') === 'all') return { body: [{ number: 7, head: { sha: H } }] };
    if (p === `${base}/raw/${FORGE_CALLER_PATH}` && url.searchParams.get('ref') === H) return { body: forgeCallerText(WF) };
    if (p === `${base}/actions/runs` && url.searchParams.get('head_sha') === H) return { body: { workflow_runs: runs } };
    if (p === `${base}/actions/runs/5/jobs`) return { body: { jobs: [{ name: 'strict-dad / Tests', status: 'success', runs_on: ['docker'] }, { name: 'strict-dad / Security', status: 'success', runs_on: ['docker'] }] } };
    return null;
  });
  const pr = { number: 7, head: { sha: H, ref: 'f', repo: { full_name: FULL } }, base: { ref: 'main', sha: BS, repo: { full_name: FULL } } };
  const args = { owner: ME, name: NAME, head: H, pr, trusted: new Set([WF]), optedIn: true, pipelineIsForge: async () => true };
  assert.deepEqual(await verifyForgeCi(forge, args), { pass: true, wf: WF, run: 5 });
  assert.ok(seen.includes(`GET ${base}/compare/${H}...${BS}`), 'the compare went out');
  contains = false;
  const behind = await verifyForgeCi(forge, args);
  assert.deepEqual([behind.pass, behind.temporary], [false, true]);
  assert.match(behind.reason, /has moved past this branch/);
  assert.equal(await forgePipelineState(forge, ME, NAME, H), 'done');
});

test('The reviewer\'s Forge reads and writes through the real client: PR, list, diff, files, tree, comment, status', async () => {
  const base = `/api/v1/repos/${FULL}`;
  const diff = ['diff --git a/public/a.js b/public/a.js', 'new file mode 100644', 'index 0000000..1111111', '--- /dev/null', '+++ b/public/a.js', '@@ -0,0 +1 @@', '+x', ''].join('\n');
  const posted = [];
  const { seen, forge } = forgeHttp((url, init) => {
    const p = url.pathname;
    if (init.method === 'POST') { posted.push(p); return { status: 201, body: { html_url: `${FURL}/${FULL}/pulls/7#issuecomment-1` } }; }
    if (p === `${base}/pulls/7`) return { body: { number: 7, state: 'open', head: { sha: H, ref: 'f', repo: { full_name: FULL } }, base: { ref: 'main', sha: BS, repo: { full_name: FULL } }, merge_base: BS } };
    if (p === `${base}/pulls` && url.searchParams.get('state') === 'open') return { body: [{ number: 7 }] };
    if (p === `${base}/pulls/7.diff`) return { body: diff };
    if (p === `${base}/pulls/7/files`) return { body: [{ filename: 'public/a.js', status: 'added', additions: 1, deletions: 0 }] };
    if (p === `${base}/git/commits/${H}`) return { body: { sha: H, commit: { tree: { sha: TREE } } } };
    return null;
  });
  const pr = forgePr(await forge.get(`/repos/${FULL}/pulls/7`));
  assert.equal(pr.mergeBase, BS);
  assert.deepEqual((await forge.getAll(`/repos/${FULL}/pulls?state=open`)).map((x) => x.number), [7]);
  const c = await readForgeChange(forge, { name: NAME, number: 7, H, BS, B: 'main', pr, maxDiffKB: 100 });
  assert.equal(c.tree, TREE);
  assert.deepEqual(c.changes.map((x) => x.path), ['public/a.js']);
  assert.equal(await postForgeReview(forge, { name: NAME, number: 7, body: 'review', forgeUrl: FURL }), `${FURL}/${FULL}/pulls/7#issuecomment-1`);
  assert.equal(await setForgeStatus(forge, { name: NAME, sha: H, state: 'success', description: 'ok', postStatus: true }), true);
  assert.deepEqual(posted, [`${base}/issues/7/comments`, `${base}/statuses/${H}`]);
  assert.ok(seen.every((s) => s.startsWith('GET /api/v1/repos/') || s.startsWith('POST /api/v1/repos/')), seen.join('\n'));
});
