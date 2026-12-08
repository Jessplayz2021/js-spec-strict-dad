// F5: Forge (Forgejo) support. The Forge CI check (checks/forge-ci.mjs), the Forge client and its
// write guard, the opt-in, and proof that GitHub repos are checked exactly as before. No network:
// a stand-in Forge object, or a stand-in fetch with the base http://127.0.0.1:9 (a dead port).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  verifyForgeCi, forgeCallerText, parseForgeCaller, isForgePipeline, jobMatches, forgeIsAncestor,
  FORGE_CALLER_PATH, FORGE_CALLER_FILE, FORGE_PIPELINE_MARK,
} from '../checks/forge-ci.mjs';
import { createForge, forgeBase, pipelineIsForge, PAGE_LIMIT } from '../lib/forge.mjs';
import { buildForgeComment, buildForgeStatus, assertForgeWritable } from '../lib/forgewrite.mjs';
import { normalizeConfig, normalizeForge, forgeOptedIn } from '../lib/config.mjs';
import { hostedRunner } from '../lib/ci.mjs';
import { FAKE_TOKEN } from './helpers.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DEAD = 'http://127.0.0.1:9';
const sha = (c) => c.repeat(40);
const H = sha('a'); const BS = sha('b'); const WF = sha('c'); const OLD = sha('d');
const FORGE_TOKEN = sha('e');
const NAME = 'js-spec-matsumi';
const FULL = `Jessplayz2021/${NAME}`;

const payload = (over = {}) => JSON.stringify({ pull_request: { number: 7, head: { sha: H }, base: { ref: 'main' }, ...over } });
const run = (id, over = {}) => ({ id, workflow_id: FORGE_CALLER_FILE, commit_sha: H, trigger_event: 'pull_request', event: 'pull_request_sync', is_fork_pull_request: false, status: 'success', event_payload: payload(), repository: { full_name: FULL }, ...over });
const job = (name, over = {}) => ({ name, status: 'success', runs_on: ['docker'], ...over });

/** A stand-in Forge: `files` are path -> text at H; everything else is set per test. */
function world(over = {}) {
  const w = {
    files: { [FORGE_CALLER_PATH]: forgeCallerText(WF) },
    runs: [run(5)],
    jobs: { 5: [job('strict-dad / Tests'), job('strict-dad / Security')] },
    prs: [{ number: 7, head: { sha: H } }, { number: 3, head: { sha: OLD } }],
    contains: true,
    fail: null,
    calls: [],
    ...over,
  };
  const boom = (what) => { if (w.fail && w.fail.test(what)) throw new Error(`stand-in failure: ${what}`); };
  w.forge = {
    async get(p) { w.calls.push(['get', p]); boom(p); if (p.includes('/compare/')) return w.contains ? { commits: [], total_commits: 0 } : { commits: [{}], total_commits: 1 }; throw new Error('unexpected'); },
    async getAll(p, opts) { w.calls.push(['getAll', p, opts]); boom(p); if (p.includes('/pulls?')) return w.prs; if (p.includes('/jobs')) return w.jobs[p.match(/runs\/(\d+)\/jobs/)[1]] ?? []; if (p.includes('/actions/runs?')) return w.runs; throw new Error('unexpected'); },
    async raw(owner, name, file, ref) { w.calls.push(['raw', file, ref]); boom(file); assert.equal(ref, H, 'files are read at the head commit'); return Object.hasOwn(w.files, file) ? w.files[file] : null; },
  };
  return w;
}
const pr = (over = {}) => ({ number: 7, head: { sha: H, ref: 'feature', repo: { full_name: FULL } }, base: { ref: 'main', sha: BS, repo: { full_name: FULL } }, ...over });
const check = (w, over = {}) => verifyForgeCi(w.forge, { owner: 'Jessplayz2021', name: NAME, head: H, pr: pr(), trusted: new Set([WF]), optedIn: true, pipelineIsForge: async (s) => s === WF, ...over });

test('caller: only the exact file for a 40-hex commit is accepted', () => {
  const good = forgeCallerText(WF);
  assert.deepEqual(parseForgeCaller(good), { ok: true, sha: WF });
  assert.deepEqual(parseForgeCaller(good.replace(/\n/g, '\r\n')), { ok: true, sha: WF }, 'CRLF is the same file');
  assert.match(good, /^ {4}uses: Jessplayz2021\/js-spec-strict-dad\/\.forgejo\/workflows\/strict-dad\.yml@c{40}$/m);
  assert.doesNotMatch(good, /runs-on|pull_request_target|permissions|secrets|with:|enable-openid-connect/, 'no runner choice, inputs, secrets or tokens in the caller');
  const bad = [
    good.replace(WF, 'main'), good.replace(WF, WF.slice(0, 12)), good.replace(WF, WF.toUpperCase()),
    good.replace('js-spec-strict-dad', 'js-spec-strict-dadx'), good.replace('Jessplayz2021/js-spec', 'jsspec-agent/js-spec'),
    good.replace('strict-dad.yml@', 'self-test.yml@'), good.replace('pull_request:', 'pull_request_target:'),
    `${good}  other:\n    runs-on: docker\n`, good.replace('jobs:', 'jobs:\n  evil:\n    runs-on: docker\n    steps: [{ run: "true" }]'),
    good.replace('# JS SPEC', '#JS SPEC'), `${good}\n`, good.trimEnd(), '', null,
  ];
  for (const b of bad) assert.equal(parseForgeCaller(b).ok, false, JSON.stringify(b).slice(0, 80));
});

test('pipeline: only a js-spec-strict-dad file carrying the Forge mark and both jobs counts', () => {
  const p = `${FORGE_PIPELINE_MARK}\non:\n  workflow_call:\njobs:\n  tests:\n    name: Tests\n  security:\n    name: Security\n`;
  assert.equal(isForgePipeline(p), true);
  assert.equal(isForgePipeline(p.replace(FORGE_PIPELINE_MARK, '# strict-dad-forge-pipeline: v0')), false);
  assert.equal(isForgePipeline(p.replace('    name: Security\n', '')), false);
  assert.equal(isForgePipeline(null), false);
  // The reviewer reads it from GitHub, at the pinned commit only.
  const seen = [];
  const gh = { raw: async (...a) => { seen.push(a); return p; } };
  return pipelineIsForge(gh, WF).then((ok) => { assert.equal(ok, true); assert.deepEqual(seen, [['Jessplayz2021', 'js-spec-strict-dad', '.forgejo/workflows/strict-dad.yml', WF]]); });
});

test('Forge CI: the happy path passes and names the pipeline and the run', async () => {
  const w = world();
  assert.deepEqual(await check(w), { pass: true, wf: WF, run: 5 });
  assert.ok(w.calls.some((c) => c[0] === 'get' && c[1] === `/repos/Jessplayz2021/${NAME}/compare/${H}...${BS}`), 'the base is checked against the head');
  assert.ok(w.calls.some((c) => c[0] === 'raw' && c[1] === '.github/workflows/strict-dad-forge.yml'));
  assert.ok(w.calls.some((c) => c[0] === 'raw' && c[1] === '.gitea/workflows/strict-dad-forge.yml'));
  assert.ok(w.calls.some((c) => c[0] === 'getAll' && c[1] === `/repos/Jessplayz2021/${NAME}/actions/runs?event=pull_request&head_sha=${H}` && c[2].key === 'workflow_runs'));
  assert.ok(jobMatches('Tests', 'Tests') && jobMatches('strict-dad/Tests', 'Tests') && !jobMatches('Tests2', 'Tests') && !jobMatches('NotTests', 'Tests'));
});

test('Forge CI: nothing counts unless Jess switched the repo to Forge', async () => {
  for (const optedIn of [false, undefined, 'yes', 1]) {
    const w = world();
    const r = await check(w, { optedIn });
    assert.equal(r.pass, false);
    assert.equal(r.temporary, true, 'never a signed verdict either way');
    assert.equal(w.calls.length, 0, 'Forge is not even asked');
  }
});

test('Forge CI: refusals that are verdicts (signed fails)', async () => {
  const cases = {
    'a fork': [world(), { pr: pr({ head: { sha: H, ref: 'x', repo: { full_name: 'jsspec-agent/js-spec-matsumi' } } }) }, /fork/],
    'another PR shares the head': [world({ prs: [{ number: 7, head: { sha: H } }, { number: 9, head: { sha: H } }] }), {}, /#9/],
    'no caller': [world({ files: {} }), {}, /has no \.forgejo/],
    'an edited caller': [world({ files: { [FORGE_CALLER_PATH]: forgeCallerText(WF).replace('edited]', 'edited, labeled]') } }), {}, /not exactly/],
    'a caller pinned to a branch': [world({ files: { [FORGE_CALLER_PATH]: forgeCallerText(WF).replace(WF, 'main') } }), {}, /40-character/],
    'a twin in .github': [world({ files: { [FORGE_CALLER_PATH]: forgeCallerText(WF), '.github/workflows/strict-dad-forge.yml': 'x' } }), {}, /could pass for/],
    'a twin in .gitea': [world({ files: { [FORGE_CALLER_PATH]: forgeCallerText(WF), '.gitea/workflows/strict-dad-forge.yml': '' } }), {}, /could pass for/],
    'a pipeline commit with no Forge pipeline': [world(), { pipelineIsForge: async () => false }, /no Forge pipeline/],
    'the newest run failed': [world({ runs: [run(4), run(6, { status: 'failure' })] }), {}, /\(6\) concluded "failure"/],
    'a run for another PR': [world({ runs: [run(5, { event_payload: payload({ number: 8 }) })] }), {}, /#8/],
    'a run for another base branch': [world({ runs: [run(5, { event_payload: payload({ base: { ref: 'dev' } }) })] }), {}, /another head or base/],
    'a run marked as a fork': [world({ runs: [run(5, { is_fork_pull_request: true })] }), {}, /fork/],
    'Forge not saying fork or not': [world({ runs: [run(5, { is_fork_pull_request: undefined })] }), {}, /fork/],
    'a failed job': [world({ jobs: { 5: [job('Tests'), job('Security', { status: 'failure' })] } }), {}, /Security" in run 5 is failure/],
    'a skipped job': [world({ jobs: { 5: [job('Tests'), job('Security'), job('Lint', { status: 'skipped' })] } }), {}, /skipped/],
    'a missing job': [world({ jobs: { 5: [job('Tests')] } }), {}, /"Security" is missing/],
    'no jobs': [world({ jobs: { 5: [] } }), {}, /no jobs/],
    'another runner label': [world({ jobs: { 5: [job('Tests', { runs_on: ['ubuntu-latest'] }), job('Security')] } }), {}, /runner labels/],
    'extra runner labels': [world({ jobs: { 5: [job('Tests', { runs_on: ['docker', 'self-hosted'] }), job('Security')] } }), {}, /runner labels/],
  };
  for (const [what, [w, over, re]] of Object.entries(cases)) {
    const r = await check(w, over);
    assert.equal(r.pass, false, what);
    assert.equal(r.temporary, false, `${what} is a verdict`);
    assert.equal(r.wf, 'none', what);
    assert.match(r.reason, re, what);
  }
});

test('Forge CI: waits (signs nothing) when it can\'t be sure yet', async () => {
  const cases = {
    'base moved past the branch': [world({ contains: false }), {}, /Update branch/],
    'untrusted pipeline': [world(), { trusted: new Set([OLD]) }, /isn't in trusted-pipeline/],
    'no trust list': [world(), { trusted: new Set() }, /trusted-pipeline/],
    'a run still going': [world({ runs: [run(5), run(6, { status: 'running' })] }), {}, /still going/],
    'a run waiting': [world({ runs: [run(5, { status: 'waiting' })] }), {}, /still going/],
    'a run blocked': [world({ runs: [run(5, { status: 'blocked' })] }), {}, /still going/],
    'cancelled newest': [world({ runs: [run(5), run(6, { status: 'cancelled' })] }), {}, /cancelled/],
    'no payload': [world({ runs: [run(5, { event_payload: undefined })] }), {}, /no event payload/],
    'a junk payload': [world({ runs: [run(5, { event_payload: '{' })] }), {}, /unreadable/],
    'the API failing on runs': [world({ fail: /actions\/runs\?/ }), {}, /workflow runs/],
    'the API failing on jobs': [world({ fail: /\/jobs/ }), {}, /jobs of run/],
    'the API failing on the caller': [world({ fail: /strict-dad-forge/ }), {}, /couldn't read/],
    'the API failing on compare': [world({ fail: /compare/ }), {}, /compare/],
    'the API failing on the PR list': [world({ fail: /pulls/ }), {}, /pull requests/],
    'the pipeline unreadable': [world(), { pipelineIsForge: async () => { throw new Error('GitHub down'); } }, /pipeline at/],
  };
  for (const [what, [w, over, re]] of Object.entries(cases)) {
    const r = await check(w, over);
    assert.equal(r.pass, false, what);
    assert.equal(r.temporary, true, `${what} waits`);
    assert.match(r.reason, re, what);
  }
  const none = await check(world({ runs: [] }));
  assert.deepEqual([none.pass, none.temporary, none.missing], [false, false, true], 'no run at all: missing (waited on, then a fail)');
  const other = await check(world({ runs: [run(5, { workflow_id: 'test.yml' }), run(6, { commit_sha: OLD }), run(7, { trigger_event: 'push' })] }));
  assert.equal(other.missing, true, 'runs of other files, other commits or other events never count');
});

test('Forge CI: an older failing run is fine once a newer run passed', async () => {
  const r = await check(world({ runs: [run(4, { status: 'failure' }), run(9)], jobs: { 9: [job('Tests'), job('Security')] } }));
  assert.deepEqual(r, { pass: true, wf: WF, run: 9 });
});

test('Forge CI: bad inputs never pass', async () => {
  for (const over of [{ head: 'main' }, { pr: null }, { pr: pr({ head: { sha: OLD, ref: 'x', repo: { full_name: FULL } } }) }, { pr: pr({ base: { ref: 'main', sha: 'x', repo: { full_name: FULL } } }) }, { name: '../x' }, { pipelineIsForge: null }]) {
    assert.equal((await check(world(), over)).pass, false, JSON.stringify(Object.keys(over)));
  }
  assert.equal(await forgeIsAncestor({ get: async () => { throw new Error('no'); } }, 'o', 'n', H, H), true, 'the same commit needs no question');
  await assert.rejects(forgeIsAncestor({ get: async () => ({}) }, 'o', 'n', BS, H), /odd compare/);
});

test('checks/forge-ci.mjs stands alone: no imports at all (IDM vendors it)', () => {
  const src = fs.readFileSync(path.join(ROOT, 'checks', 'forge-ci.mjs'), 'utf8');
  assert.doesNotMatch(src, /^\s*import\b/m);
  assert.doesNotMatch(src, /\bfetch\(|require\(|process\.env/);
});

test('the opt-in: off by default, all-or-nothing, and only for repos Jess listed', () => {
  assert.deepEqual(normalizeConfig({}).forge, { url: '', repos: [], tokenFile: '', postStatus: false });
  // An absolute path on whatever system runs the tests: CI is Linux, where a C:\ path isn't absolute.
  const on = normalizeConfig({ forge: { url: 'http://127.0.0.1:4210', repos: [NAME], tokenFile: path.join(ROOT, 'forge.token') } });
  assert.equal(on.forge.url, 'http://127.0.0.1:4210');
  assert.equal(forgeOptedIn(on, NAME), true);
  for (const n of ['js-spec-hub', 'JS-SPEC-MATSUMI', `${NAME} `, '']) assert.equal(forgeOptedIn(on, n), false, n);
  for (const forge of [
    { url: 'http://localhost:4210', repos: [NAME], tokenFile: 'C:\\t' }, { url: 'https://127.0.0.1:4210', repos: [NAME], tokenFile: 'C:\\t' },
    { url: 'http://127.0.0.1:4210/', repos: [NAME], tokenFile: 'C:\\t' }, { url: 'http://127.0.0.1:99999', repos: [NAME], tokenFile: 'C:\\t' },
    { url: 'http://10.0.0.2:4210', repos: [NAME], tokenFile: 'C:\\t' }, { url: 'http://127.0.0.1:4210', repos: [NAME, 'evil/x'], tokenFile: 'C:\\t' },
    { url: 'http://127.0.0.1:4210', repos: 'js-spec-matsumi', tokenFile: 'C:\\t' }, { url: 'http://127.0.0.1:4210', repos: [NAME], tokenFile: 'rel\\t' },
    { url: 'http://127.0.0.1:4210', repos: [NAME] }, [], 'on',
  ]) {
    const n = normalizeForge(forge);
    assert.deepEqual(n.forge, { url: '', repos: [], tokenFile: '', postStatus: false }, JSON.stringify(forge));
    assert.match(n.warning, /Forge is off/);
    assert.equal(forgeOptedIn(normalizeConfig({ forge }), NAME), false);
  }
});

test('GitHub repos are checked exactly as before, Forge setting or not', () => {
  // The GitHub path never reads the Forge setting or the Forge check.
  const ci = fs.readFileSync(path.join(ROOT, 'lib', 'ci.mjs'), 'utf8');
  assert.doesNotMatch(ci, /forge/i, 'lib/ci.mjs knows nothing about Forge');
  assert.match(ci, /if \(!hosted\) return no\(`job "\$\{want\}" in run \$\{A\.id\} ran on a self-hosted runner`\);/);
  assert.match(ci, /export const REQUIRED_JOBS = Object\.freeze\(\['strict-dad \/ Tests', 'strict-dad \/ Security', 'strict-dad \/ Attest'\]\);/);
  const attest = fs.readFileSync(path.join(ROOT, 'checks', 'attest.mjs'), 'utf8');
  assert.match(attest, /github-hosted/);
  assert.doesNotMatch(attest, /forge/i);
  // A job that looks like it ran on our Forge runner is never "hosted" to the GitHub check.
  assert.equal(hostedRunner({ labels: ['docker'] }), null, 'no runner group: GitHub path waits');
  assert.equal(hostedRunner({ labels: ['self-hosted', 'docker'], runner_group_name: 'GitHub Actions', runner_group_id: 0 }), false);
  assert.equal(hostedRunner({ labels: ['ubuntu-latest'], runner_group_name: 'Default', runner_group_id: 1 }), false);
  assert.equal(hostedRunner({ labels: ['ubuntu-latest'], runner_group_name: 'GitHub Actions', runner_group_id: 0 }), true);
});

// ---- the client, against a stand-in fetch (nothing listens on 127.0.0.1:9)

function fakeFetch(answers) {
  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push({ url, init });
    const a = answers(url, init) ?? { status: 404, body: '' };
    const body = typeof a.body === 'string' ? a.body : JSON.stringify(a.body);
    return new Response(a.status === 302 ? null : body, { status: a.status ?? 200, headers: a.headers ?? {} });
  };
  return { fetchImpl, seen };
}

test('client: Forge on 127.0.0.1 only, token in the header only, no redirects', async () => {
  for (const bad of ['http://localhost:4210', 'https://127.0.0.1:4210', 'http://127.0.0.1:4210/', 'http://127.0.0.1', 'http://127.0.0.1:0', 'http://127.0.0.1:70000', 'http://user@127.0.0.1:9', '']) {
    assert.equal(forgeBase(bad), null, bad);
    assert.throws(() => createForge({ baseUrl: bad, token: FORGE_TOKEN }), /127\.0\.0\.1/);
  }
  assert.throws(() => createForge({ baseUrl: DEAD, token: FAKE_TOKEN }), /isn't a Forge token/);
  const f = fakeFetch((url) => (url.endsWith('/version') ? { body: { version: '17.0.2' } } : url.includes('/moved') ? { status: 302, headers: { location: 'http://evil.example/' } } : null));
  const forge = createForge({ baseUrl: DEAD, token: FORGE_TOKEN, fetchImpl: f.fetchImpl });
  assert.deepEqual(await forge.get('/version'), { version: '17.0.2' });
  assert.equal(f.seen[0].url, `${DEAD}/api/v1/version`);
  assert.equal(f.seen[0].init.headers.Authorization, `token ${FORGE_TOKEN}`);
  assert.equal(f.seen[0].init.redirect, 'manual');
  assert.ok(!f.seen[0].url.includes(FORGE_TOKEN));
  await assert.rejects(forge.get('/moved'), /redirect/);
  for (const p of ['//evil.example/x', 'version', '/../admin', '/repos/a/b/../../admin']) await assert.rejects(forge.get(p), /bad Forge path|outside/);
  await assert.rejects(forge.raw('o', 'n', 'a.txt', 'main'), /commit SHA only/);
  assert.equal(await forge.raw('o', 'n', '.forgejo/workflows/x.yml', H), null, '404 is "not there"');
});

test('client: lists page through Forgejo\'s page/limit and refuse to be partial', async () => {
  const full = Array.from({ length: PAGE_LIMIT }, (_, i) => ({ i }));
  const f = fakeFetch((url) => {
    const page = Number(new URL(url).searchParams.get('page'));
    // F5-b: with no total from Forge, the list ends only at an empty page.
    return { body: { workflow_runs: page < 3 ? full : page === 3 ? [{ i: 'last' }] : [] } };
  });
  const forge = createForge({ baseUrl: DEAD, token: FORGE_TOKEN, fetchImpl: f.fetchImpl });
  const all = await forge.getAll('/repos/o/n/actions/runs?event=pull_request', { key: 'workflow_runs', maxPages: 4 });
  assert.equal(all.length, PAGE_LIMIT * 2 + 1);
  assert.match(f.seen[0].url, /\?event=pull_request&page=1&limit=50$/);
  await assert.rejects(forge.getAll('/repos/o/n/actions/runs', { key: 'workflow_runs', maxPages: 2 }), (e) => e.tooManyPages === true);
  await assert.rejects(forge.getAll('/repos/o/n/actions/runs', { key: 'jobs' }), /Unexpected answer/);
});

test('write guard: a review comment or the ai-review status, in a JS Spec repo, nothing else', async () => {
  const c = buildForgeComment({ name: NAME, number: 7, body: 'review\u0007 text' });
  assert.deepEqual(c, { method: 'POST', path: `/repos/Jessplayz2021/${NAME}/issues/7/comments`, body: { body: 'review  text' } });
  assert.equal(assertForgeWritable(c), true);
  const s = buildForgeStatus({ name: NAME, sha: H, state: 'success', description: 'Passed' });
  assert.equal(assertForgeWritable(s), true);
  assert.equal(s.body.context, 'strict-dad/ai-review');
  assert.throws(() => buildForgeComment({ name: 'js-spec-ideas', number: 1, body: 'x' }), /isn't a JS Spec repo/);
  assert.throws(() => buildForgeComment({ name: NAME, number: 0, body: 'x' }), /number/);
  assert.throws(() => buildForgeStatus({ name: NAME, sha: H, state: 'warning' }), /unknown status/);
  for (const req of [
    { method: 'POST', path: `/repos/Jessplayz2021/${NAME}/pulls/7/merge`, body: { Do: 'merge' } },
    { method: 'POST', path: `/repos/Jessplayz2021/${NAME}/pulls/7/reviews`, body: { event: 'APPROVED' } },
    { method: 'POST', path: `/repos/Jessplayz2021/${NAME}/branch_protections`, body: {} },
    { method: 'PATCH', path: c.path, body: c.body },
    { method: 'POST', path: `/repos/jsspec-agent/${NAME}/issues/7/comments`, body: { body: 'x' } },
    { method: 'POST', path: '/repos/Jessplayz2021/js-spec-ideas/issues/7/comments', body: { body: 'x' } },
    { method: 'POST', path: c.path, body: { body: 'x', updated_at: '2026-01-01T00:00:00Z' } },
    { method: 'POST', path: s.path, body: { ...s.body, context: 'strict-dad/tests' } },
    { method: 'POST', path: s.path, body: { ...s.body, target_url: 'http://evil.example/' } },
  ]) assert.throws(() => assertForgeWritable(req), /Refused/, `${req.method} ${req.path}`);
  // The client checks again, before fetch is ever called.
  const f = fakeFetch(() => ({ status: 201, body: {} }));
  const forge = createForge({ baseUrl: DEAD, token: FORGE_TOKEN, fetchImpl: f.fetchImpl });
  await assert.rejects(forge.write({ method: 'POST', path: `/repos/Jessplayz2021/${NAME}/pulls/7/merge`, body: {} }), /Refused/);
  assert.equal(f.seen.length, 0);
  await forge.write(c);
  assert.equal(f.seen[0].url, `${DEAD}/api/v1/repos/Jessplayz2021/${NAME}/issues/7/comments`);
  assert.equal(f.seen[0].init.method, 'POST');
});
