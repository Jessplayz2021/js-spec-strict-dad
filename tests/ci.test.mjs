// CI verification (marker-v2 step 3): every way it can't be completed is { pass: false }.

import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyCi, trustedShas, pipelineState, REQUIRED_JOBS } from '../lib/ci.mjs';
import { createGitHub } from '../lib/github.mjs';
import { fakeFetch, FAKE_TOKEN } from './helpers.mjs';

const H = 'a'.repeat(40);
const WF = 'e'.repeat(40);
const trusted = new Set([WF]);

const goodRun = (over = {}) => ({
  id: 7, head_sha: H, event: 'pull_request', path: '.github/workflows/strict-dad.yml', status: 'completed', conclusion: 'success', created_at: '2026-12-01T10:00:00Z',
  referenced_workflows: [{ path: 'Jessplayz2021/js-spec-strict-dad/.github/workflows/strict-dad.yml@main', sha: WF, ref: 'refs/heads/main' }], ...over,
});
const goodJobs = () => [
  { name: 'strict-dad / Mark pending', status: 'completed', conclusion: 'success' },
  { name: 'strict-dad / Tests', status: 'completed', conclusion: 'success' },
  { name: 'strict-dad / Security', status: 'completed', conclusion: 'success' },
];

/** A fake client. runs/jobs can be arrays or functions that throw. */
function client({ runs = [goodRun()], jobs = goodJobs(), main = WF } = {}) {
  return {
    async get(p) {
      if (p.endsWith('/commits/main')) { if (main instanceof Error) throw main; return { data: { sha: main } }; }
      throw new Error(`unexpected ${p}`);
    },
    async getAll(p) {
      if (p.includes('/actions/runs?')) { if (runs instanceof Error) throw runs; return runs; }
      if (/\/actions\/runs\/\d+\/jobs/.test(p)) { if (jobs instanceof Error) throw jobs; return jobs; }
      throw new Error(`unexpected ${p}`);
    },
  };
}

test('ci: the real pipeline, allowlisted, both jobs green -> pass with wf', async () => {
  assert.deepEqual(await verifyCi(client(), { name: 'js-spec-hub', head: H, trusted }), { pass: true, wf: WF, run: 7 });
  assert.deepEqual([...REQUIRED_JOBS], ['strict-dad / Tests', 'strict-dad / Security']);
});

test('ci fails closed: API error, rate limit, partial pagination', async () => {
  for (const err of [new Error('GitHub answered 502'), new Error('GitHub answered 403 (rate limit)'), new Error('More than 3 pages: refusing a partial list.')]) {
    const r = await verifyCi(client({ runs: err }), { name: 'js-spec-hub', head: H, trusted });
    assert.equal(r.pass, false);
    assert.equal(r.wf, 'none');
    assert.match(r.reason, /couldn't verify CI/);
  }
  assert.equal((await verifyCi(client({ jobs: new Error('boom') }), { name: 'js-spec-hub', head: H, trusted })).pass, false);
});

test('ci fails closed: run missing, in progress, failed, wrong path or event, other head', async () => {
  const cases = [
    [[], /no Strict Dad workflow run/],
    [[goodRun({ status: 'in_progress', conclusion: null })], /still running/],
    [[goodRun({ conclusion: 'failure' })], /concluded "failure"/],
    [[goodRun({ conclusion: 'cancelled' })], /concluded "cancelled"/],
    [[goodRun({ path: '.github/workflows/other.yml' })], /no Strict Dad workflow run/],
    [[goodRun({ event: 'push' })], /no Strict Dad workflow run/],
    [[goodRun({ head_sha: 'b'.repeat(40) })], /no Strict Dad workflow run/],
  ];
  for (const [runs, re] of cases) {
    const r = await verifyCi(client({ runs }), { name: 'js-spec-hub', head: H, trusted });
    assert.equal(r.pass, false, String(re));
    assert.match(r.reason, re);
  }
});

test('ci fails closed: referenced_workflows absent, another repo, or an untrusted SHA', async () => {
  const cases = [
    [goodRun({ referenced_workflows: undefined }), /no referenced_workflows/],
    [goodRun({ referenced_workflows: [] }), /no referenced_workflows/],
    [goodRun({ referenced_workflows: [{ path: 'evil/js-spec-strict-dad/.github/workflows/strict-dad.yml@main', sha: WF }] }), /did not use/],
    [goodRun({ referenced_workflows: [{ path: 'Jessplayz2021/js-spec-strict-dad/.github/workflows/strict-dad.yml@my-branch', sha: 'f'.repeat(40) }] }), /isn't a trusted version/],
  ];
  for (const [run, re] of cases) {
    const r = await verifyCi(client({ runs: [run] }), { name: 'js-spec-hub', head: H, trusted });
    assert.equal(r.pass, false);
    assert.match(r.reason, re);
  }
  assert.match((await verifyCi(client(), { name: 'js-spec-hub', head: H, trusted: new Set() })).reason, /no trusted/);
});

test('ci fails closed: a required job missing, skipped or failed', async () => {
  const jobs = (tests, security) => [{ name: 'strict-dad / Tests', status: 'completed', conclusion: tests }, ...(security ? [{ name: 'strict-dad / Security', status: 'completed', conclusion: security }] : [])];
  assert.match((await verifyCi(client({ jobs: jobs('success', null) }), { name: 'js-spec-hub', head: H, trusted })).reason, /"strict-dad \/ Security" is missing/);
  assert.match((await verifyCi(client({ jobs: jobs('skipped', 'success') }), { name: 'js-spec-hub', head: H, trusted })).reason, /Tests" is skipped/);
  assert.match((await verifyCi(client({ jobs: jobs('success', 'failure') }), { name: 'js-spec-hub', head: H, trusted })).reason, /Security" is failure/);
  // A same-named job in another caller job ("evil / Tests") doesn't count.
  assert.equal((await verifyCi(client({ jobs: [{ name: 'evil / Tests', status: 'completed', conclusion: 'success' }, { name: 'evil / Security', status: 'completed', conclusion: 'success' }] }), { name: 'js-spec-hub', head: H, trusted })).pass, false);
});

test('ci: the newest run decides (a later failed re-run beats an older success)', async () => {
  const runs = [goodRun({ id: 1, created_at: '2026-12-01T10:00:00Z' }), goodRun({ id: 2, created_at: '2026-12-01T11:00:00Z', conclusion: 'failure' })];
  assert.equal((await verifyCi(client({ runs }), { name: 'js-spec-hub', head: H, trusted })).pass, false);
});

test('ci: js-spec-strict-dad itself may use self-test.yml; other repos may not', async () => {
  const run = goodRun({ path: '.github/workflows/self-test.yml' });
  assert.equal((await verifyCi(client({ runs: [run] }), { name: 'js-spec-strict-dad', head: H, trusted })).pass, true);
  assert.equal((await verifyCi(client({ runs: [run] }), { name: 'js-spec-hub', head: H, trusted })).pass, false);
});

test('trustedShas: current main plus config; an unreadable main leaves only config', async () => {
  assert.deepEqual([...await trustedShas(client(), ['1'.repeat(40), 'not-a-sha'])].sort(), ['1'.repeat(40), WF].sort());
  assert.deepEqual([...await trustedShas(client({ main: new Error('down') }), [])], []);
});

test('pipelineState: missing / running / completed (for "is it time to review?")', async () => {
  assert.equal(await pipelineState(client({ runs: [] }), 'js-spec-hub', H), 'missing');
  assert.equal(await pipelineState(client({ runs: [goodRun({ status: 'queued' })] }), 'js-spec-hub', H), 'running');
  assert.equal(await pipelineState(client(), 'js-spec-hub', H), 'completed');
});

test('github client: a paginated list that never ends is an error, not a partial list', async () => {
  const { fetchImpl } = fakeFetch([['GET', /\/actions\/runs\?/, (c) => ({ json: { workflow_runs: [goodRun()] }, headers: { 'content-type': 'application/json', link: `<${c.url.replace(/&page=\d+/, '')}&page=2>; rel="next"` } })]]);
  const gh = createGitHub({ token: FAKE_TOKEN, fetchImpl });
  await assert.rejects(gh.getAll(`/repos/Jessplayz2021/js-spec-hub/actions/runs?head_sha=${H}`, { key: 'workflow_runs', maxPages: 3 }), /partial list/);
  const r = await verifyCi(gh, { name: 'js-spec-hub', head: H, trusted });
  assert.equal(r.pass, false);
  assert.match(r.reason, /partial list/);
});
