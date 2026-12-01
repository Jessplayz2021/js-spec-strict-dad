// CI verification (marker-v2 step 3 + the v2.1 CI-binding amendment). Every way it can't be
// completed is { pass: false }; `temporary` only says whether it may be retried unsigned.

import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyCi, trustedShas, pipelineState, otherPrsWithHead, REQUIRED_JOBS } from '../lib/ci.mjs';
import { createGitHub } from '../lib/github.mjs';
import { fakeFetch, FAKE_TOKEN } from './helpers.mjs';

const ME = 'Jessplayz2021';
const H = 'a'.repeat(40);
const WF = 'e'.repeat(40);
const trusted = new Set([WF]);
const PR = 5;

const goodRun = (over = {}) => ({
  id: 7, head_sha: H, event: 'pull_request', path: '.github/workflows/strict-dad.yml', status: 'completed', conclusion: 'success', created_at: '2026-12-01T10:00:00Z', pull_requests: [],
  referenced_workflows: [{ path: `${ME}/js-spec-strict-dad/.github/workflows/strict-dad.yml@main`, sha: WF, ref: 'refs/heads/main' }], ...over,
});
const goodJobs = () => [
  { name: 'strict-dad / Mark pending', status: 'completed', conclusion: 'success' },
  { name: 'strict-dad / Tests', status: 'completed', conclusion: 'success' },
  { name: 'strict-dad / Security', status: 'completed', conclusion: 'success' },
];
const thisPr = { number: PR, head: { sha: H } };

/**
 * A fake client. runs/jobs/commitPulls/search may be values or Errors. jobsBy: run id -> jobs.
 * pulls: number -> PR (for the search follow-up). compareStatus: answer for "is this SHA an older main?".
 */
function client({ runs = [goodRun()], jobs = goodJobs(), jobsBy = {}, main = WF, commitPulls = [thisPr], search = { total_count: 1, incomplete_results: false, items: [{ number: PR }] }, pulls = {}, compareStatus = 'diverged' } = {}) {
  const val = (v) => { if (v instanceof Error) throw v; return v; };
  return {
    async get(p) {
      if (p.endsWith('/commits/main')) return { data: { sha: val(main) } };
      if (p.startsWith('/search/issues')) return { data: val(search) };
      let m = /\/pulls\/(\d+)$/.exec(p);
      if (m) return { data: pulls[m[1]] ?? { number: Number(m[1]), head: { sha: 'f'.repeat(40) } } };
      m = /\/js-spec-strict-dad\/compare\/([0-9a-f]{40})\.\.\.main$/.exec(p);
      if (m) return { data: { status: val(compareStatus) } };
      throw new Error(`unexpected ${p}`);
    },
    async getAll(p) {
      if (p.includes('/actions/runs?')) return val(runs);
      const m = /\/actions\/runs\/(\d+)\/jobs/.exec(p);
      if (m) return val(jobsBy[m[1]] ?? jobs);
      if (/\/commits\/[0-9a-f]{40}\/pulls/.test(p)) return val(commitPulls);
      throw new Error(`unexpected ${p}`);
    },
  };
}
const check = (c, over = {}) => verifyCi(c, { name: 'js-spec-hub', head: H, number: PR, trusted, ...over });

test('ci: the real pipeline, allowlisted, both jobs green, no other PR -> pass with wf', async () => {
  assert.deepEqual(await check(client()), { pass: true, wf: WF, runs: [7] });
  assert.deepEqual([...REQUIRED_JOBS], ['strict-dad / Tests', 'strict-dad / Security']);
});

// ---------- NEW-1: the reviewer's probe P1 ----------

const legit = goodRun({ id: 1, conclusion: 'failure', created_at: '2026-12-01T10:00:00Z' });
const evil = goodRun({ id: 2, conclusion: 'success', created_at: '2026-12-01T10:05:00Z' });
const probeJobs = {
  1: [{ name: 'strict-dad / Tests', status: 'completed', conclusion: 'success' }, { name: 'strict-dad / Security', status: 'completed', conclusion: 'failure' }],
  2: [{ name: 'strict-dad', status: 'completed', conclusion: 'skipped' }, { name: 'strict-dad / Tests', status: 'completed', conclusion: 'success' }, { name: 'strict-dad / Security', status: 'completed', conclusion: 'success' }],
};
const evilPr = { number: 6, head: { sha: H } };

test('P1: another PR with the same head (rigged base, newer fake-green run) -> fail, not pass', async () => {
  const c = client({ runs: [legit, evil], jobsBy: probeJobs, commitPulls: [thisPr, evilPr] });
  const r = await check(c);
  assert.equal(r.pass, false);
  assert.equal(r.temporary, false, 'a genuine failure: signed');
  assert.match(r.reason, /another PR shares this commit \(#6\)/);
});

test('P1: the evil PR closed (so /commits/H/pulls misses it) is still found by the search', async () => {
  const c = client({ runs: [legit, evil], jobsBy: probeJobs, commitPulls: [thisPr], search: { total_count: 2, incomplete_results: false, items: [{ number: PR }, { number: 6 }] }, pulls: { 6: { number: 6, state: 'closed', head: { sha: H } } } });
  assert.match((await check(c)).reason, /another PR shares this commit \(#6\)/);
});

test('P1: even if the other PR can\'t be found at all, every run must pass, so the newest fake-green run doesn\'t win', async () => {
  const c = client({ runs: [legit, evil], jobsBy: probeJobs });
  const r = await check(c);
  assert.equal(r.pass, false);
  assert.match(r.reason, /concluded "failure" \(every run must pass\)/);
  // And with the legit run green but the fake one present, each run's jobs must pass, by exact name.
  const c2 = client({ runs: [goodRun({ id: 1 }), evil], jobsBy: { 1: goodJobs(), 2: [{ name: 'strict-dad', status: 'completed', conclusion: 'skipped' }] } });
  assert.match((await check(c2)).reason, /"strict-dad \/ Tests" is missing in run 2/);
});

test('a PR that only CONTAINS H (stacked on top, different head) doesn\'t count as sharing it', async () => {
  const c = client({ commitPulls: [thisPr, { number: 9, head: { sha: 'c'.repeat(40) } }], search: { total_count: 2, incomplete_results: false, items: [{ number: PR }, { number: 9 }] }, pulls: { 9: { number: 9, head: { sha: 'c'.repeat(40) } } } });
  assert.equal((await check(c)).pass, true);
});

test('every Strict Dad reference in every run must be trusted (.every, not .find), and there must be one', async () => {
  const two = goodRun({ referenced_workflows: [{ path: `${ME}/js-spec-strict-dad/.github/workflows/strict-dad.yml@main`, sha: WF }, { path: `${ME}/js-spec-strict-dad/.github/workflows/strict-dad.yml@evil`, sha: 'f'.repeat(40) }] });
  const r = await check(client({ runs: [two] }));
  assert.equal(r.pass, false);
  assert.match(r.reason, /isn't a trusted version/);
  assert.match((await check(client({ runs: [goodRun({ referenced_workflows: [{ path: 'evil/x/.github/workflows/strict-dad.yml@main', sha: WF }] })] }))).reason, /did not use/);
  assert.match((await check(client({ runs: [goodRun({ referenced_workflows: [] })] }))).reason, /no referenced_workflows/);
});

// ---------- genuine failures (signed) vs temporary (unsigned, retried) ----------

test('genuine (signed): no run, a failed run, a missing/skipped/failed job, an untrusted pipeline', async () => {
  const cases = [
    [client({ runs: [] }), /no Strict Dad workflow run/],
    [client({ runs: [goodRun({ conclusion: 'failure' })] }), /concluded "failure"/],
    [client({ runs: [goodRun({ path: '.github/workflows/other.yml' })] }), /no Strict Dad workflow run/],
    [client({ jobs: [goodJobs()[1]] }), /"strict-dad \/ Security" is missing/],
    [client({ jobs: [{ ...goodJobs()[1], conclusion: 'skipped' }, goodJobs()[2]] }), /Tests" is skipped/],
    [client({ runs: [goodRun({ referenced_workflows: [{ path: `${ME}/js-spec-strict-dad/.github/workflows/strict-dad.yml@x`, sha: 'f'.repeat(40) }] })], compareStatus: 'diverged' }), /isn't a trusted version/],
  ];
  for (const [c, re] of cases) {
    const r = await check(c);
    assert.equal(r.pass, false, String(re));
    assert.equal(r.temporary, false, String(re));
    assert.match(r.reason, re);
  }
});

test('temporary (unsigned): still running, cancelled, API errors, rate limit, partial lists, main unreadable, an older Strict Dad', async () => {
  const cases = [
    [client({ runs: [goodRun({ status: 'in_progress', conclusion: null })] }), /still going/],
    [client({ runs: [goodRun({ conclusion: 'cancelled' })] }), /cancelled: re-run it/],
    [client({ runs: new Error('GitHub answered 502') }), /couldn't read the workflow runs/],
    [client({ runs: new Error('GitHub answered 403 (rate limit)') }), /couldn't read the workflow runs/],
    [client({ jobs: new Error('More than 3 pages: refusing a partial list.') }), /couldn't read the jobs/],
    [client({ commitPulls: new Error('GitHub answered 500') }), /couldn't check which PRs share/],
    [client({ search: { total_count: 500, incomplete_results: false, items: [] } }), /couldn't check which PRs share/],
    [client({ search: { total_count: 1, incomplete_results: true, items: [{ number: PR }] } }), /couldn't check which PRs share/],
    [client({ runs: [goodRun({ referenced_workflows: [{ path: `${ME}/js-spec-strict-dad/.github/workflows/strict-dad.yml@main`, sha: 'f'.repeat(40) }] })], compareStatus: 'ahead' }), /older Strict Dad/],
  ];
  for (const [c, re] of cases) {
    const r = await check(c);
    assert.equal(r.pass, false, String(re));
    assert.equal(r.temporary, true, String(re));
    assert.match(r.reason, re);
  }
  assert.equal((await verifyCi(client(), { name: 'js-spec-hub', head: H, number: PR, trusted: new Set() })).temporary, true, 'no trusted SHA (main unreadable)');
});

test('no PR number to bind to -> fail', async () => {
  assert.equal((await verifyCi(client(), { name: 'js-spec-hub', head: H, trusted })).pass, false);
});

test('js-spec-strict-dad itself may use self-test.yml; other repos may not', async () => {
  const run = goodRun({ path: '.github/workflows/self-test.yml' });
  assert.equal((await verifyCi(client({ runs: [run] }), { name: 'js-spec-strict-dad', head: H, number: PR, trusted })).pass, true);
  assert.equal((await check(client({ runs: [run] }))).pass, false);
});

test('trustedShas: current main plus config; an unreadable main leaves only config', async () => {
  const t = await trustedShas(client(), ['1'.repeat(40), 'not-a-sha']);
  assert.deepEqual([...t].sort(), ['1'.repeat(40), WF].sort());
  assert.equal(t.mainOk, true);
  const t2 = await trustedShas(client({ main: new Error('down') }), []);
  assert.deepEqual([...t2], []);
  assert.equal(t2.mainOk, false);
});

test('pipelineState and otherPrsWithHead', async () => {
  assert.equal(await pipelineState(client({ runs: [] }), 'js-spec-hub', H), 'missing');
  assert.equal(await pipelineState(client({ runs: [goodRun({ status: 'queued' })] }), 'js-spec-hub', H), 'running');
  assert.equal(await pipelineState(client(), 'js-spec-hub', H), 'completed');
  assert.deepEqual(await otherPrsWithHead(client({ commitPulls: [thisPr, evilPr] }), 'js-spec-hub', H, PR), [6]);
});

test('github client: a paginated list that never ends is an error, not a partial list (temporary)', async () => {
  const { fetchImpl } = fakeFetch([
    ['GET', /\/commits\/[0-9a-f]{40}\/pulls/, () => ({ json: [thisPr] })],
    ['GET', /^\/search\/issues/, () => ({ json: { total_count: 1, incomplete_results: false, items: [{ number: PR }] } })],
    ['GET', /\/actions\/runs\?/, (c) => ({ json: { workflow_runs: [goodRun()] }, headers: { 'content-type': 'application/json', link: `<${c.url.replace(/&page=\d+/, '')}&page=2>; rel="next"` } })],
  ]);
  const gh = createGitHub({ token: FAKE_TOKEN, fetchImpl });
  const r = await verifyCi(gh, { name: 'js-spec-hub', head: H, number: PR, trusted });
  assert.equal(r.pass, false);
  assert.equal(r.temporary, true);
  assert.match(r.reason, /partial list/);
});
