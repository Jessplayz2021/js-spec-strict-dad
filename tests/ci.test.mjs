// CI verification (marker v3: v2.1 binding + V3-2 base binding + V3-3 trust file + V3-4 matching).
// Every way it can't be completed is { pass: false }; `temporary` says whether it may be retried unsigned.

import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyCi, pipelineState, otherPrsWithHead, baseSetAt, REQUIRED_JOBS } from '../lib/ci.mjs';
import { createGitHub } from '../lib/github.mjs';
import { fakeFetch, FAKE_TOKEN } from './helpers.mjs';

const ME = 'Jessplayz2021';
const H = 'a'.repeat(40);
const WF = 'e'.repeat(40);
const trusted = new Set([WF]);
const PRN = 5;
const HEAD_REPO = `${ME}/js-spec-hub`;
const PR = { number: PRN, created_at: '2026-12-01T09:00:00Z', head: { sha: H, repo: { full_name: HEAD_REPO } } };

const goodRun = (over = {}) => ({
  id: 7, head_sha: H, event: 'pull_request', path: '.github/workflows/strict-dad.yml', status: 'completed', conclusion: 'success', created_at: '2026-12-01T10:00:00Z', pull_requests: [],
  head_repository: { full_name: HEAD_REPO },
  referenced_workflows: [{ path: `${ME}/js-spec-strict-dad/.github/workflows/strict-dad.yml@main`, sha: WF, ref: 'refs/heads/main' }], ...over,
});
const goodJobs = () => [
  { name: 'strict-dad / Mark pending', status: 'completed', conclusion: 'success' },
  { name: 'strict-dad / Tests', status: 'completed', conclusion: 'success' },
  { name: 'strict-dad / Security', status: 'completed', conclusion: 'success' },
];
const thisPr = { number: PRN, head: { sha: H } };

/** A fake client. Values may be Errors (thrown). jobsBy: run id -> jobs. pulls: number -> PR (search follow-up). */
function client({ runs = [goodRun()], jobs = goodJobs(), jobsBy = {}, commitPulls = [thisPr], search = { total_count: 1, incomplete_results: false, items: [{ number: PRN }] }, pulls = {}, timeline = [] } = {}) {
  const val = (v) => { if (v instanceof Error) throw v; return v; };
  return {
    async get(p) {
      if (p.startsWith('/search/issues')) return { data: val(search) };
      const m = /\/pulls\/(\d+)$/.exec(p);
      if (m) return { data: pulls[m[1]] ?? { number: Number(m[1]), head: { sha: 'f'.repeat(40) } } };
      throw new Error(`unexpected ${p}`);
    },
    async getAll(p) {
      if (p.includes('/actions/runs?')) return val(runs);
      const m = /\/actions\/runs\/(\d+)\/jobs/.exec(p);
      if (m) return val(jobsBy[m[1]] ?? jobs);
      if (/\/commits\/[0-9a-f]{40}\/pulls/.test(p)) return val(commitPulls);
      if (/\/issues\/\d+\/timeline/.test(p)) return val(timeline);
      throw new Error(`unexpected ${p}`);
    },
  };
}
const check = (c, over = {}) => verifyCi(c, { name: 'js-spec-hub', head: H, pr: PR, trusted, ...over });

test('ci: the real pipeline, trusted, both jobs green, bound to this PR and base -> pass with wf', async () => {
  assert.deepEqual(await check(client()), { pass: true, wf: WF, runs: [7] });
  assert.deepEqual([...REQUIRED_JOBS], ['strict-dad / Tests', 'strict-dad / Security']);
});

// ---------- v2.1: probe P1 (shared head) ----------

const legit = goodRun({ id: 1, conclusion: 'failure', created_at: '2026-12-01T10:00:00Z' });
const evil = goodRun({ id: 2, conclusion: 'success', created_at: '2026-12-01T10:05:00Z' });
const probeJobs = {
  1: [{ name: 'strict-dad / Tests', status: 'completed', conclusion: 'success' }, { name: 'strict-dad / Security', status: 'completed', conclusion: 'failure' }],
  2: [{ name: 'strict-dad', status: 'completed', conclusion: 'skipped' }, { name: 'strict-dad / Tests', status: 'completed', conclusion: 'success' }, { name: 'strict-dad / Security', status: 'completed', conclusion: 'success' }],
};

test('P1: another PR with the same head -> genuine fail (found by /commits/H/pulls or, if closed, by the search)', async () => {
  const r = await check(client({ runs: [legit, evil], jobsBy: probeJobs, commitPulls: [thisPr, { number: 6, head: { sha: H } }] }));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, false);
  assert.match(r.reason, /another PR shares this commit \(#6\)/);
  const r2 = await check(client({ runs: [legit, evil], jobsBy: probeJobs, search: { total_count: 2, incomplete_results: false, items: [{ number: PRN }, { number: 6 }] }, pulls: { 6: { number: 6, state: 'closed', head: { sha: H } } } }));
  assert.match(r2.reason, /another PR shares this commit \(#6\)/);
});

test('P1: even if the other PR can\'t be found, every run must pass, and jobs are checked on every run by exact name', async () => {
  assert.match((await check(client({ runs: [legit, evil], jobsBy: probeJobs }))).reason, /concluded "failure" \(every run must pass\)/);
  const c2 = client({ runs: [goodRun({ id: 1 }), goodRun({ id: 2 })], jobsBy: { 1: goodJobs(), 2: [{ name: 'strict-dad', status: 'completed', conclusion: 'skipped' }, { name: 'Strict-Dad / Tests', status: 'completed', conclusion: 'success' }] } });
  assert.match((await check(c2)).reason, /"strict-dad \/ Tests" is missing in run 2/);
});

test('a PR that only CONTAINS H (stacked, different head) doesn\'t count as sharing it', async () => {
  const c = client({ commitPulls: [thisPr, { number: 9, head: { sha: 'c'.repeat(40) } }], search: { total_count: 2, incomplete_results: false, items: [{ number: PRN }, { number: 9 }] }, pulls: { 9: { number: 9, head: { sha: 'c'.repeat(40) } } } });
  assert.equal((await check(c)).pass, true);
});

// ---------- V3-2: bound to the current base ----------

test('V3-2 repro: opened against a rigged base, passed, then retargeted with no new run -> not a pass', async () => {
  const timeline = [{ event: 'labeled', created_at: '2026-12-01T09:30:00Z' }, { event: 'base_ref_changed', created_at: '2026-12-01T11:00:00Z' }];
  const r = await check(client({ timeline }));
  assert.equal(r.pass, false);
  assert.equal(r.missing, true, 'waits for a run against the new base, then becomes a signed fail');
  assert.match(r.reason, /since the PR's base was last set/);
  // A run after the retarget fixes it.
  assert.equal((await check(client({ timeline, runs: [goodRun({ id: 1 }), goodRun({ id: 2, created_at: '2026-12-01T11:05:00Z' })], jobsBy: { 1: goodJobs(), 2: goodJobs() } }))).pass, true);
  // reopened counts too.
  assert.equal((await check(client({ timeline: [{ event: 'reopened', created_at: '2026-12-01T12:00:00Z' }] }))).pass, false);
});

test('V3-2: T is the PR\'s creation when there is no retarget; an unreadable or partial timeline is temporary', async () => {
  assert.equal(await baseSetAt(client({ timeline: [{ event: 'commented', created_at: '2026-12-02T00:00:00Z' }] }), 'js-spec-hub', PRN, PR.created_at), Date.parse(PR.created_at));
  const run1 = goodRun({ created_at: '2026-12-01T08:00:00Z' }); // before the PR existed
  assert.equal((await check(client({ runs: [run1] }))).pass, false);
  for (const timeline of [new Error('GitHub answered 502'), new Error('More than 30 pages: refusing a partial list.'), [{ event: 'base_ref_changed' }]]) {
    const r = await check(client({ timeline }));
    assert.equal(r.pass, false);
    assert.equal(r.temporary, true);
    assert.match(r.reason, /couldn't read the PR's timeline/);
  }
});

test('V3-2: every run must come from the PR\'s head repository', async () => {
  const r = await check(client({ runs: [goodRun({ head_repository: { full_name: 'someone/js-spec-hub' } })] }));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, false);
  assert.match(r.reason, /another repository/);
  assert.equal((await check(client({ runs: [goodRun({ head_repository: { full_name: 'JESSPLAYZ2021/JS-SPEC-HUB' } })] }))).pass, true, 'case-insensitive');
});

// ---------- V3-4: matching rules ----------

test('V3-4: every reference into js-spec-strict-dad must be exactly .github/workflows/strict-dad.yml at a trusted SHA', async () => {
  const ref = (p, sha = WF) => goodRun({ referenced_workflows: [{ path: `${ME}/js-spec-strict-dad/.github/workflows/strict-dad.yml@main`, sha: WF }, { path: p, sha }] });
  for (const p of [`${ME}/js-spec-strict-dad/.github/workflows/other.yml@main`, `${ME}/js-spec-strict-dad/.github/workflows/../workflows/strict-dad.yml@main`, `${ME}/js-spec-strict-dad/x/strict-dad.yml@main`]) {
    const r = await check(client({ runs: [ref(p)] }));
    assert.equal(r.pass, false, p);
    assert.match(r.reason, /not \.github\/workflows\/strict-dad\.yml/, p);
  }
  assert.equal((await check(client({ runs: [goodRun({ referenced_workflows: [{ path: `JESSPLAYZ2021/JS-SPEC-STRICT-DAD/.GITHUB/WORKFLOWS/STRICT-DAD.YML@main`, sha: WF }] })] }))).pass, true, 'case-insensitive');
  assert.match((await check(client({ runs: [goodRun({ referenced_workflows: [] })] }))).reason, /no referenced_workflows/);
  assert.match((await check(client({ runs: [goodRun({ referenced_workflows: [{ path: 'evil/js-spec-strict-dad/.github/workflows/strict-dad.yml@main', sha: WF }] })] }))).reason, /did not use/);
});

test('V3-4: all runs must use the same pipeline SHA', async () => {
  const two = new Set([WF, 'd'.repeat(40)]);
  const runs = [goodRun({ id: 1 }), goodRun({ id: 2, referenced_workflows: [{ path: `${ME}/js-spec-strict-dad/.github/workflows/strict-dad.yml@main`, sha: 'd'.repeat(40) }] })];
  const r = await verifyCi(client({ runs, jobsBy: { 1: goodJobs(), 2: goodJobs() } }), { name: 'js-spec-hub', head: H, pr: PR, trusted: two });
  assert.equal(r.pass, false);
  assert.equal(r.temporary, false);
  assert.match(r.reason, /different Strict Dad versions/);
});

// ---------- V3-3: trust comes only from the file ----------

test('V3-3: a SHA not in trusted-pipeline.json, or no list at all, is never a pass (temporary: nothing signed)', async () => {
  const r = await check(client({ runs: [goodRun({ referenced_workflows: [{ path: `${ME}/js-spec-strict-dad/.github/workflows/strict-dad.yml@main`, sha: 'f'.repeat(40) }] })] }));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, true);
  assert.match(r.reason, /isn't in trusted-pipeline\.json/);
  for (const t of [null, new Set()]) {
    const r2 = await verifyCi(client(), { name: 'js-spec-hub', head: H, pr: PR, trusted: t });
    assert.equal(r2.pass, false);
    assert.equal(r2.temporary, true);
  }
});

test('V3-3: CI verification never reads a branch by name (no /commits/main, no compare against main)', async () => {
  const paths = [];
  const c = client();
  const spy = { get: (p) => { paths.push(p); return c.get(p); }, getAll: (p, o) => { paths.push(p); return c.getAll(p, o); } };
  await check(spy);
  assert.ok(!paths.some((p) => /\/commits\/main|\.\.\.main|\/git\/ref/.test(p)), paths.join('\n'));
});

// ---------- genuine vs temporary ----------

test('genuine (signed): no run (missing), a failed run, a missing/skipped/failed job', async () => {
  const cases = [
    [client({ runs: [] }), /no Strict Dad workflow run/],
    [client({ runs: [goodRun({ conclusion: 'failure' })] }), /concluded "failure"/],
    [client({ runs: [goodRun({ path: '.github/workflows/other.yml' })] }), /no Strict Dad workflow run/],
    [client({ jobs: [goodJobs()[1]] }), /"strict-dad \/ Security" is missing/],
    [client({ jobs: [{ ...goodJobs()[1], conclusion: 'skipped' }, goodJobs()[2]] }), /Tests" is skipped/],
  ];
  for (const [c, re] of cases) {
    const r = await check(c);
    assert.equal(r.pass, false, String(re));
    assert.equal(r.temporary, false, String(re));
    assert.match(r.reason, re);
  }
});

test('temporary (unsigned): still running, cancelled, API errors, rate limit, partial lists, incomplete search', async () => {
  const cases = [
    [client({ runs: [goodRun({ status: 'in_progress', conclusion: null })] }), /still going/],
    [client({ runs: [goodRun({ conclusion: 'cancelled' })] }), /cancelled: re-run it/],
    [client({ runs: new Error('GitHub answered 502') }), /couldn't read the workflow runs/],
    [client({ runs: new Error('GitHub answered 403 (rate limit)') }), /couldn't read the workflow runs/],
    [client({ jobs: new Error('More than 3 pages: refusing a partial list.') }), /couldn't read the jobs/],
    [client({ commitPulls: new Error('GitHub answered 500') }), /couldn't check which PRs share/],
    [client({ search: { total_count: 500, incomplete_results: false, items: [] } }), /couldn't check which PRs share/],
    [client({ search: { total_count: 1, incomplete_results: true, items: [{ number: PRN }] } }), /couldn't check which PRs share/],
    [client({ search: { total_count: 1, items: [{ number: PRN }] } }), /couldn't check which PRs share/],
  ];
  for (const [c, re] of cases) {
    const r = await check(c);
    assert.equal(r.pass, false, String(re));
    assert.equal(r.temporary, true, String(re));
    assert.match(r.reason, re);
  }
});

test('no PR to bind to -> fail', async () => {
  assert.equal((await verifyCi(client(), { name: 'js-spec-hub', head: H, trusted })).pass, false);
});

test('js-spec-strict-dad itself may use self-test.yml; other repos may not', async () => {
  const run = goodRun({ path: '.github/workflows/self-test.yml', head_repository: { full_name: `${ME}/js-spec-strict-dad` } });
  const pr = { ...PR, head: { ...PR.head, repo: { full_name: `${ME}/js-spec-strict-dad` } } };
  assert.equal((await verifyCi(client({ runs: [run] }), { name: 'js-spec-strict-dad', head: H, pr, trusted })).pass, true);
  assert.equal((await check(client({ runs: [run] }))).pass, false);
});

test('pipelineState and otherPrsWithHead', async () => {
  assert.equal(await pipelineState(client({ runs: [] }), 'js-spec-hub', H), 'missing');
  assert.equal(await pipelineState(client({ runs: [goodRun({ status: 'queued' })] }), 'js-spec-hub', H), 'running');
  assert.equal(await pipelineState(client(), 'js-spec-hub', H), 'completed');
  assert.deepEqual(await otherPrsWithHead(client({ commitPulls: [thisPr, { number: 6, head: { sha: H } }] }), 'js-spec-hub', H, PRN), [6]);
});

test('github client: a paginated list that never ends is an error, not a partial list (temporary)', async () => {
  const { fetchImpl } = fakeFetch([
    ['GET', /\/commits\/[0-9a-f]{40}\/pulls/, () => ({ json: [thisPr] })],
    ['GET', /^\/search\/issues/, () => ({ json: { total_count: 1, incomplete_results: false, items: [{ number: PRN }] } })],
    ['GET', /\/issues\/\d+\/timeline/, () => ({ json: [] })],
    ['GET', /\/actions\/runs\?/, (c) => ({ json: { workflow_runs: [goodRun()] }, headers: { 'content-type': 'application/json', link: `<${c.url.replace(/&page=\d+/, '')}&page=2>; rel="next"` } })],
  ]);
  const gh = createGitHub({ token: FAKE_TOKEN, fetchImpl });
  const r = await verifyCi(gh, { name: 'js-spec-hub', head: H, pr: PR, trusted });
  assert.equal(r.pass, false);
  assert.equal(r.temporary, true);
  assert.match(r.reason, /partial list/);
});
