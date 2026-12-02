// CI verification (marker v4, V4-3): the GitHub-signed attestation is the root of trust.
// Attestations here are signed with the demo key and checked against the demo key set, exactly
// as the real ones are checked against GitHub's. Every way it can't be completed is
// { pass: false }; `temporary` says whether it may be retried unsigned.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { verifyCi, pipelineState, otherPrsWithHead, baseSetAt, hostedRunner, REQUIRED_JOBS } from '../lib/ci.mjs';
import { createGitHub } from '../lib/github.mjs';
import { createJwksCache } from '../checks/attest.mjs';
import { demoJwks, signAttestation, zipOne, attestationClaims, hostedJob, DEMO_PIPELINE_YAML } from '../lib/demo.mjs';
import { FAKE_TOKEN } from './helpers.mjs';

const ME = 'Jessplayz2021';
const REPO = `${ME}/js-spec-hub`;
const H = 'a'.repeat(40);
const BS = 'b'.repeat(40);
const WF = 'e'.repeat(40);
const MERGE = 'c'.repeat(40);
const trusted = new Set([WF]);
const PRN = 5;
const NOW = Date.parse('2026-12-01T12:00:00Z');
const PR = { number: PRN, created_at: '2026-12-01T09:00:00Z', head: { sha: H, ref: 'feature-5', repo: { full_name: REPO } }, base: { ref: 'main', sha: BS } };

const run = (over = {}) => ({
  id: 7, head_sha: H, event: 'pull_request', path: '.github/workflows/strict-dad.yml', status: 'completed', conclusion: 'success', created_at: '2026-12-01T10:00:00Z', updated_at: '2026-12-01T10:05:00Z', pull_requests: [],
  head_repository: { full_name: REPO },
  referenced_workflows: [{ path: `${ME}/js-spec-strict-dad/.github/workflows/strict-dad.yml@main`, sha: WF }], ...over,
});
const jobs = (...names) => (names.length ? names : ['Tests', 'Security', 'Attest']).map((n) => hostedJob(`strict-dad / ${n}`));
/** A genuine attestation for run `r` (any claim can be overridden). */
const att = (r, over = {}) => signAttestation({ ...attestationClaims({ repo: REPO, pr: PRN, baseRef: 'main', headRef: 'feature-5', runId: r.id, wf: WF, mergeSha: MERGE, iat: Date.parse(r.created_at) + 120_000 }), ...over });

/**
 * A fake client. artifacts: run id -> jwt | null (no artifact) | Error (thrown).
 * mergeParents: the merge commit's parents; ancestor: the compare status of parent 0 vs the base head.
 * Any value that is an Error is thrown when read.
 */
function client({ runs = [run()], jobsBy = {}, artifacts = null, mergeParents = [BS, H], ancestor = 'identical', commitPulls = [{ number: PRN, head: { sha: H } }], search = { total_count: 1, incomplete_results: false, items: [{ number: PRN }] }, pulls = {}, timeline = [], pipelines = {} } = {}) {
  const val = (v) => { if (v instanceof Error) throw v; return v; };
  const arts = artifacts ?? (Array.isArray(runs) ? Object.fromEntries(runs.map((r) => [r.id, att(r)])) : {});
  return {
    async get(p) {
      if (p.startsWith('/search/issues')) return { data: val(search) };
      let m = /\/pulls\/(\d+)$/.exec(p);
      if (m) return { data: pulls[m[1]] ?? { number: Number(m[1]), head: { sha: 'f'.repeat(40) } } };
      m = /\/git\/commits\/([0-9a-f]{40})$/.exec(p);
      if (m) return { data: { sha: m[1], parents: val(mergeParents).map((sha) => ({ sha })) } };
      m = /\/compare\/([0-9a-f]{40})\.\.\.([0-9a-f]{40})$/.exec(p);
      if (m) return { data: { status: val(ancestor) } };
      throw new Error(`unexpected ${p}`);
    },
    async getAll(p) {
      if (p.includes('/actions/runs?')) return val(runs);
      let m = /\/actions\/runs\/(\d+)\/jobs/.exec(p);
      if (m) return val(jobsBy[m[1]] ?? jobs());
      m = /\/actions\/runs\/(\d+)\/artifacts/.exec(p);
      if (m) { const a = arts[m[1]]; if (a instanceof Error) throw a; return a ? [{ id: Number(m[1]), name: 'strict-dad-attestation', expired: false }] : []; }
      if (/\/commits\/[0-9a-f]{40}\/pulls/.test(p)) return val(commitPulls);
      if (/\/issues\/\d+\/timeline/.test(p)) return val(timeline);
      throw new Error(`unexpected ${p}`);
    },
    async artifactZip(owner, name, id) { const a = arts[id]; if (a instanceof Error) throw a; return Buffer.isBuffer(a) ? a : zipOne(a); },
    async raw(owner, name, file, ref) {
      if (name !== 'js-spec-strict-dad' || file !== '.github/workflows/strict-dad.yml') throw new Error(`unexpected raw ${file}`);
      return val(Object.hasOwn(pipelines, ref) ? pipelines[ref] : DEMO_PIPELINE_YAML);
    },
  };
}
const check = (c, over = {}) => verifyCi(c, { name: 'js-spec-hub', head: H, pr: PR, trusted, jwks: demoJwks, now: NOW, ...over });

test('ci: one run with a valid attestation, merge commit bound, belts green -> pass with the attested wf', async () => {
  const r = await check(client());
  assert.equal(r.pass, true, r.reason);
  assert.equal(r.wf, WF);
  assert.equal(r.mergeSha, MERGE);
  assert.deepEqual([...REQUIRED_JOBS], ['strict-dad / Tests', 'strict-dad / Security', 'strict-dad / Attest']);
});

// ---------- the verifier's probes ----------

test('PROBE A: a run from another PR whose branch was force-pushed away -> refused by its attestation', async () => {
  // Only #6's run remains for H; neither /commits/H/pulls nor the search can find #6 any more.
  const r6 = run({ id: 66, created_at: '2026-12-01T10:30:00Z', updated_at: '2026-12-01T10:35:00Z' });
  const evil = { ref: 'refs/pull/6/merge', head_ref: 'feature-6', base_ref: 'evil-base' };
  let r = await check(client({ runs: [r6], artifacts: { 66: att(r6, evil) } }));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, false);
  assert.match(r.reason, /attestation for PR #6/);
  // Even next to this PR's own valid run (older or newer), a genuine attestation for another PR refuses.
  const mine = run({ id: 7 });
  r = await check(client({ runs: [mine, r6], artifacts: { 7: att(mine), 66: att(r6, evil) } }));
  assert.match(r.reason, /attestation for PR #6/);
  const mineNewer = run({ id: 8, created_at: '2026-12-01T11:00:00Z', updated_at: '2026-12-01T11:05:00Z' });
  r = await check(client({ runs: [mineNewer, r6], artifacts: { 8: att(mineNewer), 66: att(r6, evil) } }));
  assert.match(r.reason, /attestation for PR #6/);
});

test('PROBE B: a rigged caller (real uses: job skipped, plain jobs with the real names) -> no valid attestation', async () => {
  const fakeJobs = { 9: [{ name: 'strict-dad', status: 'completed', conclusion: 'skipped' }, ...jobs()] };
  const r9 = run({ id: 9 });
  // (a) no artifact at all
  let r = await check(client({ runs: [r9], jobsBy: fakeJobs, artifacts: { 9: null } }));
  assert.equal(r.pass, false);
  assert.equal(r.missing, true);
  // (b) the plain job minted its own OIDC token: GitHub names the CALLER, not the pipeline
  r = await check(client({ runs: [r9], jobsBy: fakeJobs, artifacts: { 9: att(r9, { job_workflow_ref: `${ME}/js-spec-hub/.github/workflows/strict-dad.yml@refs/pull/5/merge` }) } }));
  assert.equal(r.pass, false);
  assert.match(r.reason, /valid GitHub attestation \(job_workflow_ref is not the Strict Dad pipeline\)/);
  // (c) a token signed with any other key under GitHub's kid
  const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  r = await check(client({ runs: [r9], jobsBy: fakeJobs, artifacts: { 9: signAttestation(attestationClaims({ repo: REPO, pr: PRN, baseRef: 'main', headRef: 'feature-5', runId: 9, wf: WF, mergeSha: MERGE, iat: Date.parse(r9.created_at) + 60_000 }), { privateKey: other.privateKey }) } }));
  assert.equal(r.pass, false);
  assert.match(r.reason, /bad signature/);
});

test('PROBE C: automatic_base_change_succeeded/failed reset T like a retarget', async () => {
  for (const event of ['automatic_base_change_succeeded', 'automatic_base_change_failed', 'base_ref_changed', 'reopened']) {
    const T = await baseSetAt(client({ timeline: [{ event, created_at: '2026-12-01T11:00:00Z' }] }), 'js-spec-hub', PRN, PR.created_at);
    assert.equal(T, Date.parse('2026-12-01T11:00:00Z'), event);
    const r = await check(client({ timeline: [{ event, created_at: '2026-12-01T11:00:00Z' }] }));
    assert.equal(r.pass, false, event);
    assert.equal(r.missing, true, event);
  }
});

test('PROBE D: a run created in the same second as the reopen counts (>=)', async () => {
  const r = await check(client({ runs: [run({ created_at: '2026-12-01T11:00:00Z', updated_at: '2026-12-01T11:04:00Z' })], timeline: [{ event: 'reopened', created_at: '2026-12-01T11:00:00Z' }] }));
  assert.equal(r.pass, true, r.reason);
});

test('retarget race: base switched to E and straight back, newest run tested against E -> refused', async () => {
  const older = run({ id: 1 });
  const againstE = run({ id: 2, created_at: '2026-12-01T11:10:00Z', updated_at: '2026-12-01T11:15:00Z' });
  const c = client({ runs: [older, againstE], artifacts: { 1: att(older), 2: att(againstE, { base_ref: 'evil-base' }) }, timeline: [{ event: 'base_ref_changed', created_at: '2026-12-01T11:05:00Z' }, { event: 'base_ref_changed', created_at: '2026-12-01T11:20:00Z' }] });
  const r = await check(c);
  assert.equal(r.pass, false);
  assert.match(r.reason, /newer Strict Dad workflow run \(2\).*no valid attestation \(base_ref differs\)/);
  const r2 = await check(client({ runs: [againstE], artifacts: { 2: att(againstE, { base_ref: 'evil-base' }) } }));
  assert.equal(r2.pass, false);
  assert.match(r2.reason, /base_ref differs/);
});

// ---------- V4-3 run rules ----------

test('an older failing run is fine; a newer failing, running, cancelled or unattested run is not', async () => {
  const older = run({ id: 1, conclusion: 'failure', created_at: '2026-12-01T09:30:00Z' });
  const good = run({ id: 2 });
  assert.equal((await check(client({ runs: [older, good], artifacts: { 1: null, 2: att(good) } }))).pass, true, 'a fix re-ran green');
  const newer = (over) => run({ id: 3, created_at: '2026-12-01T10:30:00Z', updated_at: '2026-12-01T10:35:00Z', ...over });
  let r = await check(client({ runs: [good, newer({ conclusion: 'failure' })], artifacts: { 2: att(good), 3: null } }));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, false);
  assert.match(r.reason, /newer .*concluded "failure"/);
  r = await check(client({ runs: [good, newer({ status: 'in_progress', conclusion: null })], artifacts: { 2: att(good), 3: null } }));
  assert.equal(r.temporary, true);
  r = await check(client({ runs: [good, newer({ conclusion: 'cancelled' })], artifacts: { 2: att(good), 3: null } }));
  assert.equal(r.temporary, true);
  r = await check(client({ runs: [good, newer({})], artifacts: { 2: att(good), 3: null } }));
  assert.equal(r.pass, false);
  assert.match(r.reason, /newer .*no valid attestation/);
  // Both newest and older valid: the newest is A.
  const n = newer({});
  r = await check(client({ runs: [good, n], artifacts: { 2: att(good), 3: att(n) } }));
  assert.equal(r.pass, true, r.reason);
  assert.equal(r.run, 3);
});

test('the merge commit must be [ancestor-or-equal of the base head, H]', async () => {
  assert.match((await check(client({ mergeParents: [BS, 'd'.repeat(40)] }))).reason, /isn't of this head/);
  assert.match((await check(client({ mergeParents: [BS] }))).reason, /two parents/);
  assert.match((await check(client({ mergeParents: [H, BS] }))).reason, /isn't of this head/);
  assert.match((await check(client({ ancestor: 'diverged' }))).reason, /base isn't in the current base branch/);
  assert.equal((await check(client({ ancestor: 'ahead' }))).pass, true, 'the base moved on: still an ancestor');
  const r = await check(client({ ancestor: new Error('502') }));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, true);
});

test('belts: head repository, referenced workflow SHA = attested SHA, exact path, the three jobs', async () => {
  assert.match((await check(client({ runs: [run({ head_repository: { full_name: 'someone/js-spec-hub' } })] }))).reason, /another repository/);
  assert.match((await check(client({ runs: [run({ referenced_workflows: [{ path: `${ME}/js-spec-strict-dad/.github/workflows/strict-dad.yml@x`, sha: 'f'.repeat(40) }] })] }))).reason, /another Strict Dad version than it attests/);
  assert.match((await check(client({ runs: [run({ referenced_workflows: [{ path: `${ME}/js-spec-strict-dad/.github/workflows/other.yml@x`, sha: WF }] })] }))).reason, /not \.github\/workflows\/strict-dad\.yml/);
  assert.match((await check(client({ runs: [run({ referenced_workflows: [] })] }))).reason, /lists no reference/);
  assert.match((await check(client({ jobsBy: { 7: jobs('Tests', 'Security') } }))).reason, /"strict-dad \/ Attest" is missing/);
  assert.match((await check(client({ jobsBy: { 7: [...jobs(), { name: 'strict-dad / Tests', status: 'completed', conclusion: 'failure' }] } }))).reason, /Tests" is failure/);
});

test('other binding: shared head (listed or only found by search), a run before T, a wrong run id', async () => {
  assert.match((await check(client({ commitPulls: [{ number: PRN, head: { sha: H } }, { number: 6, head: { sha: H } }] }))).reason, /another PR shares this commit \(#6\)/);
  assert.match((await check(client({ search: { total_count: 2, incomplete_results: false, items: [{ number: PRN }, { number: 6 }] }, pulls: { 6: { number: 6, head: { sha: H } } } }))).reason, /another PR shares this commit \(#6\)/);
  const r = await check(client({ timeline: [{ event: 'base_ref_changed', created_at: '2026-12-01T11:00:00Z' }] }));
  assert.equal(r.pass, false);
  assert.equal(r.missing, true);
  assert.match((await check(client({ artifacts: { 7: att(run(), { run_id: '8' }) } }))).reason, /run_id differs/);
  assert.match((await check(client({ artifacts: { 7: att(run(), { head_ref: 'other' }) } }))).reason, /head_ref differs/);
  assert.match((await check(client({ artifacts: { 7: att(run(), { repository: `${ME}/js-spec-matsumi` }) } }))).reason, /repository differs/);
});

// ---------- temporary (unsigned) vs genuine ----------

test('temporary: untrusted pipeline SHA, no trust list, JWKS down, artifact download error, API errors, partial lists', async () => {
  const cases = [
    [client({ artifacts: { 7: att(run(), { job_workflow_sha: 'f'.repeat(40) }) } }), {}, /isn't in trusted-pipeline\.json/],
    [client(), { trusted: new Set() }, /trusted-pipeline\.json/],
    [client(), { jwks: createJwksCache({ fetchJson: async () => { throw new Error('JWKS 503'); } }) }, /couldn't load GitHub's keys/],
    [client({ artifacts: { 7: new Error('GitHub answered 502') } }), {}, /couldn't download the attestation/],
    [client({ runs: new Error('GitHub answered 403 (rate limit)') }), {}, /couldn't read the workflow runs/],
    [client({ timeline: new Error('More than 30 pages: refusing a partial list.') }), {}, /couldn't read the PR's timeline/],
    [client({ search: { total_count: 1, incomplete_results: true, items: [{ number: PRN }] } }), {}, /couldn't check which PRs share/],
    [client({ runs: [run({ status: 'in_progress', conclusion: null })] }), {}, /still going/],
    [client({ runs: [run({ conclusion: 'cancelled' })], artifacts: { 7: null } }), {}, /cancelled/],
  ];
  for (const [c, over, re] of cases) {
    const r = await check(c, over);
    assert.equal(r.pass, false, String(re));
    assert.equal(r.temporary, true, String(re));
    assert.match(r.reason, re);
  }
});

test('genuine (signed): no run (missing), a failed run, no attestation on a green run (missing), bad inputs', async () => {
  let r = await check(client({ runs: [] }));
  assert.equal(r.missing, true);
  assert.equal(r.temporary, false);
  r = await check(client({ runs: [run({ conclusion: 'failure' })], artifacts: { 7: null } }));
  assert.equal(r.temporary, false);
  assert.match(r.reason, /concluded "failure"/);
  r = await check(client({ artifacts: { 7: null } }));
  assert.equal(r.missing, true);
  assert.equal((await check(client(), { head: 'nope' })).pass, false);
  assert.match((await check(client(), { pr: null })).reason, /no PR to bind/);
});

test('pipelineState and otherPrsWithHead', async () => {
  assert.equal(await pipelineState(client({ runs: [] }), 'js-spec-hub', H), 'missing');
  assert.equal(await pipelineState(client({ runs: [run({ status: 'queued' })] }), 'js-spec-hub', H), 'running');
  assert.equal(await pipelineState(client({ runs: [run({ path: '.github/workflows/other.yml' })] }), 'js-spec-hub', H), 'missing');
  assert.deepEqual(await otherPrsWithHead(client({ commitPulls: [{ number: PRN, head: { sha: H } }, { number: 6, head: { sha: H } }, { number: 7, head: { sha: 'd'.repeat(40) } }] }), 'js-spec-hub', H, PRN), [6], 'a PR that only contains H does not count');
});

test('github client: the artifact redirect is followed only to GitHub blob storage, without the token', async () => {
  const zip = zipOne('x.y.z');
  const calls = [];
  const fetchImpl = async (url, opts = {}) => {
    calls.push({ url, auth: opts.headers?.Authorization ?? opts.headers?.authorization });
    if (url.startsWith('https://api.github.com/')) return new Response(null, { status: 302, headers: { location: url.includes('/99/') ? 'https://evil.example/x' : 'https://productionresultssa1.blob.core.windows.net/a?sig=1' } });
    return new Response(zip, { status: 200 });
  };
  const gh = createGitHub({ token: FAKE_TOKEN, fetchImpl });
  assert.deepEqual(await gh.artifactZip(ME, 'js-spec-hub', 5), zip);
  assert.ok(calls[0].auth, 'the API call is authenticated');
  assert.equal(calls[1].auth, undefined, 'no Authorization header to blob storage');
  await assert.rejects(gh.artifactZip(ME, 'js-spec-hub', 99), /somewhere unexpected/);
});

// ---------- round 5 ----------

test('S1: Tests, Security and Attest must run on GitHub-hosted runners; a missing runner field is not a pass', async () => {
  const selfHosted = hostedJob('strict-dad / Tests', { runner_group_name: 'Default', runner_group_id: 1, runner_name: 'attacker-box' });
  let r = await check(client({ jobsBy: { 7: [selfHosted, ...jobs('Security', 'Attest')] } }));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, false);
  assert.match(r.reason, /"strict-dad \/ Tests" in run 7 ran on a self-hosted runner/);
  r = await check(client({ jobsBy: { 7: [...jobs('Tests', 'Attest'), hostedJob('strict-dad / Security', { labels: ['self-hosted', 'ubuntu-latest'] })] } }));
  assert.match(r.reason, /Security" in run 7 ran on a self-hosted runner/);
  r = await check(client({ jobsBy: { 7: [...jobs('Tests', 'Security'), hostedJob('strict-dad / Attest', { runner_group_name: 'GitHub Actions', runner_group_id: 3 })] } }));
  assert.match(r.reason, /Attest" in run 7 ran on a self-hosted runner/);
  r = await check(client({ jobsBy: { 7: [...jobs('Security', 'Attest'), hostedJob('strict-dad / Tests', { runner_group_name: null })] } }));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, true);
  assert.match(r.reason, /didn't say which runner/);
  assert.equal(hostedRunner(hostedJob('x')), true);
  assert.equal(hostedRunner({ runner_group_name: 'GitHub Actions' }), true, 'no group id is fine when the group name says hosted');
});

test('C3: a newer run on a pipeline SHA that isn\'t trusted (yet) is temporary, not a signed fail', async () => {
  const older = run({ id: 1 });
  const newer = run({ id: 2, created_at: '2026-12-01T11:00:00Z', updated_at: '2026-12-01T11:05:00Z' });
  const r = await check(client({ runs: [older, newer], artifacts: { 1: att(older), 2: att(newer, { job_workflow_sha: '9'.repeat(40) }) } }));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, true);
  assert.match(r.reason, /newer .*\(2\) used a Strict Dad version that isn't in trusted-pipeline\.json/);
});

test('C5: a malformed attestation zip makes that run invalid (never stuck); download errors stay temporary', async () => {
  const junk = Buffer.from('not a zip at all, just bytes...');
  // The only run: invalid -> a signed "no valid attestation" (missing), not a wait.
  let r = await check(client({ artifacts: { 7: junk } }));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, false);
  assert.match(r.reason, /malformed attestation artifact/);
  // Junk on an OLDER green run doesn't block a valid newer one.
  const older = run({ id: 1 });
  const newer = run({ id: 2, created_at: '2026-12-01T11:00:00Z', updated_at: '2026-12-01T11:05:00Z' });
  r = await check(client({ runs: [older, newer], artifacts: { 1: junk, 2: att(newer) } }));
  assert.equal(r.pass, true, r.reason);
  // A wrong file name inside: invalid too.
  r = await check(client({ artifacts: { 7: zipOne(att(run()), 'other.txt') } }));
  assert.equal(r.temporary, false);
  // Junk on the NEWEST run with a valid older one: a refusal, not a wait.
  r = await check(client({ runs: [older, newer], artifacts: { 1: att(older), 2: junk } }));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, false);
  assert.match(r.reason, /newer .*malformed/);
});

test('C6: an attested pipeline version without the Attest job (pre-v4) is refused; reading it is temporary', async () => {
  const OLD = '7'.repeat(40);
  const old = new Set([OLD]);
  const r7 = run({ referenced_workflows: [{ path: `${ME}/js-spec-strict-dad/.github/workflows/strict-dad.yml@main`, sha: OLD }] });
  const v3yaml = ['jobs:', '  tests:', '    name: Tests', '  security:', '    name: Security', ''].join(String.fromCharCode(10));
  let r = await check(client({ runs: [r7], artifacts: { 7: att(r7, { job_workflow_sha: OLD }) }, pipelines: { [OLD]: v3yaml } }), { trusted: old });
  assert.equal(r.pass, false);
  assert.equal(r.temporary, false);
  assert.match(r.reason, /has no Attest job \(older than v4\)/);
  const NEWSHA = '6'.repeat(40);
  const r8 = run({ referenced_workflows: [{ path: `${ME}/js-spec-strict-dad/.github/workflows/strict-dad.yml@main`, sha: NEWSHA }] });
  r = await check(client({ runs: [r8], artifacts: { 7: att(r8, { job_workflow_sha: NEWSHA }) }, pipelines: { [NEWSHA]: new Error('GitHub answered 502') } }), { trusted: new Set([NEWSHA]) });
  assert.equal(r.temporary, true);
  assert.match(r.reason, /couldn't read the Strict Dad pipeline/);
});
// ---------- final round ----------

test('final 2: the attested merge commit must sit exactly on the reviewed base SHA; an older base waits', async () => {
  const OLD = 'd'.repeat(40);
  const r = await check(client({ mergeParents: [OLD, H], ancestor: 'ahead' }));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, true);
  assert.match(r.reason, /main moved since the last Strict Dad run: close and reopen the PR/);
  assert.equal((await check(client({ mergeParents: [BS, H] }))).pass, true);
  assert.equal((await check(client({ mergeParents: [OLD, H], ancestor: 'diverged' }))).temporary, false, 'not an ancestor at all: a refusal');
});

test('final 4: a job_workflow_ref with the pipeline path in another repo (a rename) waits; the caller\'s own repo is still a refusal', async () => {
  const renamed = `${ME}/js-spec-strict-dad-v2/.github/workflows/strict-dad.yml@refs/heads/main`;
  let r = await check(client({ artifacts: { 7: att(run(), { job_workflow_ref: renamed }) } }));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, true);
  assert.equal(r.missing, undefined);
  assert.match(r.reason, /js-spec-strict-dad-v2.*Renaming js-spec-strict-dad isn't supported: rename it back/);
  // A newer run from the renamed repo also waits.
  const older = run({ id: 1 });
  const newer = run({ id: 2, created_at: '2026-12-01T11:00:00Z', updated_at: '2026-12-01T11:05:00Z' });
  r = await check(client({ runs: [older, newer], artifacts: { 1: att(older), 2: att(newer, { job_workflow_ref: renamed }) } }));
  assert.equal(r.temporary, true);
  // The caller's own strict-dad.yml (a rigged caller's plain job) is a genuine refusal.
  r = await check(client({ artifacts: { 7: att(run(), { job_workflow_ref: `${REPO}/.github/workflows/strict-dad.yml@refs/pull/5/merge` }) } }));
  assert.equal(r.temporary, false);
});
