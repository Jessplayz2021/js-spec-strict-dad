// CI verification (marker v4, V4-3): the GitHub-signed attestation is the root of trust.
// Attestations here are signed with the demo key and checked against the demo key set, exactly
// as the real ones are checked against GitHub's. Every way it can't be completed is
// { pass: false }; `temporary` says whether it may be retried unsigned.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { verifyCi, pipelineState, otherPrsWithHead, baseSetAt, hostedRunner, ciBoxRunner, CI_BOX_RUNNERS, REQUIRED_JOBS, ALL_PRS_PAGES } from '../lib/ci.mjs';
import { createGitHub, createSearchGate } from '../lib/github.mjs';
import { createJwksCache } from '../checks/attest.mjs';
import { demoJwks, signAttestation, zipOne, attestationClaims, hostedJob, DEMO_PIPELINE_YAML } from '../lib/demo.mjs';
import { FAKE_TOKEN, fakeFetch } from './helpers.mjs';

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
 * allPulls: the repo's full PR list (any state); search: only read when that list is too long.
 * Any value that is an Error is thrown when read. `paths` records every read.
 */
function client({ runs = [run()], jobsBy = {}, artifacts = null, mergeParents = [BS, H], ancestor = 'identical', commitPulls = [{ number: PRN, head: { sha: H } }], allPulls = [{ number: PRN, state: 'open', head: { sha: H } }], search = { total_count: 1, incomplete_results: false, items: [{ number: PRN }] }, pulls = {}, timeline = [], pipelines = {} } = {}) {
  const val = (v) => { if (v instanceof Error) throw v; return v; };
  const arts = artifacts ?? (Array.isArray(runs) ? Object.fromEntries(runs.map((r) => [r.id, att(r)])) : {});
  const paths = [];
  return {
    paths,
    async get(p) {
      paths.push(p);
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
      paths.push(p);
      if (p.includes('/actions/runs?')) return val(runs);
      if (/\/pulls\?state=all&/.test(p)) return val(allPulls);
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
/** What the real client throws when a list runs past maxPages (a repo with more PRs than the full list reads). */
const tooManyPages = () => Object.assign(new Error('More than 10 pages: refusing a partial list.'), { status: 502, tooManyPages: true });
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

test('other binding: shared head (listed, only in the full PR list, or only found by the fallback search), a run before T, a wrong run id', async () => {
  assert.match((await check(client({ commitPulls: [{ number: PRN, head: { sha: H } }, { number: 6, head: { sha: H } }] }))).reason, /another PR shares this commit \(#6\)/);
  // A closed PR (or one from a fork) that /commits/H/pulls doesn't list: the full PR list has it.
  const closed6 = { number: 6, state: 'closed', head: { sha: H, repo: { full_name: 'someone/js-spec-hub' } } };
  const shared = await check(client({ allPulls: [{ number: PRN, state: 'open', head: { sha: H } }, closed6] }));
  assert.equal(shared.temporary, false);
  assert.match(shared.reason, /another PR shares this commit \(#6\)/);
  // A repo too big for the full list: the search (as before) still finds it.
  assert.match((await check(client({ allPulls: tooManyPages(), search: { total_count: 2, incomplete_results: false, items: [{ number: PRN }, { number: 6 }] }, pulls: { 6: { number: 6, head: { sha: H } } } }))).reason, /another PR shares this commit \(#6\)/);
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
    [client({ allPulls: tooManyPages(), search: { total_count: 1, incomplete_results: true, items: [{ number: PRN }] } }), {}, /couldn't check which PRs share/],
    [client({ allPulls: Object.assign(new Error('GitHub answered 502'), { status: 502 }) }), {}, /couldn't check which PRs share/],
    [client({ commitPulls: Object.assign(new Error('GitHub answered 403'), { status: 403 }) }), {}, /couldn't check which PRs share/],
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

// ---------- which PRs share the commit, without the search API (js-spec-idm#80) ----------

const PULLS_ALL = /^\/repos\/Jessplayz2021\/js-spec-hub\/pulls\?state=all&sort=created&direction=desc&per_page=100(?:&page=(\d+))?$/;
const COMMIT_PULLS = /^\/repos\/Jessplayz2021\/js-spec-hub\/commits\/([0-9a-f]{40})\/pulls\?per_page=100(?:&page=(\d+))?$/;
const pr = (number, sha, over = {}) => ({ number, state: 'open', head: { sha, repo: { full_name: REPO } }, ...over });
const paged = (pages, page, base) => {
  const i = Number(page ?? 1) - 1;
  const headers = { 'content-type': 'application/json' };
  if (i + 1 < pages.length) headers.link = `<https://api.github.com${base}&page=${i + 2}>; rel="next", <https://api.github.com${base}&page=${pages.length}>; rel="last"`;
  return { json: pages[i], headers };
};
/** The real client over a fake api.github.com: commitPages / allPages are lists of pages. */
function restWorld({ commitPages = [[pr(PRN, H)]], allPages = [[pr(PRN, H)]], allStatus = 200, searchRoute = null, gate = createSearchGate() } = {}) {
  const routes = [
    ['GET', COMMIT_PULLS, (c, m) => paged(commitPages, m[2], `/repos/${ME}/js-spec-hub/commits/${m[1]}/pulls?per_page=100`)],
    ['GET', PULLS_ALL, (c, m) => (allStatus !== 200 ? { status: allStatus } : paged(allPages, m[1], `/repos/${ME}/js-spec-hub/pulls?state=all&sort=created&direction=desc&per_page=100`))],
    ...(searchRoute ? [['GET', /^\/search\/issues\?/, searchRoute]] : []),
    ['GET', /^\/repos\/Jessplayz2021\/js-spec-hub\/pulls\/(\d+)$/, (c, m) => ({ json: pr(Number(m[1]), H) })],
  ];
  const { fetchImpl, calls } = fakeFetch(routes);
  return { gh: createGitHub({ token: FAKE_TOKEN, fetchImpl, searchGate: gate }), calls };
}
const searched = (calls) => calls.filter((c) => c.path.startsWith('/search/')).length;
const manyPages = () => Array.from({ length: ALL_PRS_PAGES + 1 }, (_, i) => [pr(1000 + i, 'd'.repeat(40))]);
/** The fake client from above, with the PR lists, single PRs and the search going to `gh` (a real client). */
const viaRest = (gh) => {
  const base = client();
  return {
    ...base,
    get: (p) => (p.startsWith('/search/') || /\/pulls\/\d+$/.test(p) ? gh.get(p) : base.get(p)),
    getAll: (p, opts) => (/\/pulls\?/.test(p) ? gh.getAll(p, opts) : base.getAll(p, opts)),
  };
};

test('#80: commit -> PRs over REST with pagination, several PRs sharing it, and no search call', async () => {
  // /commits/H/pulls over two pages; the full list over three, with a closed PR and a fork PR on H
  // that /commits/H/pulls doesn't list, and a PR that only contains H (its head moved on).
  const { gh, calls } = restWorld({
    commitPages: [[pr(PRN, H), pr(9, 'd'.repeat(40))], [pr(6, H)]],
    allPages: [[pr(12, 'd'.repeat(40)), pr(11, H, { state: 'closed' })], [pr(8, H, { head: { sha: H, repo: { full_name: 'someone/js-spec-hub' } } }), pr(PRN, H)], [pr(6, H), pr(2, 'f'.repeat(40))]],
  });
  assert.deepEqual(await otherPrsWithHead(gh, 'js-spec-hub', H, PRN), [6, 8, 11]);
  assert.equal(calls.filter((c) => PULLS_ALL.test(c.path + c.search)).length, 3, 'every page of the full list is read');
  assert.equal(calls.filter((c) => COMMIT_PULLS.test(c.path + c.search)).length, 2, 'every page of /commits/H/pulls is read');
  assert.equal(searched(calls), 0, 'the search API is never called');
  // Through verifyCi: a signed refusal, as before.
  const r = await check(viaRest(gh));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, false);
  assert.match(r.reason, /another PR shares this commit \(#6, #8, #11\)/);
});

test('#80: zero other PRs (only this one, or none at all) -> [] and the CI check goes on', async () => {
  let w = restWorld();
  assert.deepEqual(await otherPrsWithHead(w.gh, 'js-spec-hub', H, PRN), []);
  const r = await check(viaRest(w.gh));
  assert.equal(r.pass, true, r.reason);
  w = restWorld({ commitPages: [[]], allPages: [[]] });
  assert.deepEqual(await otherPrsWithHead(w.gh, 'js-spec-hub', H, PRN), []);
  assert.equal(searched(w.calls), 0);
});

test("#80: a PR list GitHub won't give (error, rate limit, partial) is temporary: not signed, no search", async () => {
  for (const allStatus of [403, 429, 500, 502]) {
    const { gh, calls } = restWorld({ allStatus });
    await assert.rejects(otherPrsWithHead(gh, 'js-spec-hub', H, PRN), new RegExp(`answered ${allStatus}`));
    const r = await check(viaRest(gh));
    assert.equal(r.pass, false);
    assert.equal(r.temporary, true, 'never a verdict');
    assert.match(r.reason, /couldn't check which PRs share this commit/);
    assert.equal(searched(calls), 0, 'an error is not "too many PRs": it never falls back to the search');
  }
  // A /commits/H/pulls longer than its 3 pages is a partial list: refused, not trimmed.
  const { gh } = restWorld({ commitPages: [[pr(PRN, H)], [pr(20, H)], [pr(21, H)], [pr(22, H)]] });
  await assert.rejects(otherPrsWithHead(gh, 'js-spec-hub', H, PRN), /More than 3 pages/);
  assert.equal((await check(viaRest(gh))).temporary, true);
});

test('#83 (review of #13): only the explicit "too many pages" falls back to the search, never an HTTP status', async () => {
  // GitHub itself answering 507 (or anything else) for the full list is temporary: no search.
  const { gh, calls } = restWorld({ allStatus: 507, searchRoute: () => ({ json: { total_count: 1, incomplete_results: false, items: [{ number: PRN }] } }) });
  await assert.rejects(otherPrsWithHead(gh, 'js-spec-hub', H, PRN), (err) => err.status === 507 && err.tooManyPages === false);
  const r = await check(viaRest(gh));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, true);
  assert.equal(searched(calls), 0, 'a 507 from GitHub never reaches the search');
  // A fake client error that only carries status 507 (the old trigger) doesn't fall back either.
  const old = Object.assign(new Error('More than 10 pages: refusing a partial list.'), { status: 507 });
  let asked = 0;
  const fake = { getAll: async (p) => { if (/state=all/.test(p)) throw old; return []; }, get: async () => { asked += 1; return { data: { total_count: 0, incomplete_results: false, items: [] } }; } };
  await assert.rejects(otherPrsWithHead(fake, 'js-spec-hub', H, PRN), /More than 10 pages/);
  assert.equal(asked, 0);
  // The real client's past-maxPages error says so with the flag, and no longer with a 507.
  const w = restWorld({ allPages: manyPages(), searchRoute: () => ({ json: { total_count: 1, incomplete_results: false, items: [{ number: PRN }] } }) });
  await assert.rejects(w.gh.getAll(`/repos/${ME}/js-spec-hub/pulls?state=all&sort=created&direction=desc&per_page=100`, { maxPages: ALL_PRS_PAGES }), (err) => err.tooManyPages === true && err.status !== 507);
  assert.deepEqual(await otherPrsWithHead(w.gh, 'js-spec-hub', H, PRN), []);
  assert.equal(searched(w.calls), 1);
});

test('#80: a repo past the full list falls back to the search, checked exactly as before', async () => {
  let found = { total_count: 2, incomplete_results: false, items: [{ number: PRN }, { number: 6 }] };
  const { gh, calls } = restWorld({ allPages: manyPages(), searchRoute: () => ({ json: found }) });
  assert.deepEqual(await otherPrsWithHead(gh, 'js-spec-hub', H, PRN), [6]);
  assert.equal(searched(calls), 1);
  found = { total_count: 1, incomplete_results: false, items: [{ number: PRN }] };
  assert.deepEqual(await otherPrsWithHead(gh, 'js-spec-hub', H, PRN), []);
  found = { total_count: 3, incomplete_results: false, items: [{ number: PRN }] };
  await assert.rejects(otherPrsWithHead(gh, 'js-spec-hub', H, PRN), /came back incomplete/);
});

test('#80: search back-off: a limited search stops asking until GitHub says, then asks again', async () => {
  let t = Date.parse('2026-12-02T10:00:00Z');
  const gate = createSearchGate({ now: () => t });
  const json = { 'content-type': 'application/json' };
  let answer = { status: 403, headers: { ...json, 'retry-after': '90' }, json: { message: 'You have exceeded a secondary rate limit.' } };
  const { gh, calls } = restWorld({ allPages: manyPages(), gate, searchRoute: () => answer });
  const lookup = () => otherPrsWithHead(gh, 'js-spec-hub', H, PRN);

  // A secondary-limit 403 with retry-after: rate limited, and no search request for 90 s.
  await assert.rejects(lookup(), /search is rate limited \(403\): not asking again before 10:01:30 UTC/);
  assert.equal(searched(calls), 1);
  t += 60_000;
  await assert.rejects(lookup(), /search is rate limited: not asking again before 10:01:30/);
  assert.equal(searched(calls), 1, 'no request while backing off');
  t += 31_000;
  // x-ratelimit-remaining 0: wait until x-ratelimit-reset.
  answer = { status: 403, headers: { ...json, 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': String(Date.parse('2026-12-02T10:05:00Z') / 1000) }, json: {} };
  await assert.rejects(lookup(), /not asking again before 10:05:00/);
  assert.equal(searched(calls), 2);
  t = Date.parse('2026-12-02T10:05:00Z');
  // No hint at all (a 429 here): one minute, doubling with every limited answer in a row. This is
  // the third in a row, so 4 minutes, then 8.
  answer = { status: 429, headers: json, json: {} };
  await assert.rejects(lookup(), /not asking again before 10:09:00/);
  t = Date.parse('2026-12-02T10:09:00Z');
  await assert.rejects(lookup(), /not asking again before 10:17:00/);
  assert.equal(searched(calls), 4);
  t = Date.parse('2026-12-02T10:17:00Z');
  // A good answer starts over; one that used up the last search waits for the reset first.
  answer = { headers: { ...json, 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': String(Date.parse('2026-12-02T10:18:00Z') / 1000) }, json: { total_count: 1, incomplete_results: false, items: [{ number: PRN }] } };
  assert.deepEqual(await lookup(), []);
  await assert.rejects(lookup(), /not asking again before 10:18:00/);
  assert.equal(searched(calls), 5);
  t = Date.parse('2026-12-02T10:18:00Z');
  answer = { status: 429, headers: json, json: {} };
  await assert.rejects(lookup(), /not asking again before 10:19:00/, 'the doubling started over after the good answer');
  // A silly retry-after is capped at an hour, so a bad header can't stop the search for good.
  t = Date.parse('2026-12-02T10:19:00Z');
  answer = { status: 403, headers: { ...json, 'retry-after': '999999' }, json: {} };
  await assert.rejects(lookup(), /not asking again before 11:19:00/);
  assert.equal(searched(calls), 7);
});

test('#80: a limited search is temporary in verifyCi (never a verdict), and the back-off is per app', async () => {
  let t = Date.parse('2026-12-02T10:00:00Z');
  const gate = createSearchGate({ now: () => t });
  const a = restWorld({ allPages: manyPages(), gate, searchRoute: () => ({ status: 403, headers: { 'content-type': 'application/json', 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': String(t / 1000 + 120) }, json: {} }) });
  const r = await check(viaRest(a.gh));
  assert.equal(r.pass, false);
  assert.equal(r.temporary, true);
  assert.match(r.reason, /couldn't check which PRs share this commit \(GitHub's search is rate limited/);
  // Another client in the same app (say, after a new token) waits too.
  const b = restWorld({ allPages: manyPages(), gate, searchRoute: () => ({ json: { total_count: 1, incomplete_results: false, items: [{ number: PRN }] } }) });
  assert.equal((await check(viaRest(b.gh))).temporary, true);
  assert.equal(searched(b.calls), 0);
  t += 121_000;
  assert.equal((await check(viaRest(b.gh))).pass, true);
  assert.equal(searched(b.calls), 1);
  // Other GitHub reads never wait for the search gate.
  gate.limited(new Headers({ 'retry-after': '600' }));
  const c = restWorld({ gate });
  assert.deepEqual(await otherPrsWithHead(c.gh, 'js-spec-hub', H, PRN), []);
  assert.equal((await check(viaRest(c.gh))).pass, true);
});

// ---------- the CI box (private repos only) ----------

/** A job exactly as the CI box runs it: repo runner group Default, self-hosted + the box label. */
const boxJob = (n, over = {}) => {
  const want = `strict-dad / ${n}`;
  const box = CI_BOX_RUNNERS[want];
  return hostedJob(want, { runner_group_name: 'Default', runner_group_id: 1, runner_name: box.name, labels: ['self-hosted', box.label], ...over });
};
const boxJobs = () => ['Tests', 'Security', 'Attest'].map((n) => boxJob(n));
const PRIVATE = { runner_environment: 'self-hosted', repository_visibility: 'private' };
const onBox = ({ jobsBy = { 7: boxJobs() }, claims = PRIVATE } = {}) => { const r = run(); return client({ runs: [r], jobsBy, artifacts: { 7: att(r, claims) } }); };

test('CI box: a private repo whose Tests, Security and Attest ran on its own box runners passes', async () => {
  assert.deepEqual(CI_BOX_RUNNERS['strict-dad / Tests'], { label: 'jsspec-ci-pr', name: 'jsspec-ci-pr' });
  assert.deepEqual(CI_BOX_RUNNERS['strict-dad / Security'], { label: 'jsspec-ci', name: 'jsspec-ci-trusted' });
  assert.deepEqual(CI_BOX_RUNNERS['strict-dad / Attest'], { label: 'jsspec-ci', name: 'jsspec-ci-trusted' });
  const r = await check(onBox());
  assert.equal(r.pass, true, r.reason);
  assert.equal(r.wf, WF);
  // Labels in either order are the same runs-on.
  const flipped = boxJobs().map((j) => ({ ...j, labels: [...j.labels].reverse() }));
  assert.equal((await check(onBox({ jobsBy: { 7: flipped } }))).pass, true);
  // A private repo may still mix in GitHub-hosted jobs (say while a runner is being registered).
  assert.equal((await check(onBox({ jobsBy: { 7: [boxJob('Tests'), ...jobs('Security', 'Attest')] } }))).pass, true);
  // Hosted jobs in a private repo, as before.
  assert.equal((await check(onBox({ jobsBy: { 7: jobs() }, claims: { repository_visibility: 'private' } }))).pass, true);
});

test('CI box: a public (or internal, or unsaid) repo on the same runners is refused exactly as before', async () => {
  for (const vis of ['public', 'internal', undefined, 'PRIVATE', 'private ']) {
    // The attestation itself refuses self-hosted unless the repo is private...
    let r = await check(onBox({ claims: { runner_environment: 'self-hosted', repository_visibility: vis } }));
    assert.equal(r.pass, false, String(vis));
    assert.match(r.reason, /not a GitHub-hosted runner/, String(vis));
    // ...and with a hosted Attest, a box job for Tests is still a self-hosted job.
    r = await check(onBox({ jobsBy: { 7: [boxJob('Tests'), ...jobs('Security', 'Attest')] }, claims: { repository_visibility: vis } }));
    assert.equal(r.pass, false, String(vis));
    assert.equal(r.temporary, false);
    assert.match(r.reason, /"strict-dad \/ Tests" in run 7 ran on a self-hosted runner/, String(vis));
  }
});

test('CI box: anything but the exact runner for that job is refused, even for a private repo', async () => {
  const cases = {
    'Tests on the trusted runner': [boxJob('Tests', { runner_name: 'jsspec-ci-trusted', labels: ['self-hosted', 'jsspec-ci'] }), boxJob('Security'), boxJob('Attest')],
    'Tests with the trusted label': [boxJob('Tests', { labels: ['self-hosted', 'jsspec-ci'] }), boxJob('Security'), boxJob('Attest')],
    'Security on the PR runner': [boxJob('Tests'), boxJob('Security', { runner_name: 'jsspec-ci-pr', labels: ['self-hosted', 'jsspec-ci-pr'] }), boxJob('Attest')],
    'Attest with the PR label': [boxJob('Tests'), boxJob('Security'), boxJob('Attest', { labels: ['self-hosted', 'jsspec-ci-pr'] })],
    'an extra label': [boxJob('Tests', { labels: ['self-hosted', 'jsspec-ci-pr', 'linux'] }), boxJob('Security'), boxJob('Attest')],
    'no self-hosted label': [boxJob('Tests', { labels: ['jsspec-ci-pr', 'jsspec-ci-pr'] }), boxJob('Security'), boxJob('Attest')],
    'the box label only': [boxJob('Security', { labels: ['jsspec-ci'] }), boxJob('Tests'), boxJob('Attest')],
    'a label in other case': [boxJob('Security', { labels: ['self-hosted', 'JSSPEC-CI'] }), boxJob('Tests'), boxJob('Attest')],
    'another runner name': [boxJob('Tests', { runner_name: 'attacker-box' }), boxJob('Security'), boxJob('Attest')],
    'no runner name': [boxJob('Attest', { runner_name: undefined }), boxJob('Tests'), boxJob('Security')],
    'another runner group': [boxJob('Security', { runner_group_name: 'Box' }), boxJob('Tests'), boxJob('Attest')],
    'the hosted group name with box labels': [boxJob('Tests', { runner_group_name: 'GitHub Actions', runner_group_id: 0 }), boxJob('Security'), boxJob('Attest')],
  };
  for (const [what, list] of Object.entries(cases)) {
    const r = await check(onBox({ jobsBy: { 7: list } }));
    assert.equal(r.pass, false, what);
    assert.equal(r.temporary, false, what);
    assert.match(r.reason, /ran on a self-hosted runner/, what);
  }
  // A job with no runner group at all still waits (GitHub didn't say), box or not.
  const r = await check(onBox({ jobsBy: { 7: [boxJob('Tests', { runner_group_name: null, labels: ['ubuntu-latest'] }), boxJob('Security'), boxJob('Attest')] } }));
  assert.equal(r.temporary, true);
  assert.match(r.reason, /didn't say which runner/);
});

test('CI box: ciBoxRunner only knows the three required jobs and only exact shapes', () => {
  for (const n of ['Tests', 'Security', 'Attest']) assert.equal(ciBoxRunner(boxJob(n), `strict-dad / ${n}`), true, n);
  assert.equal(ciBoxRunner(boxJob('Tests'), 'strict-dad / Security'), false, 'checked against the job it claims to be');
  assert.equal(ciBoxRunner({ ...boxJob('Security'), name: 'strict-dad / Report' }, 'strict-dad / Report'), false);
  assert.equal(ciBoxRunner(null, 'strict-dad / Tests'), false);
  assert.equal(ciBoxRunner({ ...boxJob('Tests'), labels: 'self-hosted,jsspec-ci-pr' }, 'strict-dad / Tests'), false);
  assert.equal(ciBoxRunner({ ...boxJob('Tests'), labels: ['self-hosted', 7] }, 'strict-dad / Tests'), false);
  assert.equal(ciBoxRunner(boxJob('Tests'), 'toString'), false);
  assert.equal(hostedRunner(boxJob('Tests')), false, 'the hosted rule itself is unchanged');
  assert.ok(Object.isFrozen(CI_BOX_RUNNERS) && Object.isFrozen(CI_BOX_RUNNERS['strict-dad / Tests']));
});
