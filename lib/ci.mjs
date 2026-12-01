// Did the real Strict Dad pipeline pass for this exact commit, for this PR, against its current
// base? (marker v4: V4-3. The GitHub-signed attestation is the root of trust; the older checks
// stay as belts.)
//
// Root of trust (checks/attest.mjs): the run's "strict-dad-attestation" artifact is a GitHub
// OIDC token, signed by GitHub, whose claims say the job that minted it ran inside
// .../js-spec-strict-dad/.github/workflows/strict-dad.yml at a trusted SHA (job_workflow_ref/sha),
// for refs/pull/<THIS PR>/merge, with this base_ref, head_ref and run_id, and whose merge
// commit (sha) has parents [an ancestor-or-equal of the current base head, H].
//
// CI passes when:
//   - at least one caller-path pull_request run for H has a valid attestation (A = the newest);
//   - every caller-path run for H NEWER than A is completed, successful and validly attested too
//     (an older failing run is fine: a fix may re-run);
//   - no run for H carries a genuine attestation for ANOTHER PR;
//   - A's merge commit binds to H and the current base.
// Belts (also required): no other PR shares the head, A's run comes from the PR's head repository
// and was created at or after T (the newest base_ref_changed/reopened/automatic_base_change
// event), every reference into js-spec-strict-dad is exactly strict-dad.yml at a trusted SHA,
// and the jobs "strict-dad / Tests", "strict-dad / Security" and "strict-dad / Attest" succeeded.
//
// -> { pass: true, wf } | { pass: false, temporary, missing?, reason, wf: 'none' }. Never throws.
// temporary = not a verdict (running, cancelled, any GitHub/JWKS API problem, a pipeline SHA not
// (yet) trusted). missing = no attested run yet: waited on for missingCiMinutes, then a failure.

import { OWNER } from './writeguard.mjs';
import { verifyAttestation, bindMergeCommit, readZipEntry, ARTIFACT_NAME } from '../checks/attest.mjs';

export const CALLER_PATH = '.github/workflows/strict-dad.yml';
const SELF_TEST = { repo: 'js-spec-strict-dad', path: '.github/workflows/self-test.yml' };
const PIPELINE_REPO = `${OWNER}/js-spec-strict-dad/`.toLowerCase();
export const REUSABLE_PATH = `${OWNER}/js-spec-strict-dad/.github/workflows/strict-dad.yml`.toLowerCase();
export const REQUIRED_JOBS = Object.freeze(['strict-dad / Tests', 'strict-dad / Security', 'strict-dad / Attest']);
const SHA = /^[0-9a-f]{40}$/;
const RESET_EVENTS = new Set(['base_ref_changed', 'reopened', 'automatic_base_change_succeeded', 'automatic_base_change_failed']);

class Temporary extends Error {}

const callerPaths = (name) => (name === SELF_TEST.repo ? [CALLER_PATH, SELF_TEST.path] : [CALLER_PATH]);
const sameText = (a, b) => typeof a === 'string' && typeof b === 'string' && a.toLowerCase() === b.toLowerCase();
const at = (r) => Date.parse(r?.created_at ?? '');

/** Runs for this head from the caller workflow. Throws on any API problem. */
export async function pipelineRuns(gh, name, head) {
  const runs = await gh.getAll(`/repos/${OWNER}/${name}/actions/runs?head_sha=${head}&event=pull_request&per_page=100`, { key: 'workflow_runs', maxPages: 3 });
  return runs.filter((r) => r && r.head_sha === head && r.event === 'pull_request' && callerPaths(name).some((p) => sameText(p, r.path)));
}

/** -> 'completed' | 'running' | 'missing', for the poller's "is it time to review?" check. */
export async function pipelineState(gh, name, head) {
  const runs = await pipelineRuns(gh, name, head);
  if (!runs.length) return 'missing';
  return runs.some((r) => r.status !== 'completed') ? 'running' : 'completed';
}

/** Other PRs (any state) whose head is H. Throws on any API problem or an incomplete search. */
export async function otherPrsWithHead(gh, name, head, number) {
  const others = new Set();
  const listed = await gh.getAll(`/repos/${OWNER}/${name}/commits/${head}/pulls?per_page=100`, { maxPages: 3 });
  for (const p of listed) if (p?.number !== number && p?.head?.sha === head) others.add(p.number);
  const q = encodeURIComponent(`repo:${OWNER}/${name} is:pr ${head}`);
  const found = (await gh.get(`/search/issues?q=${q}&per_page=100`)).data;
  if (!found || !Array.isArray(found.items) || found.incomplete_results !== false || found.total_count > found.items.length) throw new Error('the PR search came back incomplete');
  for (const item of found.items) {
    if (!Number.isSafeInteger(item?.number) || item.number === number || others.has(item.number)) continue;
    const p = (await gh.get(`/repos/${OWNER}/${name}/pulls/${item.number}`)).data;
    if (p?.head?.sha === head) others.add(item.number);
  }
  return [...others].sort((a, b) => a - b);
}

/** T: the newest base reset (retarget, reopen, automatic base change), else the PR's creation. Throws on API problems. */
export async function baseSetAt(gh, name, number, prCreatedAt) {
  const events = await gh.getAll(`/repos/${OWNER}/${name}/issues/${number}/timeline?per_page=100`, { maxPages: 30 });
  let t = Date.parse(prCreatedAt ?? '');
  if (!Number.isFinite(t)) throw new Error('the PR has no creation time');
  for (const e of events) {
    if (!RESET_EVENTS.has(e?.event)) continue;
    const when = Date.parse(e.created_at ?? '');
    if (!Number.isFinite(when)) throw new Error('a timeline event has no time');
    if (when > t) t = when;
  }
  return t;
}

/** The run's attestation JWT, or null if the run has none. Throws (temporary) on API problems. */
export async function fetchAttestation(gh, name, runId) {
  const arts = await gh.getAll(`/repos/${OWNER}/${name}/actions/runs/${runId}/artifacts?per_page=100`, { key: 'artifacts', maxPages: 3 });
  const ours = arts.filter((a) => a?.name === ARTIFACT_NAME);
  if (!ours.length) return null;
  if (ours.length > 1) throw Object.assign(new Error('more than one attestation artifact'), { genuine: true });
  if (ours[0].expired) throw Object.assign(new Error('the attestation artifact expired'), { genuine: true });
  const zip = await gh.artifactZip(OWNER, name, ours[0].id);
  return readZipEntry(zip).toString('utf8');
}

/**
 * pr = the frozen PR: { number, created_at, head: { sha, ref, repo: { full_name } }, base: { ref, sha } }.
 * trusted = Set from trust.mjs (or null). jwks = createJwksCache(). now = ms.
 */
export async function verifyCi(gh, { name, head, pr, trusted, jwks, now = Date.now() }) {
  const no = (reason, temporary = false, extra = {}) => ({ pass: false, temporary, reason, wf: 'none', ...extra });
  try {
    if (!SHA.test(head)) return no('bad head');
    if (!pr || !Number.isSafeInteger(pr.number) || typeof pr.head?.ref !== 'string' || typeof pr.base?.ref !== 'string' || !SHA.test(pr.base?.sha ?? '')) return no('no PR to bind the runs to');
    if (!trusted || !trusted.size) return no('trusted-pipeline.json couldn\'t be read, so there is no trusted Strict Dad version to check against', true);
    if (!jwks) return no('no GitHub key set to check attestations with', true);
    const headRepo = pr.head?.repo?.full_name;
    if (typeof headRepo !== 'string') return no('the PR has no head repository');
    const repo = `${OWNER}/${name}`;

    let others;
    try { others = await otherPrsWithHead(gh, name, head, pr.number); } catch (err) { throw new Temporary(`couldn't check which PRs share this commit (${String(err.message).slice(0, 100)})`); }
    if (others.length) return no(`another PR shares this commit (#${others.slice(0, 5).join(', #')}): its runs can't be told apart from this PR's. Push a new commit.`);
    let T;
    try { T = await baseSetAt(gh, name, pr.number, pr.created_at); } catch (err) { throw new Temporary(`couldn't read the PR's timeline (${String(err.message).slice(0, 100)})`); }
    let runs;
    try { runs = await pipelineRuns(gh, name, head); } catch (err) { throw new Temporary(`couldn't read the workflow runs (${String(err.message).slice(0, 100)})`); }
    if (!runs.length) return no('no Strict Dad workflow run for this commit', false, { missing: true });
    // Any run still going (older, newer or the same second): wait for it.
    if (runs.some((r) => r.status !== 'completed')) return no('a Strict Dad workflow run for this commit is still going', true);
    runs.sort((a, b) => (at(b) - at(a)) || (Number(b.id) - Number(a.id))); // newest first (ties: the higher run id)

    // The root of trust: check every finished, successful run's attestation.
    const checked = [];
    let untrusted = false;
    for (const run of runs) {
      if (run.status !== 'completed' || run.conclusion !== 'success') { checked.push({ run, valid: false }); continue; }
      let jwt;
      try { jwt = await fetchAttestation(gh, name, run.id); } catch (err) {
        if (err.genuine) { checked.push({ run, valid: false, reason: err.message }); continue; }
        throw new Temporary(`couldn't download the attestation of run ${run.id} (${String(err.message).slice(0, 80)})`);
      }
      if (!jwt) { checked.push({ run, valid: false, reason: 'no attestation' }); continue; }
      const v = await verifyAttestation(jwt, { jwks, now, expect: { repo, pr: pr.number, baseRef: pr.base.ref, headRef: pr.head.ref, runId: run.id, trusted, runCreatedAt: run.created_at, runUpdatedAt: run.updated_at } });
      if (v.temporary) throw new Temporary(v.reason);
      if (v.authentic && v.otherPr) return no(`run ${run.id} for this commit carries GitHub's attestation for PR #${v.otherPr}, not this one`);
      if (v.untrusted) untrusted = true;
      checked.push({ run, valid: v.ok, att: v.ok ? v.claims : null, reason: v.reason });
    }
    const newestValid = checked.find((c) => c.valid);
    if (!newestValid) {
      if (runs.some((r) => r.status !== 'completed')) return no('a Strict Dad workflow run for this commit is still going', true);
      if (runs.some((r) => r.conclusion === 'cancelled')) return no('a Strict Dad workflow run for this commit was cancelled: re-run it', true);
      if (untrusted) return no('the runs for this commit used a Strict Dad version that isn\'t in trusted-pipeline.json', true);
      const failed = runs.find((r) => r.conclusion !== 'success');
      if (failed) return no(`the Strict Dad workflow run for this commit concluded "${String(failed.conclusion).slice(0, 20)}"`);
      const why = checked.find((c) => c.reason)?.reason ?? 'no attestation';
      return no(`no Strict Dad run for this commit has a valid GitHub attestation (${String(why).slice(0, 80)})`, false, { missing: true });
    }
    const A = newestValid.run;
    // Every run newer than A must also be finished, green and attested.
    for (const c of checked) {
      if (c === newestValid) break;
      if (c.run.status !== 'completed') return no('a newer Strict Dad workflow run for this commit is still going', true);
      if (c.run.conclusion === 'cancelled') return no('a newer Strict Dad workflow run for this commit was cancelled: re-run it', true);
      return no(`a newer Strict Dad workflow run (${c.run.id}) for this commit ${c.run.conclusion !== 'success' ? `concluded "${String(c.run.conclusion).slice(0, 20)}"` : `has no valid attestation (${String(c.reason ?? '').slice(0, 60)})`}`);
    }
    const claims = newestValid.att;
    const wf = claims.job_workflow_sha;

    // The merge commit GitHub tested is [base, H].
    let commit;
    try { commit = (await gh.get(`/repos/${OWNER}/${name}/git/commits/${claims.sha}`)).data; } catch (err) { throw new Temporary(`couldn't read the merge commit (${String(err.message).slice(0, 80)})`); }
    const bound = await bindMergeCommit({
      commit,
      head,
      isAncestorOrEqual: async (sha) => {
        const c = (await gh.get(`/repos/${OWNER}/${name}/compare/${sha}...${pr.base.sha}`)).data;
        return c?.status === 'identical' || c?.status === 'ahead';
      },
    });
    if (!bound.ok) return no(bound.reason, Boolean(bound.temporary));

    // Belts.
    if (!sameText(A.head_repository?.full_name, headRepo)) return no(`workflow run ${A.id} came from another repository than the PR's head`);
    if (!(at(A) >= T)) return no('no attested Strict Dad run since the PR\'s base was last set (retargeted or reopened)', false, { missing: true });
    const refs = Array.isArray(A.referenced_workflows) ? A.referenced_workflows : [];
    const ours = refs.filter((w) => typeof w?.path === 'string' && w.path.toLowerCase().startsWith(PIPELINE_REPO));
    if (!ours.length) return no(`workflow run ${A.id} lists no reference to Jessplayz2021/js-spec-strict-dad`);
    for (const ref of ours) {
      const i = ref.path.lastIndexOf('@');
      const p = i === -1 ? ref.path : ref.path.slice(0, i);
      if (p.toLowerCase() !== REUSABLE_PATH || p.includes('..')) return no(`workflow run ${A.id} references ${String(ref.path).slice(0, 120)}, not .github/workflows/strict-dad.yml`);
      if (ref.sha !== wf) return no(`workflow run ${A.id} references another Strict Dad version than it attests`);
    }
    let jobs;
    try { jobs = await gh.getAll(`/repos/${OWNER}/${name}/actions/runs/${A.id}/jobs?per_page=100`, { key: 'jobs', maxPages: 3 }); } catch (err) { throw new Temporary(`couldn't read the jobs of run ${A.id} (${String(err.message).slice(0, 80)})`); }
    for (const want of REQUIRED_JOBS) {
      const same = jobs.filter((j) => j?.name === want);
      if (!same.length) return no(`job "${want}" is missing in run ${A.id}`);
      const notOk = same.find((j) => j.status !== 'completed' || j.conclusion !== 'success');
      if (notOk) return no(`job "${want}" is ${notOk.conclusion ?? notOk.status} in run ${A.id}`);
    }
    return { pass: true, wf, run: A.id, mergeSha: claims.sha };
  } catch (err) {
    if (err instanceof Temporary) return no(err.message, true);
    return no(`couldn't verify CI (${String(err.message).slice(0, 120)})`, true);
  }
}
