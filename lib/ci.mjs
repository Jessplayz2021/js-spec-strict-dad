// Did the real Strict Dad pipeline pass for this exact commit, for this PR, against its current
// base? (marker-v3: the v2.1 CI binding plus V3-2, V3-3 and V3-4)
//
// Statuses prove nothing (any workflow posts as github-actions[bot]), so the reviewer reads the
// workflow runs themselves and binds them to this PR:
//   - no OTHER pull request (any state) has this head commit (GET /commits/H/pulls, plus an issue
//     search, because /commits/H/pulls misses closed-unmerged PRs);
//   - EVERY pull_request run for H on the caller path is completed and successful, and comes from
//     the PR's own head repository;
//   - at least one of them was created after T, the newest base_ref_changed/reopened event on the
//     PR's timeline (or the PR's creation): a run against an older base doesn't count;
//   - in every run, EVERY referenced workflow in jessplayz2021/js-spec-strict-dad is exactly
//     .github/workflows/strict-dad.yml at a SHA listed in trusted-pipeline.json, there is at
//     least one, and all runs used the same SHA;
//   - in every run, the jobs named exactly "strict-dad / Tests" and "strict-dad / Security"
//     completed successfully.
//
// -> { pass: true, wf } | { pass: false, temporary, missing?, reason, wf: 'none' }. Never throws.
// `temporary` = not a verdict (still running, cancelled, any GitHub API problem or partial list,
// an unreadable trusted-pipeline.json, a pipeline version not (yet) listed in it): the reviewer
// signs nothing and looks again later. `missing` = no qualifying run (yet): the reviewer waits
// missingCiMinutes before that becomes a signed failure.

import { OWNER } from './writeguard.mjs';

export const CALLER_PATH = '.github/workflows/strict-dad.yml';
// js-spec-strict-dad's own PRs run the pipeline from self-test.yml (it can't also be strict-dad.yml there).
const SELF_TEST = { repo: 'js-spec-strict-dad', path: '.github/workflows/self-test.yml' };
const PIPELINE_REPO = `${OWNER}/js-spec-strict-dad/`.toLowerCase();
export const REUSABLE_PATH = `${OWNER}/js-spec-strict-dad/.github/workflows/strict-dad.yml`.toLowerCase();
export const REQUIRED_JOBS = Object.freeze(['strict-dad / Tests', 'strict-dad / Security']);
const SHA = /^[0-9a-f]{40}$/;
const RESET_EVENTS = new Set(['base_ref_changed', 'reopened']);

class Temporary extends Error {}

const callerPaths = (name) => (name === SELF_TEST.repo ? [CALLER_PATH, SELF_TEST.path] : [CALLER_PATH]);
const sameText = (a, b) => typeof a === 'string' && typeof b === 'string' && a.toLowerCase() === b.toLowerCase();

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

/** T: the newest base_ref_changed/reopened event on the PR's timeline, else its creation. Throws on API problems. */
export async function baseSetAt(gh, name, number, prCreatedAt) {
  const events = await gh.getAll(`/repos/${OWNER}/${name}/issues/${number}/timeline?per_page=100`, { maxPages: 30 });
  let t = Date.parse(prCreatedAt ?? '');
  if (!Number.isFinite(t)) throw new Error('the PR has no creation time');
  for (const e of events) {
    if (!RESET_EVENTS.has(e?.event)) continue;
    const at = Date.parse(e.created_at ?? '');
    if (!Number.isFinite(at)) throw new Error('a timeline event has no time');
    if (at > t) t = at;
  }
  return t;
}

/** pr = the frozen PR: { number, created_at, head: { repo: { full_name } } }. trusted = Set from trust.mjs, or null. */
export async function verifyCi(gh, { name, head, pr, trusted }) {
  const no = (reason, temporary = false, extra = {}) => ({ pass: false, temporary, reason, wf: 'none', ...extra });
  try {
    if (!SHA.test(head)) return no('bad head');
    if (!pr || !Number.isSafeInteger(pr.number)) return no('no PR to bind the runs to');
    if (!trusted || !trusted.size) return no('trusted-pipeline.json couldn\'t be read, so there is no trusted Strict Dad version to check against', true);
    const headRepo = pr.head?.repo?.full_name;
    if (typeof headRepo !== 'string') return no('the PR has no head repository');
    let others;
    try { others = await otherPrsWithHead(gh, name, head, pr.number); } catch (err) { throw new Temporary(`couldn't check which PRs share this commit (${String(err.message).slice(0, 100)})`); }
    if (others.length) return no(`another PR shares this commit (#${others.slice(0, 5).join(', #')}): its runs can't be told apart from this PR's. Push a new commit.`);
    let T;
    try { T = await baseSetAt(gh, name, pr.number, pr.created_at); } catch (err) { throw new Temporary(`couldn't read the PR's timeline (${String(err.message).slice(0, 100)})`); }
    let runs;
    try { runs = await pipelineRuns(gh, name, head); } catch (err) { throw new Temporary(`couldn't read the workflow runs (${String(err.message).slice(0, 100)})`); }
    if (!runs.length) return no('no Strict Dad workflow run for this commit', false, { missing: true });
    if (runs.some((r) => r.status !== 'completed')) return no('a Strict Dad workflow run for this commit is still going', true);
    if (runs.some((r) => r.conclusion === 'cancelled')) return no('a Strict Dad workflow run for this commit was cancelled: re-run it', true);
    const bad = runs.find((r) => r.conclusion !== 'success');
    if (bad) return no(`a Strict Dad workflow run for this commit concluded "${String(bad.conclusion).slice(0, 20)}" (every run must pass)`);
    const foreign = runs.find((r) => !sameText(r.head_repository?.full_name, headRepo));
    if (foreign) return no(`workflow run ${foreign.id} came from another repository than the PR's head`);
    if (!runs.some((r) => Date.parse(r.created_at ?? '') > T)) return no('no Strict Dad workflow run since the PR\'s base was last set (retargeted or reopened)', false, { missing: true });
    const used = new Set();
    for (const run of runs) {
      const refs = Array.isArray(run.referenced_workflows) ? run.referenced_workflows : null;
      if (!refs || !refs.length) return no(`workflow run ${run.id} has no referenced_workflows`);
      const ours = refs.filter((w) => typeof w?.path === 'string' && w.path.toLowerCase().startsWith(PIPELINE_REPO));
      if (!ours.length) return no(`workflow run ${run.id} did not use Jessplayz2021/js-spec-strict-dad`);
      for (const ref of ours) {
        const at = ref.path.lastIndexOf('@');
        const p = at === -1 ? ref.path : ref.path.slice(0, at);
        if (p.toLowerCase() !== REUSABLE_PATH || p.includes('..')) return no(`workflow run ${run.id} references ${String(ref.path).slice(0, 120)}, not .github/workflows/strict-dad.yml`);
        if (!SHA.test(ref.sha ?? '')) return no(`workflow run ${run.id} used Strict Dad without a commit SHA`);
        if (!trusted.has(ref.sha)) return no(`workflow run ${run.id} used Strict Dad at ${ref.sha.slice(0, 12)}, which isn't in trusted-pipeline.json`, true);
        used.add(ref.sha);
      }
      let jobs;
      try { jobs = await gh.getAll(`/repos/${OWNER}/${name}/actions/runs/${run.id}/jobs?per_page=100`, { key: 'jobs', maxPages: 3 }); } catch (err) { throw new Temporary(`couldn't read the jobs of run ${run.id} (${String(err.message).slice(0, 80)})`); }
      for (const want of REQUIRED_JOBS) {
        const same = jobs.filter((j) => j?.name === want);
        if (!same.length) return no(`job "${want}" is missing in run ${run.id}`);
        const notOk = same.find((j) => j.status !== 'completed' || j.conclusion !== 'success');
        if (notOk) return no(`job "${want}" is ${notOk.conclusion ?? notOk.status} in run ${run.id}`);
      }
    }
    if (used.size !== 1) return no('the runs for this commit used different Strict Dad versions (all must use the same one)');
    return { pass: true, wf: [...used][0], runs: runs.map((r) => r.id) };
  } catch (err) {
    if (err instanceof Temporary) return no(err.message, true);
    return no(`couldn't verify CI (${String(err.message).slice(0, 120)})`, true);
  }
}
