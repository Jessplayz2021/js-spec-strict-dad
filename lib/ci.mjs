// Did the real Strict Dad pipeline pass for this exact commit, for this PR? (marker-v2 step 3 +
// the v2.1 CI-binding amendment)
//
// Statuses prove nothing (any workflow posts as github-actions[bot]), so the reviewer looks at
// the workflow runs themselves, and binds them to this PR:
//   - no OTHER pull request (any state) has this head commit: otherwise its runs, from a base
//     with a rigged caller, would also be runs "for H" (runs carry pull_requests: [] in practice,
//     so a run can't be tied to a PR directly);
//   - EVERY pull_request run for H on the caller path is completed and successful, not just the
//     newest;
//   - in every run, EVERY referenced_workflows entry for Jessplayz2021/js-spec-strict-dad's
//     strict-dad.yml is at a trusted SHA (js-spec-strict-dad's current main, plus config
//     trustedWorkflowShas), and there is at least one;
//   - in every run, the jobs "strict-dad / Tests" and "strict-dad / Security" succeeded.
//
// -> { pass: true, wf } | { pass: false, temporary, reason, wf: 'none' }. Never throws.
// `temporary` means "not a verdict, try again later" (a run still going or cancelled, a GitHub
// API error or rate limit, js-spec-strict-dad's main unreadable, or a run on an older main of
// Strict Dad that only needs a re-run). The reviewer signs nothing for those. Everything else
// is a genuine failure and gets signed.

import { OWNER } from './writeguard.mjs';

export const CALLER_PATH = '.github/workflows/strict-dad.yml';
// js-spec-strict-dad's own PRs run the pipeline from self-test.yml (it can't also be strict-dad.yml there).
const SELF_TEST = { repo: 'js-spec-strict-dad', path: '.github/workflows/self-test.yml' };
export const REUSABLE_PREFIX = `${OWNER}/js-spec-strict-dad/.github/workflows/strict-dad.yml@`.toLowerCase();
export const REQUIRED_JOBS = Object.freeze(['strict-dad / Tests', 'strict-dad / Security']);
const SHA = /^[0-9a-f]{40}$/;

class Temporary extends Error {}

/** The SHAs of the reusable workflow we trust: current main of js-spec-strict-dad, plus config. -> { shas, mainOk } */
export async function trustedShas(gh, extra = []) {
  const shas = new Set(extra.filter((s) => SHA.test(s)));
  let mainOk = false;
  try {
    const sha = (await gh.get(`/repos/${OWNER}/js-spec-strict-dad/commits/main`)).data?.sha;
    if (SHA.test(sha ?? '')) { shas.add(sha); mainOk = true; }
  } catch { /* main unreadable: only the configured SHAs count, and a miss is temporary */ }
  return Object.assign(shas, { mainOk });
}

const callerPaths = (name) => (name === SELF_TEST.repo ? [CALLER_PATH, SELF_TEST.path] : [CALLER_PATH]);

/** Runs for this head from the caller workflow. Throws on any API problem. */
export async function pipelineRuns(gh, name, head) {
  const runs = await gh.getAll(`/repos/${OWNER}/${name}/actions/runs?head_sha=${head}&event=pull_request&per_page=100`, { key: 'workflow_runs', maxPages: 3 });
  return runs.filter((r) => r && r.head_sha === head && r.event === 'pull_request' && callerPaths(name).includes(r.path));
}

/** -> 'completed' | 'running' | 'missing', for the poller's "is it time to review?" check. */
export async function pipelineState(gh, name, head) {
  const runs = await pipelineRuns(gh, name, head);
  if (!runs.length) return 'missing';
  return runs.some((r) => r.status !== 'completed') ? 'running' : 'completed';
}

/**
 * Other PRs (any state) whose head is H. Two sources: GET /commits/H/pulls (open PRs and the one
 * that merged it) and an issue search for the SHA (closed ones too). Throws on any API problem.
 */
export async function otherPrsWithHead(gh, name, head, number) {
  const others = new Set();
  const listed = await gh.getAll(`/repos/${OWNER}/${name}/commits/${head}/pulls?per_page=100`, { maxPages: 3 });
  for (const p of listed) if (p?.number !== number && p?.head?.sha === head) others.add(p.number);
  const q = encodeURIComponent(`repo:${OWNER}/${name} is:pr ${head}`);
  const found = (await gh.get(`/search/issues?q=${q}&per_page=100`)).data;
  if (!found || !Array.isArray(found.items) || found.incomplete_results || found.total_count > found.items.length) throw new Error('the PR search came back incomplete');
  for (const item of found.items) {
    if (!Number.isSafeInteger(item?.number) || item.number === number || others.has(item.number)) continue;
    const p = (await gh.get(`/repos/${OWNER}/${name}/pulls/${item.number}`)).data;
    if (p?.head?.sha === head) others.add(item.number);
  }
  return [...others].sort((a, b) => a - b);
}

/** Is `sha` an older commit of js-spec-strict-dad's main (so a re-run would fix it)? Throws on API problems. */
async function isOlderMain(gh, sha) {
  const c = (await gh.get(`/repos/${OWNER}/js-spec-strict-dad/compare/${sha}...main`)).data;
  return c?.status === 'ahead' || c?.status === 'identical';
}

export async function verifyCi(gh, { name, head, number, trusted }) {
  const no = (reason, temporary = false) => ({ pass: false, temporary, reason, wf: 'none' });
  try {
    if (!SHA.test(head)) return no('bad head');
    if (!Number.isSafeInteger(number)) return no('no PR number to bind the runs to');
    if (!trusted || !trusted.size) return no('js-spec-strict-dad\'s main couldn\'t be read, so there is no trusted pipeline version to check against', true);
    let others;
    try { others = await otherPrsWithHead(gh, name, head, number); } catch (err) { throw new Temporary(`couldn't check which PRs share this commit (${String(err.message).slice(0, 100)})`); }
    if (others.length) return no(`another PR shares this commit (#${others.slice(0, 5).join(', #')}): its runs can't be told apart from this PR's, so CI can't be trusted. Push a new commit.`);
    let runs;
    try { runs = await pipelineRuns(gh, name, head); } catch (err) { throw new Temporary(`couldn't read the workflow runs (${String(err.message).slice(0, 100)})`); }
    if (!runs.length) return { ...no('no Strict Dad workflow run for this commit'), missing: true };
    if (runs.some((r) => r.status !== 'completed')) return no('a Strict Dad workflow run for this commit is still going', true);
    if (runs.some((r) => r.conclusion === 'cancelled')) return no('a Strict Dad workflow run for this commit was cancelled: re-run it', true);
    const bad = runs.find((r) => r.conclusion !== 'success');
    if (bad) return no(`a Strict Dad workflow run for this commit concluded "${String(bad.conclusion).slice(0, 20)}" (every run must pass)`);
    const used = new Set();
    for (const run of runs) {
      const refs = Array.isArray(run.referenced_workflows) ? run.referenced_workflows : null;
      if (!refs || !refs.length) return no(`workflow run ${run.id} has no referenced_workflows`);
      const ours = refs.filter((w) => typeof w?.path === 'string' && w.path.toLowerCase().startsWith(REUSABLE_PREFIX));
      if (!ours.length) return no(`workflow run ${run.id} did not use Jessplayz2021/js-spec-strict-dad`);
      for (const ref of ours) {
        if (!SHA.test(ref.sha ?? '')) return no(`workflow run ${run.id} used Strict Dad without a commit SHA`);
        if (trusted.has(ref.sha)) { used.add(ref.sha); continue; }
        let older = false;
        try { older = await isOlderMain(gh, ref.sha); } catch { throw new Temporary('couldn\'t check which Strict Dad version a run used'); }
        if (older) return no(`workflow run ${run.id} used an older Strict Dad (${ref.sha.slice(0, 12)}): re-run it`, true);
        return no(`workflow run ${run.id} used Strict Dad at ${ref.sha.slice(0, 12)}, which isn't a trusted version`);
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
    if (used.size !== 1) return no('the runs for this commit used different Strict Dad versions: re-run them', true);
    return { pass: true, wf: [...used][0], runs: runs.map((r) => r.id) };
  } catch (err) {
    if (err instanceof Temporary) return no(err.message, true);
    return no(`couldn't verify CI (${String(err.message).slice(0, 120)})`, true);
  }
}
