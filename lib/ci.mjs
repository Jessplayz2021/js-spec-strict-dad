// Did the real Strict Dad pipeline pass for this exact commit? (marker-v2 step 3)
//
// Statuses prove nothing (any workflow posts as github-actions[bot]), so the reviewer looks at the
// workflow runs themselves:
//   - a run with head_sha == H, event "pull_request", path .github/workflows/strict-dad.yml,
//     status completed, conclusion success;
//   - its referenced_workflows include Jessplayz2021/js-spec-strict-dad/.github/workflows/strict-dad.yml
//     at a commit SHA on the allowlist (js-spec-strict-dad's current main, plus config
//     trustedWorkflowShas), so the jobs that ran are the real, unmodified pipeline;
//   - that run's jobs "strict-dad / Tests" and "strict-dad / Security" concluded success.
//
// Fails closed: an API error, a partial list, a missing run, a run in progress, no
// referenced_workflows or a missing job is { pass: false } with a reason. Never throws.

import { OWNER } from './writeguard.mjs';

export const CALLER_PATH = '.github/workflows/strict-dad.yml';
// js-spec-strict-dad's own PRs run the pipeline from self-test.yml (it can't also be strict-dad.yml there).
const SELF_TEST = { repo: 'js-spec-strict-dad', path: '.github/workflows/self-test.yml' };
export const REUSABLE_PREFIX = `${OWNER}/js-spec-strict-dad/.github/workflows/strict-dad.yml@`.toLowerCase();
export const REQUIRED_JOBS = Object.freeze(['strict-dad / Tests', 'strict-dad / Security']);
const SHA = /^[0-9a-f]{40}$/;

/** The SHAs of the reusable workflow we trust: current main of js-spec-strict-dad, plus config. */
export async function trustedShas(gh, extra = []) {
  const out = new Set(extra.filter((s) => SHA.test(s)));
  try {
    const sha = (await gh.get(`/repos/${OWNER}/js-spec-strict-dad/commits/main`)).data?.sha;
    if (SHA.test(sha ?? '')) out.add(sha);
  } catch { /* main unreadable: only the configured SHAs count */ }
  return out;
}

const callerPaths = (name) => (name === SELF_TEST.repo ? [CALLER_PATH, SELF_TEST.path] : [CALLER_PATH]);

/** Runs for this head from the caller workflow. Throws on any API problem (callers decide). */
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

/** -> { pass: true, wf } or { pass: false, reason, wf: 'none' }. Never throws. */
export async function verifyCi(gh, { name, head, trusted }) {
  const no = (reason) => ({ pass: false, reason, wf: 'none' });
  try {
    if (!SHA.test(head)) return no('bad head');
    if (!trusted || !trusted.size) return no('no trusted Strict Dad workflow version to check against');
    const runs = await pipelineRuns(gh, name, head);
    if (!runs.length) return no('no Strict Dad workflow run for this commit');
    if (runs.some((r) => r.status !== 'completed')) return no('the Strict Dad workflow is still running');
    const reasons = [];
    // Newest first: the latest run decides.
    const sorted = [...runs].sort((a, b) => Date.parse(b.created_at ?? 0) - Date.parse(a.created_at ?? 0));
    const run = sorted[0];
    if (run.conclusion !== 'success') return no(`the Strict Dad workflow run concluded "${String(run.conclusion).slice(0, 20)}"`);
    const refs = Array.isArray(run.referenced_workflows) ? run.referenced_workflows : null;
    if (!refs || !refs.length) return no('the workflow run has no referenced_workflows');
    const ref = refs.find((w) => typeof w?.path === 'string' && w.path.toLowerCase().startsWith(REUSABLE_PREFIX));
    if (!ref) return no('the workflow run did not use Jessplayz2021/js-spec-strict-dad');
    const wf = SHA.test(ref.sha ?? '') ? ref.sha : null;
    if (!wf || !trusted.has(wf)) return no(`the run used Strict Dad at ${String(ref.sha ?? '?').slice(0, 12)}, which isn't a trusted version (re-run it)`);
    const jobs = await gh.getAll(`/repos/${OWNER}/${name}/actions/runs/${run.id}/jobs?per_page=100`, { key: 'jobs', maxPages: 3 });
    for (const want of REQUIRED_JOBS) {
      const job = jobs.find((j) => j?.name === want);
      if (!job) reasons.push(`job "${want}" is missing`);
      else if (job.status !== 'completed' || job.conclusion !== 'success') reasons.push(`job "${want}" is ${job.conclusion ?? job.status}`);
    }
    if (reasons.length) return no(reasons.join('; '));
    return { pass: true, wf, run: run.id };
  } catch (err) {
    return no(`couldn't verify CI (${String(err.message).slice(0, 120)})`);
  }
}
