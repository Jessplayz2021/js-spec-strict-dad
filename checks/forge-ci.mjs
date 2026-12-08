// JS SPEC // STRICT DAD - did Strict Dad's real pipeline pass on Forge (Forgejo) for this exact
// commit, for this pull request, on top of its current base? (F5, js-spec-idm#174.)
//
// One self-contained file with no imports at all, like checks/attest.mjs: IDM vendors it from a
// tagged commit so both apps decide Forge CI the same way. Everything that talks to Forge is
// passed in (`forge`: get/getAll/raw), so this file never opens a connection of its own.
//
// Why not the GitHub path (lib/ci.mjs)? Its root of trust is GitHub's OIDC claim job_workflow_ref:
// GitHub names the reusable workflow a job ran in. Forgejo 17 does mint OIDC tokens for jobs, but
// they carry no such claim (only the CALLER's workflow and workflow_ref), no runner claim, and
// they are signed by a key that lives in the same Forge box as the API. So on Forge the root of
// trust is different (docs/f5-strict-dad.md in js-spec-forge):
//
//   1. The caller file .forgejo/workflows/strict-dad-forge.yml AT THE HEAD COMMIT is byte for
//      byte forgeCallerText(<sha>), and <sha> is a trusted (and not revoked) js-spec-strict-dad
//      commit whose .forgejo/workflows/strict-dad.yml is a Forge pipeline. A commit is
//      content-addressed, so this pins exactly which jobs ran: the caller has one job, which only
//      calls that pipeline. No file of the same name sits in .github/workflows or .gitea/workflows
//      (Forgejo names a run by file name only).
//   2. Forge's own runs API: the newest run of that file for this head, from a pull_request on
//      THIS pull request (its event payload), not from a fork, finished green, and its jobs Tests
//      and Security finished green on our runner's label.
//   3. The base: the base branch's head commit is the head's ancestor (or the head itself), so the
//      head Forge tested already contains the whole base. Forgejo tests the head, not a merge.
//   4. No other pull request shares the head.
//
// This trusts Forge (the jsspec-forge box) as much as it trusts GitHub on the GitHub path. Forge
// runs on Jess's PC, so anything that can act as Jess there can also act as Forge. That is a
// limit of the PC, not of this check; see "Honest limits" in the design.
//
// verifyForgeCi(...) -> { pass: true, wf, run } | { pass: false, temporary, missing?, reason, wf: 'none' }.
// Never throws. temporary = not a verdict (wait, sign nothing). missing = no run yet.
//
// F5-b: what this file assumes about Forge's answers that F5 could only read in Forgejo's source
// (UNCONFIRMED until the pilot) is in ONE place, FORGE_SHAPES below, plus jobMatches (a job's name)
// and forgeIsAncestor (compare with SHAs). If the pilot finds another shape, only those change.

export const FORGE_CALLER_FILE = 'strict-dad-forge.yml';
export const FORGE_CALLER_PATH = `.forgejo/workflows/${FORGE_CALLER_FILE}`;
/** Other folders Forgejo reads workflows from: a file with the caller's name there is refused. */
export const OTHER_WORKFLOW_DIRS = Object.freeze(['.gitea/workflows', '.github/workflows']);
export const FORGE_PIPELINE_PATH = '.forgejo/workflows/strict-dad.yml';
export const FORGE_PIPELINE_MARK = '# strict-dad-forge-pipeline: v1';
export const FORGE_REQUIRED_JOBS = Object.freeze(['Tests', 'Security']);
export const FORGE_RUNNER_LABELS = Object.freeze(['docker']);
export const PIPELINE_REPO = 'Jessplayz2021/js-spec-strict-dad';
export const SHA_PLACEHOLDER = '__PIPELINE_SHA__';

const SHA = /^[0-9a-f]{40}$/;
/**
 * Forge's answer shapes, as read in Forgejo 17's source (UNCONFIRMED: each is an item on the F5
 * pilot checklist in js-spec-forge's docs/f5-strict-dad.md):
 *   runsKey    GET /repos/{o}/{r}/actions/runs answers { [runsKey]: [run, ...] }
 *   jobsKey    GET /repos/{o}/{r}/actions/runs/{id}/jobs answers { [jobsKey]: [job, ...] }
 *   running    run statuses that mean "not finished yet" (wait)
 *   success    the one run and job status that is green
 *   cancelled  the run status that means "re-run it" (wait, never a signed fail)
 * Any other status of the newest run is a failure (signed). A status that isn't a string waits.
 */
export const FORGE_SHAPES = Object.freeze({
  runsKey: 'workflow_runs',
  jobsKey: 'jobs',
  running: Object.freeze(['waiting', 'running', 'blocked', 'unknown']),
  success: 'success',
  cancelled: 'cancelled',
});
const RUNNING = new Set(FORGE_SHAPES.running);
const MAX_PAYLOAD = 1024 * 1024;

/** The one caller file Strict Dad and IDM accept, for pipeline commit `sha`. */
export function forgeCallerText(sha) {
  return [
    '# JS SPEC // STRICT DAD on Forge - every pull request here gets Strict Dad\'s tests and security checks.',
    `# The pipeline lives in ${PIPELINE_REPO} (${FORGE_PIPELINE_PATH}), pinned below by`,
    '# commit. Strict Dad and IDM accept this file only exactly as written, with a pipeline commit from',
    '# trusted-pipeline.json. Changing it changes this repo\'s own checks: Jess decides, in IDM.',
    '',
    'name: Strict Dad',
    '',
    'on:',
    '  pull_request:',
    '    types: [opened, synchronize, reopened, edited]',
    '',
    'jobs:',
    '  strict-dad:',
    `    uses: ${PIPELINE_REPO}/${FORGE_PIPELINE_PATH}@${sha}`,
    '',
  ].join('\n');
}

/** -> { ok: true, sha } when `text` is exactly the caller for some 40-hex sha; else { ok: false, reason }. */
export function parseForgeCaller(text) {
  if (typeof text !== 'string') return { ok: false, reason: 'no caller file' };
  const t = text.replace(/\r\n/g, '\n');
  const m = /@([0-9a-f]{40})\n$/.exec(t);
  if (!m) return { ok: false, reason: 'the caller does not pin a 40-character pipeline commit' };
  if (t !== forgeCallerText(m[1])) return { ok: false, reason: 'the caller is not exactly Strict Dad\'s Forge caller' };
  return { ok: true, sha: m[1] };
}

/** Is `text` (js-spec-strict-dad's .forgejo/workflows/strict-dad.yml at some commit) a Forge pipeline? */
export function isForgePipeline(text) {
  if (typeof text !== 'string') return false;
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  return lines.includes(FORGE_PIPELINE_MARK) && lines.includes('  workflow_call:')
    && lines.includes('  tests:') && lines.includes('  security:') && lines.includes('    name: Tests') && lines.includes('    name: Security');
}

const sameText = (a, b) => typeof a === 'string' && typeof b === 'string' && a.toLowerCase() === b.toLowerCase();
const sameList = (a, b) => Array.isArray(a) && a.length === b.length && a.every((x, i) => x === b[i]);
/** A job named `want`, as Forgejo may prefix the calling job's name ("strict-dad / Tests"). */
export const jobMatches = (name, want) => typeof name === 'string' && (name === want || name.endsWith(` / ${want}`) || name.endsWith(`/${want}`));

class Wait extends Error {}

const runsPath = (owner, name, head) => `/repos/${owner}/${name}/actions/runs?event=pull_request&head_sha=${head}`;

/**
 * For the poller (F5-b): before a review starts, is a Strict Dad run for this head still going?
 * Read-only, and only the caller file's pull_request runs for exactly this commit count.
 * -> 'running' | 'missing' (no such run yet) | 'done'. Throws when Forge can't be read (wait).
 */
export async function forgePipelineState(forge, owner, name, head) {
  if (typeof head !== 'string' || !SHA.test(head)) throw new Error('bad head');
  const all = await forge.getAll(runsPath(owner, name, head), { key: FORGE_SHAPES.runsKey, maxPages: 3 });
  const ours = all.filter((r) => r?.workflow_id === FORGE_CALLER_FILE && r.commit_sha === head && r.trigger_event === 'pull_request');
  if (!ours.length) return 'missing';
  return ours.some((r) => typeof r.status !== 'string' || RUNNING.has(r.status)) ? 'running' : 'done';
}

function payloadOf(run) {
  const p = run?.event_payload;
  if (typeof p !== 'string' || !p || p.length > MAX_PAYLOAD) throw new Wait(`Forge sent no event payload for run ${String(run?.id).slice(0, 20)}`);
  try { return JSON.parse(p); } catch { throw new Wait(`Forge sent an unreadable event payload for run ${String(run?.id).slice(0, 20)}`); }
}

/**
 * Is `ancestor` the same as `sha` or an ancestor of it? Forgejo's compare lists the commits in
 * its head that its base lacks: compare sha...ancestor is empty exactly when sha contains ancestor.
 */
export async function forgeIsAncestor(forge, owner, name, ancestor, sha) {
  if (ancestor === sha) return true;
  const c = await forge.get(`/repos/${owner}/${name}/compare/${sha}...${ancestor}`);
  if (!c || !Array.isArray(c.commits) || !Number.isSafeInteger(c.total_commits)) throw new Error('an odd compare answer');
  return c.total_commits === 0 && c.commits.length === 0;
}

/**
 * forge: { get(path) -> data, getAll(path, { key, maxPages }) -> list, raw(owner, name, file, ref) -> text|null }.
 * pr: Forgejo's pull request { number, head: { sha, ref, repo: { full_name } }, base: { ref, sha, repo: { full_name } } }.
 * trusted: Set of trusted, not revoked pipeline SHAs. optedIn: Jess's per-repo switch (config), true only.
 * pipelineIsForge(sha) -> boolean: does js-spec-strict-dad at sha have the Forge pipeline? (may throw: wait)
 */
export async function verifyForgeCi(forge, { owner, name, head, pr, trusted, optedIn, pipelineIsForge }) {
  const no = (reason, temporary = false, extra = {}) => ({ pass: false, temporary, reason, wf: 'none', ...extra });
  try {
    if (optedIn !== true) return no(`${name} isn't switched to Forge in Strict Dad's settings (forge.repos), so nothing from Forge counts`, true);
    if (typeof owner !== 'string' || typeof name !== 'string' || !/^[A-Za-z0-9._-]{1,100}$/.test(name) || !/^[A-Za-z0-9._-]{1,40}$/.test(owner)) return no('bad repository name');
    if (typeof head !== 'string' || !SHA.test(head)) return no('bad head');
    if (!pr || !Number.isSafeInteger(pr.number) || pr.number < 1 || pr.head?.sha !== head || typeof pr.base?.ref !== 'string' || !SHA.test(pr.base?.sha ?? '')) return no('no pull request to bind the runs to');
    const full = `${owner}/${name}`;
    if (!sameText(pr.head?.repo?.full_name, full) || !sameText(pr.base?.repo?.full_name, full)) return no('pull requests from another repository (a fork) aren\'t reviewed on Forge');
    if (!(trusted instanceof Set) || !trusted.size) return no('trusted-pipeline.json couldn\'t be read, so there is no trusted Strict Dad version to check against', true);
    if (typeof pipelineIsForge !== 'function') return no('no way to read the Strict Dad pipeline', true);

    // The base: Forgejo tests the head itself, so the head must already contain the whole base.
    let contains;
    try { contains = await forgeIsAncestor(forge, owner, name, pr.base.sha, head); } catch (err) { throw new Wait(`couldn't compare the head with ${pr.base.ref} (${String(err.message).slice(0, 80)})`); }
    if (!contains) return no(`${pr.base.ref} has moved past this branch: update the branch on Forge ("Update branch") so the tests run on top of the current ${pr.base.ref}`, true);

    // No other pull request (any state) has this head: their runs couldn't be told apart.
    let prs;
    try { prs = await forge.getAll(`/repos/${owner}/${name}/pulls?state=all&sort=recentupdate`, { maxPages: 20 }); } catch (err) { throw new Wait(`couldn't list the pull requests (${String(err.message).slice(0, 80)})`); }
    const others = prs.filter((p) => p?.number !== pr.number && p?.head?.sha === head).map((p) => p.number);
    if (others.length) return no(`another pull request shares this commit (#${others.slice(0, 5).join(', #')}). Push a new commit.`);

    // The caller at the head, and nothing that could pass for it in another workflow folder.
    let text;
    try { text = await forge.raw(owner, name, FORGE_CALLER_PATH, head); } catch (err) { throw new Wait(`couldn't read ${FORGE_CALLER_PATH} (${String(err.message).slice(0, 80)})`); }
    if (text === null) return no(`this commit has no ${FORGE_CALLER_PATH}`);
    const caller = parseForgeCaller(text);
    if (!caller.ok) return no(`${FORGE_CALLER_PATH}: ${caller.reason}`);
    for (const dir of OTHER_WORKFLOW_DIRS) {
      let other;
      try { other = await forge.raw(owner, name, `${dir}/${FORGE_CALLER_FILE}`, head); } catch (err) { throw new Wait(`couldn't read ${dir} (${String(err.message).slice(0, 80)})`); }
      if (other !== null) return no(`${dir}/${FORGE_CALLER_FILE} exists too: Forge names runs by file name, so it could pass for the real caller`);
    }
    const wf = caller.sha;
    if (!trusted.has(wf)) return no(`the caller pins Strict Dad ${wf.slice(0, 12)}, which isn't in trusted-pipeline.json (or was revoked)`, true);
    let forgeReady;
    try { forgeReady = await pipelineIsForge(wf); } catch (err) { throw new Wait(`couldn't read the Strict Dad pipeline at ${wf.slice(0, 12)} (${String(err.message).slice(0, 80)})`); }
    if (forgeReady !== true) return no(`Strict Dad ${wf.slice(0, 12)} has no Forge pipeline (${FORGE_PIPELINE_PATH})`);

    // The runs of that caller for this head, on this pull request.
    let all;
    try { all = await forge.getAll(runsPath(owner, name, head), { key: FORGE_SHAPES.runsKey, maxPages: 3 }); } catch (err) { throw new Wait(`couldn't read the workflow runs (${String(err.message).slice(0, 80)})`); }
    const runs = [];
    for (const r of all) {
      if (r?.workflow_id !== FORGE_CALLER_FILE || r.commit_sha !== head || r.trigger_event !== 'pull_request') continue;
      if (r.repository?.full_name !== undefined && !sameText(r.repository.full_name, full)) continue;
      if (r.is_fork_pull_request !== false) return no(`run ${r.id} is marked as coming from a fork (or Forge didn't say)`);
      const pull = payloadOf(r).pull_request;
      if (pull?.number !== pr.number) return no(`run ${r.id} for this commit belongs to pull request #${String(pull?.number).slice(0, 10)}, not this one`);
      if (pull?.head?.sha !== head || pull?.base?.ref !== pr.base.ref) return no(`run ${r.id} was for another head or base branch`);
      if (!Number.isSafeInteger(r.id)) return no('a run without an id');
      runs.push(r);
    }
    if (!runs.length) return no(`no Strict Dad run on Forge for this commit (${FORGE_CALLER_FILE})`, false, { missing: true });
    if (runs.some((r) => typeof r.status !== 'string' || RUNNING.has(r.status))) return no('a Strict Dad run for this commit is still going', true);
    runs.sort((a, b) => b.id - a.id); // newest first
    const A = runs[0];
    if (A.status === FORGE_SHAPES.cancelled) return no(`the newest Strict Dad run (${A.id}) was cancelled: re-run it`, true);
    if (A.status !== FORGE_SHAPES.success) return no(`the newest Strict Dad run (${A.id}) concluded "${String(A.status).slice(0, 20)}"`);

    let jobs;
    try { jobs = await forge.getAll(`/repos/${owner}/${name}/actions/runs/${A.id}/jobs`, { key: FORGE_SHAPES.jobsKey, maxPages: 3 }); } catch (err) { throw new Wait(`couldn't read the jobs of run ${A.id} (${String(err.message).slice(0, 80)})`); }
    if (!jobs.length) return no(`run ${A.id} has no jobs`);
    const notOk = jobs.find((j) => j?.status !== FORGE_SHAPES.success);
    if (notOk) return no(`job "${String(notOk?.name).slice(0, 60)}" in run ${A.id} is ${String(notOk?.status).slice(0, 20)}`);
    for (const want of FORGE_REQUIRED_JOBS) {
      const same = jobs.filter((j) => jobMatches(j.name, want));
      if (!same.length) return no(`job "${want}" is missing in run ${A.id}`);
      for (const j of same) if (!sameList(j.runs_on, FORGE_RUNNER_LABELS)) return no(`job "${want}" in run ${A.id} asked for runner labels ${JSON.stringify(j.runs_on ?? null).slice(0, 60)}, not ${JSON.stringify(FORGE_RUNNER_LABELS)}`);
    }
    return { pass: true, wf, run: A.id };
  } catch (err) {
    if (err instanceof Wait) return no(err.message, true);
    return no(`couldn't verify Forge CI (${String(err?.message).slice(0, 120)})`, true);
  }
}
