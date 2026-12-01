// The reviewer: finds PR head commits without a strict-dad/ai-review status (from us), queues
// them, and reviews one at a time.
//
// For each review it only ever writes two things to GitHub, both through lib/writeguard.mjs:
// the strict-dad/ai-review status on that commit, and ONE review comment (event COMMENT) on
// the PR. What it writes depends only on the parsed verdict block and on checks it makes itself
// (diff size, .github/ changes, planted verdict markers); the model's free text is never acted on.

import fs from 'node:fs';
import path from 'node:path';
import { OWNER, CONTEXT, buildStatus, buildReview, isAllowedRepo } from './writeguard.mjs';
import { buildArgs, parseOutput } from './claude.mjs';
import { buildPrompt } from './prompt.mjs';
import { makeNonce, parseVerdict, markerInjection, renderReview, renderNotice, statusDescription } from './verdict.mjs';
import { SELF_CHECK_MESSAGE } from '../checks/security.mjs';
import { makeMarker } from './marker.mjs';

const clip = (s, n) => String(s ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').slice(0, n);

/** What a PR changes about its own checks: .github/ files, and the npm test/pretest/posttest scripts. */
export function selfChanges(files, diffText) {
  const github = files.filter((f) => String(f.filename).startsWith('.github/') || String(f.previous_filename ?? '').startsWith('.github/')).map((f) => String(f.filename));
  let testScript = false;
  let inPkg = false;
  for (const line of String(diffText ?? '').split('\n')) {
    if (line.startsWith('diff --git ')) { inPkg = line === 'diff --git a/package.json b/package.json'; continue; }
    if (inPkg && /^[+-]\s*"(?:pre|post)?test"\s*:/.test(line)) { testScript = true; break; }
  }
  return { github, testScript };
}

export function isAgentPr(pr, config) {
  const labels = (pr.labels ?? []).map((l) => String(l?.name ?? '').toLowerCase());
  if (labels.some((l) => l.startsWith('agent:') || config.agentLabels.map((x) => x.toLowerCase()).includes(l))) return true;
  if (pr.user?.type === 'Bot') return true;
  const login = String(pr.user?.login ?? '').toLowerCase();
  if (config.agentLogins.some((a) => a.toLowerCase() === login)) return true;
  const ref = String(pr.head?.ref ?? '');
  return config.agentBranchPrefixes.some((p) => ref.startsWith(p));
}

/**
 * deps: { gh() -> client|null, login() -> string, token() -> string, findClaude() -> {path}|{error},
 *         runClaude(opts) -> result, checkout(opts) -> { dir, removed, cleanup }, fileExists(dir, rel) }
 */
export function createReviewer({ config, state, deps, now = Date.now, log = console }) {
  const queue = [];
  const finished = new Set(); // keys we've seen a final status for (or reviewed) this session
  let running = null;
  let paused = false;
  let polling = false;
  let lastPoll = null;
  let timer = null;
  const keyOf = (name, number, sha) => `${name}#${number}@${sha}`;
  const known = (key) => finished.has(key) || queue.some((j) => j.key === key) || running?.key === key;

  function enqueue(job) {
    if (known(job.key)) return false;
    queue.push(job);
    return true;
  }

  async function poll() {
    if (polling) return lastPoll;
    polling = true;
    const started = now();
    try {
      const gh = deps.gh();
      const me = deps.login();
      if (!gh || !me) { lastPoll = { at: started, error: 'Not connected to GitHub.' }; return lastPoll; }
      let names = config.repos;
      if (!names.length) {
        const repos = await gh.getAll('/user/repos?affiliation=owner&per_page=100');
        names = repos.filter((r) => r?.owner?.login?.toLowerCase() === OWNER.toLowerCase() && !r.archived).map((r) => r.name);
      }
      const skip = new Set(config.skipRepos.map((s) => s.toLowerCase()));
      names = names.filter((n) => isAllowedRepo(OWNER, n) && !skip.has(n.toLowerCase()));
      let prs = 0;
      let added = 0;
      for (const name of names) {
        const list = await gh.getAll(`/repos/${OWNER}/${name}/pulls?state=open&per_page=50`, { maxPages: 2 });
        for (const pr of list) {
          if (!pr || !Number.isSafeInteger(pr.number) || !/^[0-9a-f]{40}$/.test(pr.head?.sha ?? '')) continue;
          if (pr.draft && !config.reviewDrafts) continue;
          // Same-repo branches only: forks are out of scope.
          if (!pr.head?.repo || pr.head.repo.full_name !== pr.base?.repo?.full_name) continue;
          prs += 1;
          const key = keyOf(name, pr.number, pr.head.sha);
          if (known(key)) continue;
          const statuses = await gh.getAll(`/repos/${OWNER}/${name}/commits/${pr.head.sha}/statuses?per_page=100`, { maxPages: 1 });
          // Only statuses WE set count. Anyone else's strict-dad/ai-review (say, a workflow
          // with statuses: write) is ignored, so it can't stop the review from happening.
          const mine = statuses.filter((s) => s?.context === CONTEXT && s.creator?.login?.toLowerCase() === me.toLowerCase());
          if (mine.length) {
            const latest = mine[0];
            if (latest.state !== 'pending') { finished.add(key); continue; }
            const age = now() - Date.parse(latest.updated_at ?? latest.created_at ?? 0);
            if (age < config.stalePendingMinutes * 60_000) continue;
          }
          if (enqueue({ key, name, number: pr.number, sha: pr.head.sha, title: clip(pr.title, 120), agent: isAgentPr(pr, config), queuedAt: now() })) added += 1;
        }
      }
      if (finished.size > 5000) finished.clear();
      lastPoll = { at: started, repos: names.length, prs, added };
      return lastPoll;
    } catch (err) {
      lastPoll = { at: started, error: clip(err.message, 200) };
      log.warn(`Poll failed: ${err.message}`);
      return lastPoll;
    } finally {
      polling = false;
      pump();
    }
  }

  function capped() { return state.reviewsToday >= config.dailyCap; }

  function pump() {
    if (running || paused || !queue.length || capped()) return;
    const job = queue.shift();
    running = { ...job, startedAt: now(), step: 'starting' };
    review(job)
      .catch(async (err) => {
        log.error(`Review of ${job.name}#${job.number} failed: ${err.message}`);
        record(job, { state: 'error', reason: clip(err.message, 200) });
        // Don't leave the commit showing "pending" for ever.
        if (job.pendingSet) {
          try { await deps.gh()?.write(buildStatus({ owner: OWNER, name: job.name, sha: job.sha, state: 'error', description: 'The AI review hit a problem: retry from the Strict Dad page' })); } catch { /* best effort */ }
        }
      })
      .finally(() => {
        finished.add(job.key);
        running = null;
        setImmediate(pump);
      });
  }

  function record(job, fields) {
    state.record({ repo: job.name, number: job.number, sha: job.sha, title: clip(job.title, 120), agent: Boolean(job.agent), at: now(), durationMs: running ? now() - running.startedAt : 0, ...fields });
  }

  async function review(job) {
    const gh = deps.gh();
    if (!gh) throw new Error('Not connected to GitHub.');
    const { name, number, sha } = job;
    const setStatus = (st, description, targetUrl) => gh.write(buildStatus({ owner: OWNER, name, sha, state: st, description, targetUrl }));
    // Every comment ends with the signed marker IDM checks (lib/marker.mjs).
    let key = null;
    const comment = async (body, verdict) => gh.write(buildReview({ owner: OWNER, name, number, sha, body: `${body}\n\n${makeMarker({ key, repo: `${OWNER}/${name}`, pr: number, sha, verdict })}` }));

    running.step = 'checking the PR';
    const pr = (await gh.get(`/repos/${OWNER}/${name}/pulls/${number}`)).data;
    if (pr.state !== 'open' || pr.head?.sha !== sha) { record(job, { state: 'skipped', reason: 'The PR moved on or closed before its turn.' }); return; }
    job.title = clip(pr.title, 120);
    job.agent = isAgentPr(pr, config);

    // Setup problems first: without the signing key or the CLI there is nothing trustworthy to post.
    key = deps.key();
    const cli = deps.findClaude();
    if (!key || cli.error) {
      await setStatus('error', `Reviewer setup problem: ${key ? 'Claude Code CLI not found' : 'no signing key'} (see the Strict Dad page)`);
      record(job, { state: 'error', reason: clip(key ? cli.error : 'No signing key: see the terminal.', 200) });
      return;
    }
    state.countReview();
    await setStatus('pending', 'Strict Dad\'s AI reviewer is reading this PR');
    job.pendingSet = true;

    running.step = 'reading the diff';
    const maxBytes = config.maxDiffKB * 1024;
    const d = await gh.diff(OWNER, name, number, maxBytes);
    if (d.tooLarge) {
      const size = d.bytes ? `${Math.round(d.bytes / 1024)} KB+` : 'too big for GitHub to send';
      const review = await comment(renderNotice({ sha, title: 'too big for an AI review', lines: [`The diff is ${size}; the limit is ${config.maxDiffKB} KB. Big PRs hide problems, so this one isn't reviewed and the status is a failure.`, 'Split it into smaller pull requests (or raise maxDiffKB in config.json if this one really can\'t be split).'] }), 'fail');
      await setStatus('failure', `Too big for an AI review (over ${config.maxDiffKB} KB): split it`, review?.html_url);
      record(job, { state: 'failure', reason: 'Diff too large.', url: review?.html_url ?? null });
      return;
    }
    const files = await gh.getAll(`/repos/${OWNER}/${name}/pulls/${number}/files?per_page=100`, { maxPages: 30 });

    // Checks Strict Dad makes itself, whatever the model says.
    const forced = [];
    if (markerInjection(d.text) || markerInjection(pr.title) || markerInjection(pr.body)) {
      forced.push('This PR contains Strict Dad verdict markers. That only happens when someone tries to plant a verdict for the AI reviewer (prompt injection), so it fails.');
    }
    const self = selfChanges(files, d.text);
    if (self.github.length) forced.push(`This PR changes .github/ (${self.github.length} file(s)): it ${SELF_CHECK_MESSAGE}.`);
    if (self.testScript) forced.push(`This PR changes the npm test script in package.json: it ${SELF_CHECK_MESSAGE}.`);

    running.step = 'checking out the code';
    const co = await deps.checkout({ owner: OWNER, name, sha, token: deps.token() });
    try {
      const nonce = makeNonce();
      const prompt = buildPrompt({
        repo: `${OWNER}/${name}`, number, title: pr.title, body: pr.body, author: pr.user?.login, baseRef: pr.base?.ref, headSha: sha,
        files, diff: d.text, agent: job.agent, nonce, removed: co.removed,
      });
      running.step = 'reviewing';
      const res = await deps.runClaude({ file: cli.path, args: buildArgs({ model: config.model, effort: config.effort }), cwd: co.dir, prompt, timeoutMs: config.timeoutMinutes * 60_000 });
      if (res.timedOut) {
        await setStatus('error', `The AI review timed out after ${config.timeoutMinutes} min: retry from the Strict Dad page`);
        record(job, { state: 'error', reason: 'Timed out.' });
        return;
      }
      const out = parseOutput(res.stdout);
      if (!out.ok) {
        await setStatus('error', `The AI review didn't finish: retry from the Strict Dad page`);
        record(job, { state: 'error', reason: clip(out.reason, 200) });
        return;
      }
      running.step = 'posting';
      const result = parseVerdict(out.text, nonce, { fileExists: (rel) => deps.fileExists(co.dir, rel) });
      if (!result.ok) {
        const review = await comment(renderNotice({ sha, title: 'AI review unreadable, so it fails', lines: [`The reviewer's answer couldn't be read: ${result.reason}`, 'Strict Dad only trusts a well-formed verdict block, so this counts as a failure. Retry it from the Strict Dad page, or push a new commit.', ...forced] }), 'fail');
        await setStatus('failure', 'AI review unreadable: treated as a failure', review?.html_url);
        record(job, { state: 'failure', reason: clip(result.reason, 200), url: review?.html_url ?? null, cost: out.cost });
        return;
      }
      if (forced.length) result.state = 'failure';
      const review = await comment(renderReview({ result, sha, agent: job.agent, extra: forced }), result.state === 'success' ? 'pass' : 'fail');
      const description = forced.length && result.verdict === 'PASS' && !result.counts.critical && !result.counts.high ? 'Failed: Strict Dad\'s own checks (see the review)' : statusDescription(result);
      await setStatus(result.state, description, review?.html_url);
      record(job, { state: result.state, verdict: result.verdict, counts: result.counts, url: review?.html_url ?? null, cost: out.cost, forced: forced.length });
    } finally {
      await co.cleanup();
    }
  }

  return {
    poll,
    pump,
    start() {
      if (timer) return;
      poll();
      timer = setInterval(() => { poll(); }, config.pollSeconds * 1000);
      timer.unref?.();
    },
    stop() { clearInterval(timer); timer = null; },
    pause() { paused = true; },
    resume() { paused = false; pump(); },
    /** Queue one commit again, even if it already has a status from us. */
    retry({ name, number, sha }) {
      if (!isAllowedRepo(OWNER, name) || !Number.isSafeInteger(number) || !/^[0-9a-f]{40}$/.test(sha)) return false;
      const key = keyOf(name, number, sha);
      finished.delete(key);
      const ok = enqueue({ key, name, number, sha, title: '', agent: false, queuedAt: now() });
      pump();
      return ok;
    },
    snapshot() {
      return {
        paused,
        capped: capped(),
        reviewsToday: state.reviewsToday,
        dailyCap: config.dailyCap,
        queue: queue.map((j) => ({ repo: j.name, number: j.number, sha: j.sha, title: j.title, agent: j.agent, queuedAt: j.queuedAt })),
        running: running ? { repo: running.name, number: running.number, sha: running.sha, title: running.title, agent: running.agent, startedAt: running.startedAt, step: running.step } : null,
        recent: state.recent.slice(0, 30),
        lastPoll,
        pollSeconds: config.pollSeconds,
      };
    },
    /** Counts only, for the hub. */
    counts() {
      const today = new Date(now()).toDateString();
      const todays = state.recent.filter((r) => new Date(r.at).toDateString() === today);
      return {
        queued: queue.length + (running ? 1 : 0),
        reviewedToday: state.reviewsToday,
        passedToday: todays.filter((r) => r.state === 'success').length,
        failedToday: todays.filter((r) => r.state === 'failure' || r.state === 'error').length,
      };
    },
  };
}

export const defaultFileExists = (dir, rel) => {
  const full = path.resolve(dir, rel);
  return full.startsWith(path.resolve(dir) + path.sep) && fs.existsSync(full);
};
