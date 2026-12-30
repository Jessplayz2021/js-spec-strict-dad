// The reviewer (marker-v2 contract). For each open PR it reviews a frozen (head, base) pair once:
//
//   1. Freeze: read the PR, note head.sha (H), base.ref (B), base.sha (BS).
//   2. Diff and file list from GET /compare/BS...H (never /pulls/n, which can move), then read the
//      PR again; if H or B changed, stop (the new pair gets its own review).
//   3. CI: verify the real Strict Dad pipeline passed for H (lib/ci.mjs).
//   4. Self-change: .github/, .npmrc, .gitattributes, npm test scripts and what they run.
//   5. AI review of exactly that diff, in a checkout of exactly H.
//   Then: ONE review comment ending in a signed v2 marker, the ledger entry, and the status.
//
// Fail closed: anything that can't be inspected (file cap, truncated or oversized diff, a text
// file without a readable diff), CI that can't be verified, or a CLI that errors, times out or
// answers unreadably is a SIGNED FAIL. Only a crash of the reviewer itself (an exception: GitHub
// down, a write refused) leaves an `error` status and nothing in the ledger, so it retries.
// "Already reviewed" comes from the ledger only, never from GitHub statuses.
//
// Side by side (js-spec-idm#83): up to config.concurrency (1..3) reviews run at once, each exactly
// the one review above, on one PR, in its own temp checkout and empty work folder, with the same
// prompt, checks, timeout and signed marker. Never two at once for the same repo|PR|head; a
// js-spec-strict-dad PR (a change to Strict Dad itself) always runs alone; the caps are reserved
// when a review starts, so N starts can't overshoot them (see reserve() below).
//
// Two reviewers (js-spec-idm#102, marker v4 only): who reviews depends on who built the PR
// (pr.user.login through config.builderLogins): claude-built -> Claude AND Codex, codex-built ->
// Claude only, anyone else -> Claude, with Codex only when Claude couldn't start. Every required
// reviewer must pass; a builder PR whose reviewer can't start waits (see dualReview() below).
//
// Forge (F5-b): the repos Jess switched to Forge (config.forge.repos) are polled on Forge too, and
// each of their PRs gets exactly the review above through a Forge "io" (lib/forgehost.mjs): the
// diff from Forge's merge base (which must be the frozen base SHA), CI from checks/forge-ci.mjs,
// the checkout from Forge, and the signed review as one PR comment. The marker and the ledger key
// carry Forge's signing domain (lib/marker.mjs), so a review on one platform never counts on the
// other. GitHub repos are reviewed exactly as before.

import fs from 'node:fs';
import path from 'node:path';
import { OWNER, buildStatus, buildReview, isAllowedRepo, MAX_REVIEW_CHARS } from './writeguard.mjs';
import { buildArgs, parseOutput, emptyWorkDir } from './claude.mjs';
import { buildCodexArgs, parseCodexOutput } from './codex.mjs';
import { buildPrompt } from './prompt.mjs';
import { makeNonce, parseVerdict, markerInjection, renderReview, renderCombined, renderNotice, statusDescription, forcedDescription, SELF_CHANGE_RULES } from './verdict.mjs';
import { makeMarker, BASE_RE, builderOf, satisfiesRouting, reviewersString, countsString, forgeDomain } from './marker.mjs';
import { ledgerKey, contentKey, patchContentKey, reviewersOf, versionOf, countsOf, forcedOf, platformRepo } from './ledger.mjs';
import { patchId as gitPatchId, EMPTY_PATCH_ID } from './patchid.mjs';
import { verifyCi, pipelineState, pipelineRuns, REUSABLE_PATH } from './ci.mjs';
import { selfChangeFindings, TEXT_EXT, isJsPath, SELF_CHECK_MESSAGE } from '../checks/security.mjs';
import { concurrencyOf, MAX_OUTAGE_WAIT_HOURS, forgeOptedIn } from './config.mjs';
import { actionsDown } from './ghstatus.mjs';
import { verifyForgeCi, forgePipelineState } from '../checks/forge-ci.mjs';
import { pipelineIsForge } from './forge.mjs';
import { forgePr, forgeSameRepo, readForgeChange, forgeMoved, forgeRemote, postForgeReview, setForgeStatus } from './forgehost.mjs';
import { isStopped, refuseWhileStopped } from './stopped.mjs';

const clip = (s, n) => String(s ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').slice(0, n);
const SHA = /^[0-9a-f]{40}$/;
/**
 * Added lines that use Node's process-spawning module, as "file:line" (Jess's decision: a warning
 * in the security check, and the AI review is told about each one). The name is built from parts.
 */
const PROCESS_MODULE = ['child', '_process'].join('');
export function processModuleLines(diffText) {
  const out = [];
  let file = null;
  let line = 0;
  for (const l of String(diffText ?? '').split('\n')) {
    if (l.startsWith('+++ ')) { file = l.slice(4).replace(/^b\//, ''); continue; }
    if (l.startsWith('--- ')) continue;
    const h = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(l);
    if (h) { line = Number(h[1]); continue; }
    if (l.startsWith('+')) { if (file && l.includes(PROCESS_MODULE)) out.push(`${file}:${line}`); line += 1; } else if (!l.startsWith('-') && !l.startsWith('\\')) line += 1;
  }
  return out;
}
export const COMPARE_FILE_CAP = 300; // GitHub's compare API lists at most 300 files
export const TEMPORARY_RETRY_MS = 5 * 60_000;
export const STALE_CHECK_MS = 10 * 60_000; // how often a signed entry's pipeline is compared
/** Why a PR with no run is still waiting after missingCiMinutes (js-spec-idm#85). */
export const OUTAGE_REASON = 'waiting: GitHub Actions outage';
/** Changes to Strict Dad itself are reviewed alone, never next to another review. */
export const SELF_REPO = 'js-spec-strict-dad';
const isSelfRepo = (job) => String(job?.name ?? '').toLowerCase() === SELF_REPO;
/** One review per repo|PR|head at a time, whatever the base (per platform: Forge PRs are others). */
const headKeyOf = (job) => `${job.platform === 'forge' ? 'forge|' : ''}${String(job.name).toLowerCase()}|${job.number}|${job.head}`;

/**
 * The comment body plus the marker, cut to fit the write guard's limit if needed. The marker
 * always stays whole and last, so a long review is shortened instead of refused.
 */
export function fitBody(body, marker, limit = MAX_REVIEW_CHARS) {
  const note = '\n\n_(Cut to fit GitHub\'s comment size limit.)_';
  const room = limit - marker.length - 2;
  let b = String(body);
  if (b.length > room) {
    b = b.slice(0, Math.max(0, room - note.length - 20));
    if ((b.match(/<details>/g) ?? []).length > (b.match(/<\/details>/g) ?? []).length) b += '\n\n</details>';
    b += note;
  }
  return `${b}\n\n${marker}`;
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

/** Paths the unified diff marks as binary ("Binary files a/x and b/x differ"). */
export function binaryPaths(diffText) {
  const out = new Set();
  let current = null;
  for (const line of String(diffText ?? '').split('\n')) {
    const m = /^diff --git a\/(.+) b\/(.+)$/.exec(line);
    if (m) { current = m[2]; continue; }
    if (current && /^Binary files .* differ$/.test(line)) out.add(current);
  }
  return out;
}

/** Things we couldn't inspect in the compare result. Empty = everything was readable. */
export function inspectionProblems(files, diff, { maxDiffKB }) {
  const out = [];
  if (!Array.isArray(files)) return ['GitHub sent no file list for the compare.'];
  if (files.length >= COMPARE_FILE_CAP) out.push(`The PR touches ${files.length}+ files; GitHub lists at most ${COMPARE_FILE_CAP}, so not every file could be checked. Split it.`);
  if (!diff || diff.tooLarge) out.push(`The diff is ${diff?.bytes ? `${Math.round(diff.bytes / 1024)} KB+` : 'too big for GitHub to send'}; the limit is ${maxDiffKB} KB. Split the PR.`);
  // A changed file without a patch is only fine when the diff itself says it's binary (and it
  // isn't a text or code file by name). Anything GitHub treats as text but sent no patch for fails.
  const binary = binaryPaths(diff?.text);
  const unreadable = files.filter((f) => {
    const name = String(f.filename);
    if (!(Number(f.changes) > 0) || typeof f.patch === 'string') return false;
    return TEXT_EXT.test(name) || isJsPath(name) || !binary.has(name);
  });
  for (const f of unreadable.slice(0, 10)) out.push(`${clip(f.filename, 200)} is a text file but GitHub gave no readable diff for it (binary, too large or truncated).`);
  if (unreadable.length > 10) out.push(`...and ${unreadable.length - 10} more like it.`);
  return out;
}

/**
 * deps: { gh() -> client|null, login() -> string, token() -> string, key() -> Buffer|null,
 *         trustedShas() -> Set (throws if trusted-pipeline.json is missing or malformed),
 *         findClaude() -> {path}|{error}, runClaude(opts) -> result, checkout(opts) -> { dir, removed, cleanup },
 *         findCodex?() -> {path}|{error} (the CLI AND its home), runCodex?(opts) -> result + { lastMessage },
 *         fileExists(dir, rel),
 *         githubStatus?() -> Promise<status> (lib/ghstatus.mjs; missing, throwing or odd = unknown),
 *         stopped?() -> null | { since } (the emergency stop, lib/stopped.mjs; missing = never stopped),
 *         forge?() -> Forge client (lib/forge.mjs) | null, forgeToken?() -> string, forgeProblem?() -> string }
 */
export function createReviewer({ config, state, ledger, deps, now = Date.now, log = console }) {
  const queue = [];
  // GitHub Actions outage (js-spec-idm#85): a missing run keeps waiting past missingCiMinutes, up to
  // outageWaitHours from when it was first seen, but ONLY while the hub's GitHub status light says
  // Actions itself is down. It only ever turns a would-be signed fail into "not reviewed yet": it
  // never passes anything, never skips a check, and unknown (or no hub) means the normal rule.
  const outageWaitMs = (Number.isInteger(config.outageWaitHours) ? Math.min(Math.max(config.outageWaitHours, 0), MAX_OUTAGE_WAIT_HOURS) : 0) * 3_600_000;
  async function actionsOutage() {
    if (!outageWaitMs || typeof deps.githubStatus !== 'function') return false;
    try { return actionsDown(await deps.githubStatus()); } catch { return false; }
  }
  const waiting = new Map(); // key -> { reason, since } (not reviewed yet, nothing signed)
  const firstSeen = new Map(); // key -> when we first saw it without any CI run
  const notBefore = new Map(); // key -> don't look again before (after a temporary CI problem)
  const runs = new Map(); // key -> job, for every review running now (oldest first)
  const limit = concurrencyOf(config.concurrency);
  let paused = false;
  let polling = false;
  let lastPoll = null;
  let timer = null;
  // Forge's signing domain (F5-b), or null while Forge is off. GitHub keys have no domain.
  const fDomain = forgeDomain(config.forge?.url);
  const keyOf = (name, number, head, base, domain = null) => ledgerKey(platformRepo(`${OWNER}/${name}`, domain), number, head, base);
  /** The domain for a job or request: Forge's only for a repo Jess switched to Forge. -> string | null | false (refused) */
  const domainFor = (platform, name) => (platform === 'forge' ? (fDomain && forgeOptedIn(config, name) ? fDomain : false) : platform === undefined || platform === 'github' ? null : false);
  const known = (key) => queue.some((j) => j.key === key) || runs.has(key);

  function enqueue(job) {
    if (known(job.key)) return false;
    if (job.repost ? !ledger.needsPost(job.key) : (ledger.has(job.key) && !job.rereview)) return false;
    queue.push(job);
    waiting.delete(job.key);
    return true;
  }

  async function poll() {
    if (polling || isStopped(deps.stopped)) return lastPoll;
    polling = true;
    try {
      await pollGitHub();
      // Forge (F5-b) after GitHub, on its own: a problem on one never stops the other.
      const fg = await pollForge();
      if (fg) lastPoll = { ...lastPoll, forge: fg };
      return lastPoll;
    } finally {
      polling = false;
      pump();
    }
  }

  async function pollGitHub() {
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
        const list = await gh.getAll(`/repos/${OWNER}/${name}/pulls?state=open&per_page=100`, { maxPages: 3 });
        for (const pr of list) {
          if (!pr || !Number.isSafeInteger(pr.number) || !SHA.test(pr.head?.sha ?? '') || !BASE_RE.test(pr.base?.ref ?? '')) continue;
          if (pr.draft && !config.reviewDrafts) continue;
          if (!pr.head?.repo || pr.head.repo.full_name !== pr.base?.repo?.full_name) continue; // forks: out of scope
          prs += 1;
          const key = keyOf(name, pr.number, pr.head.sha, pr.base.ref);
          if (known(key)) continue;
          let rereview = null;
          if (ledger.has(key)) {
            // Signed earlier but the comment never made it to GitHub: post the same signed body again.
            if (ledger.needsPost(key)) {
              if (enqueue({ key, name, number: pr.number, head: pr.head.sha, base: pr.base.ref, title: clip(pr.title, 120), repost: true, queuedAt: now() })) added += 1;
              continue;
            }
            // Final round: a signed result stays final for its context only. A new base SHA (main
            // moved) or another attested pipeline (a newer run on a newly trusted SHA, or the signed
            // one retired) means a re-review.
            if ((notBefore.get(key) ?? 0) > now()) continue;
            try { rereview = await staleReason(gh, name, pr, key); } catch { continue; }
            if (!rereview) continue;
          }
          if ((notBefore.get(key) ?? 0) > now()) continue;
          // Don't start (and so don't sign) before the pipeline has finished for this commit.
          let gate;
          try { gate = await pipelineState(gh, name, pr.head.sha); } catch { waiting.set(key, { reason: 'couldn\'t read workflow runs', since: now() }); continue; }
          if (gate === 'running') { waiting.set(key, { reason: 'Strict Dad CI is still running', since: now() }); continue; }
          if (gate === 'missing') {
            if (!firstSeen.has(key)) firstSeen.set(key, now());
            const since = firstSeen.get(key);
            if (now() - since < config.missingCiMinutes * 60_000) { waiting.set(key, { reason: 'no Strict Dad CI run yet', since }); continue; }
            if (now() - since < outageWaitMs && await actionsOutage()) { waiting.set(key, { reason: OUTAGE_REASON, since }); continue; }
          }
          if (enqueue({ key, name, number: pr.number, head: pr.head.sha, base: pr.base.ref, title: clip(pr.title, 120), agent: isAgentPr(pr, config), queuedAt: now(), ...(rereview ? { rereview } : {}) })) added += 1;
        }
      }
      if (firstSeen.size > 5000) firstSeen.clear();
      lastPoll = { at: started, repos: names.length, prs, added };
      return lastPoll;
    } catch (err) {
      lastPoll = { at: started, error: clip(err.message, 200) };
      log.warn(`Poll failed: ${err.message}`);
      return lastPoll;
    }
  }

  /**
   * Forge (F5-b): the open PRs of the repos Jess switched to Forge, under GitHub's rules: same-repo
   * PRs only, drafts as configured, nothing starts before the pipeline has finished for the head,
   * a signed result is final for its context. No GitHub Actions outage wait: a Forge PR without
   * a run is reviewed (a signed CI fail) after missingCiMinutes. Never throws.
   * -> null (Forge off) | { repos, prs, added } | { error, ... }
   */
  async function pollForge() {
    if (!fDomain || !config.forge.repos.length) return null;
    const forge = typeof deps.forge === 'function' ? deps.forge() : null;
    if (!forge) return { error: clip(deps.forgeProblem?.() || 'Not connected to Forge.', 200) };
    let prs = 0;
    let added = 0;
    try {
      const skip = new Set(config.skipRepos.map((s) => s.toLowerCase()));
      const names = config.forge.repos.filter((n) => isAllowedRepo(OWNER, n) && !skip.has(n.toLowerCase()));
      for (const name of names) {
        const list = await forge.getAll(`/repos/${OWNER}/${name}/pulls?state=open`, { maxPages: 3 });
        for (const raw of list) {
          const pr = forgePr(raw);
          if (!pr || pr.state !== 'open' || !Number.isSafeInteger(pr.number) || !SHA.test(pr.head.sha ?? '') || !BASE_RE.test(pr.base.ref ?? '')) continue;
          if (pr.draft && !config.reviewDrafts) continue;
          if (!forgeSameRepo(pr, name)) continue; // forks: out of scope
          prs += 1;
          const key = keyOf(name, pr.number, pr.head.sha, pr.base.ref, fDomain);
          if (known(key)) continue;
          const job = { key, platform: 'forge', name, number: pr.number, head: pr.head.sha, base: pr.base.ref, title: clip(pr.title, 120), queuedAt: now() };
          let rereview = null;
          if (ledger.has(key)) {
            if (ledger.needsPost(key)) {
              if (enqueue({ ...job, repost: true })) added += 1;
              continue;
            }
            if ((notBefore.get(key) ?? 0) > now()) continue;
            rereview = forgeStaleReason(pr, key);
            if (!rereview) continue;
          }
          if ((notBefore.get(key) ?? 0) > now()) continue;
          let gate;
          try { gate = await forgePipelineState(forge, OWNER, name, pr.head.sha); } catch { waiting.set(key, { reason: 'couldn\'t read Forge\'s workflow runs', since: now() }); continue; }
          if (gate === 'running') { waiting.set(key, { reason: 'Strict Dad CI on Forge is still running', since: now() }); continue; }
          if (gate === 'missing') {
            if (!firstSeen.has(key)) firstSeen.set(key, now());
            const since = firstSeen.get(key);
            if (now() - since < config.missingCiMinutes * 60_000) { waiting.set(key, { reason: 'no Strict Dad CI run on Forge yet', since }); continue; }
          }
          if (enqueue({ ...job, agent: isAgentPr(pr, config), ...(rereview ? { rereview } : {}) })) added += 1;
        }
      }
      return { repos: names.length, prs, added };
    } catch (err) {
      log.warn(`Forge poll failed: ${err.message}`);
      return { prs, added, error: clip(err.message, 200) };
    }
  }

  /**
   * Forge's stale rule (F5-b): a signed result is re-reviewed when the base moved, or when the
   * pipeline it was signed with is no longer trusted. On Forge the pipeline is pinned by the
   * caller file at the head, so a newer run can't use another one.
   */
  function forgeStaleReason(pr, key) {
    const final = ledger.final(key);
    if (!final) return null;
    if (final.basesha !== pr.base.sha) return 'the base moved';
    if (final.wf === 'none') return null;
    let trusted = null;
    try { trusted = deps.trustedShas(); } catch { trusted = null; }
    return trusted && !trusted.has(final.wf) ? 'the signed pipeline is no longer trusted' : null;
  }

  /**
   * The platform-specific half of a review (F5-b). GitHub's is exactly the calls the review made
   * before Forge; Forge's lives in lib/forgehost.mjs. Both answer the same questions.
   */
  function githubIo(gh, job) {
    const { name, number } = job;
    return {
      platform: 'github',
      domain: null,
      readPr: async () => (await gh.get(`/repos/${OWNER}/${name}/pulls/${number}`)).data,
      status: (st, description, targetUrl) => gh.write(buildStatus({ owner: OWNER, name, sha: job.head, state: st, description, targetUrl })),
      async readChange({ H, BS }) {
        const cmpPath = `/repos/${OWNER}/${name}/compare/${BS}...${H}`;
        const cmp = (await gh.get(`${cmpPath}?per_page=100`)).data;
        const files = Array.isArray(cmp?.files) ? cmp.files : null;
        const d = await gh.diff(cmpPath, config.maxDiffKB * 1024);
        const inspect = inspectionProblems(files, d, config);
        // The content being judged (V4-4): the head's tree. And file modes, to spot executables.
        const tree = (await gh.get(`/repos/${OWNER}/${name}/git/commits/${H}`)).data?.tree?.sha;
        if (!SHA.test(tree ?? '')) throw new Error('The head commit has no tree.');
        const treeList = (await gh.get(`/repos/${OWNER}/${name}/git/trees/${tree}?recursive=1`)).data;
        if (!treeList || !Array.isArray(treeList.tree)) throw new Error('GitHub sent no file tree.');
        if (treeList.truncated) inspect.push('GitHub couldn\'t list every file of this commit (the tree is too large), so file modes couldn\'t all be checked.');
        const modes = new Map(treeList.tree.map((e) => [e?.path, e?.mode]));
        const changes = (files ?? []).map((f) => ({ path: String(f.filename), from: f.previous_filename ? String(f.previous_filename) : undefined, deleted: f.status === 'removed', mode: modes.get(String(f.filename)) }));
        return { files, d, inspect, tree, changes };
      },
      moved: (again, { H, B }) => again?.head?.sha !== H || again?.base?.ref !== B,
      verifyCi: ({ pr, H, trusted }) => verifyCi(gh, { name, head: H, pr, trusted, jwks: deps.jwks(), now: now() }),
      raw: (file, sha) => gh.raw(OWNER, name, file, sha),
      apiError: (err) => err?.name === 'GitHubError',
      checkout: (sha) => deps.checkout({ owner: OWNER, name, sha, token: deps.token() }),
      postReview: async (body) => (await gh.write(buildReview({ owner: OWNER, name, number, sha: job.head, body })))?.html_url ?? null,
    };
  }

  function forgeIo(gh, job) {
    const forge = typeof deps.forge === 'function' ? deps.forge() : null;
    if (!forge || !fDomain) throw new Error('Not connected to Forge.');
    const { name, number } = job;
    return {
      platform: 'forge',
      domain: fDomain,
      readPr: async () => forgePr(await forge.get(`/repos/${OWNER}/${name}/pulls/${number}`)),
      // Off unless Jess set forge.postStatus: the signed comment is the review on Forge.
      status: (st, description) => setForgeStatus(forge, { name, sha: job.head, state: st, description, postStatus: config.forge.postStatus }),
      readChange: ({ pr, H, BS, B }) => readForgeChange(forge, { name, number, H, BS, B, pr, maxDiffKB: config.maxDiffKB }),
      moved: forgeMoved,
      verifyCi: ({ pr, H, trusted }) => verifyForgeCi(forge, { owner: OWNER, name, head: H, pr, trusted, optedIn: forgeOptedIn(config, name), pipelineIsForge: (sha) => pipelineIsForge(gh, sha) }),
      raw: (file, sha) => forge.raw(OWNER, name, file, sha),
      apiError: (err) => err?.name === 'ForgeError',
      checkout: (sha) => deps.checkout({ owner: OWNER, name, sha, remote: forgeRemote(config.forge.url, name, deps.forgeToken?.()) }),
      postReview: (body) => postForgeReview(forge, { name, number, body, forgeUrl: config.forge.url }),
    };
  }
  const ioFor = (gh, job) => (job.platform === 'forge' ? forgeIo(gh, job) : githubIo(gh, job));

  const staleChecked = new Map(); // key -> when the pipeline of a signed entry was last compared
  /**
   * Why a signed key needs a re-review, or null. The base SHA is compared on every poll (free);
   * the pipeline at most every STALE_CHECK_MS: the signed wf must still be trusted and must be the
   * pipeline of the newest successful run for the head. Throws on API problems (caller skips).
   */
  async function staleReason(gh, name, pr, key) {
    const final = ledger.final(key);
    if (!final) return null;
    if (final.basesha !== pr.base.sha) return 'the base moved';
    if (final.wf === 'none') return null; // a CI failure stays final for this commit and base SHA
    if (now() - (staleChecked.get(key) ?? -Infinity) < STALE_CHECK_MS) return null;
    staleChecked.set(key, now());
    if (staleChecked.size > 5000) staleChecked.clear();
    let trusted = null;
    try { trusted = deps.trustedShas(); } catch { trusted = null; }
    if (trusted && !trusted.has(final.wf)) return 'the signed pipeline is no longer trusted';
    const runs = (await pipelineRuns(gh, name, pr.head.sha)).filter((r) => r.status === 'completed' && r.conclusion === 'success');
    runs.sort((a, b) => (Date.parse(b.created_at ?? '') - Date.parse(a.created_at ?? '')) || (Number(b.id) - Number(a.id)));
    const newest = runs[0];
    if (!newest) return null;
    const refs = Array.isArray(newest.referenced_workflows) ? newest.referenced_workflows : [];
    const ours = refs.find((w) => typeof w?.path === 'string' && w.path.toLowerCase().startsWith(`${REUSABLE_PATH}@`));
    return ours && ours.sha !== final.wf ? 'a newer run used another pipeline' : null;
  }

  // The caps, counted atomically under concurrency. A review RESERVES one place under the daily
  // and per-repo caps as it starts (in the same synchronous step that checked them, so N reviews
  // starting together can never all pass the same check). When the CLI starts, the reservation
  // becomes the real count (state.countReview, exactly as before: only real AI runs count). A
  // review that ends without an AI run (CI failed or still running, a skip, an error) releases it.
  // Reposts never run the CLI and never reserve. So count + reserved never passes a cap.
  const reserved = { total: 0, perRepo: new Map() };
  const reservedFor = (name) => reserved.perRepo.get(name) ?? 0;
  function reserve(job) {
    reserved.total += 1;
    reserved.perRepo.set(job.name, reservedFor(job.name) + 1);
    job.reserved = true;
  }
  function release(job) {
    if (!job.reserved) return;
    job.reserved = false;
    reserved.total -= 1;
    const n = reservedFor(job.name) - 1;
    if (n > 0) reserved.perRepo.set(job.name, n); else reserved.perRepo.delete(job.name);
  }
  /** The CLI is starting: the reservation turns into today's count in one step. */
  function consume(job) {
    release(job);
    state.countReview(job.name);
  }
  // ---- js-spec-idm#102: the second reviewer (Codex), routing and the combined verdict ----
  const claudeModel = () => config.reviewers?.claude?.model ?? config.model;
  const claudeEffort = () => config.reviewers?.claude?.effort ?? config.effort;
  // Codex ran a command (its read-only setup should refuse every one): it is off until a restart.
  let codexBreached = null;
  // Passes of one reviewer while another required one couldn't start yet (the job waits): kept for
  // the same repo|PR|head|base AND base SHA only, in memory, so a retry runs just the missing one.
  // Never signed on their own; a restart forgets them (both run again).
  const passCache = new Map();
  /** Codex runs today vs codexDailyCap. Checked and counted in one synchronous step. */
  function takeCodexRun() {
    const cap = Number.isInteger(config.codexDailyCap) ? config.codexDailyCap : 0;
    if ((state.codexToday ?? 0) >= cap) return false;
    state.countCodex?.();
    return true;
  }
  /** Why Codex can't run now, or null. */
  function codexUnavailable() {
    if (config.markerVersion < 4 || config.reviewers?.codex?.enabled !== true) return 'Codex is turned off in config.json (reviewers.codex.enabled, markerVersion 4 or 5 and codexHome)';
    if (codexBreached) return `Codex is switched off until Strict Dad restarts: ${codexBreached}`;
    if (typeof deps.findCodex !== 'function' || typeof deps.runCodex !== 'function') return 'no Codex CLI set up';
    const cx = deps.findCodex();
    return cx?.error ? clip(cx.error, 160) : null;
  }

  /**
   * The routing table: builder claude -> claude AND codex; codex -> claude only (never codex);
   * anyone else -> claude, with codex ONLY when claude couldn't start (not found, a spawn error,
   * or a usage/rate limit before any review output). Every required reviewer must pass. A
   * timeout, garbled output, a missing or invalid verdict or an injection finding is that
   * reviewer's FAIL and never a reason to switch. -> { verdict, judged, body, desc, cost, reviewers, counts } | { wait }
   * `counts` (marker v5) comes from each section's parsed verdict (parseVerdict), never from text.
   */
  async function dualReview({ job, io, pr, cli, builder, key, BS, H, B, files, d, self, forced, notes, ciPass, ciReason, cireason, step }) {
    const { name, number } = job;
    const cacheKey = `${key}|${BS}`;
    const cached = passCache.get(cacheKey) ?? {};
    const required = builder === 'claude' ? ['claude', 'codex'] : ['claude'];
    const fallback = builder === undefined ? 'codex' : null;
    const claudeDown = () => (config.reviewers?.claude?.enabled === false ? 'the Claude reviewer is turned off in config.json' : cli.error ? clip(cli.error, 160) : null);
    const unavailable = (n) => (n === 'claude' ? claudeDown() : codexUnavailable());
    const routingNote = builder === 'claude' ? 'Built by Claude, so Claude and Codex must both pass.'
      : builder === 'codex' ? 'Built by Codex, so Claude reviews it (Codex never reviews its own work).'
        : 'Reviewed by Claude; Codex only stands in when Claude can\'t start.';

    // Who runs now. Builder PRs: every required reviewer must be able to start, or nothing runs.
    let plan = required.filter((n) => !cached[n]);
    if (fallback && claudeDown() && !cached.claude) plan = codexUnavailable() ? [] : [fallback];
    if (builder !== undefined || !fallback) {
      const down = plan.map((n) => [n, unavailable(n)]).find(([, why]) => why);
      if (down) return { wait: `${down[0]} can't run (${down[1]})` };
    } else if (!plan.length && !cached.claude && !cached.codex) {
      return { wait: `claude can't run (${claudeDown()}) and codex can't stand in (${codexUnavailable()})` };
    }

    const sections = [];
    let cost = 0;
    step('checking out the code');
    const co = await io.checkout(H);
    try {
      const selfChangeFiles = new Set(self.filter((s) => SELF_CHANGE_RULES.has(s.rule)).map((s) => String(s.file)));
      const runOne = async (who) => {
        const nonce = makeNonce();
        const prompt = buildPrompt({ repo: `${OWNER}/${name}`, number, title: pr.title, body: pr.body, author: pr.user?.login, baseRef: B, headSha: H, files: files ?? [], diff: d.text, nonce, removed: co.removed, selfChange: self.length > 0, checkoutDir: co.dir, processImports: processModuleLines(d.text), needsJess: config.markerVersion === 5 });
        const timeoutMs = config.timeoutMinutes * 60_000;
        const work = await (deps.emptyWorkDir ?? emptyWorkDir)();
        let out;
        try {
          if (who === 'claude') {
            consume(job);
            const res = await deps.runClaude({ file: cli.path, args: buildArgs({ model: claudeModel(), effort: claudeEffort(), checkoutDir: co.dir }), cwd: work.dir, prompt, timeoutMs });
            out = res.spawnError ? { ok: false, couldntStart: true, reason: 'couldn\'t be started' } : res.timedOut ? { ok: false, reason: `timed out after ${config.timeoutMinutes} min` } : parseOutput(res.stdout);
          } else {
            const why = codexUnavailable();
            if (why) return { who, couldntStart: why };
            if (!takeCodexRun()) return { who, couldntStart: `the Codex daily cap (${config.codexDailyCap}) is reached` };
            const cx = deps.findCodex();
            const outDir = await (deps.emptyWorkDir ?? emptyWorkDir)();
            try {
              const lastMessageFile = path.join(outDir.dir, 'last-message.txt');
              const args = buildCodexArgs({ model: config.reviewers.codex.model, effort: config.reviewers.codex.effort, checkoutDir: co.dir, lastMessageFile });
              const res = await deps.runCodex({ file: cx.path, args, cwd: work.dir, prompt, timeoutMs, lastMessageFile });
              out = res.spawnError ? { ok: false, couldntStart: true, reason: 'couldn\'t be started' } : res.timedOut ? { ok: false, reason: `timed out after ${config.timeoutMinutes} min` } : parseCodexOutput({ stdout: res.stdout, lastMessage: res.lastMessage });
            } finally {
              await outDir.cleanup().catch(() => {});
            }
            if (out.ranCommand) {
              codexBreached = 'it ran a command that its read-only setup should have refused';
              log.error(`Codex ran a command while reviewing ${name}#${number}. Its review counts as a FAIL, and Codex is off until Strict Dad restarts. Check the Codex version and the sandbox (README, "Codex sandbox").`);
            }
          }
        } finally {
          await work.cleanup().catch(() => {});
        }
        if (out.couldntStart) return { who, couldntStart: out.reason };
        cost += out.cost ?? 0;
        const cliName = who === 'claude' ? 'the Claude Code CLI' : 'the Codex CLI';
        if (!out.ok) return { who, note: `The AI review didn't produce a verdict: ${cliName} ${String(out.reason).replace(/\.$/, '')}. Strict Dad only passes a well-formed verdict, so this counts as a fail.` };
        const result = parseVerdict(out.text, nonce, { fileExists: (rel) => deps.fileExists(co.dir, rel), selfChangeFiles, needsJessTag: config.markerVersion === 5 });
        if (!result.ok) return { who, note: `The AI review didn't produce a verdict: its answer couldn't be read: ${result.reason}. Strict Dad only passes a well-formed verdict, so this counts as a fail.` };
        if (forced.length) result.state = 'failure';
        return { who, result };
      };

      step('reviewing');
      let results = await Promise.all(plan.map(runOne));
      // Jess's PRs: Codex stands in only when Claude couldn't START. Nothing else switches.
      const c = results.find((r) => r.who === 'claude');
      if (fallback && c?.couldntStart && !cached.codex) {
        log.warn(`Claude couldn't start for ${name}#${number} (${c.couldntStart}); Codex reviews it instead.`);
        results = [...results, await runOne('codex')];
      }
      const got = { ...cached };
      for (const r of results) if (!r.couldntStart) got[r.who] = r;
      for (const n of ['claude', 'codex']) if (got[n]) sections.push({ name: n, result: got[n].result ?? null, note: got[n].note ?? null });
      const failed = sections.some((s) => !s.result || s.result.state !== 'success');
      const verdicts = Object.fromEntries(sections.map((s) => [s.name, s.result && s.result.state === 'success' ? 'pass' : 'fail']));
      if (!failed) {
        // Every review that ran passed. Is that every review this PR needs?
        const need = fallback ? [got.claude ? 'claude' : got.codex ? 'codex' : 'claude'] : required;
        const missing = need.filter((n) => !got[n]);
        if (missing.length) {
          const down = results.filter((r) => r.couldntStart).map((r) => `${r.who}: ${r.couldntStart}`).join('; ');
          for (const s of sections) cached[s.name] = got[s.name];
          passCache.set(cacheKey, cached);
          if (passCache.size > 200) passCache.delete(passCache.keys().next().value);
          return { wait: `${missing.join(' and ')} couldn't run yet${down ? ` (${down})` : ''}; ${sections.map((s) => s.name).join(' and ') || 'nothing'} passed so far` };
        }
      }
      passCache.delete(cacheKey);
      const judged = sections.some((s) => s.result);
      const verdict = failed ? 'fail' : 'pass';
      const pass = verdict === 'pass' && ciPass;
      const guard = sections.reduce((a, s) => a + (s.result?.selfChangeNotes ?? 0), 0);
      const guardNote = guard ? [`Strict Dad shows ${guard} finding(s) that only say the PR changes its own checks as info: that is already cireason=self-change, and Jess signs it off in IDM.`] : [];
      const body = renderCombined({ sections, sha: H, pass, ci: { pass: ciPass, reason: ciReason }, extra: [...forced, ...notes, ...guardNote], routing: routingNote, cost });
      const title = (n) => (n === 'claude' ? 'Claude' : 'Codex');
      const desc = verdict === 'pass' && cireason === 'self-change' ? 'AI passed; changes its own checks: Jess decides in IDM'
        : verdict === 'pass' ? `Passed: ${sections.map((s) => title(s.name)).join(' and ')} found no blocking issues`
          : `Failed: ${sections.filter((s) => verdicts[s.name] === 'fail').map((s) => `${title(s.name)} ${s.result ? statusDescription(s.result).replace(/^Failed: /, '') : 'gave no readable verdict'}`).join('; ')}`;
      return { verdict, judged, body, desc, cost, reviewers: reviewersString(verdicts), counts: countsString(sections.map((s) => ({ name: s.name, result: s.result }))) };
    } finally {
      await co.cleanup();
    }
  }

  const capped = () => state.reviewsToday + reserved.total >= config.dailyCap;
  const repoCapped = (name) => state.repoToday(name) + reservedFor(name) >= config.perRepoDailyCap;

  function pump() {
    // A ledger that can't be saved stops everything: signing without recording would fail open.
    if (paused || ledger.broken || isStopped(deps.stopped)) return;
    while (runs.size < limit && queue.length) {
      const active = [...runs.values()];
      // A change to Strict Dad itself runs alone: nothing starts next to it.
      if (active.some(isSelfRepo)) return;
      const busy = new Set(active.map(headKeyOf));
      const idx = queue.findIndex((j) => !busy.has(headKeyOf(j)) && (j.repost || (!capped() && !repoCapped(j.name))));
      if (idx === -1) return;
      // ...and it waits for the running ones to finish, with nothing new starting meanwhile.
      if (isSelfRepo(queue[idx]) && active.length) return;
      const [job] = queue.splice(idx, 1);
      launch(job);
    }
  }

  function launch(job) {
    job.startedAt = now();
    job.step = 'starting';
    if (!job.repost) reserve(job);
    runs.set(job.key, job);
    (job.repost ? repost(job) : review(job))
      .catch(async (err) => {
        // Infrastructure failure isn't a verdict: error status, nothing in the ledger, retry later.
        log.error(`Review of ${job.name}#${job.number} hit a problem: ${err.message}`);
        record(job, { state: 'error', reason: clip(err.message, 200) });
        if (job.pendingSet) {
          try {
            const gh = deps.gh();
            if (gh) await ioFor(gh, job).status('error', 'The reviewer hit a problem (not a verdict): it will try again');
          } catch { /* best effort */ }
        }
      })
      .finally(() => {
        release(job);
        runs.delete(job.key);
        setImmediate(pump);
      });
  }

  function record(job, fields) {
    state.record({ repo: job.name, ...(job.platform === 'forge' ? { platform: 'forge' } : {}), number: job.number, sha: job.head, base: job.base, title: clip(job.title, 120), agent: Boolean(job.agent), at: now(), durationMs: job.startedAt ? now() - job.startedAt : 0, ...fields });
  }

  async function review(job) {
    const gh = deps.gh();
    if (!gh) throw new Error('Not connected to GitHub.');
    const { name, number } = job;
    const step = (s) => { job.step = s; };
    const io = ioFor(gh, job);

    // 1. Freeze.
    step('reading the PR');
    const pr = await io.readPr();
    const H = pr?.head?.sha;
    const B = pr?.base?.ref;
    const BS = pr?.base?.sha;
    if (pr?.state !== 'open' || (pr.draft && !config.reviewDrafts)) { record(job, { state: 'skipped', reason: 'The PR closed or became a draft.' }); return; }
    if (!SHA.test(H ?? '') || !SHA.test(BS ?? '') || !BASE_RE.test(B ?? '')) throw new Error('The PR has an unexpected head, base or base SHA.');
    if (H !== job.head || B !== job.base) { record(job, { state: 'skipped', reason: 'The PR moved before its turn; the new commit gets its own review.' }); return; }
    const key = keyOf(name, number, H, B, io.domain);
    if (ledger.has(key) && !job.rereview) return;
    // A re-review keeps the earlier signed entry: with the same base SHA its AI verdict stands.
    const prev = job.rereview && ledger.has(key) ? ledger.final(key) : null;
    if (prev && prev.basesha === BS && !String(job.rereview).includes('pipeline')) { record(job, { state: 'skipped', reason: 'Nothing changed since the signed review.' }); return; }
    job.title = clip(pr.title, 120);

    const signingKey = deps.key();
    const claudeOn = config.reviewers?.claude?.enabled !== false;
    const cli = claudeOn ? deps.findClaude() : { error: 'The Claude reviewer is turned off in config.json (reviewers.claude.enabled).' };
    // Marker v4 (js-spec-idm#102): the routing rule decides who reviews. The builder comes from the
    // PR author's login as GitHub reports it, never from anything the PR says.
    const v4 = config.markerVersion >= 4; // 5 is everything 4 does, plus the signed counts
    const builder = v4 ? builderOf(pr.user?.login, config.builderLogins) : undefined;
    // v3 (today's behaviour): Claude is the only reviewer, so without it nothing can be reviewed. In
    // v4 a missing reviewer is decided at the AI step (a Codex fallback, or waiting), so that a CI
    // failure is still signed meanwhile.
    if (!signingKey || (!v4 && cli.error)) {
      await io.status('error', `Reviewer setup problem: ${signingKey ? 'Claude Code CLI not found' : 'no signing key'} (see the Strict Dad page)`);
      record(job, { state: 'error', reason: clip(signingKey ? cli.error : 'No signing key: see the terminal.', 200) });
      return;
    }
    const setStatus = (st, description, targetUrl) => io.status(st, description, targetUrl);
    await setStatus('pending', 'Strict Dad is reviewing this commit');
    job.pendingSet = true;

    // 2. Diff and files from the frozen pair, then re-check the PR.
    step('reading the diff');
    const change = await io.readChange({ pr, H, BS, B });
    if (change.wait) {
      // Forge only: its diff isn't from the frozen base SHA yet. Nothing is signed; look again later.
      notBefore.set(key, now() + TEMPORARY_RETRY_MS);
      waiting.set(key, { reason: change.wait, since: now() });
      await setStatus('pending', `Not reviewed yet: ${clip(change.wait, 110)}`);
      record(job, { state: 'waiting', reason: clip(change.wait, 200) });
      return;
    }
    const { files, d, inspect, tree, changes } = change;
    // Content keys stay "owner/name" on both platforms: a signed content fail counts everywhere.
    const contentK = contentKey(`${OWNER}/${name}`, tree, B);
    // Round 5 (C1): and the patch-id of the reviewed diff, so whitespace edits or a rebase onto a
    // no-op base commit don't buy a fresh AI roll. Can't be computed -> a crash (retried), never a skip.
    const contentKs = [contentK];
    if (!d.tooLarge && typeof d.text === 'string') {
      let pid;
      try { pid = await (deps.patchId ?? gitPatchId)(d.text); } catch (err) { throw new Error(`Couldn't compute the patch-id of the diff (${clip(err.message, 100)}).`); }
      if (pid !== EMPTY_PATCH_ID) contentKs.push(patchContentKey(`${OWNER}/${name}`, pid, B));
    }
    const again = await io.readPr();
    if (io.moved(again, { H, B, BS })) {
      await setStatus('error', 'The PR moved during the review (not a verdict): the new commit gets its own review');
      record(job, { state: 'skipped', reason: 'The PR moved during the review.' });
      return;
    }

    // 3. CI, verified from the workflow run itself.
    step('checking CI');
    let trusted = null;
    try { trusted = deps.trustedShas(); } catch (err) { log.warn(`Trusted pipeline list: ${err.message}`); }
    let ci = await io.verifyCi({ pr, H, trusted });
    if (!ci.pass && ci.missing) {
      // No run at all is only final once it has stayed missing for missingCiMinutes (also for retries).
      const seenKey = `${key}|${BS}`;
      if (!firstSeen.has(seenKey)) firstSeen.set(seenKey, now());
      if (now() - firstSeen.get(seenKey) < config.missingCiMinutes * 60_000) ci = { ...ci, temporary: true };
      else {
        // The outage ceiling counts from the first time this PR was seen without a run (by the
        // poller or here), so waiting in both places can't add up past outageWaitHours.
        const since = Math.min(firstSeen.get(seenKey), firstSeen.get(key) ?? Infinity);
        // GitHub Actions only: a Forge run doesn't depend on it.
        if (io.platform === 'github' && now() - since < outageWaitMs && await actionsOutage()) ci = { ...ci, temporary: true, reason: OUTAGE_REASON };
      }
    }

    // 4. Changes to its own checks.
    let self;
    try {
      const parse = (t) => (t === null ? null : JSON.parse(t));
      const basePkg = parse(await io.raw('package.json', BS));
      const headPkg = parse(await io.raw('package.json', H));
      self = selfChangeFindings({ changes, basePkg, headPkg });
    } catch (err) {
      if (io.apiError(err)) {
        // GitHub (or Forge) couldn't be asked: not a verdict.
        self = [];
        ci = { pass: false, temporary: true, reason: `couldn't read package.json (${clip(err.message, 80)})`, wf: 'none' };
      } else {
        self = [{ file: 'package.json', message: `package.json isn't valid JSON, so the test scripts can't be checked (${clip(err.message, 80)})` }];
      }
    }

    // Temporary conditions are never signed: still running, cancelled, any GitHub API problem, an
    // unreadable trusted-pipeline.json, a pipeline version not (yet) in it. Say why on the
    // status, record nothing, and look again later.
    if (!ci.pass && ci.temporary) {
      notBefore.set(key, now() + TEMPORARY_RETRY_MS);
      waiting.set(key, { reason: ci.reason, since: now() });
      await setStatus('pending', `Not reviewed yet: ${clip(ci.reason, 110)}`);
      record(job, { state: 'waiting', reason: clip(ci.reason, 200) });
      return;
    }
    // cireason: none = CI green and bound; self-change = CI green and bound, and the only problem
    // is that the PR touches its own checks (or this is js-spec-strict-dad itself); failed = any
    // real CI failure. ci=pass if and only if cireason=none.
    const selfRepo = name === 'js-spec-strict-dad';
    const cireason = !ci.pass ? 'failed' : (self.length || selfRepo) ? 'self-change' : 'none';
    const ciPass = cireason === 'none';
    const selfNames = [...self.slice(0, 5).map((s) => clip(s.file, 80)), ...(selfRepo ? ['the pipeline repo itself'] : [])].join(', ');
    const ciReason = cireason === 'failed' ? ci.reason : cireason === 'self-change' ? `${SELF_CHECK_MESSAGE} (${selfNames})` : '';
    const wf = ci.pass ? ci.wf : 'none';

    // 5. The AI review. Its verdict is independent of self-change: Strict Dad doesn't force a fail
    // for touching sensitive paths; Jess decides those in IDM.
    let verdict = 'fail';
    // v4: which AI reviewers ran and what each said ('none' when no AI ran).
    let reviewers = 'none';
    // Not reviewed yet (v4): a required reviewer couldn't start. Nothing is signed; retried in 5 min.
    const waitFor = async (why) => {
      notBefore.set(key, now() + TEMPORARY_RETRY_MS);
      waiting.set(key, { reason: why, since: now() });
      await setStatus('pending', `Not reviewed yet: ${clip(why, 110)}`);
      record(job, { state: 'waiting', reason: clip(why, 200) });
    };
    // A re-sign (same commit and base SHA) keeps the format its AI verdict was made in. An entry
    // from before v4 has no reviewers, so it is re-signed as v3: that verdict is final for this
    // commit and base (the ledger refuses a change), and v4 couldn't truthfully say which reviewers
    // ran. IDM reads a v3 pass as Claude alone and accepts it only while acceptMarkerV3 is on; after
    // that, a new push gets every review the PR needs. A v4 entry carries its reviewers over.
    // Marker v5 (js-spec-idm#134), the same rule: a v4 entry is re-signed as v4 even with
    // markerVersion 5 (its counts were never signed), and a v5 entry carries its reviewers, counts
    // and forced over unchanged. Never at an older version than it was signed at: that waits below.
    const resign = prev && prev.basesha === BS ? prev : null;
    const version = resign ? versionOf(resign) : config.markerVersion;
    const signV4 = version >= 4;
    // v5: each reviewer's finding counts, from the parsed verdicts only (dualReview), or 'none' when no AI ran.
    let counts = 'none';
    // Round 5 (C2): content (tree + patch-id) is marked only when it was judged: an inspection
    // failure or a verdict from the AI. A CI-only fail stays keyed by head in the ledger.
    let judged = false;
    let body;
    let desc;
    let cost = 0;
    const forced = [];
    if (markerInjection(d.text) || markerInjection(pr.title) || markerInjection(pr.body)) forced.push('This PR contains Strict Dad verdict markers. That only happens when someone tries to plant a verdict for the AI reviewer (prompt injection), so it fails.');
    const notes = self.map((s) => `${clip(s.file, 120)}: ${clip(s.message, 200)}`);

    if (prev && prev.basesha === BS) {
      // Same commit, same base SHA, a newer attested pipeline (or the signed one retired): the
      // diff the AI judged is unchanged, so its verdict stands. Only the CI fields are re-signed.
      verdict = prev.verdict;
      reviewers = reviewersOf(prev) ?? 'none';
      counts = countsOf(prev) ?? 'none';
      body = renderNotice({ sha: H, title: `re-signed for a newer pipeline run (the AI verdict "${prev.verdict}" stands)`, lines: [`Same commit and same base (${BS.slice(0, 12)}): the earlier AI review stands${prev.url ? ` (${prev.url})` : ''}.`, cireason === 'failed' ? `Strict Dad's CI check now: ${ci.reason}.` : `Strict Dad's CI is verified again for the pipeline at ${wf.slice(0, 12)}${cireason === 'self-change' ? `; ${ciReason}` : ''}.`] });
      desc = verdict === 'pass' && ciPass ? 'Passed (re-signed for a newer pipeline run)' : verdict === 'pass' && cireason === 'self-change' ? 'AI passed; changes its own checks: Jess decides in IDM' : 'Failed (re-signed for a newer pipeline run; see the review)';
    } else if (inspect.length) {
      judged = true;
      body = renderNotice({ sha: H, title: 'couldn\'t check every file, so it fails', lines: [...inspect, 'Anything Strict Dad can\'t read counts as a fail. This result is final for this commit: push a smaller change.'] });
      desc = 'Failed: not every file could be checked (see the review)';
    } else if (cireason === 'failed') {
      body = renderNotice({ sha: H, title: 'CI failed, so it fails', lines: [`Strict Dad's CI check: ${ci.reason}.`, 'Without a verified, green Strict Dad pipeline for this exact commit and base, the AI review isn\'t run. This result is final for this commit: push again.'] });
      desc = 'Failed: Strict Dad CI failed or isn\'t bound to this PR';
    } else if (ledger.hasContentFail(contentKs)) {
      judged = true;
      // V4-4: the same files against the same base already got a signed fail (under another head
      // or PR). Asking the AI again until it says PASS isn't allowed: Jess can clear it on the PC.
      body = renderNotice({ sha: H, title: 'this exact content already failed', lines: ['The same files (same tree), or the same change (same patch-id, whatever the whitespace or base commit), against the same base already got a signed fail. A new commit or PR with that content can\'t be reviewed again until Jess clears that result on the PC.'] });
      desc = 'Failed: identical content already has a signed fail';
    } else if (v4) {
      const r = await dualReview({ job, io, pr, cli, builder, key, BS, H, B, files, d, self, forced, notes, ciPass, ciReason, cireason, step });
      if (r.wait) { await waitFor(r.wait); return; }
      ({ verdict, judged, body, desc, cost, reviewers, counts } = r);
    } else {
      step('checking out the code');
      const co = await io.checkout(H);
      try {
        const nonce = makeNonce();
        const prompt = buildPrompt({ repo: `${OWNER}/${name}`, number, title: pr.title, body: pr.body, author: pr.user?.login, baseRef: B, headSha: H, files: files ?? [], diff: d.text, nonce, removed: co.removed, selfChange: self.length > 0, checkoutDir: co.dir, processImports: processModuleLines(d.text) });
        step('reviewing');
        consume(job);
        // The CLI runs in an empty folder, never in the PR's files (final round, item 6).
        const work = await (deps.emptyWorkDir ?? emptyWorkDir)();
        let res;
        try {
          res = await deps.runClaude({ file: cli.path, args: buildArgs({ model: claudeModel(), effort: claudeEffort(), checkoutDir: co.dir }), cwd: work.dir, prompt, timeoutMs: config.timeoutMinutes * 60_000 });
        } finally {
          await work.cleanup().catch(() => {});
        }
        const out = res.timedOut ? { ok: false, reason: `timed out after ${config.timeoutMinutes} min` } : parseOutput(res.stdout);
        // The self-change guard only trusts Strict Dad's own detection for which files qualify.
        const selfChangeFiles = new Set(self.filter((s) => SELF_CHANGE_RULES.has(s.rule)).map((s) => String(s.file)));
        const result = out.ok ? parseVerdict(out.text, nonce, { fileExists: (rel) => deps.fileExists(co.dir, rel), selfChangeFiles }) : null;
        cost = out.cost ?? 0;
        if (!out.ok || !result.ok) {
          const why = !out.ok ? `the Claude Code CLI ${out.reason.replace(/\.$/, '')}` : `its answer couldn't be read: ${result.reason}`;
          body = renderNotice({ sha: H, title: 'AI review failed, so it fails', lines: [`The AI review didn't produce a verdict: ${why}.`, 'Strict Dad only passes a well-formed, signed verdict, so this counts as a fail. This result is final for this commit.', ...forced] });
          desc = 'Failed: the AI review produced no readable verdict';
        } else {
          judged = true;
          if (forced.length) result.state = 'failure';
          verdict = result.state === 'success' ? 'pass' : 'fail';
          const guardNote = result.selfChangeNotes ? [`Strict Dad shows ${result.selfChangeNotes} finding(s) that only say the PR changes its own checks as info: that is already cireason=self-change, and Jess signs it off in IDM.`] : [];
          body = renderReview({ result, sha: H, extra: [...forced, ...notes, ...guardNote], cost, ci: { pass: ciPass, reason: ciReason } });
          desc = verdict === 'pass' && cireason === 'self-change' ? 'AI passed; changes its own checks: Jess decides in IDM'
            : verdict === 'fail' && forced.length && !result.counts.critical && !result.counts.high ? 'Failed: Strict Dad\'s own checks (see the review)' : statusDescription(result);
        }
      } finally {
        await co.cleanup();
      }
    }

    // Sign, RECORD, then post. The ledger holds the exact signed comment until GitHub has it, so a
    // failed post is re-sent later and the commit is never reviewed (or re-rolled) twice.
    step('signing');
    const ciWord = ciPass ? 'pass' : 'fail';
    // A review is never re-signed at an older marker version (js-spec-idm#97, #134): with
    // markerVersion rolled back, a v4 re-sign as v3 would drop its reviewers (IDM would read a v3 pass
    // as Claude alone), and a v5 re-sign as v4 or v3 its signed counts. The ledger refuses it too;
    // here it waits with a reason instead of failing the job.
    if (resign && config.markerVersion < version) {
      await waitFor(`this commit was signed at marker v${version}, and markerVersion is now ${config.markerVersion}; set it back to ${version} to re-sign it`);
      return;
    }
    // A v4 or v5 pass that breaks the routing rule is never produced (IDM would refuse it anyway).
    if (signV4 && verdict === 'pass' && !satisfiesRouting(builder, reviewers)) {
      await waitFor(`the reviews so far (${reviewers}) don't meet the routing rule for a PR built by ${builder ?? 'Jess or anyone else'}`);
      return;
    }
    // forced (v5): Strict Dad's own injection check found planted verdict markers and the verdict is
    // fail. A re-sign carries the signed value over (its verdict stands). A forced fail always says
    // so first on its status, at every marker version, so it never reads like a plain "Failed: 1 high".
    const forcedFlag = resign && version === 5 ? forcedOf(resign) : (forced.length && verdict === 'fail' ? 1 : 0);
    if (verdict === 'fail' && (forcedFlag === 1 || forced.length)) desc = forcedDescription(desc);
    const v5 = version === 5 ? { counts, forced: forcedFlag } : {};
    refuseWhileStopped(deps.stopped); // a stop during the review: nothing is signed, and it's tried again after the restart
    const marker = makeMarker({ key: signingKey, domain: io.domain, repo: `${OWNER}/${name}`, pr: number, head: H, base: B, basesha: BS, verdict, ci: ciWord, cireason, wf, version, ...(signV4 ? { reviewers } : {}), ...v5 });
    ledger.record(key, { verdict, ci: ciWord, cireason, wf, basesha: BS, version, reviewers: signV4 ? reviewers : null, ...v5, posted: false, body: fitBody(body, marker), desc, content: judged ? contentKs : null });
    record(job, { state: verdict === 'pass' && ciPass ? 'success' : 'failure', verdict, ci: ciWord, cireason, ...(signV4 ? { reviewers } : {}), cost, reason: verdict === 'pass' && ciPass ? null : clip(desc, 140) });
    await postSigned(io, job, key);
  }

  /** Posts the signed comment stored in the ledger, marks it posted, sets the final status. */
  async function postSigned(io, job, key) {
    const entry = ledger.final(key);
    if (!entry || entry.posted !== false || typeof entry.body !== 'string') return;
    job.step = 'posting';
    const url = await io.postReview(entry.body);
    const desc = entry.desc;
    ledger.markPosted(key, url ?? null);
    await io.status(entry.result === 'pass' ? 'success' : 'failure', desc ?? (entry.result === 'pass' ? 'Passed' : 'Failed'), url ?? undefined);
    const recent = state.recent.find((r) => r.repo === job.name && (r.platform ?? null) === (job.platform === 'forge' ? 'forge' : null) && r.number === job.number && r.sha === job.head && !r.url);
    if (recent) { recent.url = url ?? null; state.save(); }
  }

  /** A comment that was signed earlier but never reached GitHub (or Forge): post exactly that, nothing new. */
  async function repost(job) {
    const gh = deps.gh();
    if (!gh) throw new Error('Not connected to GitHub.');
    await postSigned(ioFor(gh, job), job, job.key);
    record(job, { state: ledger.final(job.key)?.result === 'pass' ? 'success' : 'failure', reason: 're-posted the signed review', url: ledger.final(job.key)?.url ?? null });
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
    /**
     * "Review next" (Jess, on the PC status page): moves ONE queued PR to the front of the queue.
     * It only changes the order. It never stops or skips a running review, and the next start is
     * still pump()'s, as for any job: within `concurrency`, under the caps, one per head, a
     * Strict Dad change alone. Audited in data/ledger-audit.log (who, when, which, from where in
     * the queue); if that line can't be written, nothing moves.
     * -> { ok: true, moved } | { ok: false, reason: 'bad-request' | 'running' | 'not-queued' | 'audit-failed' }
     */
    reviewNext({ name, number, head, base, platform } = {}, { who = 'local page' } = {}) {
      if (!isAllowedRepo(OWNER, name) || !Number.isSafeInteger(number) || !SHA.test(head ?? '') || !BASE_RE.test(base ?? '')) return { ok: false, reason: 'bad-request' };
      const domain = domainFor(platform, name);
      if (domain === false) return { ok: false, reason: 'bad-request' };
      const key = keyOf(name, number, head, base, domain);
      const idx = queue.findIndex((j) => j.key === key);
      if (idx === -1) return { ok: false, reason: runs.has(key) ? 'running' : 'not-queued' };
      if (idx > 0) {
        try {
          ledger.audit('review-next', { who, key, from: idx + 1, to: 1, running: runs.size, concurrency: limit });
        } catch (err) {
          log.warn(`Review next: the audit log couldn't be written (${err.message}); nothing moved.`);
          return { ok: false, reason: 'audit-failed' };
        }
        const [job] = queue.splice(idx, 1);
        queue.unshift(job);
      }
      pump();
      return { ok: true, moved: idx > 0 };
    },
    /** Queue one (head, base) again after an error. A signed result is final: use the ledger clear. */
    retry({ name, number, head, base, platform }) {
      if (!isAllowedRepo(OWNER, name) || !Number.isSafeInteger(number) || !SHA.test(head ?? '') || !BASE_RE.test(base ?? '')) return false;
      const domain = domainFor(platform, name);
      if (domain === false) return false;
      const key = keyOf(name, number, head, base, domain);
      if (ledger.has(key)) return false;
      // The review itself still waits for CI (a running or missing pipeline is never signed early).
      notBefore.delete(key);
      const ok = enqueue({ key, ...(domain ? { platform: 'forge' } : {}), name, number, head, base, title: '', agent: false, queuedAt: now() });
      pump();
      return ok;
    },
    snapshot() {
      const view = (r) => ({ repo: r.name, platform: r.platform === 'forge' ? 'forge' : 'github', number: r.number, sha: r.head, base: r.base, title: r.title, agent: r.agent, startedAt: r.startedAt, step: r.step });
      const active = [...runs.values()];
      return {
        paused,
        stopped: isStopped(deps.stopped),
        ledgerBroken: ledger.broken ?? null,
        capped: capped(),
        reviewsToday: state.reviewsToday,
        dailyCap: config.dailyCap,
        codexToday: state.codexToday ?? 0,
        codexDailyCap: config.codexDailyCap ?? 0,
        codexOff: codexBreached,
        perRepoDailyCap: config.perRepoDailyCap,
        queue: queue.map((j) => ({ repo: j.name, platform: j.platform === 'forge' ? 'forge' : 'github', number: j.number, sha: j.head, base: j.base, title: j.title, agent: j.agent, queuedAt: j.queuedAt })),
        waiting: [...waiting.entries()].slice(0, 50).map(([k, w]) => ({ key: k, reason: w.reason, since: w.since })),
        running: active.length ? view(active[0]) : null, // the oldest (kept for older readers)
        runningAll: active.map(view),
        concurrency: limit,
        reserved: reserved.total,
        recent: state.recent.slice(0, 30),
        lastPoll,
        pollSeconds: config.pollSeconds,
        forge: fDomain ? { url: config.forge.url, repos: [...config.forge.repos], postStatus: config.forge.postStatus === true } : null,
      };
    },
    /** Counts only, for the hub. */
    counts() {
      const today = new Date(now()).toDateString();
      const todays = state.recent.filter((r) => new Date(r.at).toDateString() === today);
      return {
        queued: queue.length + runs.size,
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
