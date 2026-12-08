// The reviewer's Forge side (F5-b): how one pull request on Forge (Jess's Forgejo on this PC) is
// read, checked out and answered. lib/reviewer.mjs runs the same review for both platforms; this
// file is everything that differs on Forge. Nothing here is used for a GitHub repo.
//
// Reads (as the jsspec-strict-dad Forge account, through lib/forge.mjs):
//   the PR               GET /repos/{o}/{r}/pulls/{n}
//   the diff             GET /repos/{o}/{r}/pulls/{n}.diff     (frozen: see readForgeChange)
//   the changed files    GET /repos/{o}/{r}/pulls/{n}/files    (a cross-check of the diff)
//   the head's tree      GET /repos/{o}/{r}/git/commits/{H}
//   package.json         raw, at the base SHA and the head SHA only
//   CI                   checks/forge-ci.mjs (shared with IDM)
// Writes: the signed review as ONE PR comment, and the strict-dad/ai-review status only when Jess
// set forge.postStatus (off by default: it needs Write on the repo, which F5 doesn't give).
//
// The answer shapes below were read in Forgejo's source but not yet seen on our Forge
// (UNCONFIRMED): each one is a small function here and an item on the pilot checklist in
// js-spec-forge's docs/f5-strict-dad.md. Anything that doesn't fit throws: an error status and a
// retry, never a verdict. Only git's own diff format is parsed for what a commit changes.

import { OWNER } from './writeguard.mjs';
import { buildForgeComment, buildForgeStatus } from './forgewrite.mjs';
import { TEXT_EXT, isJsPath } from '../checks/security.mjs';

const SHA = /^[0-9a-f]{40}$/;
export const FORGE_FILE_CAP = 300; // the same cap as GitHub's compare, so both platforms fail alike
const lower = (s) => String(s ?? '').toLowerCase();

// ---------------------------------------------------------------- Forge's answer shapes (UNCONFIRMED)

/**
 * A Forgejo pull request in the names the reviewer uses (GitHub's). Pieces that are missing stay
 * missing, so the reviewer's own checks refuse the PR. merge_base: the commit Forge diffs from.
 */
export function forgePr(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const side = (s) => ({ sha: s?.sha, ref: s?.ref, repo: { full_name: s?.repo?.full_name } });
  return {
    number: raw.number, state: raw.state, merged: raw.merged === true, draft: raw.draft === true,
    title: raw.title, body: raw.body, user: { login: raw.user?.login }, labels: Array.isArray(raw.labels) ? raw.labels : [],
    head: side(raw.head), base: side(raw.base), mergeBase: raw.merge_base,
  };
}

/** Is this Forge PR from the repo itself (not a fork), into it? Both names must be there and right. */
export const forgeSameRepo = (pr, name) => typeof pr?.head?.repo?.full_name === 'string' && typeof pr?.base?.repo?.full_name === 'string'
  && lower(pr.head.repo.full_name) === lower(`${OWNER}/${name}`) && lower(pr.base.repo.full_name) === lower(`${OWNER}/${name}`);

/** The tree of a commit as GET .../git/commits/{sha} gives it: Forgejo nests it under "commit". */
export const forgeTreeSha = (c) => (SHA.test(c?.commit?.tree?.sha ?? '') ? c.commit.tree.sha : null);

/** One entry of GET .../pulls/{n}/files, or throws when Forge's shape isn't the one expected. */
export function forgeChangedFile(x) {
  if (!x || typeof x.filename !== 'string' || !x.filename) throw new Error('Forge\'s list of changed files has an unexpected shape.');
  return { filename: x.filename, previous_filename: typeof x.previous_filename === 'string' ? x.previous_filename : undefined, status: typeof x.status === 'string' ? x.status : 'changed', additions: Number(x.additions) || 0, deletions: Number(x.deletions) || 0 };
}

// ---------------------------------------------------------------- git's diff format

/** A path as git prints it: plain, or C-quoted ("a/\303\244.txt") for unusual characters. */
export function gitPath(s) {
  if (typeof s !== 'string') return null;
  if (!s.startsWith('"')) return s;
  if (!s.endsWith('"') || s.length < 2) return null;
  const bytes = [];
  const body = s.slice(1, -1);
  const simple = { n: 10, t: 9, r: 13, '"': 34, '\\': 92, a: 7, b: 8, f: 12, v: 11 };
  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i];
    if (ch !== '\\') { bytes.push(...Buffer.from(ch, 'utf8')); continue; }
    const next = body[i + 1];
    if (/[0-7]/.test(next ?? '')) { bytes.push(parseInt(body.slice(i + 1, i + 4), 8)); i += 3; continue; }
    if (!Object.hasOwn(simple, next)) return null;
    bytes.push(simple[next]);
    i += 1;
  }
  return Buffer.from(bytes).toString('utf8');
}
const strip = (p, prefix) => (typeof p === 'string' && p.startsWith(prefix) ? p.slice(prefix.length) : null);

/** The two paths of a "diff --git a/X b/Y" line (null when they can't be told apart). */
function headerPaths(rest) {
  if (rest.startsWith('"')) {
    const m = /^("(?:[^"\\]|\\.)*") ("(?:[^"\\]|\\.)*"|b\/.*)$/.exec(rest);
    if (m) return [strip(gitPath(m[1]), 'a/'), strip(gitPath(m[2]), 'b/')];
    return [null, null];
  }
  // Unquoted: "a/X b/X" for the same path; otherwise ---/+++ or rename lines say which is which.
  if ((rest.length - 5) % 2 === 0) {
    const half = (rest.length - 5) / 2;
    const a = rest.slice(2, 2 + half);
    if (rest.slice(0, 2) === 'a/' && rest.slice(2 + half, 5 + half) === ' b/' && rest.slice(5 + half) === a) return [a, a];
  }
  return [null, null];
}

/**
 * Every file in a unified git diff: { path, from, deleted, binary, mode } (mode: the file's mode at
 * the head as git printed it, or null when git didn't say, as for a pure rename).
 */
export function diffEntries(text) {
  const out = [];
  let cur = null;
  for (const line of String(text ?? '').split('\n')) {
    if (line.startsWith('diff --git ')) {
      const [a, b] = headerPaths(line.slice('diff --git '.length));
      cur = { path: b, from: a, deleted: false, binary: false, mode: null };
      out.push(cur);
      continue;
    }
    if (!cur) continue;
    if (line.startsWith('@@')) { cur = null; continue; } // the hunks: nothing more about the file
    let m;
    if ((m = /^new file mode (\d{6})$/.exec(line))) cur.mode = m[1];
    else if ((m = /^deleted file mode (\d{6})$/.exec(line))) { cur.deleted = true; cur.mode = m[1]; }
    else if ((m = /^new mode (\d{6})$/.exec(line))) cur.mode = m[1];
    else if ((m = /^index [0-9a-f]+\.\.[0-9a-f]+ (\d{6})$/.exec(line))) cur.mode ??= m[1];
    else if ((m = /^(?:rename|copy) from (.+)$/.exec(line))) cur.from = gitPath(m[1]);
    else if ((m = /^(?:rename|copy) to (.+)$/.exec(line))) cur.path = gitPath(m[1]);
    else if (line.startsWith('--- ')) { const p = strip(gitPath(line.slice(4)), 'a/'); if (p) cur.from = p; }
    else if (line.startsWith('+++ ')) { const p = strip(gitPath(line.slice(4)), 'b/'); if (p) cur.path = p; else if (line.slice(4) === '/dev/null') cur.path = cur.path ?? cur.from; }
    else if (/^Binary files .* differ$/.test(line) || line === 'GIT binary patch') cur.binary = true;
  }
  for (const e of out) {
    if (e.deleted && !e.path) e.path = e.from;
    if (!e.from) e.from = e.path;
  }
  return out;
}

/** What the security rules need about each changed file. A mode git didn't print counts as executable (Jess decides). */
export const forgeChanges = (entries) => entries.filter((e) => e.path).map((e) => ({
  path: e.path, from: e.from && e.from !== e.path ? e.from : undefined, deleted: e.deleted, mode: e.deleted ? undefined : (e.mode ?? '100755'),
}));

/** Things that couldn't be inspected, like inspectionProblems() for GitHub. Empty = everything was readable. */
export function forgeInspectionProblems(files, entries, diff, { maxDiffKB }) {
  const out = [];
  if (files.length >= FORGE_FILE_CAP) out.push(`The PR touches ${files.length}+ files; Strict Dad checks at most ${FORGE_FILE_CAP}, as on GitHub. Split it.`);
  if (!diff || diff.tooLarge) {
    out.push(`The diff is ${diff?.bytes ? `${Math.round(diff.bytes / 1024)} KB+` : 'too big for Forge to send'}; the limit is ${maxDiffKB} KB. Split the PR.`);
    return out;
  }
  const byPath = new Map();
  for (const e of entries) {
    if (!e.path) { out.push('A file in the diff has a name Strict Dad couldn\'t read, so not every file could be checked.'); continue; }
    byPath.set(e.path, e);
  }
  const listed = new Set(files.map((f) => f.filename));
  const unreadable = files.filter((f) => {
    const e = byPath.get(f.filename);
    if (!e) return true;
    return e.binary && (TEXT_EXT.test(f.filename) || isJsPath(f.filename));
  });
  for (const f of unreadable.slice(0, 10)) out.push(`${String(f.filename).slice(0, 200)} is a text file but Forge gave no readable diff for it.`);
  if (unreadable.length > 10) out.push(`...and ${unreadable.length - 10} more like it.`);
  const extra = [...byPath.keys()].filter((p) => !listed.has(p));
  if (extra.length) out.push(`Forge's file list doesn't include ${extra.slice(0, 3).map((p) => p.slice(0, 120)).join(', ')}${extra.length > 3 ? ` and ${extra.length - 3} more` : ''}, so the two don't agree.`);
  return out;
}

// ---------------------------------------------------------------- reading one PR

/**
 * The frozen change of a Forge PR: the diff from its merge base, which must be the base head
 * (BS) the reviewer froze. Forge diffs a PR from its merge base; when that is BS, the diff is
 * exactly BS...H. -> { files, d, inspect, tree, changes } or { wait: reason } (nothing signed).
 */
export async function readForgeChange(forge, { name, number, H, BS, B, pr, maxDiffKB }) {
  if (pr.mergeBase !== BS) return { wait: `Forge's merge base for this PR isn't the current ${B} head yet (if ${B} moved, update the branch on Forge)` };
  const base = `/repos/${OWNER}/${name}`;
  const d = await forge.diff(`${base}/pulls/${number}.diff`, maxDiffKB * 1024);
  let files;
  let tooMany = false;
  try {
    files = (await forge.getAll(`${base}/pulls/${number}/files`, { maxPages: Math.ceil(FORGE_FILE_CAP / 50) + 1 })).map(forgeChangedFile);
  } catch (err) {
    if (err?.tooManyPages !== true) throw err;
    tooMany = true;
    files = [];
  }
  const entries = d.tooLarge ? [] : diffEntries(d.text);
  const inspect = tooMany ? [`The PR touches more than ${FORGE_FILE_CAP} files; Strict Dad checks at most ${FORGE_FILE_CAP}, as on GitHub. Split it.`] : forgeInspectionProblems(files, entries, d, { maxDiffKB });
  const tree = forgeTreeSha(await forge.get(`${base}/git/commits/${H}?stat=false&verification=false&files=false`));
  if (!tree) throw new Error('Forge sent no tree for the head commit.');
  const changes = d.tooLarge ? files.map((f) => ({ path: f.filename, from: f.previous_filename, deleted: false, mode: '100755' })) : forgeChanges(entries);
  return { files, d, inspect, tree, changes };
}

/** Did the PR move while it was being read? On Forge the base SHA and merge base must stay too. */
export const forgeMoved = (again, { H, B, BS }) => again?.head?.sha !== H || again?.base?.ref !== B || again?.base?.sha !== BS || again?.mergeBase !== BS;

// ---------------------------------------------------------------- checkout and answers

/** Where git fetches a Forge commit from, and the header that signs it in (never in the URL). */
export function forgeRemote(url, name, token) {
  if (typeof url !== 'string' || !/^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/.test(url)) throw new Error('Forge must be http://127.0.0.1:<port>.');
  if (typeof token !== 'string' || !/^[0-9a-f]{40}$/.test(token)) throw new Error('No Forge token.');
  return Object.freeze({
    url: `${url}/${OWNER}/${name}.git`,
    headerKey: `http.${url}/.extraheader`,
    header: `AUTHORIZATION: basic ${Buffer.from(`jsspec-strict-dad:${token}`, 'utf8').toString('base64')}`,
  });
}

/** The link Forge gave for the posted comment, only when it is a page of this Forge. */
export const forgeLink = (url, forgeUrl) => (typeof url === 'string' && url.length <= 400 && url.startsWith(`${forgeUrl}/`) ? url : null);

/** Posts the signed review as one comment, and the status only when Jess switched it on. -> its link */
export async function postForgeReview(forge, { name, number, body, forgeUrl }) {
  const r = await forge.write(buildForgeComment({ name, number, body }));
  return forgeLink(r?.html_url, forgeUrl);
}

export async function setForgeStatus(forge, { name, sha, state, description, postStatus }) {
  if (postStatus !== true) return false;
  await forge.write(buildForgeStatus({ name, sha, state, description }));
  return true;
}
