// The only things the reviewer may ever write to Forge (F5), and where. Pure, no I/O, like
// lib/writeguard.mjs for GitHub:
//
//   comment -> POST /repos/Jessplayz2021/{repo}/issues/{n}/comments   the signed review, nothing else
//   status  -> POST /repos/Jessplayz2021/{repo}/statuses/{sha}        context strict-dad/ai-review only
//
// The status is optional: posting one needs Write on the repo, and the design gives the Strict Dad
// Forge account Read only (statuses are hints for people; IDM reads the signed comment). The Forge
// client refuses any write whose path doesn't match FORGE_WRITE_PATHS.

import { OWNER, CONTEXT, STATES, MAX_REVIEW_CHARS, WriteRefused, isAllowedRepo } from './writeguard.mjs';

const SHA = /^[0-9a-f]{40}$/;
const BAD_CHARS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;
const REPO_PART = '(?:js-spec-[A-Za-z0-9._-]{1,90}|JSspec-portfolio)';

const repoPath = (name) => {
  if (!isAllowedRepo(OWNER, name)) throw new WriteRefused(`Refused: ${OWNER}/${name} isn't a JS Spec repo the reviewer may write to.`);
  return `/repos/${OWNER}/${name}`;
};

export function buildForgeComment({ name, number, body }) {
  const base = repoPath(name);
  if (!Number.isSafeInteger(number) || number < 1) throw new WriteRefused('Refused: bad pull request number.');
  if (typeof body !== 'string' || !body.trim()) throw new WriteRefused('Refused: empty review.');
  if (body.length > MAX_REVIEW_CHARS) throw new WriteRefused('Refused: review too long.');
  return Object.freeze({ method: 'POST', path: `${base}/issues/${number}/comments`, body: { body: body.replace(BAD_CHARS, ' ') } });
}

export function buildForgeStatus({ name, sha, state, description }) {
  const base = repoPath(name);
  if (typeof sha !== 'string' || !SHA.test(sha)) throw new WriteRefused('Refused: bad commit SHA.');
  if (!STATES.includes(state)) throw new WriteRefused(`Refused: unknown status state "${state}".`);
  const desc = String(description ?? '').replace(BAD_CHARS, ' ').replace(/\s+/g, ' ').trim().slice(0, 140);
  return Object.freeze({ method: 'POST', path: `${base}/statuses/${sha}`, body: { state, context: CONTEXT, description: desc } });
}

export const FORGE_WRITE_PATHS = Object.freeze([
  new RegExp(`^/repos/${OWNER}/${REPO_PART}/issues/[1-9]\\d{0,9}/comments$`),
  new RegExp(`^/repos/${OWNER}/${REPO_PART}/statuses/[0-9a-f]{40}$`),
]);

/** The Forge client's last check before sending anything that isn't a GET. */
export function assertForgeWritable(req) {
  if (!req || req.method !== 'POST') throw new WriteRefused('Refused: the reviewer only ever POSTs.');
  if (!FORGE_WRITE_PATHS.some((re) => re.test(req.path))) throw new WriteRefused('Refused: not a review comment or status path.');
  if (/\/js-spec-ideas\//i.test(req.path)) throw new WriteRefused('Refused: js-spec-ideas is intake only.');
  const keys = Object.keys(req.body ?? {}).sort().join(',');
  if (req.path.endsWith('/comments') && keys !== 'body') throw new WriteRefused('Refused: a comment is a body only.');
  if (req.path.includes('/statuses/') && (req.body?.context !== CONTEXT || 'target_url' in req.body)) throw new WriteRefused(`Refused: the reviewer only sets ${CONTEXT}.`);
  return true;
}
