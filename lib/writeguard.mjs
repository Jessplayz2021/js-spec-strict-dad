// The only two things the reviewer can ever write to GitHub, and where.
//
// Pure functions, no I/O. Every write is built here from checked parts:
//
//   status -> POST /repos/Jessplayz2021/{repo}/statuses/{sha}   context strict-dad/ai-review only
//   review -> POST /repos/Jessplayz2021/{repo}/pulls/{n}/reviews event COMMENT only
//
// {repo} must be a js-spec-* repo or JSspec-portfolio (never js-spec-ideas, the public intake
// repo). The GitHub client refuses any write whose path doesn't match WRITE_PATHS, so even a
// bug elsewhere can't post anywhere else. A test pins all of this.

export const OWNER = 'Jessplayz2021';
export const CONTEXT = 'strict-dad/ai-review';
export const STATES = Object.freeze(['pending', 'success', 'failure', 'error']);
export const MAX_REVIEW_CHARS = 60_000; // GitHub's limit is 65,536
const REPO = /^(?:js-spec-[A-Za-z0-9._-]{1,90}|JSspec-portfolio)$/;
const NEVER = new Set(['js-spec-ideas']);
const SHA = /^[0-9a-f]{40}$/;
const BAD_CHARS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;

export class WriteRefused extends Error {
  constructor(message) {
    super(message);
    this.name = 'WriteRefused';
  }
}

export function isAllowedRepo(owner, name) {
  return typeof owner === 'string' && owner.toLowerCase() === OWNER.toLowerCase()
    && typeof name === 'string' && REPO.test(name) && !NEVER.has(name.toLowerCase()) && !name.includes('..');
}

const repoPath = (owner, name) => {
  if (!isAllowedRepo(owner, name)) throw new WriteRefused(`Refused: ${owner}/${name} isn't a JS Spec repo the reviewer may write to.`);
  return `/repos/${OWNER}/${name}`;
};

/** A link GitHub will show next to the status: only github.com pages of this same repo. */
export function safeTargetUrl(url, name) {
  if (typeof url !== 'string' || url.length > 400) return undefined;
  let u;
  try { u = new URL(url); } catch { return undefined; }
  if (u.origin !== 'https://github.com' || u.username || u.password) return undefined;
  return u.pathname.toLowerCase().startsWith(`/${OWNER}/${name}/`.toLowerCase()) ? u.href : undefined;
}

export function buildStatus({ owner, name, sha, state, description, targetUrl }) {
  const base = repoPath(owner, name);
  if (typeof sha !== 'string' || !SHA.test(sha)) throw new WriteRefused('Refused: bad commit SHA.');
  if (!STATES.includes(state)) throw new WriteRefused(`Refused: unknown status state "${state}".`);
  const desc = String(description ?? '').replace(BAD_CHARS, ' ').replace(/\s+/g, ' ').trim().slice(0, 140);
  const body = { state, context: CONTEXT, description: desc };
  const target = safeTargetUrl(targetUrl, name);
  if (target) body.target_url = target;
  return Object.freeze({ method: 'POST', path: `${base}/statuses/${sha}`, body });
}

export function buildReview({ owner, name, number, sha, body }) {
  const base = repoPath(owner, name);
  if (!Number.isSafeInteger(number) || number < 1) throw new WriteRefused('Refused: bad pull request number.');
  if (typeof sha !== 'string' || !SHA.test(sha)) throw new WriteRefused('Refused: bad commit SHA.');
  if (typeof body !== 'string' || !body.trim()) throw new WriteRefused('Refused: empty review.');
  if (body.length > MAX_REVIEW_CHARS) throw new WriteRefused('Refused: review too long.');
  return Object.freeze({ method: 'POST', path: `${base}/pulls/${number}/reviews`, body: { event: 'COMMENT', commit_id: sha, body: body.replace(BAD_CHARS, ' ') } });
}

export const WRITE_PATHS = Object.freeze([
  /^\/repos\/Jessplayz2021\/(?:js-spec-[A-Za-z0-9._-]{1,90}|JSspec-portfolio)\/statuses\/[0-9a-f]{40}$/,
  /^\/repos\/Jessplayz2021\/(?:js-spec-[A-Za-z0-9._-]{1,90}|JSspec-portfolio)\/pulls\/[1-9]\d{0,9}\/reviews$/,
]);

/** The client's last check before sending anything that isn't a GET. */
export function assertWritable(req) {
  if (!req || req.method !== 'POST') throw new WriteRefused('Refused: the reviewer only ever POSTs.');
  if (!WRITE_PATHS.some((re) => re.test(req.path))) throw new WriteRefused('Refused: not a status or review path.');
  if (/\/js-spec-ideas\//i.test(req.path)) throw new WriteRefused('Refused: js-spec-ideas is intake only.');
  if (req.path.includes('/statuses/') && req.body?.context !== CONTEXT) throw new WriteRefused(`Refused: the reviewer only sets ${CONTEXT}.`);
  if (req.path.endsWith('/reviews') && req.body?.event !== 'COMMENT') throw new WriteRefused('Refused: reviews are comments only.');
  return true;
}
