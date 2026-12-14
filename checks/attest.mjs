// JS SPEC // STRICT DAD - verifying the pipeline's GitHub OIDC attestation (marker v4, V4-2).
//
// One self-contained file, Node built-ins only, so IDM can vendor it exactly like
// checks/security.mjs. Nothing here trusts a name, a status or a time GitHub didn't sign.
//
// The trusted reusable workflow's final job ("Attest") asks GitHub for an OIDC token with
// audience "strict-dad-attest" and uploads the raw JWT as the artifact "strict-dad-attestation"
// (one file, attestation.jwt). GitHub signs that token, and its claims name the workflow that
// ACTUALLY ran (job_workflow_ref / job_workflow_sha), the PR merge ref, the base and head
// branches, the run and the merge commit. So:
//
//   verifyAttestation(jwt, { jwks, now, expect })  -> { ok, authentic, claims, reason }
//     authentic: RS256 signature by a key from GitHub's JWKS, iss and aud exact, iat sane,
//                job_workflow_ref exactly .../js-spec-strict-dad/.github/workflows/strict-dad.yml
//                at a job_workflow_sha on the trusted list.
//     ok:        authentic AND bound to this PR: repository, event_name, ref refs/pull/<N>/merge,
//                base_ref, head_ref, run_id, runner_environment (github-hosted; or self-hosted, only
//                when GitHub also signed repository_visibility "private": the CI box).
//   bindMergeCommit({ commit, head, isAncestorOrEqual })  -> the token's `sha` (the merge commit)
//     must have parents [ancestor-or-equal of the current base head, H].
//   createJwksCache({ fetchJson })  keys by kid (24 h), one refetch per unknown kid (at most once a
//                minute; inside that minute an unknown kid is temporary), back-off after a failure.
//   readZipEntry(zipBuffer, 'attestation.jwt')  the artifact is a one-file zip.
//   isAttestingPipeline(strictDadYmlText)  the pipeline at a SHA has the v4 Attest job.
//
// Every function fails closed: anything unexpected is { ok: false, reason } (or a throw from
// readZipEntry / the JWKS fetch, which callers treat as "can't verify").

import crypto from 'node:crypto';
import zlib from 'node:zlib';

export const ISSUER = 'https://token.actions.githubusercontent.com';
export const JWKS_URL = `${ISSUER}/.well-known/jwks`;
export const AUDIENCE = 'strict-dad-attest';
export const ARTIFACT_NAME = 'strict-dad-attestation';
export const ARTIFACT_FILE = 'attestation.jwt';
export const PIPELINE_REPO = 'jessplayz2021/js-spec-strict-dad';
export const PIPELINE_PATH = '.github/workflows/strict-dad.yml';
export const MAX_AGE_MS = 30 * 24 * 3600_000;
const SKEW_MS = 60_000;
const MAX_JWT = 16 * 1024;
const SHA = /^[0-9a-f]{40}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;

const fail = (reason, extra = {}) => ({ ok: false, authentic: false, reason, ...extra });

function b64url(s) {
  if (typeof s !== 'string' || !B64URL.test(s)) throw new Error('bad base64url');
  return Buffer.from(s, 'base64url');
}

/** Splits and decodes a compact JWS. Throws on anything malformed. */
export function decodeJwt(token) {
  if (typeof token !== 'string') throw new Error('not a string');
  const t = token.trim();
  if (!t || t.length > MAX_JWT) throw new Error('empty or too long');
  const parts = t.split('.');
  if (parts.length !== 3 || parts.some((p) => !p)) throw new Error('not three parts');
  const header = JSON.parse(b64url(parts[0]).toString('utf8'));
  const payload = JSON.parse(b64url(parts[1]).toString('utf8'));
  if (!header || typeof header !== 'object' || Array.isArray(header)) throw new Error('bad header');
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error('bad payload');
  return { header, payload, signingInput: `${parts[0]}.${parts[1]}`, signature: b64url(parts[2]) };
}

const MAX_JWKS_BYTES = 256 * 1024;

/** Default JWKS fetch: only GitHub's JWKS URL, size-capped WHILE reading, with a timeout. */
export async function fetchGithubJwks(fetchImpl = globalThis.fetch) {
  const res = await fetchImpl(JWKS_URL, { method: 'GET', redirect: 'error', signal: AbortSignal.timeout(10_000), headers: { Accept: 'application/json', 'User-Agent': 'js-spec-strict-dad' } });
  if (!res.ok) throw new Error(`JWKS answered ${res.status}`);
  const declared = Number(res.headers?.get?.('content-length'));
  if (Number.isFinite(declared) && declared > MAX_JWKS_BYTES) throw new Error('JWKS too large');
  if (!res.body || typeof res.body.getReader !== 'function') throw new Error('JWKS has no body');
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > MAX_JWKS_BYTES) {
      try { await reader.cancel(); } catch { /* ignore */ }
      throw new Error('JWKS too large');
    }
    chunks.push(Buffer.from(value));
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

/**
 * Keys by kid, cached for at most `maxAgeMs` (24 h). An unknown kid triggers one refetch, at most
 * once a minute. getKey(kid) -> the jwk, or null only when a fetch made for (or after) this kid
 * doesn't have it. It THROWS (= "can't verify yet", temporary) when the keys can't be loaded
 * (backing off after a failed load: 1 min, doubling up to 15 min, so 20 verifies while GitHub is
 * down make one fetch), and when the kid is unknown but a refetch isn't allowed yet (GitHub may
 * have just rotated its keys). fetchJson() -> { keys: [jwk, ...] }.
 */
export function createJwksCache({ fetchJson = () => fetchGithubJwks(), now = Date.now, minRefetchMs = 60_000, maxAgeMs = 24 * 3600_000, backoffMs = 60_000, maxBackoffMs = 15 * 60_000 } = {}) {
  let keys = null;
  let fetchedAt = -Infinity;
  let failedAt = -Infinity;
  let failures = 0;
  let missed = new Set(); // kids already found missing in the current key set
  async function load() {
    const wait = Math.min(maxBackoffMs, backoffMs * 2 ** Math.max(0, failures - 1));
    if (failures && now() - failedAt < wait) throw new Error('GitHub\'s keys failed to load a moment ago; trying again later');
    let j;
    try {
      j = await fetchJson();
      if (!j || !Array.isArray(j.keys)) throw new Error('JWKS has no keys');
    } catch (err) {
      failures += 1;
      failedAt = now();
      throw err;
    }
    const next = new Map();
    for (const k of j.keys) if (k && typeof k.kid === 'string') next.set(k.kid, k);
    keys = next;
    fetchedAt = now();
    failures = 0;
    missed = new Set();
  }
  return {
    async getKey(kid) {
      let fresh = false;
      if (!keys || now() - fetchedAt > maxAgeMs) { keys = null; await load(); fresh = true; }
      if (keys.has(kid)) return keys.get(kid);
      if (fresh || missed.has(kid)) { missed.add(kid); return null; }
      if (now() - fetchedAt < minRefetchMs) throw new Error('unknown kid, and GitHub\'s keys were refreshed less than a minute ago');
      await load();
      if (keys.has(kid)) return keys.get(kid);
      missed.add(kid);
      return null;
    },
  };
}

function publicKeyFrom(jwk) {
  if (!jwk || jwk.kty !== 'RSA' || typeof jwk.n !== 'string' || typeof jwk.e !== 'string') throw new Error('not an RSA public key');
  if (jwk.alg !== undefined && jwk.alg !== 'RS256') throw new Error('key is not for RS256');
  if (jwk.use !== undefined && jwk.use !== 'sig') throw new Error('key is not for signing');
  if (jwk.d !== undefined) throw new Error('JWKS holds a private key');
  const key = crypto.createPublicKey({ key: { kty: 'RSA', n: jwk.n, e: jwk.e }, format: 'jwk' });
  if ((key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) throw new Error('key too short');
  return key;
}

const toMs = (v) => (typeof v === 'number' ? v : Date.parse(v ?? ''));

/** Signed claims say: a self-hosted runner, for a private repository (the CI box). Exact values only. */
export const selfHostedPrivate = (c) => c?.runner_environment === 'self-hosted' && c?.repository_visibility === 'private';

/** A plain "owner/repo" GitHub name (no `..`, no extra slashes). */
const REPO_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/;
export const isRepoName = (s) => typeof s === 'string' && REPO_NAME.test(s) && !s.includes('..');

/**
 * Is `ref` (job_workflow_ref) exactly the pipeline at some ref? owner/repo case-insensitive, path
 * exact, no `..`. `pipelineRepo` defaults to Jessplayz2021/js-spec-strict-dad (IDM may pass a
 * renamed one, only after Jess confirms the rename on the PC). A malformed name never matches.
 */
export function isPipelineRef(ref, pipelineRepo = PIPELINE_REPO) {
  if (!isRepoName(pipelineRepo)) return false;
  if (typeof ref !== 'string' || ref.length > 400 || /\s/.test(ref) || ref.includes('..')) return false;
  const at = ref.indexOf('@');
  if (at === -1 || ref.indexOf('@', at + 1) !== -1) return false;
  const p = ref.slice(0, at);
  const after = ref.slice(at + 1);
  const parts = p.split('/');
  if (parts.length < 3) return false;
  const repo = `${parts[0]}/${parts[1]}`.toLowerCase();
  const rest = parts.slice(2).join('/');
  return repo === pipelineRepo.toLowerCase() && rest === PIPELINE_PATH && after.length > 0;
}

/** The lowercase owner/repo of a job_workflow_ref that has exactly the pipeline path, else null. */
export function pipelinePathRepo(ref) {
  if (typeof ref !== 'string' || ref.length > 400 || /\s/.test(ref) || ref.includes('..')) return null;
  const at = ref.indexOf('@');
  if (at === -1 || ref.indexOf('@', at + 1) !== -1) return null;
  const parts = ref.slice(0, at).split('/');
  if (parts.length < 3 || parts.slice(2).join('/') !== PIPELINE_PATH) return null;
  const repo = `${parts[0]}/${parts[1]}`;
  return isRepoName(repo) ? repo.toLowerCase() : null;
}

/**
 * Verifies an attestation JWT. `expect` = { repo, pr, baseRef, headRef, runId, trusted: Set<sha>,
 * runCreatedAt?, runUpdatedAt? }. `pipelineRepo` = the repo whose strict-dad.yml must have made
 * the token (default Jessplayz2021/js-spec-strict-dad). Never throws.
 */
export async function verifyAttestation(token, { jwks, now = Date.now(), expect, pipelineRepo = PIPELINE_REPO } = {}) {
  try {
    if (!isRepoName(pipelineRepo)) return fail('bad pipeline repository name');
    if (!jwks || typeof jwks.getKey !== 'function') return fail('no JWKS');
    if (!expect || !(expect.trusted instanceof Set)) return fail('no expectations');
    let d;
    try { d = decodeJwt(token); } catch (err) { return fail(`malformed token (${err.message})`); }
    const { header: h, payload: c } = d;
    if (h.alg !== 'RS256') return fail(`alg ${JSON.stringify(h.alg)} is not RS256`);
    if (h.typ !== undefined && h.typ !== 'JWT') return fail('typ is not JWT');
    if (h.crit !== undefined) return fail('crit header not supported');
    if (typeof h.kid !== 'string' || !h.kid || h.kid.length > 200) return fail('no kid');
    let jwk;
    try { jwk = await jwks.getKey(h.kid); } catch (err) { return fail(`couldn't load GitHub's keys (${String(err.message).slice(0, 80)})`, { temporary: true }); }
    if (!jwk) return fail('unknown kid');
    let key;
    try { key = publicKeyFrom(jwk); } catch (err) { return fail(`bad key (${err.message})`); }
    if (d.signature.length !== (key.asymmetricKeyDetails.modulusLength + 7) >> 3) return fail('bad signature');
    if (!crypto.verify('RSA-SHA256', Buffer.from(d.signingInput, 'ascii'), key, d.signature)) return fail('bad signature');

    if (c.iss !== ISSUER) return fail('wrong issuer');
    const aud = Array.isArray(c.aud) && c.aud.length === 1 ? c.aud[0] : c.aud;
    if (aud !== AUDIENCE) return fail('wrong audience');
    if (!Number.isFinite(c.iat)) return fail('no iat');
    const iat = c.iat * 1000;
    if (iat > now + SKEW_MS) return fail('iat in the future');
    if (now - iat > MAX_AGE_MS) return fail('iat more than 30 days old');
    if (c.nbf !== undefined && (!Number.isFinite(c.nbf) || c.nbf * 1000 > now + SKEW_MS)) return fail('not valid yet (nbf)');
    const created = toMs(expect.runCreatedAt);
    const updated = toMs(expect.runUpdatedAt);
    if (Number.isFinite(created) && iat < created - SKEW_MS) return fail('iat before the run started');
    if (Number.isFinite(updated) && iat > updated + 10 * 60_000) return fail('iat after the run ended');
    if (!isPipelineRef(c.job_workflow_ref, pipelineRepo)) {
      // The pipeline path in some OTHER repository than the caller's own: most likely the pipeline
      // repo was renamed. Flagged so callers can wait instead of failing (renames aren't supported).
      const other = pipelinePathRepo(c.job_workflow_ref);
      const caller = typeof expect.repo === 'string' ? expect.repo.toLowerCase() : null;
      return fail('job_workflow_ref is not the Strict Dad pipeline', other && other !== caller ? { otherPipelineRepo: other } : {});
    }
    if (typeof c.job_workflow_sha !== 'string' || !SHA.test(c.job_workflow_sha)) return fail('no job_workflow_sha');
    const refAfter = c.job_workflow_ref.slice(c.job_workflow_ref.indexOf('@') + 1).toLowerCase();
    if (SHA.test(refAfter) && refAfter !== c.job_workflow_sha) return fail('job_workflow_ref and job_workflow_sha disagree');
    if (!expect.trusted.has(c.job_workflow_sha)) return fail(`pipeline ${c.job_workflow_sha.slice(0, 12)} is not trusted`, { untrusted: true });

    // Authentic from here on: the claims below say which PR, base and run it belongs to.
    const claims = c;
    const no = (reason) => ({ ok: false, authentic: true, claims, reason });
    if (typeof c.repository !== 'string' || typeof expect.repo !== 'string' || c.repository.toLowerCase() !== expect.repo.toLowerCase()) return no('repository differs');
    if (c.event_name !== 'pull_request') return no('event_name is not pull_request');
    const m = /^refs\/pull\/([1-9]\d{0,9})\/merge$/.exec(c.ref ?? '');
    if (!m) return no('ref is not a PR merge ref');
    if (Number(m[1]) !== expect.pr) return { ...no(`ref belongs to PR #${m[1]}`), otherPr: Number(m[1]) };
    if (c.base_ref !== expect.baseRef) return no('base_ref differs');
    if (c.head_ref !== expect.headRef) return no('head_ref differs');
    if (String(c.run_id) !== String(expect.runId)) return no('run_id differs');
    // The CI box (js-spec-hub tools/ci-runner): a PRIVATE repo's Strict Dad jobs may run on Jess's
    // own self-hosted runners. GitHub signs repository_visibility too, so only a private repo's
    // token may say self-hosted; a public or internal repo's must still say github-hosted. Which
    // runner ran each job is checked against the box's exact runners in lib/ci.mjs (ciBoxRunner).
    if (c.runner_environment !== undefined && c.runner_environment !== 'github-hosted' && !selfHostedPrivate(c)) return no('not a GitHub-hosted runner');
    if (typeof c.sha !== 'string' || !SHA.test(c.sha)) return no('no merge commit sha');
    return { ok: true, authentic: true, claims, reason: '' };
  } catch (err) {
    return fail(`couldn't verify (${String(err?.message).slice(0, 80)})`);
  }
}

/**
 * The token's `sha` is the PR merge commit GitHub built; it must have exactly two parents:
 * [an ancestor-or-equal of the current base head, H]. isAncestorOrEqual(sha) -> Promise<boolean>.
 */
export async function bindMergeCommit({ commit, head, isAncestorOrEqual }) {
  try {
    const parents = Array.isArray(commit?.parents) ? commit.parents.map((p) => p?.sha) : null;
    if (!parents || parents.length !== 2 || !parents.every((p) => typeof p === 'string' && SHA.test(p))) return { ok: false, reason: 'the merge commit doesn\'t have exactly two parents' };
    if (parents[1] !== head) return { ok: false, reason: 'the merge commit isn\'t of this head' };
    if (!(await isAncestorOrEqual(parents[0]))) return { ok: false, reason: 'the merge commit\'s base isn\'t in the current base branch' };
    return { ok: true };
  } catch (err) {
    return { ok: false, reason: `couldn't check the merge commit (${String(err?.message).slice(0, 80)})`, temporary: true };
  }
}

/**
 * Does this strict-dad.yml (the pipeline at the attested job_workflow_sha) have the v4 Attest job?
 * A pipeline from before v4 can't have made an attestation, so its SHA is refused even if it is
 * still on the trusted list. Text checks only: an `attest:` job named Attest with id-token: write,
 * the strict-dad-attest audience and the strict-dad-attestation artifact.
 */
export function isAttestingPipeline(yamlText) {
  if (typeof yamlText !== 'string' || yamlText.length > 2 * 1024 * 1024) return false;
  const job = /^ {2}attest:[ \t]*\r?\n((?: {4,}.*\r?\n|[ \t]*\r?\n)+)/m.exec(yamlText);
  if (!job) return false;
  const body = job[1];
  return /^ {4}name:[ \t]*Attest[ \t]*$/m.test(body) && /^ {6}id-token:[ \t]*write[ \t]*$/m.test(body)
    && body.includes(`audience=${AUDIENCE}`) && body.includes(`name: ${ARTIFACT_NAME}`);
}

/** The one file in a GitHub artifact zip. Throws unless it's exactly `name`, small, unencrypted and intact. */
export function readZipEntry(buf, name = ARTIFACT_FILE, { maxBytes = MAX_JWT } = {}) {
  if (!Buffer.isBuffer(buf) || buf.length < 22 || buf.length > 1024 * 1024) throw new Error('not a small zip');
  // Exactly one end-of-directory record, and it must end the file (its comment runs to the end).
  const eocds = [];
  for (let i = buf.length - 22; i >= 0; i -= 1) if (buf.readUInt32LE(i) === 0x06054b50) eocds.push(i);
  if (!eocds.length) throw new Error('no zip directory');
  if (eocds.length > 1) throw new Error('more than one zip directory');
  const [eocd] = eocds;
  if (eocd + 22 + buf.readUInt16LE(eocd + 20) !== buf.length) throw new Error('bad zip directory');
  const count = buf.readUInt16LE(eocd + 10);
  const cdOffset = buf.readUInt32LE(eocd + 16);
  if (count !== 1 || buf.readUInt16LE(eocd + 8) !== 1) throw new Error(`the artifact has ${count} files, not 1`);
  if (cdOffset + 46 > buf.length || buf.readUInt32LE(cdOffset) !== 0x02014b50) throw new Error('bad zip directory');
  const flags = buf.readUInt16LE(cdOffset + 8);
  const method = buf.readUInt16LE(cdOffset + 10);
  const crc = buf.readUInt32LE(cdOffset + 16);
  const compSize = buf.readUInt32LE(cdOffset + 20);
  const size = buf.readUInt32LE(cdOffset + 24);
  const nameLen = buf.readUInt16LE(cdOffset + 28);
  const localOffset = buf.readUInt32LE(cdOffset + 42);
  const entryName = buf.subarray(cdOffset + 46, cdOffset + 46 + nameLen).toString('utf8');
  if (entryName !== name) throw new Error('unexpected file in the artifact');
  if (flags & 1) throw new Error('encrypted zip');
  if (size > maxBytes || compSize > maxBytes * 2) throw new Error('file too large');
  if (localOffset + 30 > buf.length || buf.readUInt32LE(localOffset) !== 0x04034b50) throw new Error('bad local header');
  const localNameLen = buf.readUInt16LE(localOffset + 26);
  if (localNameLen !== nameLen || buf.subarray(localOffset + 30, localOffset + 30 + localNameLen).toString('utf8') !== entryName) throw new Error('the local file name differs from the directory');
  if (buf.readUInt16LE(localOffset + 8) !== method) throw new Error('the local compression differs from the directory');
  const start = localOffset + 30 + localNameLen + buf.readUInt16LE(localOffset + 28);
  const data = buf.subarray(start, start + compSize);
  if (data.length !== compSize) throw new Error('truncated zip');
  let out;
  if (method === 0) out = data;
  else if (method === 8) out = zlib.inflateRawSync(data, { maxOutputLength: maxBytes });
  else throw new Error('unsupported compression');
  if (out.length !== size) throw new Error('size mismatch');
  if (typeof zlib.crc32 === 'function' && (zlib.crc32(out) >>> 0) !== crc) throw new Error('crc mismatch');
  return out;
}
