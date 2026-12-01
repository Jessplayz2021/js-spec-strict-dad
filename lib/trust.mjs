// The trusted Strict Dad pipeline versions (marker-v3, V3-3; revocation since round 5): ONLY from
// a local file,
//   %USERPROFILE%\.jsspec\trusted-pipeline.json   { "shas": ["<40 hex>", ...], "revoked": ["<40 hex>", ...] }
// IDM appends the merge commit after it merges a js-spec-strict-dad PR; Jess can add one on the
// PC. When a fix to Tests or Security lands, Jess (and IDM, mirroring it) moves the older SHAs to
// "revoked": a revoked SHA is never trusted, even if it is still listed in "shas" (revoked always
// loses). "revoked" is optional, so older files still work.
// Strict Dad only reads it, and never trusts a SHA read from a branch, tag or refs/pull/*.
// Missing or malformed -> throws, which the reviewer treats as "can't verify CI" (unsigned).

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const SHA = /^[0-9a-f]{40}$/;
const BOM = String.fromCharCode(0xfeff);

export function trustedPipelinePath(env = process.env) {
  return env.STRICT_DAD_TRUSTED_PIPELINE || path.join(os.homedir(), '.jsspec', 'trusted-pipeline.json');
}

/** -> { trusted: Set, revoked: Set }. trusted = shas minus revoked. Throws on a missing or malformed file. */
export function readTrustPolicy(file = trustedPipelinePath(), fsImpl = fs) {
  let text;
  try { text = fsImpl.readFileSync(file, 'utf8'); } catch (err) {
    throw new Error(err.code === 'ENOENT' ? `${file} doesn't exist (no trusted Strict Dad pipeline versions)` : `${file} can't be read`);
  }
  let data;
  try { data = JSON.parse(text.startsWith(BOM) ? text.slice(1) : text); } catch { throw new Error(`${file} is not valid JSON`); }
  if (!data || typeof data !== 'object' || Array.isArray(data) || !Array.isArray(data.shas)) throw new Error(`${file} must be { "shas": [...] }`);
  if (!data.shas.length || !data.shas.every((s) => typeof s === 'string' && SHA.test(s))) throw new Error(`${file} must list 40-character lowercase hex SHAs`);
  if (data.revoked !== undefined && (!Array.isArray(data.revoked) || !data.revoked.every((s) => typeof s === 'string' && SHA.test(s)))) throw new Error(`${file}: "revoked" must list 40-character lowercase hex SHAs`);
  const revoked = new Set(data.revoked ?? []);
  const trusted = new Set(data.shas.filter((s) => !revoked.has(s)));
  return { trusted, revoked };
}

/** -> Set of trusted, not revoked SHAs (may be empty when everything is revoked). Throws like readTrustPolicy. */
export function readTrustedShas(file = trustedPipelinePath(), fsImpl = fs) {
  return readTrustPolicy(file, fsImpl).trusted;
}
