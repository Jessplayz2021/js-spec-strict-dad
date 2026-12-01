// The trusted Strict Dad pipeline versions (marker-v3, V3-3): ONLY from a local file,
//   %USERPROFILE%\.jsspec\trusted-pipeline.json   { "shas": ["<40 hex>", ...] }
// IDM appends the merge commit after it merges a js-spec-strict-dad PR; Jess can add one on the
// PC. Strict Dad only reads it, and never trusts a SHA read from a branch, tag or refs/pull/*.
// Missing or malformed -> throws, which the reviewer treats as "can't verify CI" (unsigned).

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const SHA = /^[0-9a-f]{40}$/;

export function trustedPipelinePath(env = process.env) {
  return env.STRICT_DAD_TRUSTED_PIPELINE || path.join(os.homedir(), '.jsspec', 'trusted-pipeline.json');
}

/** -> Set of trusted SHAs. Throws (with a plain reason) if the file is missing or malformed. */
export function readTrustedShas(file = trustedPipelinePath(), fsImpl = fs) {
  let text;
  try { text = fsImpl.readFileSync(file, 'utf8'); } catch (err) {
    throw new Error(err.code === 'ENOENT' ? `${file} doesn't exist (no trusted Strict Dad pipeline versions)` : `${file} can't be read`);
  }
  let data;
  try { data = JSON.parse(text.replace(/^﻿/, '')); } catch { throw new Error(`${file} is not valid JSON`); }
  if (!data || typeof data !== 'object' || Array.isArray(data) || !Array.isArray(data.shas)) throw new Error(`${file} must be { "shas": [...] }`);
  if (!data.shas.length || !data.shas.every((s) => typeof s === 'string' && SHA.test(s))) throw new Error(`${file} must list 40-character lowercase hex SHAs`);
  return new Set(data.shas);
}
