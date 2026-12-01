// Proof that an AI review comment really came from this reviewer.
//
// Loki (ChatGPT's GitHub connector) acts as Jess's own GitHub account, the same login the
// reviewer posts with, so "who posted it" proves nothing. Every review comment therefore ends
// with a hidden marker signed with a key that only exists on Jess's PC:
//
//   <!-- strict-dad:v1 repo=<owner/name> pr=<n> sha=<headsha> verdict=<pass|fail> mac=<hex> -->
//   mac = HMAC-SHA256(key, "v1|<owner/name>|<n>|<headsha>|<pass|fail>"), lowercase hex
//
// The key is 32 random bytes, stored as 64 hex characters in %USERPROFILE%\.jsspec\strict-dad.key,
// created on first run and locked to the current Windows user with icacls. It is never logged,
// sent anywhere or committed. IDM reads the same file and calls verifyMarker() before merging.
// The model can't write a marker: everything it says is HTML-escaped before it reaches a comment.

import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const KEY_BYTES = 32;
const KEY_HEX = /^[0-9a-f]{64}$/;
const REPO = /^[A-Za-z0-9-]{1,39}\/[A-Za-z0-9._-]{1,100}$/;
const SHA = /^[0-9a-f]{40}$/;
const VERDICTS = new Set(['pass', 'fail']);
const MARKER = /<!-- strict-dad:v1 repo=(\S+) pr=(\d{1,10}) sha=([0-9a-f]{40}) verdict=(pass|fail) mac=([0-9a-f]{64}) -->/g;

export function keyPath(env = process.env) {
  return env.STRICT_DAD_KEY_FILE || path.join(os.homedir(), '.jsspec', 'strict-dad.key');
}

/** Owner-only access on Windows: drop inherited permissions, grant only the current user. */
export function restrictToOwner(file, { platform = process.platform, execFileImpl = execFile, user = os.userInfo().username } = {}) {
  if (platform !== 'win32') {
    try { fs.chmodSync(file, 0o600); return Promise.resolve({ ok: true }); } catch (err) { return Promise.resolve({ ok: false, error: err.message }); }
  }
  return new Promise((resolve) => {
    execFileImpl('icacls', [file, '/inheritance:r', '/grant:r', `${user}:F`], { windowsHide: true, timeout: 15000 }, (err) => resolve(err ? { ok: false, error: 'icacls failed' } : { ok: true }));
  });
}

/** Reads the key, or creates it (first run). -> { key: Buffer, created, restricted, error } */
export async function loadOrCreateKey({ file = keyPath(), restrict = restrictToOwner } = {}) {
  try {
    const text = fs.readFileSync(file, 'utf8').trim();
    if (!KEY_HEX.test(text)) return { key: null, error: `${file} isn't a Strict Dad key (64 hex characters). Delete it to make a new one.` };
    return { key: Buffer.from(text, 'hex'), created: false };
  } catch (err) {
    if (err.code !== 'ENOENT') return { key: null, error: `Couldn't read ${file}.` };
  }
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const key = crypto.randomBytes(KEY_BYTES);
  try {
    fs.writeFileSync(file, `${key.toString('hex')}\n`, { flag: 'wx', mode: 0o600 });
  } catch (err) {
    if (err.code === 'EEXIST') return loadOrCreateKey({ file, restrict }); // another process won the race
    return { key: null, error: `Couldn't create ${file}.` };
  }
  const r = await restrict(file);
  return { key, created: true, restricted: r.ok, warning: r.ok ? undefined : `Couldn't lock ${file} to your user (${r.error}). It still works; check its permissions.` };
}

const payload = (repo, pr, sha, verdict) => `v1|${repo}|${pr}|${sha}|${verdict}`;
export const macFor = (key, { repo, pr, sha, verdict }) => crypto.createHmac('sha256', key).update(payload(repo, pr, sha, verdict), 'utf8').digest('hex');

export function makeMarker({ key, repo, pr, sha, verdict }) {
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) throw new Error('No Strict Dad key.');
  if (!REPO.test(repo) || !Number.isSafeInteger(pr) || pr < 1 || !SHA.test(sha) || !VERDICTS.has(verdict)) throw new Error('Bad marker fields.');
  return `<!-- strict-dad:v1 repo=${repo} pr=${pr} sha=${sha} verdict=${verdict} mac=${macFor(key, { repo, pr, sha, verdict })} -->`;
}

/**
 * Checks the marker in a comment body. Takes the LAST marker in the body (the reviewer always
 * puts it at the very end). `expect` = { repo, pr, sha } must all match when given.
 * -> { ok: true, repo, pr, sha, verdict } or { ok: false, reason }
 */
export function verifyMarker(body, key, expect = {}) {
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) return { ok: false, reason: 'no-key' };
  const all = [...String(body ?? '').matchAll(MARKER)];
  if (!all.length) return { ok: false, reason: 'no-marker' };
  const m = all[all.length - 1];
  const [, repo, prText, sha, verdict, mac] = m;
  const pr = Number(prText);
  if (!REPO.test(repo)) return { ok: false, reason: 'bad-marker' };
  if (String(body).slice(m.index + m[0].length).trim() !== '') return { ok: false, reason: 'marker-not-last' };
  const want = Buffer.from(macFor(key, { repo, pr, sha, verdict }), 'hex');
  const got = Buffer.from(mac, 'hex');
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return { ok: false, reason: 'bad-mac' };
  if (expect.repo !== undefined && expect.repo.toLowerCase() !== repo.toLowerCase()) return { ok: false, reason: 'wrong-repo' };
  if (expect.pr !== undefined && expect.pr !== pr) return { ok: false, reason: 'wrong-pr' };
  if (expect.sha !== undefined && expect.sha !== sha) return { ok: false, reason: 'wrong-sha' };
  return { ok: true, repo, pr, sha, verdict };
}
