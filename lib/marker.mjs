// Proof that a complete verdict (CI + AI) really came from this reviewer: marker v3.
//
// Loki (ChatGPT's GitHub connector) acts as Jess's own GitHub account, and any Actions workflow
// posts as github-actions[bot], so "who posted it" proves nothing. The reviewer checks CI itself
// and signs the whole result with a key that only exists on Jess's PC. The marker is the last
// thing in every review comment:
//
//   <!-- strict-dad:v3 repo=<owner/name lowercase> pr=<n> head=<H> base=<B> basesha=<BS> verdict=<pass|fail> ci=<pass|fail> cireason=<none|self-change|failed> wf=<sha|none> mac=<64 hex> -->
//   mac = HMAC-SHA256(key, "v3|repo|pr|head|base|basesha|verdict|ci|cireason|wf"), lowercase hex
// ci=pass if and only if cireason=none. cireason=self-change: every CI check green and bound, the
// only problem is that the PR touches its own checks (or the repo is js-spec-strict-dad). The AI
// verdict is independent of it. v2 markers are not accepted anywhere.
//
// The key is 32 random bytes, stored as 64 hex characters in %USERPROFILE%\.jsspec\strict-dad.key,
// created on first run and locked to the current Windows user with icacls. It is never logged,
// sent anywhere or committed. Anything uncertain fails closed: verifyMarker() only says ok when
// every field parses, the MAC is right and every expected field matches.

import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const KEY_BYTES = 32;
const KEY_HEX = /^[0-9a-f]{64}$/;
export const REPO_RE = /^[a-z0-9-]{1,39}\/[a-z0-9._-]{1,100}$/;
export const SHA_RE = /^[0-9a-f]{40}$/;
// Branch names as GitHub allows them, minus anything that could end the comment or a field.
export const BASE_RE = /^(?!.*(?:-->|\.\.|\/\/))[A-Za-z0-9._/+-]{1,200}$/;
export const PR_RE = /^[1-9]\d{0,9}$/;
const FIELD = '[^\\s=]+';
const NAMES = ['repo', 'pr', 'head', 'base', 'basesha', 'verdict', 'ci', 'cireason', 'wf', 'mac'];
const MARKER = new RegExp(`<!-- strict-dad:v3 ${NAMES.map((n) => `${n}=(${FIELD})`).join(' ')} -->`, 'g');
const ANY_MARKER = /<!--\s*strict-dad:/g;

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

/** Reads the key, or creates it (first run). -> { key: Buffer|null, created, restricted, error, warning } */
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
    if (err.code === 'EEXIST') return loadOrCreateKey({ file, restrict });
    return { key: null, error: `Couldn't create ${file}.` };
  }
  const r = await restrict(file);
  return { key, created: true, restricted: r.ok, warning: r.ok ? undefined : `Couldn't lock ${file} to your user (${r.error}). It still works; check its permissions.` };
}

/** Checks and normalises marker fields. -> { ok: true, fields } or { ok: false, reason } */
export function checkFields(f) {
  if (!f || typeof f !== 'object') return { ok: false, reason: 'bad-fields' };
  const repo = typeof f.repo === 'string' ? f.repo.toLowerCase() : '';
  if (!REPO_RE.test(repo)) return { ok: false, reason: 'bad-repo' };
  if (!Number.isSafeInteger(f.pr) || !PR_RE.test(String(f.pr))) return { ok: false, reason: 'bad-pr' };
  if (typeof f.head !== 'string' || !SHA_RE.test(f.head)) return { ok: false, reason: 'bad-head' };
  if (typeof f.base !== 'string' || !BASE_RE.test(f.base)) return { ok: false, reason: 'bad-base' };
  if (typeof f.basesha !== 'string' || !SHA_RE.test(f.basesha)) return { ok: false, reason: 'bad-basesha' };
  if (f.verdict !== 'pass' && f.verdict !== 'fail') return { ok: false, reason: 'bad-verdict' };
  if (f.ci !== 'pass' && f.ci !== 'fail') return { ok: false, reason: 'bad-ci' };
  if (!CIREASONS.includes(f.cireason)) return { ok: false, reason: 'bad-cireason' };
  // ci=pass if and only if cireason=none.
  if ((f.ci === 'pass') !== (f.cireason === 'none')) return { ok: false, reason: 'ci-cireason-mismatch' };
  if (f.wf !== 'none' && !(typeof f.wf === 'string' && SHA_RE.test(f.wf))) return { ok: false, reason: 'bad-wf' };
  // A pass, and a self-change (all CI green and bound, only the paths are sensitive), name the pipeline that ran.
  if (f.cireason !== 'failed' && f.wf === 'none') return { ok: false, reason: 'green-ci-without-wf' };
  return { ok: true, fields: { repo, pr: f.pr, head: f.head, base: f.base, basesha: f.basesha, verdict: f.verdict, ci: f.ci, cireason: f.cireason, wf: f.wf } };
}

export const CIREASONS = Object.freeze(['none', 'self-change', 'failed']);
const payload = (f) => ['v3', f.repo, f.pr, f.head, f.base, f.basesha, f.verdict, f.ci, f.cireason, f.wf].join('|');
export const macFor = (key, f) => crypto.createHmac('sha256', key).update(payload(f), 'utf8').digest('hex');

export function makeMarker({ key, ...fields }) {
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) throw new Error('No Strict Dad key.');
  const c = checkFields(fields);
  if (!c.ok) throw new Error(`Bad marker fields (${c.reason}).`);
  const f = c.fields;
  return `<!-- strict-dad:v3 repo=${f.repo} pr=${f.pr} head=${f.head} base=${f.base} basesha=${f.basesha} verdict=${f.verdict} ci=${f.ci} cireason=${f.cireason} wf=${f.wf} mac=${macFor(key, f)} -->`;
}

/**
 * Checks the marker at the very end of `text` (a whole comment body, or just the marker).
 * `expect` is REQUIRED: { repo, pr, head, base }, all strictly typed; they must all match.
 * -> { ok: true, ...fields } or { ok: false, reason }. Never throws.
 */
export function verifyMarker(text, key, expect) {
  try {
    if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) return { ok: false, reason: 'no-key' };
    if (!expect || typeof expect !== 'object') return { ok: false, reason: 'no-expectation' };
    if (typeof expect.repo !== 'string' || !Number.isSafeInteger(expect.pr) || typeof expect.head !== 'string' || typeof expect.base !== 'string') return { ok: false, reason: 'bad-expectation' };
    if (typeof text !== 'string') return { ok: false, reason: 'no-marker' };
    const body = text.trimEnd();
    const all = [...body.matchAll(MARKER)];
    const loose = (body.match(ANY_MARKER) ?? []).length;
    if (!all.length) return { ok: false, reason: loose ? 'malformed-marker' : 'no-marker' };
    if (all.length > 1 || loose > 1) return { ok: false, reason: 'duplicate-marker' };
    const m = all[0];
    if (m.index + m[0].length !== body.length) return { ok: false, reason: 'marker-not-last' };
    const [, repo, prText, head, base, basesha, verdict, ci, cireason, wf, mac] = m;
    if (!PR_RE.test(prText)) return { ok: false, reason: 'bad-pr' };
    if (repo !== repo.toLowerCase()) return { ok: false, reason: 'bad-repo' };
    const c = checkFields({ repo, pr: Number(prText), head, base, basesha, verdict, ci, cireason, wf });
    if (!c.ok) return { ok: false, reason: c.reason };
    if (!/^[0-9a-f]{64}$/.test(mac)) return { ok: false, reason: 'bad-mac' };
    if (!crypto.timingSafeEqual(Buffer.from(mac, 'hex'), Buffer.from(macFor(key, c.fields), 'hex'))) return { ok: false, reason: 'bad-mac' };
    const f = c.fields;
    if (f.repo !== expect.repo.toLowerCase()) return { ok: false, reason: 'wrong-repo' };
    if (f.pr !== expect.pr) return { ok: false, reason: 'wrong-pr' };
    if (f.head !== expect.head) return { ok: false, reason: 'wrong-head' };
    if (f.base !== expect.base) return { ok: false, reason: 'wrong-base' };
    return { ok: true, ...f };
  } catch {
    return { ok: false, reason: 'error' };
  }
}
