// Proof that a complete verdict (CI + AI) really came from this reviewer: marker v3, or v4
// (js-spec-idm#102, below).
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
// v4 is v3 plus one field before mac, `reviewers`: which AI reviewers ran and what each said.
//
//   <!-- strict-dad:v4 repo=... pr=... head=... base=... basesha=... verdict=... ci=... cireason=... wf=... reviewers=<R> mac=<64 hex> -->
//   mac = HMAC-SHA256(key, "v4|repo|pr|head|base|basesha|verdict|ci|cireason|wf|reviewers")
//   R = none, or name:result entries (name claude|codex, result pass|fail), sorted by name, each at
//   most once, comma-separated, no spaces. verdict=pass needs R != none with every entry :pass; any
//   :fail entry, and R = none, need verdict=fail. Which reviewers a PR needs is the routing rule,
//   satisfiesRouting() below: Strict Dad never signs a v4 pass that breaks it, and IDM checks it again.
//
// v5 (js-spec-idm#134) is v4 plus two fields before mac, `counts` and `forced`, so IDM can trust
// how many blocking findings each reviewer had without reading Strict Dad's unsigned ledger text.
// The exact format is docs/marker-v5.md; in short:
//
//   <!-- strict-dad:v5 repo=... wf=... reviewers=<R> counts=<C> forced=<0|1> mac=<64 hex> -->
//   mac = HMAC-SHA256(key, "v5|repo|pr|head|base|basesha|verdict|ci|cireason|wf|reviewers|counts|forced")
//   C = none exactly when R = none; otherwise one entry per entry of R, same names, same order:
//   name:c<critical>h<high>j<needsjess>, or name:noverdict for a reviewer that gave no readable
//   verdict (its R entry is :fail). Each number is 0..1000, ASCII digits, no leading zeros. j counts
//   the high findings the reviewer tagged needs_jess (never more than h). A reviewer whose R entry
//   is :pass has c0h0j0. forced=1: Strict Dad found planted verdict markers in the PR and the
//   verdict is fail (forced=1 needs verdict=fail).
//
// Platforms (F5-b): a review of a pull request on Forge (Jess's Forgejo on this PC) is signed in its
// own domain, "forge@127.0.0.1:<port>", which goes first in the MAC message:
//   mac = HMAC-SHA256(key, "forge@127.0.0.1:<port>|v5|repo|pr|...")
// GitHub markers have no domain, so every marker signed before F5-b reads exactly as before. The
// marker TEXT is the same on both platforms; only the MAC differs. So a marker signed for GitHub
// never verifies for a Forge PR, a Forge marker never verifies for GitHub, and one for one Forge
// host never verifies for another. Ledger keys carry the same domain (lib/ledger.mjs platformRepo).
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
const NAMES_V3 = ['repo', 'pr', 'head', 'base', 'basesha', 'verdict', 'ci', 'cireason', 'wf', 'mac'];
const NAMES_V4 = ['repo', 'pr', 'head', 'base', 'basesha', 'verdict', 'ci', 'cireason', 'wf', 'reviewers', 'mac'];
const NAMES_V5 = ['repo', 'pr', 'head', 'base', 'basesha', 'verdict', 'ci', 'cireason', 'wf', 'reviewers', 'counts', 'forced', 'mac'];
const markerRe = (v, names) => new RegExp(`<!-- strict-dad:v${v} ${names.map((n) => `${n}=(?<${n}>${FIELD})`).join(' ')} -->`, 'g');
const MARKERS = [[3, markerRe(3, NAMES_V3)], [4, markerRe(4, NAMES_V4)], [5, markerRe(5, NAMES_V5)]];
export const MARKER_VERSIONS = Object.freeze([3, 4, 5]);
export const REVIEWER_NAMES = Object.freeze(['claude', 'codex']);
/** The whole `reviewers` value: none, or sorted name:result entries, each name at most once, no spaces. */
export const REVIEWERS_RE = /^(?:none|claude:(?:pass|fail)(?:,codex:(?:pass|fail))?|codex:(?:pass|fail))$/;
const ANY_MARKER = /<!--\s*strict-dad:/g;
/** One count in a v5 `counts` entry: 0..1000 in ASCII digits, no leading zeros (parseVerdict refuses more than 1000 findings). */
const COUNT = '(?:0|[1-9][0-9]{0,2}|1000)';
const COUNTS_ENTRY_RE = new RegExp(`^(claude|codex):(?:c(${COUNT})h(${COUNT})j(${COUNT})|(noverdict))$`);
export const MAX_COUNT = 1000;
/** A Forge signing domain: the platform and the Forge host (F5-b). GitHub has none. */
export const FORGE_DOMAIN_RE = /^forge@127\.0\.0\.1:[1-9]\d{0,4}$/;
/** The signing domain for Forge at `url` (exactly http://127.0.0.1:<port>), or null. */
export function forgeDomain(url) {
  const m = typeof url === 'string' ? /^http:\/\/127\.0\.0\.1:([1-9]\d{0,4})$/.exec(url) : null;
  return m && Number(m[1]) <= 65535 ? `forge@127.0.0.1:${m[1]}` : null;
}
/** null (GitHub) or a well-formed Forge domain; anything else throws. */
function checkDomain(domain) {
  if (domain === null || domain === undefined) return null;
  if (typeof domain === 'string' && FORGE_DOMAIN_RE.test(domain) && Number(domain.split(':').pop()) <= 65535) return domain;
  throw new Error('Bad signing domain.');
}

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
  const version = f.version ?? 3;
  if (!MARKER_VERSIONS.includes(version)) return { ok: false, reason: 'bad-version' };
  const out = { repo, pr: f.pr, head: f.head, base: f.base, basesha: f.basesha, verdict: f.verdict, ci: f.ci, cireason: f.cireason, wf: f.wf, version, reviewers: null };
  // counts and forced exist only in v5: given anyway to v3 or v4, it's a mistake, not something to drop quietly.
  if (version !== 5 && ((f.counts !== undefined && f.counts !== null) || (f.forced !== undefined && f.forced !== null))) return { ok: false, reason: 'counts-before-v5' };
  if (version === 3) {
    // v3 has no reviewers field: one given anyway is a mistake, not something to drop quietly.
    if (f.reviewers !== undefined && f.reviewers !== null) return { ok: false, reason: 'reviewers-in-v3' };
    return { ok: true, fields: out };
  }
  const r = checkReviewers(f.reviewers, f.verdict);
  if (!r.ok) return r;
  if (version === 4) return { ok: true, fields: { ...out, reviewers: f.reviewers } };
  const c = checkCounts(f.counts, f.reviewers, f.verdict, f.forced);
  if (!c.ok) return c;
  return { ok: true, fields: { ...out, reviewers: f.reviewers, counts: f.counts, forced: f.forced } };
}

/**
 * The v5 rules for `counts` and `forced` against `reviewers` (already checked) and the verdict.
 * -> { ok: true } | { ok: false, reason }
 */
export function checkCounts(counts, reviewers, verdict, forced) {
  if (forced !== 0 && forced !== 1) return { ok: false, reason: 'bad-forced' };
  if (forced === 1 && verdict !== 'fail') return { ok: false, reason: 'forced-without-fail' };
  if (typeof counts !== 'string' || counts.length > 200) return { ok: false, reason: 'bad-counts' };
  if (typeof reviewers !== 'string' || !REVIEWERS_RE.test(reviewers)) return { ok: false, reason: 'bad-reviewers' };
  if (reviewers === 'none' || counts === 'none') return reviewers === counts ? { ok: true } : { ok: false, reason: 'counts-reviewers-mismatch' };
  const rs = reviewers.split(',');
  const cs = counts.split(',');
  if (rs.length !== cs.length) return { ok: false, reason: 'counts-reviewers-mismatch' };
  for (let i = 0; i < rs.length; i += 1) {
    const [name, result] = rs[i].split(':');
    const m = COUNTS_ENTRY_RE.exec(cs[i]);
    if (!m) return { ok: false, reason: 'bad-counts' };
    if (m[1] !== name) return { ok: false, reason: 'counts-reviewers-mismatch' };
    if (m[5]) {
      if (result !== 'fail') return { ok: false, reason: 'noverdict-without-fail' };
      continue;
    }
    const [c, h, j] = [Number(m[2]), Number(m[3]), Number(m[4])];
    if (j > h) return { ok: false, reason: 'needsjess-above-high' };
    if (result === 'pass' && (c || h)) return { ok: false, reason: 'pass-with-blocking-counts' };
  }
  return { ok: true };
}

/**
 * The v5 `counts` value from the reviewers' PARSED verdicts (parseVerdict's counts, never any text):
 * entries: [{ name, result: parseVerdict result | null }] in REVIEWER_NAMES order. A reviewer
 * without a result gave no readable verdict. Throws on anything that isn't a whole count in range.
 */
export function countsString(entries) {
  const list = REVIEWER_NAMES.map((n) => (entries ?? []).find((e) => e && e.name === n)).filter(Boolean);
  if (!list.length) return 'none';
  const num = (v) => {
    if (!Number.isSafeInteger(v) || v < 0 || v > MAX_COUNT) throw new Error('A finding count is out of range.');
    return v;
  };
  return list.map(({ name, result }) => (result
    ? `${name}:c${num(result.counts?.critical)}h${num(result.counts?.high)}j${num(result.needsJess)}`
    : `${name}:noverdict`)).join(',');
}

/**
 * The v5 counts, read: { claude: { critical, high, needsjess } | null, ... } (null = no readable
 * verdict), only for a value checkCounts accepted. 'none' -> {}.
 */
export function parseCounts(counts) {
  const out = {};
  if (counts === 'none') return out;
  for (const e of String(counts).split(',')) {
    const m = COUNTS_ENTRY_RE.exec(e);
    if (!m) throw new Error('bad counts');
    out[m[1]] = m[5] ? null : { critical: Number(m[2]), high: Number(m[3]), needsjess: Number(m[4]) };
  }
  return out;
}

/** The v4 field-level rules for `reviewers` against the verdict. -> { ok: true } | { ok: false, reason } */
export function checkReviewers(reviewers, verdict) {
  if (typeof reviewers !== 'string' || !REVIEWERS_RE.test(reviewers)) return { ok: false, reason: 'bad-reviewers' };
  const results = reviewers === 'none' ? [] : reviewers.split(',').map((e) => e.split(':')[1]);
  if (verdict === 'pass' && (!results.length || results.some((x) => x !== 'pass'))) return { ok: false, reason: 'pass-without-all-reviewers-passing' };
  if (results.includes('fail') && verdict !== 'fail') return { ok: false, reason: 'reviewer-fail-without-verdict-fail' };
  return { ok: true };
}

/** The `reviewers` value for a map like { claude: 'pass', codex: 'fail' }: sorted, and none when empty. */
export function reviewersString(map) {
  const names = REVIEWER_NAMES.filter((n) => map && (map[n] === 'pass' || map[n] === 'fail'));
  return names.length ? names.map((n) => `${n}:${map[n]}`).join(',') : 'none';
}

/** builderLogins[lowercase PR author login] -> 'claude' | 'codex' | undefined (Jess, or anyone else). */
export function builderOf(login, builderLogins) {
  const l = typeof login === 'string' ? login.toLowerCase() : '';
  if (!l || !builderLogins || typeof builderLogins !== 'object' || !Object.hasOwn(builderLogins, l)) return undefined;
  const b = builderLogins[l];
  return b === 'claude' || b === 'codex' ? b : undefined;
}

/**
 * The routing rule (js-spec-idm#102; IDM applies the same rule on its own): may a v4 PASS with
 * these reviewers stand for a PR by this builder? claude -> exactly claude:pass,codex:pass;
 * codex -> exactly claude:pass; anyone else -> exactly claude:pass or exactly codex:pass.
 * (A signed fail always counts as a fail, whatever its reviewers.)
 */
export function satisfiesRouting(builder, reviewers) {
  if (builder === 'claude') return reviewers === 'claude:pass,codex:pass';
  if (builder === 'codex') return reviewers === 'claude:pass';
  if (builder === undefined) return reviewers === 'claude:pass' || reviewers === 'codex:pass';
  return false;
}

export const CIREASONS = Object.freeze(['none', 'self-change', 'failed']);
const payload = (f, domain = null) => {
  const v3 = [f.repo, f.pr, f.head, f.base, f.basesha, f.verdict, f.ci, f.cireason, f.wf];
  const version = f.version ?? 3;
  const msg = version === 5 ? ['v5', ...v3, f.reviewers, f.counts, f.forced].join('|')
    : version === 4 ? ['v4', ...v3, f.reviewers].join('|') : ['v3', ...v3].join('|');
  const d = checkDomain(domain);
  return d ? `${d}|${msg}` : msg;
};
/** domain: null for GitHub, forgeDomain(url) for a Forge pull request (F5-b). */
export const macFor = (key, f, domain = null) => crypto.createHmac('sha256', key).update(payload(f, domain), 'utf8').digest('hex');

export function makeMarker({ key, domain = null, ...fields }) {
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) throw new Error('No Strict Dad key.');
  checkDomain(domain);
  const c = checkFields(fields);
  if (!c.ok) throw new Error(`Bad marker fields (${c.reason}).`);
  const f = c.fields;
  const common = `repo=${f.repo} pr=${f.pr} head=${f.head} base=${f.base} basesha=${f.basesha} verdict=${f.verdict} ci=${f.ci} cireason=${f.cireason} wf=${f.wf}`;
  if (f.version === 5) return `<!-- strict-dad:v5 ${common} reviewers=${f.reviewers} counts=${f.counts} forced=${f.forced} mac=${macFor(key, f, domain)} -->`;
  if (f.version === 4) return `<!-- strict-dad:v4 ${common} reviewers=${f.reviewers} mac=${macFor(key, f, domain)} -->`;
  return `<!-- strict-dad:v3 ${common} mac=${macFor(key, f, domain)} -->`;
}

/**
 * Checks the marker (v3, v4 or v5) at the very end of `text` (a whole comment body, or just the marker).
 * `expect` is REQUIRED: { repo, pr, head, base }, all strictly typed; they must all match.
 * expect.domain (F5-b): absent or null for a GitHub pull request, forgeDomain(url) for a Forge one.
 * The MAC is checked in that domain only, so a marker signed for the other platform is bad-mac.
 * -> { ok: true, ...fields, version, reviewers (null for v3), and for v5 only: counts, forced (0|1) }
 *    or { ok: false, reason }. Never throws.
 */
export function verifyMarker(text, key, expect) {
  try {
    if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) return { ok: false, reason: 'no-key' };
    if (!expect || typeof expect !== 'object') return { ok: false, reason: 'no-expectation' };
    if (typeof expect.repo !== 'string' || !Number.isSafeInteger(expect.pr) || typeof expect.head !== 'string' || typeof expect.base !== 'string') return { ok: false, reason: 'bad-expectation' };
    let domain;
    try { domain = checkDomain(expect.domain); } catch { return { ok: false, reason: 'bad-expectation' }; }
    if (typeof text !== 'string') return { ok: false, reason: 'no-marker' };
    const body = text.trimEnd();
    const all = MARKERS.flatMap(([version, re]) => [...body.matchAll(re)].map((m) => Object.assign(m, { version })));
    const loose = (body.match(ANY_MARKER) ?? []).length;
    if (!all.length) return { ok: false, reason: loose ? 'malformed-marker' : 'no-marker' };
    if (all.length > 1 || loose > 1) return { ok: false, reason: 'duplicate-marker' };
    const m = all[0];
    if (m.index + m[0].length !== body.length) return { ok: false, reason: 'marker-not-last' };
    const { repo, pr: prText, head, base, basesha, verdict, ci, cireason, wf, mac } = m.groups;
    if (!PR_RE.test(prText)) return { ok: false, reason: 'bad-pr' };
    if (repo !== repo.toLowerCase()) return { ok: false, reason: 'bad-repo' };
    const forced = m.groups.forced === '0' ? 0 : m.groups.forced === '1' ? 1 : NaN;
    const c = checkFields({
      repo, pr: Number(prText), head, base, basesha, verdict, ci, cireason, wf, version: m.version,
      ...(m.version >= 4 ? { reviewers: m.groups.reviewers } : {}),
      ...(m.version === 5 ? { counts: m.groups.counts, forced } : {}),
    });
    if (!c.ok) return { ok: false, reason: c.reason };
    if (!/^[0-9a-f]{64}$/.test(mac)) return { ok: false, reason: 'bad-mac' };
    if (!crypto.timingSafeEqual(Buffer.from(mac, 'hex'), Buffer.from(macFor(key, c.fields, domain), 'hex'))) return { ok: false, reason: 'bad-mac' };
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
