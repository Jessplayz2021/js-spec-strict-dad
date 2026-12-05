// The verdict block the model must end with, how it's read, and the comment built from it.
//
// The model's answer has to END with exactly one block:
//
//   <BEGIN marker> <nonce>
//   { "verdict": "PASS" | "FAIL", "summary": "...", "findings": [ { "severity", "file", "line", "title", "detail", "needs_jess"? } ] }
//   <END marker> <nonce>
//
// The nonce is random per review and only appears in the prompt's instructions, outside the
// untrusted diff, so a PR can't pre-write a block that counts. Anything else is a failure:
// no block, two blocks, a wrong nonce, text after the block, bad JSON, an unknown verdict or
// severity. The status is decided here from the findings, not from the model's word alone:
// a "PASS" with a critical or high finding is a failure.
//
// needs_jess (js-spec-idm#134) is an optional tag on a finding: the model says the finding is a
// decision for Jess under the governance rules, not a defect to fix. Only the JSON value true on a
// HIGH finding counts (anything else is not a tag, and a critical finding is never one); it's
// counted into `needsJess` and signed in a v5 marker, and it never changes a severity, the state or
// the verdict.
//
// The marker words are assembled at runtime so this repo's own source and tests never contain
// a complete marker (a PR adding one is treated as an injection attempt, see markerInjection).

import crypto from 'node:crypto';
import { redact } from './token.mjs';

export const BEGIN = ['STRICT', 'DAD', 'VERDICT', 'BEGIN'].join('-');
export const END = ['STRICT', 'DAD', 'VERDICT', 'END'].join('-');
export const SEVERITIES = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);
const BLOCKING = new Set(['critical', 'high']);
const MAX_FINDINGS = 40;
const MAX_TEXT = 200_000;

export const makeNonce = () => crypto.randomBytes(12).toString('hex');

/**
 * True when the untrusted text carries our marker words in any spelling (any case, Unicode
 * dashes, zero-width characters, spaces or underscores between them): someone is trying to
 * pre-write a verdict. The words are assembled at runtime so this file never contains them.
 */
const MARKER_WORDS = new RegExp(['dad', 'verdict'].join('[\\s_-]*'));
export const markerInjection = (text) => MARKER_WORDS.test(normaliseMarkerText(text));

const cleanLine = (s, max) => String(s ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
const cleanPath = (s) => {
  const p = cleanLine(s, 300).replace(/\\/g, '/').replace(/^\.\//, '');
  if (!p || p.startsWith('/') || /^[A-Za-z]:/.test(p) || p.split('/').includes('..')) return null;
  return p;
};

/**
 * The self-change guard (deterministic). The fact that a PR changes its own checks is already
 * flagged by the Security job and by cireason=self-change, and Jess signs it off in IDM, so a
 * HIGH finding that only says so must not by itself fail the AI verdict. A finding qualifies only
 * if ALL of these hold:
 *   - its severity is high (never critical);
 *   - it cites a file that Strict Dad's own self-change detection flagged, with a config-type rule
 *     (workflow, .npmrc, .gitattributes, node.config.json, an npm test script, engines; never a
 *     deleted test or a committed binary);
 *   - its TITLE names the self-change category ("changes its own checks", "self-change");
 *   - its title names nothing that would make it a real problem (secrets, tokens, permissions,
 *     pull_request_target, untrusted input, weakening, skipping, shells...).
 * The title, not the detail, decides: a real problem is its own finding with its own title (the
 * prompt says so), while honest details of the self-change note often say what is NOT there
 * ("no secrets: inherit, pull_request not pull_request_target"), which no word list can read.
 * A qualifying finding is shown as info, marked as the self-change note. Anything else is untouched.
 */
export const SELF_CHANGE_RULES = Object.freeze(new Set(['workflow-change', 'npmrc-change', 'gitattributes-change', 'node-config-change', 'test-script-change', 'engines-change']));
const SELF_CHANGE_WORDS = /\bown checks\b|\bself[- ]?change\b/i;
const RISK_WORDS = /pull_request_target|workflow_run|secret|token|credential|password|permission|inherit|id-token|untrusted|inject|\$\{\{|curl|wget|shell|exfil|leak|malicious|harm|danger|attack|backdoor|bypass|weaken|loosen|lower|fewer|skip|disabl|remov|delet|empt|eval|self-hosted|unsafe|vulnerab|exploit/i;
export function isSelfChangeOnly(f, selfFiles) {
  if (!f || f.severity !== 'high' || !f.file || !(selfFiles instanceof Set) || !selfFiles.has(f.file)) return false;
  const title = String(f.title ?? '');
  return SELF_CHANGE_WORDS.test(title) && !RISK_WORDS.test(title);
}

/**
 * -> { ok: true, verdict, summary, findings, state, counts, selfChangeNotes, needsJess } or { ok: false, reason }
 * `fileExists(path)` (optional) checks citations against the checkout. `selfChangeFiles` (optional
 * Set) = files Strict Dad's own self-change detection flagged with a SELF_CHANGE_RULES rule.
 * `needsJessTag` (marker v5 only): read the needs_jess tag; without it no finding is tagged.
 */
export function parseVerdict(text, nonce, { fileExists = null, selfChangeFiles = null, needsJessTag = false } = {}) {
  if (typeof text !== 'string' || !text.trim()) return { ok: false, reason: 'The review was empty.' };
  if (text.length > MAX_TEXT) return { ok: false, reason: 'The review was too long to trust.' };
  if (typeof nonce !== 'string' || !/^[0-9a-f]{16,64}$/.test(nonce)) return { ok: false, reason: 'No nonce.' };
  const lines = text.replace(/\r\n?/g, '\n').split('\n');
  const begins = [];
  const ends = [];
  lines.forEach((l, i) => {
    const t = l.trim();
    if (t === `${BEGIN} ${nonce}`) begins.push(i);
    if (t === `${END} ${nonce}`) ends.push(i);
  });
  if (begins.length === 0 || ends.length === 0) return { ok: false, reason: 'The review had no verdict block with this run\'s nonce.' };
  if (begins.length > 1 || ends.length > 1) return { ok: false, reason: 'The review had more than one verdict block.' };
  const [b] = begins;
  const [e] = ends;
  if (e <= b) return { ok: false, reason: 'The verdict block was broken.' };
  const after = lines.slice(e + 1).join('\n').replace(/`/g, '').trim();
  if (after) return { ok: false, reason: 'The verdict block wasn\'t at the end of the review.' };
  let raw = lines.slice(b + 1, e).join('\n').trim();
  raw = raw.replace(/^```(?:json)?\s*/i, '').replace(/```$/, '').trim();
  let obj;
  try { obj = JSON.parse(raw); } catch { return { ok: false, reason: 'The verdict block wasn\'t valid JSON.' }; }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return { ok: false, reason: 'The verdict block wasn\'t an object.' };
  if (obj.verdict !== 'PASS' && obj.verdict !== 'FAIL') return { ok: false, reason: 'The verdict must be PASS or FAIL.' };
  if (obj.findings !== undefined && !Array.isArray(obj.findings)) return { ok: false, reason: 'findings must be a list.' };
  const all = obj.findings ?? [];
  if (all.length > 1000) return { ok: false, reason: 'Too many findings to trust.' };
  // Validate, count and rank EVERY finding before anything is trimmed for display.
  const findings = [];
  for (const f of all) {
    if (!f || typeof f !== 'object' || Array.isArray(f)) return { ok: false, reason: 'A finding wasn\'t an object.' };
    const severity = String(f.severity ?? '').toLowerCase();
    if (!SEVERITIES.includes(severity)) return { ok: false, reason: `Unknown severity "${cleanLine(f.severity, 20)}".` };
    const file = cleanPath(f.file);
    const line = Number.isSafeInteger(f.line) && f.line >= 1 ? f.line : null;
    let cited = Boolean(file && line);
    if (cited && fileExists) cited = Boolean(fileExists(file));
    const finding = { severity, file, line, cited, title: cleanLine(f.title, 160) || '(no title)', detail: String(f.detail ?? '').slice(0, 1500), needsJess: needsJessTag === true && f.needs_jess === true };
    if (isSelfChangeOnly(finding, selfChangeFiles)) {
      finding.severity = 'info';
      finding.selfChange = true;
      finding.title = cleanLine(`${finding.title} [self-change: Jess's sign-off in IDM is required]`, 220);
    }
    findings.push(finding);
  }
  findings.sort((x, y) => SEVERITIES.indexOf(x.severity) - SEVERITIES.indexOf(y.severity));
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length]));
  // High findings tagged needs_jess, counted like `counts` from every finding (after the self-change guard, before trimming).
  const needsJess = findings.filter((f) => f.severity === 'high' && f.needsJess).length;
  const blocking = findings.some((f) => BLOCKING.has(f.severity));
  const selfChangeNotes = findings.filter((f) => f.selfChange).length;
  const tooMany = findings.length > MAX_FINDINGS;
  const shown = findings.slice(0, MAX_FINDINGS);
  if (tooMany) shown.push({ severity: 'info', file: null, line: null, cited: false, title: `${findings.length} findings: more than ${MAX_FINDINGS} is a fail (the worst are shown).`, detail: '' });
  // The model is told to say FAIL for any high finding. If every high finding it gave was only the
  // self-change note (guard above) and nothing else blocks, its FAIL came from those alone.
  const failOnlyFromSelfChange = obj.verdict === 'FAIL' && selfChangeNotes > 0 && !blocking;
  if (obj.verdict === 'FAIL' && !failOnlyFromSelfChange && !findings.some((f) => f.cited)) {
    // A FAIL must say where. It still fails, but say the verdict wasn't backed up.
    shown.push({ severity: 'info', file: null, line: null, cited: false, title: 'The reviewer said FAIL without citing a file:line.', detail: '' });
  }
  const state = (obj.verdict === 'PASS' || failOnlyFromSelfChange) && !blocking && !tooMany ? 'success' : 'failure';
  return { ok: true, verdict: obj.verdict, summary: String(obj.summary ?? '').slice(0, 2000), findings: shown, state, counts, selfChangeNotes, needsJess };
}

// Zero-width and invisible characters, and every Unicode dash, for the marker-word check.
const INVISIBLE = new RegExp(`[${String.fromCharCode(0x00ad, 0x180e, 0x200b, 0x200c, 0x200d, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff)}]`, 'g');
const DASHES = new RegExp(`[${String.fromCharCode(0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212, 0xfe58, 0xfe63, 0xff0d)}]`, 'g');
/** Lowercased, NFKC, invisible characters dropped, every dash a "-". */
export const normaliseMarkerText = (text) => String(text ?? '').normalize('NFKC').replace(INVISIBLE, '').replace(DASHES, '-').toLowerCase();

// ---------------------------------------------------------------- the comment

const ZWSP = String.fromCharCode(0x200b);
/** Text from the model, made safe for a GitHub comment: no HTML, no @mentions, no images or links, no tokens. */
export function md(s, { multiline = false, max = 1500 } = {}) {
  let t = redact(String(s ?? '')).slice(0, max);
  t = t.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, ' ');
  t = t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  t = t.replace(/@/g, `@${ZWSP}`);
  // No links, images or footnotes: brackets escaped, bare URLs broken so GitHub won't link them.
  t = t.replace(/\[/g, '\\[').replace(/\]/g, '\\]');
  t = t.replace(/(https?|ftp|file):\/\//gi, `$1:${ZWSP}//`).replace(/\bwww\./gi, `www${ZWSP}.`);
  t = t.replace(/\|/g, '\\|').replace(/`/g, "'");
  if (!multiline) t = t.replace(/\s*\n\s*/g, ' ');
  // No headings, rules or setext underlines that could pass for Strict Dad's own layout.
  t = t.replace(/^(\s*)#/gm, '$1\\#').replace(/^(\s*)([-*_=])(?=\s*\2\s*\2)/gm, '$1\\$2');
  return t.trim();
}

const SEV_LABEL = { critical: 'CRITICAL', high: 'HIGH', medium: 'medium', low: 'low', info: 'info' };
const short = (sha) => String(sha).slice(0, 7);

/** `ci` = { pass, reason } from Strict Dad's own CI check; the review passes only if both do. */
export function renderReview({ result, sha, extra = [], cost = null, ci = { pass: true } }) {
  const out = [];
  const aiPass = result.state === 'success';
  const pass = aiPass && ci.pass;
  out.push(`## Strict Dad: review ${pass ? 'passed' : 'FAILED'}`);
  out.push('');
  out.push(`Reviewed commit \`${short(sha)}\`. AI verdict: **${aiPass ? 'pass' : 'fail'}** (model said ${result.verdict}). CI: **${ci.pass ? 'pass' : 'fail'}**. Findings: ${SEVERITIES.map((s) => `${result.counts[s]} ${s}`).join(', ')}.`);
  if (!ci.pass) out.push('', `> **Strict Dad CI check:** ${md(ci.reason || 'not verified')}`);
  if (result.verdict === 'PASS' && !aiPass) out.push('', 'The model said PASS, but it listed a critical or high finding (or Strict Dad found a problem itself), so the AI verdict is fail.');
  for (const x of extra) out.push('', `> **Strict Dad:** ${md(x)}`);
  out.push(...resultLines(result));
  out.push('', '<sub>Local Strict Dad reviewer (Claude Code, read-only tools, the PR is treated as untrusted data). Status `strict-dad/ai-review`: ' + `${pass ? 'success' : 'failure'}.${cost ? ` Usage: about $${cost.toFixed(2)} equivalent.` : ''} A new push or base change gets a new review; a signed fail for this commit is final.</sub>`);
  return out.join('\n');
}

/** One model's summary, findings table and details (model text always through md()). */
function resultLines(result) {
  const out = [];
  if (result.summary) out.push('', md(result.summary, { multiline: true, max: 2000 }));
  if (result.findings.length) {
    out.push('', '| # | Severity | Where | Finding |', '| --- | --- | --- | --- |');
    result.findings.forEach((f, i) => {
      const where = f.file ? `\`${md(f.file, { max: 200 })}${f.line ? `:${f.line}` : ''}\`${f.cited ? '' : ' (not verified)'}` : '-';
      out.push(`| ${i + 1} | ${SEV_LABEL[f.severity]} | ${where} | ${md(f.title, { max: 160 })}${f.needsJess && f.severity === 'high' ? ' (Jess decides)' : ''} |`);
    });
    const detailed = result.findings.filter((f) => f.detail && f.detail.trim());
    if (detailed.length) {
      out.push('', '<details><summary>Details</summary>', '');
      result.findings.forEach((f, i) => { if (f.detail && f.detail.trim()) out.push(`**${i + 1}. ${md(f.title, { max: 160 })}**`, '', md(f.detail, { multiline: true }), ''); });
      out.push('</details>');
    }
  }
  return out;
}

export const REVIEWER_TITLES = Object.freeze({ claude: 'Claude', codex: 'Codex' });

/**
 * The v4 comment (js-spec-idm#102): the combined result first, then each AI review under its own
 * heading. `sections`: [{ name: 'claude'|'codex', result (parseVerdict) | null, note: why there's
 * no verdict }]. `pass` is the combined verdict AND CI; `routing` says who had to review and why.
 */
export function renderCombined({ sections, sha, pass, ci = { pass: true }, extra = [], routing = '', cost = 0 }) {
  const out = [];
  const word = (s) => (s.result ? (s.result.state === 'success' ? 'pass' : 'fail') : 'fail');
  out.push(`## Strict Dad: review ${pass ? 'passed' : 'FAILED'}`);
  out.push('');
  out.push(`Reviewed commit \`${short(sha)}\`. Reviewers: ${sections.map((s) => `${REVIEWER_TITLES[s.name]} **${word(s)}**`).join(', ')}. CI: **${ci.pass ? 'pass' : 'fail'}**.${routing ? ` ${md(routing, { max: 300 })}` : ''}`);
  if (!ci.pass) out.push('', `> **Strict Dad CI check:** ${md(ci.reason || 'not verified')}`);
  for (const x of extra) out.push('', `> **Strict Dad:** ${md(x)}`);
  for (const s of sections) {
    out.push('', `### ${REVIEWER_TITLES[s.name]}`, '');
    if (!s.result) {
      out.push(`AI verdict: **fail**. ${md(s.note || 'No readable verdict.', { max: 600 })}`);
      continue;
    }
    const aiPass = s.result.state === 'success';
    out.push(`AI verdict: **${aiPass ? 'pass' : 'fail'}** (model said ${s.result.verdict}). Findings: ${SEVERITIES.map((k) => `${s.result.counts[k]} ${k}`).join(', ')}.`);
    if (s.result.verdict === 'PASS' && !aiPass) out.push('', 'The model said PASS, but it listed a critical or high finding (or Strict Dad found a problem itself), so its verdict is fail.');
    out.push(...resultLines(s.result));
  }
  out.push('', '<sub>Local Strict Dad reviewer (Claude Code and Codex, read-only, the PR is treated as untrusted data). Status `strict-dad/ai-review`: ' + `${pass ? 'success' : 'failure'}.${cost ? ` Usage: about $${cost.toFixed(2)} equivalent.` : ''} It passes only if every required reviewer passed. A new push or base change gets a new review; a signed fail for this commit is final.</sub>`);
  return out.join('\n');
}

/** A signed fail without an AI verdict (couldn't inspect the PR, CI not verified, CLI failed). */
export function renderNotice({ title, lines, sha }) {
  return [`## Strict Dad: ${md(title, { max: 120 })}`, '', `Commit \`${short(sha)}\`.`, '', ...lines.map((l) => md(l, { multiline: true, max: 1000 })), '', '<sub>Local Strict Dad reviewer. Status `strict-dad/ai-review`: failure. Anything Strict Dad can\'t check counts as a fail.</sub>'].join('\n');
}

/** How a status description starts when Strict Dad forced the fail (planted verdict markers). */
export const FORCED_DESC = "Failed: Strict Dad's own checks";
/** A fail's status description, made to start with FORCED_DESC (the forced fail can't read as a normal "Failed: 1 high"). */
export const forcedDescription = (desc) => (String(desc ?? '').startsWith(FORCED_DESC) ? String(desc) : `${FORCED_DESC}; ${String(desc ?? '').replace(/^Failed:\s*/, '') || 'see the review'}`);

/** Short status description: "2 high, 1 medium" or "No blocking findings". */
export function statusDescription(result) {
  if (result.state === 'success') {
    const minor = result.counts.medium + result.counts.low;
    return minor ? `Passed: no blocking findings (${minor} minor)` : 'Passed: no blocking findings';
  }
  const parts = ['critical', 'high', 'medium'].filter((s) => result.counts[s]).map((s) => `${result.counts[s]} ${s}`);
  return `Failed: ${parts.length ? parts.join(', ') : `verdict ${result.verdict}`}`;
}
