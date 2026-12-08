// The reviewer's ledger: data/ledger.json. One history per "repo|pr|head|base" (repo lowercase).
//
// "Already reviewed" is decided here, never by a GitHub status (anyone with statuses: write can
// set one). A verdict is recorded BEFORE its comment is posted, together with the exact signed
// comment body: if posting fails, the same signed body is posted again later; the commit is
// never reviewed twice. The final entry for a repo|pr|head|base is the whole signed tuple
// { verdict, ci, cireason, wf, basesha }; once signed, a different tuple for the same key is
// refused until clear() (local, audited in data/ledger-audit.log) removes the entry, unless the
// base SHA or the attested pipeline changed (a re-review: the new tuple becomes the final one).
// The key keeps the base REF (as IDM reads it); the base SHA lives in the tuple.
//
// Fail closed: a ledger file that can't be read or has the wrong shape stops the reviewer from
// starting, and a ledger that can't be saved (after retries) marks itself broken, which stops
// all further reviews until the reviewer is restarted.

import fs from 'node:fs';
import path from 'node:path';
import { checkReviewers, checkCounts } from './marker.mjs';

export const ledgerKey = (repo, pr, head, base) => `${String(repo).toLowerCase()}|${pr}|${head}|${base}`;
/**
 * The repo part of a ledger key (F5-b): "owner/name" for GitHub, as always, and
 * "forge@127.0.0.1:<port>/owner/name" for a Forge pull request (its signing domain first, see
 * lib/marker.mjs). So the same repo, PR number, head and base on the two platforms are two keys.
 * Content keys (contentKey) stay "owner/name": a signed content fail counts on both platforms.
 */
export const platformRepo = (repo, domain = null) => (domain ? `${domain}/${repo}` : repo);
const SHA = /^[0-9a-f]{40}$/;
const PF = new Set(['pass', 'fail']);
const CIREASONS = new Set(['none', 'self-change', 'failed']);
export const TUPLE = Object.freeze(['verdict', 'ci', 'cireason', 'wf', 'basesha']);
// Marker v4 (js-spec-idm#102): an entry also keeps its marker version and `reviewers`. Entries
// written before v4 have neither: they are v3, with no reviewers. Marker v5 (js-spec-idm#134): a v5
// entry also keeps the signed `counts` and `forced`; v3 and v4 entries have neither.
export const versionOf = (e) => (e?.version === 5 ? 5 : e?.version === 4 ? 4 : 3);
export const reviewersOf = (e) => (versionOf(e) >= 4 && typeof e?.reviewers === 'string' ? e.reviewers : null);
export const countsOf = (e) => (versionOf(e) === 5 && typeof e?.counts === 'string' ? e.counts : null);
export const forcedOf = (e) => (versionOf(e) === 5 && (e?.forced === 0 || e?.forced === 1) ? e.forced : null);
/** The signed tuple of an entry (what the marker's MAC covers, besides repo/pr/head/base). */
export const tupleOf = (e) => ({ ...Object.fromEntries(TUPLE.map((k) => [k, e?.[k]])), version: versionOf(e), reviewers: reviewersOf(e), ...(versionOf(e) === 5 ? { counts: countsOf(e), forced: forcedOf(e) } : {}) });
export const sameTuple = (a, b) => TUPLE.every((k) => a?.[k] === b?.[k]) && versionOf(a) === versionOf(b) && reviewersOf(a) === reviewersOf(b)
  && countsOf(a) === countsOf(b) && forcedOf(a) === forcedOf(b);
const RETRY_CODES = new Set(['EPERM', 'EBUSY', 'EACCES', 'EAGAIN']);

/** Throws unless `data` is a ledger: { entries: { key: [ { result, verdict, ci, wf, basesha, ... } ] } }. */
export function checkLedgerShape(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('not an object');
  const e = data.entries;
  if (!e || typeof e !== 'object' || Array.isArray(e)) throw new Error('"entries" is not an object');
  for (const [key, history] of Object.entries(e)) {
    if (key.split('|').length !== 4) throw new Error(`bad key ${key.slice(0, 80)}`);
    if (!Array.isArray(history) || !history.length) throw new Error(`history for ${key.slice(0, 80)} is not a non-empty list`);
    for (const h of history) {
      if (!h || typeof h !== 'object' || Array.isArray(h)) throw new Error('an entry is not an object');
      if (!PF.has(h.result) || !PF.has(h.verdict) || !PF.has(h.ci)) throw new Error('an entry has an unknown result, verdict or ci');
      if (!CIREASONS.has(h.cireason) || (h.ci === 'pass') !== (h.cireason === 'none')) throw new Error('an entry has a bad cireason');
      if (h.result !== (h.verdict === 'pass' && h.ci === 'pass' ? 'pass' : 'fail')) throw new Error('an entry\'s result doesn\'t match its verdict and ci');
      if (!(h.wf === 'none' || SHA.test(h.wf ?? '')) || !SHA.test(h.basesha ?? '')) throw new Error('an entry has a bad wf or basesha');
      if (h.version !== undefined && h.version !== 3 && h.version !== 4 && h.version !== 5) throw new Error('an entry has a bad marker version');
      if (h.version === 4 || h.version === 5) {
        if (!checkReviewers(h.reviewers, h.verdict).ok) throw new Error(`a v${h.version} entry has bad reviewers`);
      } else if (h.reviewers !== undefined && h.reviewers !== null) throw new Error('a v3 entry has reviewers');
      if (h.version === 5) {
        if (!checkCounts(h.counts, h.reviewers, h.verdict, h.forced).ok) throw new Error('a v5 entry has bad counts or forced');
      } else if ((h.counts !== undefined && h.counts !== null) || (h.forced !== undefined && h.forced !== null)) throw new Error('an entry before v5 has counts or forced');
      if (h.posted !== undefined && typeof h.posted !== 'boolean') throw new Error('an entry has a bad "posted"');
      if (h.body !== undefined && h.body !== null && typeof h.body !== 'string') throw new Error('an entry has a bad body');
      if (h.content !== undefined && h.content !== null) {
        const list = typeof h.content === 'string' ? [h.content] : h.content;
        if (!Array.isArray(list) || !list.length || list.length > 4 || !list.every((c) => typeof c === 'string' && c.split('|').length === 3)) throw new Error('an entry has a bad content key');
      }
    }
  }
  const cf = data.contentFails;
  if (cf !== undefined) {
    if (!cf || typeof cf !== 'object' || Array.isArray(cf)) throw new Error('"contentFails" is not an object');
    for (const [k, list] of Object.entries(cf)) {
      if (k.split('|').length !== 3) throw new Error(`bad content key ${k.slice(0, 80)}`);
      if (!Array.isArray(list) || !list.length || !list.every((x) => x && typeof x.pair === 'string')) throw new Error('a content fail list is malformed');
    }
  }
  return true;
}

/**
 * The content a review judged: repo | what | base, where `what` is the head's tree SHA, or
 * "patch:<git patch-id --stable of the reviewed diff>" (round 5: whitespace edits and rebases onto
 * a no-op base commit keep the patch-id). A review's content keys are all of these.
 */
export const contentKey = (repo, tree, base) => `${String(repo).toLowerCase()}|${tree}|${base}`;
export const patchContentKey = (repo, id, base) => contentKey(repo, `patch:${id}`, base);
/** An entry's content keys as a list (older entries hold one string, or nothing). */
export const contentKeysOf = (e) => (e?.content == null ? [] : typeof e.content === 'string' ? [e.content] : [...e.content]);

const sleepSync = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

export class Ledger {
  constructor(file = null, { now = Date.now, fsImpl = fs, retryDelays = [50, 100, 200, 400, 800, 1500, 1500] } = {}) {
    this.file = file;
    this.now = now;
    this.fs = fsImpl;
    this.retryDelays = retryDelays;
    this.entries = {};
    this.contentFails = {};
    this.broken = null;
    if (file) {
      let text = null;
      try { text = fsImpl.readFileSync(file, 'utf8'); } catch (err) { if (err.code !== 'ENOENT') throw new Error(`Can't read the ledger ${file}; refusing to start without it.`); }
      if (text !== null) {
        let data;
        try { data = JSON.parse(text); } catch { throw new Error(`The ledger ${file} is not valid JSON; refusing to start. Fix or restore it.`); }
        try { checkLedgerShape(data); } catch (err) { throw new Error(`The ledger ${file} is damaged (${err.message}); refusing to start. Fix or restore it.`); }
        this.entries = data.entries;
        this.contentFails = data.contentFails ?? {};
      }
    }
    this.auditFile = file ? path.join(path.dirname(file), 'ledger-audit.log') : null;
  }

  history(key) { return Array.isArray(this.entries[key]) ? this.entries[key] : []; }
  has(key) { return this.history(key).length > 0; }
  final(key) { const h = this.history(key); return h.length ? h[h.length - 1] : null; }
  hasFail(key) { return this.history(key).some((e) => e.result === 'fail'); }
  /** Signed but not (yet) on GitHub. */
  needsPost(key) { const f = this.final(key); return Boolean(f && f.posted === false && typeof f.body === 'string'); }

  /**
   * Records a signed tuple before it is posted. The same tuple again is a no-op. A different tuple
   * for a key is refused (throws) until Jess clears it, with one exception (final round): when the
   * context changed, i.e. the base SHA (main moved) or the attested pipeline (wf) differs from the
   * final entry, the new tuple is appended and becomes the final one. With the same base SHA the
   * AI verdict can't change (only the CI fields are re-signed). Throws if it can't be saved.
   */
  record(key, entry) {
    const prev = this.final(key);
    if (prev) {
      if (sameTuple(prev, entry)) return prev;
      const newContext = prev.basesha !== entry.basesha || prev.wf !== entry.wf;
      if (!newContext) throw new Error('Refused: a different result is already signed for this commit and base (Jess can clear it on the PC).');
      if (prev.basesha === entry.basesha && prev.verdict !== entry.verdict) throw new Error('Refused: the AI verdict for this commit and base SHA is final; only a new base SHA gets a new AI review.');
      // A review is never re-signed at an older marker version (js-spec-idm#97, #134): v4 to v3 would
      // drop its reviewers (IDM would read the v3 pass as Claude alone), v5 to v4 or v3 its signed
      // counts. Rolling markerVersion back can't do it.
      if (prev.basesha === entry.basesha && versionOf(entry) < versionOf(prev)) throw new Error(`Refused: this commit and base SHA were signed at marker v${versionOf(prev)}; a re-sign can't go back to v${versionOf(entry)}.`);
      // Nor is an older review re-signed as v5: its counts were never signed, so v5 couldn't truthfully give them.
      if (prev.basesha === entry.basesha && versionOf(entry) === 5 && versionOf(prev) !== 5) throw new Error(`Refused: this commit and base SHA were signed at marker v${versionOf(prev)}; a re-sign can't add v5 counts.`);
      // v4 and v5: a re-sign keeps the earlier reviewers unchanged (the AI verdicts it carries stand).
      if (prev.basesha === entry.basesha && versionOf(prev) >= 4 && versionOf(entry) === versionOf(prev) && reviewersOf(prev) !== reviewersOf(entry)) throw new Error('Refused: a re-sign must carry over the earlier reviewers.');
      // v5: and its signed counts and forced.
      if (prev.basesha === entry.basesha && versionOf(prev) === 5 && versionOf(entry) === 5 && (countsOf(prev) !== countsOf(entry) || forcedOf(prev) !== forcedOf(entry))) throw new Error('Refused: a re-sign must carry over the earlier counts and forced.');
    }
    if (versionOf(entry) >= 4 && !checkReviewers(entry.reviewers, entry.verdict).ok) throw new Error(`Refused: a v${versionOf(entry)} entry needs valid reviewers for its verdict.`);
    if (versionOf(entry) === 5 && !checkCounts(entry.counts, entry.reviewers, entry.verdict, entry.forced).ok) throw new Error('Refused: a v5 entry needs valid counts and forced for its reviewers and verdict.');
    if (versionOf(entry) !== 5 && ((entry.counts !== undefined && entry.counts !== null) || (entry.forced !== undefined && entry.forced !== null))) throw new Error('Refused: only a v5 entry carries counts and forced.');
    const cks = [...new Set(contentKeysOf(entry).filter((c) => typeof c === 'string' && c.split('|').length === 3))];
    // The same content (tree or patch-id, + base) can't be re-rolled into a pass under another head or PR.
    if (entry.verdict === 'pass' && this.hasContentFail(cks)) throw new Error('Refused: this exact content already has a signed fail (Jess can clear it on the PC).');
    const result = entry.verdict === 'pass' && entry.ci === 'pass' ? 'pass' : 'fail';
    const e = { result, ...tupleOf(entry), at: new Date(this.now()).toISOString(), url: entry.url ?? null, posted: entry.posted ?? true, body: entry.body ?? null, desc: entry.desc ?? null, content: cks.length ? cks : null };
    const before = this.entries[key];
    const beforeContent = new Map(cks.map((c) => [c, this.contentFails[c]]));
    this.entries[key] = [...this.history(key), e];
    if (entry.verdict === 'fail') for (const c of cks) this.contentFails[c] = [...(beforeContent.get(c) ?? []), { pair: key, at: e.at }];
    try { this.save(); } catch (err) {
      if (before === undefined) delete this.entries[key]; else this.entries[key] = before;
      for (const [c, b] of beforeContent) { if (b === undefined) delete this.contentFails[c]; else this.contentFails[c] = b; }
      throw err;
    }
    return e;
  }

  /** Has this content (one key, or any of a list of keys) ever been signed with a failing verdict? */
  hasContentFail(ck) { return (Array.isArray(ck) ? ck : [ck]).some((c) => typeof c === 'string' && Array.isArray(this.contentFails[c]) && this.contentFails[c].length > 0); }

  /** Every content key the history of `key` carries (to clear them together with the entry). */
  contentKeysFor(key) { return [...new Set(this.history(key).flatMap(contentKeysOf))]; }

  /** Jess, on this PC only: forget a content fail so the same content may pass again. Audited. */
  clearContent(ck, { who = 'local' } = {}) {
    const previous = this.contentFails[ck];
    if (!previous) return false;
    delete this.contentFails[ck];
    try { this.save(); } catch (err) { this.contentFails[ck] = previous; throw err; }
    if (this.auditFile) this.fs.appendFileSync(this.auditFile, `${JSON.stringify({ at: new Date(this.now()).toISOString(), action: 'clear-content', content: ck, who, previous })}\n`);
    return true;
  }

  /** The comment is on GitHub: keep its link, drop the stored body. */
  markPosted(key, url) {
    const f = this.final(key);
    if (!f) return;
    const prev = { ...f };
    f.posted = true;
    f.url = url ?? f.url;
    f.body = null;
    try { this.save(); } catch (err) { Object.assign(f, prev); throw err; }
  }

  /** Jess, on this PC only: forget a key so it's reviewed again. Audited. */
  clear(key, { who = 'local' } = {}) {
    const previous = this.history(key);
    if (!previous.length) return false;
    delete this.entries[key];
    try { this.save(); } catch (err) { this.entries[key] = previous; throw err; }
    if (this.auditFile) this.fs.appendFileSync(this.auditFile, `${JSON.stringify({ at: new Date(this.now()).toISOString(), action: 'clear', key, who, previous: previous.map(({ body, ...rest }) => rest) })}\n`);
    return true;
  }

  /**
   * One line in data/ledger-audit.log for an owner action that isn't a ledger change (e.g. "Review
   * next"), with when it happened. Throws if it can't be written, so the action doesn't happen
   * unlogged. A ledger without a file (the demo) logs nothing. -> the line's object.
   */
  audit(action, fields = {}) {
    const line = { at: new Date(this.now()).toISOString(), action, ...fields };
    if (this.auditFile) {
      this.fs.mkdirSync(path.dirname(this.auditFile), { recursive: true });
      this.fs.appendFileSync(this.auditFile, `${JSON.stringify(line)}\n`);
    }
    return line;
  }

  /** Write to a temp file, then rename over the ledger, retrying while Windows holds the file. */
  save() {
    if (!this.file) return;
    if (this.broken) throw new Error(`The ledger can't be saved (${this.broken}); restart Strict Dad.`);
    const tmp = `${this.file}.tmp`;
    let last;
    for (let attempt = 0; attempt <= this.retryDelays.length; attempt += 1) {
      try {
        this.fs.mkdirSync(path.dirname(this.file), { recursive: true });
        this.fs.writeFileSync(tmp, JSON.stringify({ version: 1, entries: this.entries, contentFails: this.contentFails }, null, 2));
        this.fs.renameSync(tmp, this.file);
        return;
      } catch (err) {
        last = err;
        if (!RETRY_CODES.has(err.code) || attempt === this.retryDelays.length) break;
        sleepSync(this.retryDelays[attempt]);
      }
    }
    this.broken = `${last?.code ?? 'error'}: ${String(last?.message ?? '').slice(0, 120)}`;
    throw new Error(`Couldn't save the ledger (${this.broken}). Reviews are stopped until Strict Dad is restarted.`);
  }
}
