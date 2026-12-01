// The reviewer's ledger: data/ledger.json. One history per "repo|pr|head|base" (repo lowercase).
//
// "Already reviewed" is decided here, never by a GitHub status (anyone with statuses: write can
// set one). Only signed, final results are recorded. A signed fail is permanent for that
// repo|pr|head|base: record() refuses a pass after a fail, and only clear() (local, audited in
// data/ledger-audit.log) removes an entry. If the file can't be read, the ledger refuses to
// start rather than forget a fail.

import fs from 'node:fs';
import path from 'node:path';

export const ledgerKey = (repo, pr, head, base) => `${String(repo).toLowerCase()}|${pr}|${head}|${base}`;

export class Ledger {
  constructor(file = null, { now = Date.now } = {}) {
    this.file = file;
    this.now = now;
    this.entries = {};
    if (file) {
      let text = null;
      try { text = fs.readFileSync(file, 'utf8'); } catch (err) { if (err.code !== 'ENOENT') throw new Error(`Can't read the ledger ${file}; refusing to start without it.`); }
      if (text !== null) {
        let data;
        try { data = JSON.parse(text); } catch { throw new Error(`The ledger ${file} is not valid JSON; refusing to start. Fix or restore it.`); }
        if (!data || typeof data.entries !== 'object') throw new Error(`The ledger ${file} has no entries; refusing to start.`);
        this.entries = data.entries;
      }
    }
    this.auditFile = file ? path.join(path.dirname(file), 'ledger-audit.log') : null;
  }

  history(key) { return Array.isArray(this.entries[key]) ? this.entries[key] : []; }
  has(key) { return this.history(key).length > 0; }
  /** The last entry, or null. */
  final(key) { const h = this.history(key); return h.length ? h[h.length - 1] : null; }
  hasFail(key) { return this.history(key).some((e) => e.result === 'fail'); }

  /** Records a signed result. A pass after a fail is refused (throws). */
  record(key, entry) {
    const result = entry.verdict === 'pass' && entry.ci === 'pass' ? 'pass' : 'fail';
    if (result === 'pass' && this.hasFail(key)) throw new Error('Refused: this head already has a signed fail.');
    const e = { result, verdict: entry.verdict, ci: entry.ci, wf: entry.wf, basesha: entry.basesha, at: new Date(this.now()).toISOString(), url: entry.url ?? null };
    this.entries[key] = [...this.history(key), e];
    this.save();
    return e;
  }

  /** Jess, on this PC only: forget a key so it's reviewed again. Audited. */
  clear(key, { who = 'local' } = {}) {
    const previous = this.history(key);
    if (!previous.length) return false;
    delete this.entries[key];
    this.save();
    if (this.auditFile) fs.appendFileSync(this.auditFile, `${JSON.stringify({ at: new Date(this.now()).toISOString(), action: 'clear', key, who, previous })}\n`);
    return true;
  }

  save() {
    if (!this.file) return;
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const tmp = `${this.file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ version: 1, entries: this.entries }, null, 2));
    fs.renameSync(tmp, this.file);
  }
}
