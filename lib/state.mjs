// What the reviewer remembers between restarts, in data/state.json (git-ignored): today's
// count of AI runs, in total and per repo, and of Codex runs (so a restart doesn't reset the
// caps), and the last results for the page. Never a token. Signed results live in the ledger (lib/ledger.mjs).

import fs from 'node:fs';
import path from 'node:path';

const MAX_RECENT = 60;

export const localDay = (t = Date.now()) => {
  const d = new Date(t);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
};

export class StateStore {
  constructor(file = null, { now = Date.now } = {}) {
    this.file = file;
    this.now = now;
    this.data = { day: localDay(now()), reviewsToday: 0, codexToday: 0, perRepo: {}, recent: [] };
    if (file) {
      try {
        const d = JSON.parse(fs.readFileSync(file, 'utf8'));
        if (d && typeof d === 'object') {
          this.data.day = typeof d.day === 'string' ? d.day : this.data.day;
          this.data.reviewsToday = Number.isInteger(d.reviewsToday) && d.reviewsToday >= 0 ? d.reviewsToday : 0;
          this.data.codexToday = Number.isInteger(d.codexToday) && d.codexToday >= 0 ? d.codexToday : 0;
          this.data.perRepo = d.perRepo && typeof d.perRepo === 'object' ? d.perRepo : {};
          this.data.recent = Array.isArray(d.recent) ? d.recent.slice(0, MAX_RECENT) : [];
        }
      } catch { /* first run */ }
    }
  }

  rollDay() {
    const today = localDay(this.now());
    if (this.data.day !== today) {
      this.data.day = today;
      this.data.reviewsToday = 0;
      this.data.codexToday = 0;
      this.data.perRepo = {};
      this.save();
    }
  }

  get reviewsToday() { this.rollDay(); return this.data.reviewsToday; }
  /** Codex runs today (js-spec-idm#102), against codexDailyCap. */
  get codexToday() { this.rollDay(); return this.data.codexToday; }
  repoToday(repo) { this.rollDay(); return Number(this.data.perRepo[repo]) || 0; }
  get recent() { return this.data.recent; }

  /** Called only when the CLI actually starts a review. */
  countReview(repo) {
    this.rollDay();
    this.data.reviewsToday += 1;
    this.data.perRepo[repo] = (Number(this.data.perRepo[repo]) || 0) + 1;
    this.save();
  }

  /** Called only when a Codex run actually starts. */
  countCodex() {
    this.rollDay();
    this.data.codexToday += 1;
    this.save();
  }

  record(entry) {
    this.data.recent.unshift(entry);
    this.data.recent.length = Math.min(this.data.recent.length, MAX_RECENT);
    this.save();
  }

  save() {
    if (!this.file) return;
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      const tmp = `${this.file}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(this.data, null, 2));
      fs.renameSync(tmp, this.file);
    } catch { /* the page still works from memory */ }
  }
}
