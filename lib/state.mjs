// What the reviewer remembers between restarts, in data/state.json (git-ignored): today's
// review count (so a restart doesn't reset the daily cap) and the last verdicts for the page.
// Never a token.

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
    this.data = { day: localDay(now()), reviewsToday: 0, recent: [] };
    if (file) {
      try {
        const d = JSON.parse(fs.readFileSync(file, 'utf8'));
        if (d && typeof d === 'object') {
          this.data.day = typeof d.day === 'string' ? d.day : this.data.day;
          this.data.reviewsToday = Number.isInteger(d.reviewsToday) && d.reviewsToday >= 0 ? d.reviewsToday : 0;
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
      this.save();
    }
  }

  get reviewsToday() { this.rollDay(); return this.data.reviewsToday; }
  get recent() { return this.data.recent; }

  countReview() {
    this.rollDay();
    this.data.reviewsToday += 1;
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
