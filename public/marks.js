// How a result is marked on the page. It only decides how the page looks: the verdict itself was made and
// signed by the server, and nothing here can change it.

/** Is this the newest result for its pull request? `recent` is newest first. Written by JS SPEC AI (qwen3.5:9b, on Jess's PC). */
export function isLatest(recent, i) {
  if (!Number.isInteger(i) || i < 0 || i >= recent.length) return false;
  const key = (r) => `${r.repo}#${r.number}@${r.platform || 'github'}`;
  for (let j = 0; j < i; j++) {
    const other = recent[j];
    if (other.state === 'waiting' || other.state === 'skipped') continue; // nothing was marked
    if (key(other) === key(recent[i])) return false;
  }
  return true;
}

/** The AI passed and CI was fine, but the PR changes its own checks, so only Jess's sign-off in IDM is missing. */
export const needsJess = (r) => r.state === 'failure' && r.verdict === 'pass' && r.cireason === 'self-change';

/**
 * The mark in the margin, and the word that says the same thing.
 * stamp: a failure that still stands (nothing newer was marked for that PR) gets the big one.
 */
export function markFor(recent, i) {
  const r = recent[i];
  if (r.state === 'success') return { mark: 'tick', word: 'Passed', stamp: false };
  if (needsJess(r)) return { mark: 'question', word: 'Your call', stamp: false };
  if (r.state === 'failure') return { mark: 'cross', word: 'Failed', stamp: isLatest(recent, i) };
  return { mark: 'dash', word: { error: 'Not marked', skipped: 'Skipped', waiting: 'Waiting' }[r.state] ?? String(r.state ?? 'Unknown'), stamp: false };
}

/** What he writes under a failure: the reason he gave ("Failed: Claude 1 high"), said like a person ("Claude found 1 high."). */
export function penned(reason) {
  const text = String(reason ?? '').replace(/^Failed:?\s*/, '').replace(/\b(Claude|Codex) (?=\d)/g, '$1 found ').trim();
  return text ? `${text[0].toUpperCase()}${text.slice(1)}${/[.!?)]$/.test(text) ? '' : '.'}` : '';
}
