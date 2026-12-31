// The page's look (js-spec-idm#230): how a result is marked, light and dark, and that everything it needs is on this PC.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { isLatest, markFor, needsJess, penned, withoutOldWaits } from '../public/marks.js';

const read = (f) => fs.readFileSync(new URL(`../public/${f}`, import.meta.url), 'utf8');
const pr = (number, state, over = {}) => ({ repo: 'js-spec-hub', number, state, ...over });
const signOff = { verdict: 'pass', ci: 'fail', cireason: 'self-change' };

test('isLatest: the newest marked result for a PR, on its own platform', () => {
  const recent = [pr(1, 'success'), pr(2, 'failure'), pr(1, 'failure'), pr(1, 'failure', { platform: 'forge' }), pr(1, 'failure', { platform: 'github' })];
  assert.deepEqual(recent.map((_, i) => isLatest(recent, i)), [true, true, false, true, false]);
  assert.equal(isLatest([pr(3, 'waiting'), pr(3, 'skipped'), pr(3, 'error'), pr(3, 'failure')], 3), true, 'nothing was marked since');
  assert.equal(isLatest([pr(3, 'success'), pr(3, 'error'), pr(3, 'failure')], 2), false);
  for (const i of [-1, 5, 0.5, NaN, undefined]) assert.equal(isLatest(recent, i), false, String(i));
});

test('withoutOldWaits: a PR that waits is listed once, and nothing that was marked is ever left out', () => {
  const recent = [pr(1, 'waiting'), pr(2, 'waiting'), pr(1, 'waiting'), pr(2, 'failure'), pr(2, 'waiting'), pr(1, 'error'), pr(1, 'waiting', { platform: 'forge' }), pr(3, 'success'), pr(3, 'waiting'), pr(1, 'skipped'), pr(3, 'failure')];
  const kept = withoutOldWaits(recent);
  assert.deepEqual(kept.map((r) => recent.indexOf(r)), [0, 1, 3, 5, 6, 7, 9, 10]);
  assert.deepEqual(recent.filter((r) => !kept.includes(r)).map((r) => r.state), ['waiting', 'waiting', 'waiting']);
  assert.deepEqual(withoutOldWaits([]), []);
});

test('markFor: only a failure that still stands gets the stamp', () => {
  const recent = [pr(1, 'failure', { verdict: 'fail', ci: 'pass', cireason: 'none' }), pr(2, 'success'), pr(2, 'failure', { verdict: 'fail' })];
  assert.deepEqual(markFor(recent, 0), { mark: 'cross', word: 'Failed', stamp: true });
  assert.deepEqual(markFor(recent, 1), { mark: 'tick', word: 'Passed', stamp: false });
  assert.deepEqual(markFor(recent, 2), { mark: 'cross', word: 'Failed', stamp: false }, 'it passed later');
  for (const [state, word] of [['error', 'Not marked'], ['skipped', 'Skipped'], ['waiting', 'Waiting'], ['something-new', 'something-new'], [undefined, 'Unknown']]) assert.deepEqual(markFor([pr(1, state)], 0), { mark: 'dash', word, stamp: false });
});

test('markFor: "Your call" is only for a passed review that needs Jess\'s sign-off, never for a real fail', () => {
  assert.deepEqual(markFor([pr(1, 'failure', signOff)], 0), { mark: 'question', word: 'Your call', stamp: false });
  for (const over of [{ verdict: 'fail' }, { verdict: undefined }, { cireason: 'failed' }, { cireason: 'none' }, { cireason: undefined }]) {
    const r = pr(1, 'failure', { ...signOff, ...over });
    assert.equal(needsJess(r), false, JSON.stringify(over));
    assert.deepEqual(markFor([r], 0), { mark: 'cross', word: 'Failed', stamp: true }, JSON.stringify(over));
  }
  assert.equal(needsJess(pr(1, 'success', signOff)), false);
});

test('penned: his reason, said like a person', () => {
  assert.equal(penned('Failed: Claude 1 high; Codex 2 medium'), 'Claude found 1 high; Codex found 2 medium.');
  assert.equal(penned('Failed: 1 critical, 2 high'), '1 critical, 2 high.');
  assert.equal(penned('Failed: not every file could be checked (see the review)'), 'Not every file could be checked (see the review)');
  for (const none of [null, undefined, '', 'Failed:', 'Failed']) assert.equal(penned(none), '');
});

// ---------- light and dark ----------

const css = read('app.css');
const colours = (selector) => Object.fromEntries([...css.slice(css.indexOf(selector)).split('}')[0].matchAll(/--([a-z]+): (#[0-9a-f]{6});/g)].map((m) => [m[1], m[2]]));
const light = colours(':root {');
const dark = colours(':root[data-theme="dark"] {');
const contrast = (a, b) => {
  const lum = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)).reduce((sum, c, i) => sum + c * [0.2126, 0.7152, 0.0722][i], 0);
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
};

test('light and dark have the same colours to set, and everything written can be read in both', () => {
  assert.deepEqual(Object.keys(dark), Object.keys(light));
  assert.deepEqual(Object.keys(light), ['paper', 'ink', 'soft', 'hair', 'margin', 'red']);
  for (const [name, t] of Object.entries({ light, dark })) for (const c of ['ink', 'soft', 'red']) assert.ok(contrast(t[c], t.paper) >= 4.5, `${name} ${c}: ${contrast(t[c], t.paper).toFixed(2)}`);
});

/** theme.js on a made-up browser. */
async function themed(n, { saved = null, systemDark = false, broken = false } = {}) {
  const store = new Map(saved === null ? [] : [['strict-dad-theme', saved]]);
  const heard = {};
  const on = (type, fn) => { heard[type] = fn; };
  const button = { textContent: '', addEventListener: (type, fn) => on(`button-${type}`, fn) };
  const root = { dataset: {} };
  const refuse = () => { throw new Error('storage is off'); };
  const system = { matches: systemDark, addEventListener: (type, fn) => on(`system-${type}`, fn) };
  globalThis.window = { matchMedia: () => system, addEventListener: on };
  globalThis.document = { documentElement: root, getElementById: (id) => (id === 'theme' ? button : null), addEventListener: on };
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: broken ? { getItem: refuse, setItem: refuse } : { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) } });
  await import(`../public/theme.js?try=${n}`);
  const first = root.dataset.theme; // before the page is drawn
  heard.DOMContentLoaded();
  return { first, root, button, store, heard, system };
}

test('light or dark: follows the computer until one is picked, then remembers the pick', async () => {
  assert.equal((await themed(1)).first, 'light');
  const t = await themed(2, { systemDark: true });
  assert.equal(t.first, 'dark');
  assert.equal(t.button.textContent, 'Light mode');
  assert.equal(t.store.size, 0, 'following the computer isn\'t a pick');
  t.system.matches = false; t.heard['system-change']();
  assert.equal(t.root.dataset.theme, 'light');
  t.heard['button-click']();
  assert.deepEqual([t.root.dataset.theme, t.button.textContent, [...t.store]], ['dark', 'Light mode', [['strict-dad-theme', 'dark']]]);
  t.heard['system-change']();
  assert.equal(t.root.dataset.theme, 'dark', 'the pick wins');
  assert.equal((await themed(3, { saved: 'light', systemDark: true })).first, 'light', 'next time');
  assert.equal((await themed(4, { saved: 'purple' })).first, 'light', 'anything else saved is ignored');
  const off = await themed(5, { broken: true });
  off.heard['button-click']();
  assert.equal(off.root.dataset.theme, 'dark', 'still switches when the browser won\'t remember');
});

test('the page loads nothing from anywhere else, keeps nothing but the pick, and is themed before it\'s drawn', () => {
  const html = read('index.html');
  for (const f of ['index.html', 'app.css']) for (const m of read(f).matchAll(/(?:src|href)="([^"]+)"|url\("([^"]+)"\)/g)) assert.match(m[1] ?? m[2], /^(?:\/[^/]|#)/, `${f}: ${m[0]}`);
  assert.ok(html.indexOf('/theme.js') < html.indexOf('/app.css'));
  const js = read('app.js');
  assert.equal((js.match(/\.disabled = true; await post\(/g) ?? []).length, 0, 'every list button goes through thenRedraw');
  assert.doesNotMatch(html, /<script src="\/theme\.js"[^>]*(?:async|defer|module)/);
  assert.doesNotMatch(read('app.js') + read('marks.js'), /localStorage|sessionStorage|indexedDB/);
  assert.match(css, /\[hidden\] \{ display: none !important; \}/, 'a button that\'s hidden stays hidden');
  assert.match(read('fonts/LICENCE.txt'), /SIL OPEN FONT LICENSE/i);
});
