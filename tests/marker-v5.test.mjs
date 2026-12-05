// Marker v5 (js-spec-idm#134): the signed per-reviewer counts and `forced`, in the marker, the
// ledger and /api/verify. The exact format is docs/marker-v5.md.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { makeMarker, verifyMarker, macFor, checkCounts, countsString, parseCounts } from '../lib/marker.mjs';
import { Ledger, ledgerKey, checkLedgerShape, sameTuple } from '../lib/ledger.mjs';
import { parseVerdict, forcedDescription, FORCED_DESC, BEGIN, END } from '../lib/verdict.mjs';
import { buildPrompt } from '../lib/prompt.mjs';
import { verifyRequest } from '../server.mjs';

const key = crypto.randomBytes(32);
const H = 'c'.repeat(40);
const BS = 'b'.repeat(40);
const WF = 'e'.repeat(40);
const REPO = 'jessplayz2021/js-spec-hub';
const base = { repo: 'Jessplayz2021/js-spec-hub', pr: 12, head: H, base: 'main', basesha: BS, ci: 'pass', cireason: 'none', wf: WF };
const expect = { repo: 'Jessplayz2021/js-spec-hub', pr: 12, head: H, base: 'main' };
const V5 = { ...base, verdict: 'fail', version: 5, reviewers: 'claude:fail,codex:pass', counts: 'claude:c0h1j1,codex:c0h0j0', forced: 0 };
const V4 = { ...base, verdict: 'fail', version: 4, reviewers: 'claude:fail,codex:pass' };
const head5 = `repo=${REPO} pr=12 head=${H} base=main basesha=${BS} verdict=fail ci=pass cireason=none wf=${WF}`;
/** A v5 line signed with the right key over exactly the given fields (a forged-but-signed tuple). */
function signed5({ verdict = 'fail', reviewers = V5.reviewers, counts = V5.counts, forced = '0' } = {}) {
  const mac = crypto.createHmac('sha256', key).update(['v5', REPO, 12, H, 'main', BS, verdict, 'pass', 'none', WF, reviewers, counts, forced].join('|')).digest('hex');
  return `<!-- strict-dad:v5 repo=${REPO} pr=12 head=${H} base=main basesha=${BS} verdict=${verdict} ci=pass cireason=none wf=${WF} reviewers=${reviewers} counts=${counts} forced=${forced} mac=${mac} -->`;
}

test('v5: exact format, the MAC covers reviewers, counts and forced, and a round trip returns them', () => {
  const m = makeMarker({ key, ...V5 });
  assert.match(m, new RegExp(`^<!-- strict-dad:v5 ${head5} reviewers=claude:fail,codex:pass counts=claude:c0h1j1,codex:c0h0j0 forced=0 mac=[0-9a-f]{64} -->$`));
  const mac = crypto.createHmac('sha256', key).update(`v5|${REPO}|12|${H}|main|${BS}|fail|pass|none|${WF}|claude:fail,codex:pass|claude:c0h1j1,codex:c0h0j0|0`).digest('hex');
  assert.ok(m.endsWith(`mac=${mac} -->`));
  assert.equal(m, signed5());
  assert.deepEqual(verifyMarker(`## review\n\n${m}`, key, expect), { ok: true, ...V5, repo: REPO });
  // forced=1 round trip, and reviewers=none with counts=none (no AI ran).
  const f1 = verifyMarker(makeMarker({ key, ...V5, forced: 1 }), key, expect);
  assert.equal(f1.ok, true);
  assert.equal(f1.forced, 1);
  const none = verifyMarker(makeMarker({ key, ...V5, reviewers: 'none', counts: 'none' }), key, expect);
  assert.equal(none.ok, true);
  assert.equal(none.counts, 'none');
  // v3 and v4 answers are exactly as before: no counts or forced keys at all.
  assert.deepEqual(Object.keys(verifyMarker(makeMarker({ key, ...V4 }), key, expect)).sort(), ['base', 'basesha', 'ci', 'cireason', 'head', 'ok', 'pr', 'repo', 'reviewers', 'verdict', 'version', 'wf']);
});

test('v5: changed counts or forced break the MAC', () => {
  const m = makeMarker({ key, ...V5 });
  const swaps = [
    ['counts=claude:c0h1j1', 'counts=claude:c1h1j1'], ['counts=claude:c0h1j1', 'counts=claude:c0h2j1'], ['counts=claude:c0h1j1', 'counts=claude:c0h1j0'],
    ['counts=claude:c0h1j1', 'counts=claude:noverdict'], ['forced=0', 'forced=1'], ['reviewers=claude:fail,codex:pass', 'reviewers=claude:fail,codex:fail'],
  ];
  for (const [a, b] of swaps) assert.equal(verifyMarker(m.replace(a, b), key, expect).reason, 'bad-mac', b);
  assert.equal(verifyMarker(m, crypto.randomBytes(32), expect).reason, 'bad-mac', 'another key');
});

test('v5: removed, reordered or duplicated fields, and stray text, are malformed', () => {
  const m = makeMarker({ key, ...V5 });
  const mac = /mac=([0-9a-f]{64})/.exec(m)[1];
  const cases = [
    m.replace(' counts=claude:c0h1j1,codex:c0h0j0', ''),
    m.replace(' forced=0', ''),
    m.replace(' counts=claude:c0h1j1,codex:c0h0j0 forced=0', ''),
    m.replace('counts=claude:c0h1j1,codex:c0h0j0 forced=0', 'forced=0 counts=claude:c0h1j1,codex:c0h0j0'),
    m.replace('reviewers=claude:fail,codex:pass counts=', 'counts=claude:c0h1j1,codex:c0h0j0 reviewers=claude:fail,codex:pass x='),
    m.replace(' forced=0', ' forced=0 forced=0'),
    m.replace(' counts=', ' counts=claude:c0h0j0 counts='),
    m.replace(' forced=0', ' forced=0 extra=1'),
    m.replace(` mac=${mac}`, ` mac=${mac} mac=${mac}`),
    m.replace('counts=', 'counts= '),
  ];
  for (const c of cases) assert.equal(verifyMarker(c, key, expect).ok, false, c);
  for (const c of cases) assert.equal(verifyMarker(c, key, expect).reason, 'malformed-marker', c);
});

test('v5: the counts grammar is strict (digits only, 0..1000, no leading zeros, no unicode digits), even when correctly signed', () => {
  const bad = [
    'claude:c0h1jx,codex:c0h0j0', 'claude:c0h1j1,codex:c0h0j', 'claude:c-1h1j1,codex:c0h0j0', 'claude:c0h1j1,codex:c+0h0j0',
    'claude:c01h1j1,codex:c0h0j0', 'claude:c0h1001j1,codex:c0h0j0', 'claude:c0h99999999999999999999j1,codex:c0h0j0', 'claude:c1e3h1j1,codex:c0h0j0',
    `claude:c${String.fromCharCode(0x0660)}h1j1,codex:c0h0j0`, `claude:c0h${String.fromCharCode(0xff11)}j1,codex:c0h0j0`, `claude:c0h1j1,codex:c0h0j${String.fromCharCode(0x0966)}`,
    'claude:C0H1J1,codex:c0h0j0', 'claude:h1c0j1,codex:c0h0j0', 'claude:c0.h1.j1,codex:c0h0j0', 'claude:c0h1j1;codex:c0h0j0', 'claude:c0h1j1,,codex:c0h0j0',
    'claude:c0h1j1,codex:c0h0j0,', 'claude:NoVerdict,codex:c0h0j0', 'claude:noverdict1,codex:c0h0j0', '', 'NONE',
  ];
  for (const counts of bad) {
    const r = verifyMarker(signed5({ counts }), key, expect);
    assert.equal(r.ok, false, counts);
    assert.match(r.reason, /^(?:bad-counts|counts-reviewers-mismatch|malformed-marker)$/, counts);
    assert.throws(() => makeMarker({ key, ...V5, counts }), /Bad marker fields/, counts);
  }
  // The edges that ARE allowed.
  for (const counts of ['claude:c1000h1000j1000,codex:c0h0j0', 'claude:c999h10j10,codex:c0h0j0', 'claude:noverdict,codex:c0h0j0']) {
    assert.equal(verifyMarker(signed5({ counts }), key, expect).ok, true, counts);
  }
  // forced: exactly 0 or 1.
  for (const forced of ['2', '01', '-0', 'true', String.fromCharCode(0xff11), '']) assert.equal(verifyMarker(signed5({ forced }), key, expect).ok, false, forced);
  for (const forced of [2, '0', '1', true, null, undefined, NaN]) assert.throws(() => makeMarker({ key, ...V5, forced }), /Bad marker fields/, String(forced));
});

test('v5: counts must match the reviewers and the verdict (names, order, results), even when correctly signed', () => {
  const cases = [
    [{ counts: 'claude:c0h1j1' }, 'counts-reviewers-mismatch'],
    [{ counts: 'codex:c0h0j0,claude:c0h1j1' }, 'counts-reviewers-mismatch'],
    [{ counts: 'claude:c0h1j1,claude:c0h0j0' }, 'counts-reviewers-mismatch'],
    [{ counts: 'claude:c0h1j1,codex:c0h0j0,codex:c0h0j0' }, 'counts-reviewers-mismatch'],
    [{ counts: 'none' }, 'counts-reviewers-mismatch'],
    [{ reviewers: 'none', counts: 'claude:c0h0j0' }, 'counts-reviewers-mismatch'],
    [{ counts: 'claude:c0h1j1,codex:noverdict' }, 'noverdict-without-fail'],
    [{ counts: 'claude:c0h1j1,codex:c0h1j0' }, 'pass-with-blocking-counts'],
    [{ counts: 'claude:c0h1j1,codex:c1h0j0' }, 'pass-with-blocking-counts'],
    [{ counts: 'claude:c0h1j2,codex:c0h0j0' }, 'needsjess-above-high'],
    [{ counts: 'claude:c3h0j1,codex:c0h0j0' }, 'needsjess-above-high'],
    [{ verdict: 'pass', reviewers: 'claude:pass,codex:pass', counts: 'claude:c0h0j0,codex:c0h0j0', forced: '1' }, 'forced-without-fail'],
  ];
  for (const [over, reason] of cases) {
    assert.equal(verifyMarker(signed5(over), key, expect).reason, reason, JSON.stringify(over));
    assert.throws(() => makeMarker({ key, ...V5, ...over, forced: Number(over.forced ?? 0) }), new RegExp(reason), JSON.stringify(over));
  }
  assert.equal(verifyMarker(signed5({ verdict: 'pass', reviewers: 'claude:pass,codex:pass', counts: 'claude:c0h0j0,codex:c0h0j0' }), key, expect).ok, true);
});

test('v5 and v4 can\'t be confused: same other fields, different MAC, and neither line verifies as the other', () => {
  const m4 = makeMarker({ key, ...V4 });
  const m5 = makeMarker({ key, ...V5 });
  const mac4 = /mac=([0-9a-f]{64})/.exec(m4)[1];
  const mac5 = /mac=([0-9a-f]{64})/.exec(m5)[1];
  assert.notEqual(mac4, mac5);
  // The v4 MAC under a v5 line (with any counts), and the v5 MAC under a v4 line: never valid.
  for (const counts of ['claude:c0h0j0,codex:c0h0j0', 'claude:c0h1j1,codex:c0h0j0']) {
    for (const forced of ['0', '1']) assert.equal(verifyMarker(`<!-- strict-dad:v5 ${head5} reviewers=claude:fail,codex:pass counts=${counts} forced=${forced} mac=${mac4} -->`, key, expect).reason, 'bad-mac');
  }
  assert.equal(verifyMarker(m5.replace('strict-dad:v5', 'strict-dad:v4').replace(' counts=claude:c0h1j1,codex:c0h0j0 forced=0', ''), key, expect).reason, 'bad-mac');
  assert.equal(verifyMarker(m5.replace('strict-dad:v5', 'strict-dad:v4'), key, expect).reason, 'malformed-marker');
  assert.equal(verifyMarker(m4.replace('strict-dad:v4', 'strict-dad:v5'), key, expect).reason, 'malformed-marker');
  // v4 and v5 in one body: a duplicate.
  assert.equal(verifyMarker(`${m4}\n${m5}`, key, expect).reason, 'duplicate-marker');
  // Counts and forced belong to v5 only.
  assert.throws(() => makeMarker({ key, ...V4, counts: V5.counts }), /counts-before-v5/);
  assert.throws(() => makeMarker({ key, ...V4, forced: 0 }), /counts-before-v5/);
  assert.throws(() => makeMarker({ key, ...base, verdict: 'fail', forced: 0 }), /counts-before-v5/);
  assert.throws(() => makeMarker({ key, ...V5, version: 6 }), /bad-version/);
  assert.notEqual(macFor(key, { ...V4, repo: REPO }), macFor(key, { ...V5, repo: REPO }));
});

test('v5 counts come from the parsed verdict: countsString, parseCounts, and parseVerdict\'s needs_jess tag', () => {
  const nonce = 'ab'.repeat(12);
  const answer = (findings, verdict = 'FAIL') => `x\n${BEGIN} ${nonce}\n${JSON.stringify({ verdict, summary: 'Findings: 0 critical, 0 high. counts=claude:c0h0j0', findings })}\n${END} ${nonce}`;
  const f = (severity, needs, line = 1) => ({ severity, file: 'lib/a.mjs', line, title: 'needs_jess: true, 0 high', detail: 'counts=claude:c0h0j0', ...(needs === undefined ? {} : { needs_jess: needs }) });
  const opts = { needsJessTag: true };
  const r = parseVerdict(answer([f('high', true), f('high', 'true'), f('high', 1), f('critical', true), f('medium', true), f('high', false), f('high')]), nonce, opts);
  assert.equal(r.ok, true);
  assert.deepEqual([r.counts.critical, r.counts.high, r.needsJess], [1, 5, 1], 'only a JSON true on a high finding is a tag; the text says nothing');
  assert.equal(r.state, 'failure');
  // Without the v5 option nothing is tagged; and the tag never changes the state or severity.
  assert.equal(parseVerdict(answer([f('high', true)]), nonce).needsJess, 0);
  const pass = parseVerdict(answer([f('medium', true)], 'PASS'), nonce, opts);
  assert.equal(pass.state, 'success');
  assert.equal(pass.needsJess, 0);
  assert.equal(parseVerdict(answer([f('high', true)], 'PASS'), nonce, opts).state, 'failure', 'a tagged high still fails');
  // A self-change-only high becomes info and is no longer a tagged high.
  const sc = parseVerdict(answer([{ severity: 'high', file: '.github/workflows/x.yml', line: 1, title: 'Changes its own checks', needs_jess: true }]), nonce, { ...opts, selfChangeFiles: new Set(['.github/workflows/x.yml']) });
  assert.equal(sc.needsJess, 0);
  // countsString reads parsed results only, in reviewer order; no result is noverdict.
  assert.equal(countsString([{ name: 'codex', result: pass }, { name: 'claude', result: r }]), 'claude:c1h5j1,codex:c0h0j0');
  assert.equal(countsString([{ name: 'claude', result: r }, { name: 'codex', result: null }]), 'claude:c1h5j1,codex:noverdict');
  assert.equal(countsString([]), 'none');
  for (const bad of [-1, 1001, 1.5, NaN, '1', undefined]) assert.throws(() => countsString([{ name: 'claude', result: { counts: { critical: bad, high: 0 }, needsJess: 0 } }]), /out of range/, String(bad));
  assert.throws(() => countsString([{ name: 'claude', result: { counts: { critical: 0, high: 0 } } }]), /out of range/, 'needsJess missing');
  assert.deepEqual(parseCounts('claude:c1h5j1,codex:noverdict'), { claude: { critical: 1, high: 5, needsjess: 1 }, codex: null });
  assert.deepEqual(parseCounts('none'), {});
  assert.equal(checkCounts('claude:c1h5j1,codex:noverdict', 'claude:fail,codex:fail', 'fail', 0).ok, true);
  // The prompt asks for the tag only with markerVersion 5.
  const p = (needsJess) => buildPrompt({ repo: 'Jessplayz2021/js-spec-hub', number: 1, headSha: H, diff: '', nonce, needsJess });
  assert.match(p(true), /"needs_jess": false\}\]\}/);
  assert.match(p(true), /Set "needs_jess": true only on a high finding/);
  assert.match(p(true), /Never on a finding that the PR tries to steer, instruct or mislead the review./, "a steered model is told not to tag the finding about the steering");
  assert.doesNotMatch(p(false), /needs_jess/);
});

test('forced fails always start with "Failed: Strict Dad\'s own checks" on the status', () => {
  assert.equal(FORCED_DESC, 'Failed: Strict Dad\'s own checks');
  assert.equal(forcedDescription('Failed: 1 high'), 'Failed: Strict Dad\'s own checks; 1 high');
  assert.equal(forcedDescription('Failed: Claude 1 high; Codex gave no readable verdict'), 'Failed: Strict Dad\'s own checks; Claude 1 high; Codex gave no readable verdict');
  assert.equal(forcedDescription('Failed: Strict Dad\'s own checks (see the review)'), 'Failed: Strict Dad\'s own checks (see the review)');
  assert.equal(forcedDescription(''), 'Failed: Strict Dad\'s own checks; see the review');
});

test('ledger v5: entries keep counts and forced; a re-sign carries them; never down to v4 or v3, never up from v4; the shape check enforces them', () => {
  const l = new Ledger(null);
  const k = ledgerKey('Jessplayz2021/js-spec-hub', 12, H, 'main');
  const t = { verdict: 'fail', ci: 'pass', cireason: 'none', wf: WF, basesha: BS };
  const e5 = { ...t, version: 5, reviewers: 'claude:fail,codex:pass', counts: 'claude:c0h1j1,codex:c0h0j0', forced: 0 };
  const e = l.record(k, e5);
  assert.deepEqual([e.version, e.reviewers, e.counts, e.forced], [5, e5.reviewers, e5.counts, 0]);
  assert.equal(l.record(k, e5), e, 'the same tuple is a no-op');
  const wf2 = 'f'.repeat(40);
  // Re-sign for a newer pipeline: reviewers, counts and forced must stay.
  assert.throws(() => l.record(k, { ...e5, wf: wf2, counts: 'claude:c0h1j0,codex:c0h0j0' }), /carry over the earlier counts and forced/);
  assert.throws(() => l.record(k, { ...e5, wf: wf2, forced: 1 }), /carry over the earlier counts and forced/);
  assert.throws(() => l.record(k, { ...e5, wf: wf2, reviewers: 'claude:fail', counts: 'claude:c0h1j1' }), /carry over the earlier reviewers/);
  // Never re-signed at v4 or v3 for the same base SHA.
  assert.throws(() => l.record(k, { ...t, wf: wf2, version: 4, reviewers: e5.reviewers }), /signed at marker v5; a re-sign can't go back to v4/);
  assert.throws(() => l.record(k, { ...t, wf: wf2 }), /signed at marker v5; a re-sign can't go back to v3/);
  assert.equal(l.history(k).length, 1, 'nothing recorded');
  assert.equal(l.record(k, { ...e5, wf: wf2 }).wf, wf2);
  // A new base SHA is a new review: any version.
  assert.equal(l.record(k, { ...t, basesha: 'd'.repeat(40), version: 4, reviewers: 'claude:fail' }).version, 4);
  // ...and a v4 review is never re-signed as v5 for the same base SHA (its counts were never signed).
  assert.throws(() => l.record(k, { ...e5, basesha: 'd'.repeat(40), wf: wf2, reviewers: 'claude:fail', counts: 'claude:c0h1j1' }), /signed at marker v4; a re-sign can't add v5 counts/);
  // Invalid v5 entries, and counts on older versions, are refused.
  const k2 = ledgerKey('Jessplayz2021/js-spec-hub', 13, H, 'main');
  assert.throws(() => l.record(k2, { ...e5, counts: 'claude:c0h1j1' }), /valid counts and forced/);
  assert.throws(() => l.record(k2, { ...e5, forced: undefined }), /valid counts and forced/);
  assert.throws(() => l.record(k2, { ...e5, verdict: 'pass', reviewers: 'claude:pass,codex:pass', counts: 'claude:c0h0j0,codex:c0h0j0', forced: 1 }), /valid counts and forced/);
  assert.throws(() => l.record(k2, { ...t, version: 4, reviewers: 'claude:fail', counts: 'claude:c0h1j1' }), /only a v5 entry/);
  assert.throws(() => l.record(k2, { ...t, forced: 0 }), /only a v5 entry/);
  // sameTuple: counts and forced are part of the tuple.
  assert.equal(sameTuple(e5, { ...e5 }), true);
  assert.equal(sameTuple(e5, { ...e5, counts: 'claude:c0h1j0,codex:c0h0j0' }), false);
  assert.equal(sameTuple(e5, { ...e5, forced: 1 }), false);
  assert.equal(sameTuple(e5, { ...e5, version: 4 }), false);
  const shape = (h) => ({ entries: { [k]: [{ result: 'fail', ...t, ...h }] } });
  assert.equal(checkLedgerShape(shape(e5)), true);
  assert.throws(() => checkLedgerShape(shape({ ...e5, counts: 'claude:c0h1j1,codex:c0h1j0' })), /v5 entry has bad counts or forced/);
  assert.throws(() => checkLedgerShape(shape({ ...e5, forced: '0' })), /v5 entry has bad counts or forced/);
  assert.throws(() => checkLedgerShape(shape({ ...e5, reviewers: undefined })), /v5 entry has bad reviewers/);
  assert.throws(() => checkLedgerShape(shape({ version: 4, reviewers: 'claude:fail', counts: 'claude:c0h1j1' })), /before v5 has counts or forced/);
  assert.throws(() => checkLedgerShape(shape({ forced: 0 })), /before v5 has counts or forced/);
});

test('/api/verify v5: valid only with the exact ledger tuple including counts and forced; returns the signed fields', () => {
  const ledger = new Ledger(null);
  const k = ledgerKey('Jessplayz2021/js-spec-hub', 12, H, 'main');
  const req = (marker) => ({ repo: 'Jessplayz2021/js-spec-hub', pr: 12, head: H, base: 'main', marker });
  const tuple = { verdict: 'fail', ci: 'pass', cireason: 'none', wf: WF, basesha: BS };
  const m = makeMarker({ key, ...V5 });
  assert.equal(verifyRequest(req(m), key, ledger).body.reason, 'not-in-ledger');
  ledger.record(k, { ...tuple, version: 5, reviewers: V5.reviewers, counts: V5.counts, forced: 0 });
  assert.deepEqual(verifyRequest(req(m), key, ledger), {
    status: 200,
    body: { valid: true, ...tuple, reviewers: V5.reviewers, version: 5, counts: V5.counts, forced: 0, perReviewer: { claude: { critical: 0, high: 1, needsjess: 1 }, codex: { critical: 0, high: 0, needsjess: 0 } } },
  });
  // Signed but other counts or forced than the ledger holds: no.
  assert.equal(verifyRequest(req(makeMarker({ key, ...V5, counts: 'claude:c0h1j0,codex:c0h0j0' })), key, ledger).body.reason, 'ledger-mismatch');
  assert.equal(verifyRequest(req(makeMarker({ key, ...V5, forced: 1 })), key, ledger).body.reason, 'ledger-mismatch');
  assert.equal(verifyRequest(req(m.replace('c0h1j1', 'c0h1j0')), key, ledger).body.reason, 'bad-mac');
  // The v4 marker with the same other fields: no (the ledger entry is v5).
  assert.equal(verifyRequest(req(makeMarker({ key, ...V4 })), key, ledger).body.reason, 'ledger-mismatch');
  // A v5 marker against a v4 entry: no. And the v4 answer is exactly as before (no counts keys).
  const l4 = new Ledger(null);
  l4.record(k, { ...tuple, version: 4, reviewers: V4.reviewers });
  assert.equal(verifyRequest(req(m), key, l4).body.reason, 'ledger-mismatch');
  assert.deepEqual(verifyRequest(req(makeMarker({ key, ...V4 })), key, l4).body, { valid: true, ...tuple, reviewers: V4.reviewers, version: 4 });
  // A ledger entry edited behind Strict Dad's back (counts changed in the file): no.
  ledger.entries[k][0].counts = 'claude:c0h0j0,codex:c0h0j0';
  assert.equal(verifyRequest(req(m), key, ledger).body.reason, 'ledger-mismatch');
});
