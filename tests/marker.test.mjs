import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { makeMarker, verifyMarker, macFor, loadOrCreateKey, restrictToOwner, keyPath, satisfiesRouting, builderOf, reviewersString } from '../lib/marker.mjs';
import { Ledger, ledgerKey, contentKey, patchContentKey, contentKeysOf, checkLedgerShape } from '../lib/ledger.mjs';
import { readTrustedShas, readTrustPolicy, trustedPipelinePath } from '../lib/trust.mjs';
import { tmpDir } from './helpers.mjs';

const key = crypto.randomBytes(32);
const H = 'c'.repeat(40);
const BS = 'b'.repeat(40);
const WF = 'e'.repeat(40);
const fields = { repo: 'Jessplayz2021/js-spec-hub', pr: 12, head: H, base: 'main', basesha: BS, verdict: 'pass', ci: 'pass', cireason: 'none', wf: WF };
const expect = { repo: 'Jessplayz2021/js-spec-hub', pr: 12, head: H, base: 'main' };
const body = (m) => `## Strict Dad: review passed\n\nAll good.\n\n${m}`;

test('marker v3: exact format and MAC payload (with cireason), repo lowercased, and it verifies', () => {
  const m = makeMarker({ key, ...fields });
  assert.match(m, /^<!-- strict-dad:v3 repo=jessplayz2021\/js-spec-hub pr=12 head=c{40} base=main basesha=b{40} verdict=pass ci=pass cireason=none wf=e{40} mac=[0-9a-f]{64} -->$/);
  const mac = crypto.createHmac('sha256', key).update(`v3|jessplayz2021/js-spec-hub|12|${H}|main|${BS}|pass|pass|none|${WF}`).digest('hex');
  assert.ok(m.endsWith(`mac=${mac} -->`));
  assert.equal(macFor(key, { ...fields, repo: 'jessplayz2021/js-spec-hub' }), mac);
  assert.deepEqual(verifyMarker(body(m), key, expect), { ok: true, ...fields, repo: 'jessplayz2021/js-spec-hub', version: 3, reviewers: null });
  assert.equal(verifyMarker(m, key, { ...expect, repo: 'JESSPLAYZ2021/JS-SPEC-HUB' }).ok, true, 'repo compare is case-insensitive');
});

test('marker v3: self-change and failed tuples; ci=pass if and only if cireason=none', () => {
  const self = makeMarker({ key, ...fields, ci: 'fail', cireason: 'self-change' });
  assert.match(self, /verdict=pass ci=fail cireason=self-change wf=e{40}/);
  assert.equal(verifyMarker(self, key, expect).cireason, 'self-change');
  assert.match(makeMarker({ key, ...fields, verdict: 'fail', ci: 'fail', cireason: 'failed', wf: 'none' }), /cireason=failed wf=none/);
  assert.throws(() => makeMarker({ key, ...fields, ci: 'pass', cireason: 'self-change' }), /ci-cireason-mismatch/);
  assert.throws(() => makeMarker({ key, ...fields, ci: 'fail', cireason: 'none' }), /ci-cireason-mismatch/);
  assert.throws(() => makeMarker({ key, ...fields, ci: 'fail', cireason: 'self-change', wf: 'none' }), /green-ci-without-wf/, 'self-change means CI was green: the pipeline is named');
  assert.throws(() => makeMarker({ key, ...fields, cireason: 'maybe' }), /bad-cireason/);
});

test('marker v3: any tampered field breaks the MAC (including cireason)', () => {
  const m = makeMarker({ key, ...fields, ci: 'fail', cireason: 'self-change' });
  const swaps = [
    ['verdict=pass', 'verdict=fail'], ['cireason=self-change', 'cireason=failed'], [`wf=${WF}`, `wf=${'f'.repeat(40)}`], [`basesha=${BS}`, `basesha=${'a'.repeat(40)}`],
    [`head=${H}`, `head=${'d'.repeat(40)}`], ['base=main', 'base=dev'], ['pr=12', 'pr=13'], ['js-spec-hub', 'js-spec-tune'],
  ];
  for (const [a, b] of swaps) {
    const e = { ...expect };
    if (a.startsWith('head=')) e.head = 'd'.repeat(40);
    if (a.startsWith('base=')) e.base = 'dev';
    if (a.startsWith('pr=')) e.pr = 13;
    if (a === 'js-spec-hub') e.repo = 'Jessplayz2021/js-spec-tune';
    assert.equal(verifyMarker(m.replace(a, b), key, e).reason, 'bad-mac', a);
  }
  assert.equal(verifyMarker(m.replace('ci=fail cireason=self-change', 'ci=pass cireason=none'), key, expect).reason, 'bad-mac');
  const mac = /mac=([0-9a-f]{64})/.exec(m)[1];
  assert.equal(verifyMarker(m.replace(mac, mac.slice(0, -1) + (mac.endsWith('0') ? '1' : '0')), key, expect).reason, 'bad-mac');
  assert.equal(verifyMarker(m, crypto.randomBytes(32), expect).reason, 'bad-mac', 'another key');
});

test('marker v3: v2 markers are not accepted anywhere', () => {
  const v2 = `<!-- strict-dad:v2 repo=jessplayz2021/js-spec-hub pr=12 head=${H} base=main basesha=${BS} verdict=pass ci=pass wf=${WF} mac=${'0'.repeat(64)} -->`;
  assert.equal(verifyMarker(v2, key, expect).reason, 'malformed-marker');
});

test('marker v3: a good signature for another head, base, PR or repo is refused', () => {
  const m = makeMarker({ key, ...fields });
  assert.equal(verifyMarker(m, key, { ...expect, head: 'd'.repeat(40) }).reason, 'wrong-head');
  assert.equal(verifyMarker(m, key, { ...expect, base: 'release' }).reason, 'wrong-base');
  assert.equal(verifyMarker(m, key, { ...expect, pr: 99 }).reason, 'wrong-pr');
  assert.equal(verifyMarker(m, key, { ...expect, repo: 'Jessplayz2021/js-spec-radar' }).reason, 'wrong-repo');
});

test('marker v3: expectation is mandatory and strictly typed', () => {
  const m = makeMarker({ key, ...fields });
  assert.equal(verifyMarker(m, key).reason, 'no-expectation');
  assert.equal(verifyMarker(m, key, { repo: fields.repo, pr: '12', head: H, base: 'main' }).reason, 'bad-expectation');
  assert.equal(verifyMarker(m, key, { repo: fields.repo, pr: 12, head: H }).reason, 'bad-expectation');
  assert.equal(verifyMarker(m, key, { pr: 12, head: H, base: 'main' }).reason, 'bad-expectation');
});

test('marker v3: missing key, missing, malformed, duplicated or non-final markers fail closed', () => {
  const m = makeMarker({ key, ...fields });
  assert.equal(verifyMarker(m, null, expect).reason, 'no-key');
  assert.equal(verifyMarker(m, Buffer.alloc(5), expect).reason, 'no-key');
  assert.equal(verifyMarker('no marker here', key, expect).reason, 'no-marker');
  assert.equal(verifyMarker(undefined, key, expect).reason, 'no-marker');
  assert.equal(verifyMarker(`${body(m)}\n\nP.S. edited later`, key, expect).reason, 'marker-not-last');
  assert.equal(verifyMarker(`${m}\n${m}`, key, expect).reason, 'duplicate-marker');
  assert.equal(verifyMarker(`<!-- strict-dad:v1 repo=x -->\n${m}`, key, expect).reason, 'duplicate-marker', 'an old or planted marker anywhere makes it ambiguous');
  assert.equal(verifyMarker(m.replace(' cireason=none', ''), key, expect).reason, 'malformed-marker');
  assert.equal(verifyMarker(m.replace('pr=12', 'pr=012'), key, { ...expect }).reason, 'bad-pr', 'no leading zeros');
  assert.equal(verifyMarker(m.replace('repo=jessplayz2021', 'repo=Jessplayz2021'), key, expect).reason, 'bad-repo', 'repo must be lowercase');
  assert.equal(verifyMarker(m.replace(`wf=${WF}`, 'wf=none'), key, expect).reason, 'green-ci-without-wf');
});

test('marker v3: makeMarker refuses bad fields (no key, bad base, bad pr)', () => {
  assert.throws(() => makeMarker({ key: null, ...fields }), /No Strict Dad key/);
  assert.throws(() => makeMarker({ key, ...fields, verdict: 'maybe' }), /bad-verdict/);
  assert.throws(() => makeMarker({ key, ...fields, base: 'main --> <!--' }), /bad-base/);
  assert.throws(() => makeMarker({ key, ...fields, pr: 0 }), /bad-pr/);
});

const T = (over = {}) => ({ verdict: 'pass', ci: 'fail', cireason: 'self-change', wf: WF, basesha: BS, ...over });

test('ledger: the final entry is the whole signed tuple; a different tuple is refused, the same is a no-op; clear is audited', (t) => {
  const dir = tmpDir(t);
  const file = path.join(dir, 'ledger.json');
  const l = new Ledger(file);
  const k = ledgerKey('Jessplayz2021/js-spec-hub', 12, H, 'main');
  assert.equal(k, `jessplayz2021/js-spec-hub|12|${H}|main`);
  l.record(k, T());
  assert.deepEqual({ verdict: l.final(k).verdict, ci: l.final(k).ci, cireason: l.final(k).cireason }, { verdict: 'pass', ci: 'fail', cireason: 'self-change' });
  assert.equal(l.final(k).result, 'fail', 'display only: not a plain pass');
  l.record(k, T()); // same tuple again: nothing happens
  assert.equal(l.history(k).length, 1);
  for (const over of [{ verdict: 'fail' }, { ci: 'pass', cireason: 'none' }]) {
    assert.throws(() => l.record(k, T(over)), /different result is already signed/, JSON.stringify(over));
  }
  // Final round: a new context is a re-review. Another pipeline with the same base SHA may only
  // re-sign the CI fields (the AI verdict stands); a new base SHA may carry a new verdict.
  assert.throws(() => l.record(k, T({ wf: 'f'.repeat(40), verdict: 'fail' })), /AI verdict for this commit and base SHA is final/);
  l.record(k, T({ wf: 'f'.repeat(40), ci: 'pass', cireason: 'none' }));
  assert.equal(l.history(k).length, 2);
  assert.equal(l.final(k).wf, 'f'.repeat(40));
  assert.equal(l.final(k).result, 'pass');
  l.record(k, T({ wf: 'f'.repeat(40), ci: 'pass', cireason: 'none', basesha: 'a'.repeat(40), verdict: 'fail' }));
  assert.equal(l.history(k).length, 3);
  assert.equal(l.final(k).basesha, 'a'.repeat(40));
  assert.throws(() => l.record(k, T({ wf: 'f'.repeat(40), ci: 'pass', cireason: 'none', basesha: 'a'.repeat(40), verdict: 'pass' })), /different result is already signed/, 'same context: still final');
  const reloaded = new Ledger(file);
  assert.equal(reloaded.history(k)[0].cireason, 'self-change', 'persists');
  assert.equal(reloaded.final(k).verdict, 'fail');
  assert.equal(reloaded.clear(k, { who: 'test' }), true);
  assert.equal(reloaded.has(k), false);
  const audit = fs.readFileSync(path.join(dir, 'ledger-audit.log'), 'utf8').trim().split('\n').map((x) => JSON.parse(x));
  assert.equal(audit[0].action, 'clear');
  assert.equal(audit[0].previous[0].cireason, 'self-change');
  fs.writeFileSync(file, '{oops');
  assert.throws(() => new Ledger(file), /refusing to start/);
});

test('ledger: a damaged shape refuses to load (no silently forgotten results)', (t) => {
  const dir = tmpDir(t);
  const file = path.join(dir, 'ledger.json');
  const k = ledgerKey('Jessplayz2021/js-spec-hub', 12, H, 'main');
  const good = { result: 'fail', ...T() };
  const bad = [
    { entries: null }, { entries: [] }, { entries: { [k]: { result: 'fail' } } }, { entries: { [k]: [] } },
    { entries: { [k]: [{ ...good, result: 'pass' }] } }, { entries: { [k]: [{ ...good, verdict: 'maybe' }] } },
    { entries: { [k]: [{ ...good, wf: 'x' }] } }, { entries: { 'not-a-key': [good] } }, { entries: { [k]: [{ ...good, posted: 'yes' }] } },
    { entries: { [k]: [{ ...good, cireason: undefined }] } }, { entries: { [k]: [{ ...good, ci: 'pass' }] } },
  ];
  for (const data of bad) {
    fs.writeFileSync(file, JSON.stringify(data));
    assert.throws(() => new Ledger(file), /refusing to start/, JSON.stringify(data).slice(0, 60));
  }
  fs.writeFileSync(file, '{"entries":{');
  assert.throws(() => new Ledger(file), /refusing to start/);
  fs.writeFileSync(file, JSON.stringify({ version: 1, entries: { [k]: [good] } }));
  assert.equal(new Ledger(file).final(k).cireason, 'self-change');
});

test('V4-4 ledger: a failing verdict marks the content (repo|tree|base); it persists, blocks a pass under any key, and clears audited', (t) => {
  const dir = tmpDir(t);
  const file = path.join(dir, 'ledger.json');
  const l = new Ledger(file);
  const ck = contentKey('Jessplayz2021/js-spec-hub', 'c'.repeat(40), 'main');
  assert.equal(ck, `jessplayz2021/js-spec-hub|${'c'.repeat(40)}|main`);
  const k1 = ledgerKey('Jessplayz2021/js-spec-hub', 12, H, 'main');
  const k2 = ledgerKey('Jessplayz2021/js-spec-hub', 13, 'd'.repeat(40), 'main');
  l.record(k1, T({ verdict: 'fail', content: ck }));
  assert.equal(l.hasContentFail(ck), true);
  const reloaded = new Ledger(file);
  assert.equal(reloaded.hasContentFail(ck), true, 'persists');
  assert.throws(() => reloaded.record(k2, T({ verdict: 'pass', content: ck })), /exact content already has a signed fail/);
  assert.equal(reloaded.has(k2), false);
  reloaded.record(k2, T({ verdict: 'fail', content: ck }));
  assert.equal(reloaded.clearContent(ck, { who: 'test' }), true);
  assert.equal(reloaded.hasContentFail(ck), false);
  assert.equal(reloaded.clearContent(ck), false);
  const audit = fs.readFileSync(path.join(dir, 'ledger-audit.log'), 'utf8').trim().split('\n').map((x) => JSON.parse(x));
  assert.equal(audit.at(-1).action, 'clear-content');
  assert.equal(audit.at(-1).previous.length, 2);
  // A ci-only failure (self-change with a passing verdict) is not a content fail.
  const k3 = ledgerKey('Jessplayz2021/js-spec-hub', 14, 'e'.repeat(40), 'main');
  const ck3 = contentKey('Jessplayz2021/js-spec-hub', 'e'.repeat(40), 'main');
  reloaded.record(k3, T({ content: ck3 }));
  assert.equal(reloaded.hasContentFail(ck3), false);
  // Bad shapes refuse to load.
  for (const contentFails of [[], { 'a|b': [{ pair: 'x' }] }, { [ck]: [] }, { [ck]: [{ nope: 1 }] }]) {
    fs.writeFileSync(file, JSON.stringify({ version: 1, entries: {}, contentFails }));
    assert.throws(() => new Ledger(file), /refusing to start/, JSON.stringify(contentFails));
  }
});

test('ledger: Windows file locks are retried; a ledger that can\'t be saved is broken and the record is undone', () => {
  let fails = 2;
  const flaky = { ...fs, mkdirSync: () => {}, writeFileSync: () => {}, renameSync: () => { if (fails > 0) { fails -= 1; throw Object.assign(new Error('busy'), { code: 'EPERM' }); } } };
  const l = new Ledger(path.join(os.tmpdir(), 'x', 'ledger.json'), { fsImpl: flaky, retryDelays: [1, 1, 1] });
  const k = ledgerKey('Jessplayz2021/js-spec-hub', 1, H, 'main');
  l.record(k, T({ ci: 'pass', cireason: 'none' }));
  assert.equal(l.has(k), true, 'saved after two retries');
  const locked = { ...flaky, renameSync: () => { throw Object.assign(new Error('locked'), { code: 'EPERM' }); } };
  const l2 = new Ledger(path.join(os.tmpdir(), 'y', 'ledger.json'), { fsImpl: locked, retryDelays: [1, 1] });
  assert.throws(() => l2.record(k, T()), /Couldn't save the ledger/);
  assert.equal(l2.has(k), false, 'nothing half-recorded');
  assert.ok(l2.broken);
  assert.throws(() => l2.record(k, T()), /restart Strict Dad/);
});

test('trusted-pipeline.json: the only source of trusted SHAs; missing or malformed throws', (t) => {
  const dir = tmpDir(t);
  const file = path.join(dir, 'trusted-pipeline.json');
  assert.throws(() => readTrustedShas(file), /doesn't exist/);
  for (const bad of ['{oops', '[]', '{"shas":"x"}', '{"shas":[]}', `{"shas":["${'E'.repeat(40)}"]}`, '{"shas":["main"]}']) {
    fs.writeFileSync(file, bad);
    assert.throws(() => readTrustedShas(file), /trusted|JSON|SHAs|must/, bad);
  }
  fs.writeFileSync(file, JSON.stringify({ shas: [WF, 'a'.repeat(40)] }));
  assert.deepEqual([...readTrustedShas(file)], [WF, 'a'.repeat(40)]);
  assert.match(trustedPipelinePath({}).replace(/\\/g, '/'), /\/\.jsspec\/trusted-pipeline\.json$/);
  assert.equal(trustedPipelinePath({ STRICT_DAD_TRUSTED_PIPELINE: 'X' }), 'X');
  // Final round: IDM's name works too; both set to different files fails closed.
  assert.equal(trustedPipelinePath({ JSSPEC_TRUSTED_PIPELINE: 'Y' }), 'Y');
  assert.equal(trustedPipelinePath({ STRICT_DAD_TRUSTED_PIPELINE: 'C:/a/t.json', JSSPEC_TRUSTED_PIPELINE: 'c:/A/T.json' }, 'win32'), 'C:/a/t.json', 'the same file (Windows ignores case)');
  assert.throws(() => trustedPipelinePath({ STRICT_DAD_TRUSTED_PIPELINE: 'X', JSSPEC_TRUSTED_PIPELINE: 'Y' }), /both set and name different files/);
});

test('round 5 (C6): "revoked" always loses; it is optional and checked like "shas"', (t) => {
  const dir = tmpDir(t);
  const file = path.join(dir, 'trusted-pipeline.json');
  const A = 'a'.repeat(40);
  fs.writeFileSync(file, JSON.stringify({ shas: [WF, A], revoked: [A] }));
  assert.deepEqual([...readTrustedShas(file)], [WF]);
  assert.deepEqual([...readTrustPolicy(file).revoked], [A]);
  fs.writeFileSync(file, JSON.stringify({ shas: [WF], revoked: [WF] }));
  assert.deepEqual([...readTrustedShas(file)], [], 'everything revoked: nothing trusted (the reviewer then waits)');
  fs.writeFileSync(file, JSON.stringify({ shas: [WF], revoked: [] }));
  assert.deepEqual([...readTrustedShas(file)], [WF]);
  for (const revoked of ['x', ['main'], [WF.toUpperCase()]]) {
    fs.writeFileSync(file, JSON.stringify({ shas: [WF], revoked }));
    assert.throws(() => readTrustedShas(file), /revoked/, JSON.stringify(revoked));
  }
  fs.writeFileSync(file, String.fromCharCode(0xfeff) + JSON.stringify({ shas: [WF] }));
  assert.deepEqual([...readTrustedShas(file)], [WF], 'a BOM is fine');
});

test('round 5 (C1): a ledger entry carries several content keys (tree and patch-id); a fail marks all; older single-key entries still load', (t) => {
  const dir = tmpDir(t);
  const file = path.join(dir, 'ledger.json');
  const l = new Ledger(file);
  const tree = contentKey('Jessplayz2021/js-spec-hub', 'c'.repeat(40), 'main');
  const patch = patchContentKey('Jessplayz2021/js-spec-hub', '1'.repeat(40), 'main');
  const k1 = ledgerKey('Jessplayz2021/js-spec-hub', 12, H, 'main');
  l.record(k1, T({ verdict: 'fail', content: [tree, patch] }));
  assert.equal(l.hasContentFail(tree), true);
  assert.equal(l.hasContentFail(patch), true);
  assert.equal(l.hasContentFail([contentKey('x/y', 'd'.repeat(40), 'main'), patch]), true, 'any key of a list');
  assert.deepEqual(l.contentKeysFor(k1), [tree, patch]);
  const k2 = ledgerKey('Jessplayz2021/js-spec-hub', 13, 'd'.repeat(40), 'main');
  const otherTree = contentKey('Jessplayz2021/js-spec-hub', 'e'.repeat(40), 'main');
  assert.throws(() => l.record(k2, T({ verdict: 'pass', content: [otherTree, patch] })), /exact content/, 'a new tree with the same patch-id');
  assert.deepEqual(contentKeysOf({ content: tree }), [tree]);
  assert.deepEqual(contentKeysOf({}), []);
  fs.writeFileSync(file, JSON.stringify({ version: 1, entries: { [k1]: [{ result: 'fail', ...T({ verdict: 'fail' }), content: tree }] }, contentFails: { [tree]: [{ pair: k1 }] } }));
  assert.deepEqual(new Ledger(file).contentKeysFor(k1), [tree], 'an older single-string entry loads');
  for (const content of [[], ['a|b'], [tree, tree, tree, tree, tree], 5]) {
    fs.writeFileSync(file, JSON.stringify({ version: 1, entries: { [k1]: [{ result: 'fail', ...T({ verdict: 'fail' }), content }] } }));
    assert.throws(() => new Ledger(file), /refusing to start/, JSON.stringify(content));
  }
});

test('key: created once (64 hex chars), restricted, then reused', async (t) => {
  const file = path.join(tmpDir(t), 'nested', 'strict-dad.key');
  let restricted = 0;
  const first = await loadOrCreateKey({ file, restrict: async () => { restricted += 1; return { ok: true }; } });
  assert.equal(first.created, true);
  assert.equal(first.key.length, 32);
  assert.match(fs.readFileSync(file, 'utf8'), /^[0-9a-f]{64}\n$/);
  const again = await loadOrCreateKey({ file, restrict: async () => { restricted += 1; return { ok: true }; } });
  assert.equal(again.created, false);
  assert.ok(again.key.equals(first.key));
  assert.equal(restricted, 1);
  fs.writeFileSync(file, 'garbage');
  assert.match((await loadOrCreateKey({ file })).error, /isn't a Strict Dad key/);
});

test('key: on Windows icacls removes inherited access and grants only the user (execFile, no shell)', async () => {
  let call;
  const r = await restrictToOwner('C:\\x\\strict-dad.key', { platform: 'win32', user: 'jess', execFileImpl: (file, args, opts, cb) => { call = { file, args, opts }; cb(null); } });
  assert.equal(r.ok, true);
  assert.equal(call.file, 'icacls');
  assert.deepEqual(call.args, ['C:\\x\\strict-dad.key', '/inheritance:r', '/grant:r', 'jess:F']);
  assert.notEqual(call.opts.shell, true);
});

test('key: default location is %USERPROFILE%\\.jsspec\\strict-dad.key', () => {
  assert.match(keyPath({}).replace(/\\/g, '/'), /\/\.jsspec\/strict-dad\.key$/);
  assert.equal(keyPath({ STRICT_DAD_KEY_FILE: 'X' }), 'X');
});

// ---------- marker v4 (js-spec-idm#102) ----------

const V4F = { ...fields, version: 4, reviewers: 'claude:pass,codex:pass' };

test('marker v4: exact format, the MAC covers reviewers, and verify returns reviewers and version', () => {
  const m = makeMarker({ key, ...V4F });
  assert.match(m, /^<!-- strict-dad:v4 repo=jessplayz2021\/js-spec-hub pr=12 head=c{40} base=main basesha=b{40} verdict=pass ci=pass cireason=none wf=e{40} reviewers=claude:pass,codex:pass mac=[0-9a-f]{64} -->$/);
  const mac = crypto.createHmac('sha256', key).update(`v4|jessplayz2021/js-spec-hub|12|${H}|main|${BS}|pass|pass|none|${WF}|claude:pass,codex:pass`).digest('hex');
  assert.ok(m.endsWith(`mac=${mac} -->`));
  assert.deepEqual(verifyMarker(body(m), key, expect), { ok: true, ...fields, repo: 'jessplayz2021/js-spec-hub', version: 4, reviewers: 'claude:pass,codex:pass' });
  // The reviewers are signed: changing them breaks the MAC.
  assert.equal(verifyMarker(m.replace('reviewers=claude:pass,codex:pass', 'reviewers=claude:pass'), key, expect).reason, 'bad-mac');
  // A v4 MAC under a v3 name (or the other way round) never verifies.
  assert.equal(verifyMarker(m.replace('strict-dad:v4', 'strict-dad:v3'), key, expect).ok, false);
  // v3 and v4 in one body: a duplicate.
  assert.equal(verifyMarker(`${makeMarker({ key, ...fields })}\n${m}`, key, expect).reason, 'duplicate-marker');
});

test('marker v4: the reviewers field rules (format, order, consistency with the verdict), in make and verify', () => {
  const ok = (r, verdict = 'pass') => makeMarker({ key, ...fields, verdict, version: 4, reviewers: r });
  for (const r of ['claude:pass', 'codex:pass', 'claude:pass,codex:pass']) assert.equal(verifyMarker(ok(r), key, expect).reviewers, r);
  for (const r of ['none', 'claude:fail', 'codex:fail', 'claude:pass,codex:fail', 'claude:fail,codex:fail', 'claude:pass']) assert.equal(verifyMarker(ok(r, 'fail'), key, expect).verdict, 'fail');
  const bad = [['codex:pass,claude:pass', 'bad-reviewers'], ['claude:pass,claude:pass', 'bad-reviewers'], ['claude:pass, codex:pass', 'bad-reviewers'], ['gpt:pass', 'bad-reviewers'], ['Claude:pass', 'bad-reviewers'], ['', 'bad-reviewers'], [undefined, 'bad-reviewers'], ['none', 'pass-without-all-reviewers-passing'], ['claude:pass,codex:fail', 'pass-without-all-reviewers-passing']];
  for (const [r, reason] of bad) assert.throws(() => ok(r), new RegExp(reason), String(r));
  assert.throws(() => makeMarker({ key, ...fields, version: 3, reviewers: 'claude:pass' }), /reviewers-in-v3/);
  assert.throws(() => makeMarker({ key, ...fields, version: 5 }), /bad-version/);
  // verify checks the same rules on a marker signed with the right key (a forged-but-signed bad tuple).
  const forge = (r, verdict) => {
    const f = { ...fields, repo: 'jessplayz2021/js-spec-hub', verdict, version: 4, reviewers: r };
    return `<!-- strict-dad:v4 repo=${f.repo} pr=12 head=${H} base=main basesha=${BS} verdict=${verdict} ci=pass cireason=none wf=${WF} reviewers=${r} mac=${macFor(key, f)} -->`;
  };
  assert.equal(verifyMarker(forge('claude:pass,codex:fail', 'pass'), key, expect).reason, 'pass-without-all-reviewers-passing');
  assert.equal(verifyMarker(forge('none', 'pass'), key, expect).reason, 'pass-without-all-reviewers-passing');
  assert.equal(verifyMarker(forge('codex:pass,claude:pass', 'pass'), key, expect).reason, 'bad-reviewers');
});

test('marker v4: the routing rule, builderOf and reviewersString', () => {
  const table = [
    ['claude', 'claude:pass,codex:pass', true], ['claude', 'claude:pass', false], ['claude', 'codex:pass', false],
    ['codex', 'claude:pass', true], ['codex', 'claude:pass,codex:pass', false], ['codex', 'codex:pass', false],
    [undefined, 'claude:pass', true], [undefined, 'codex:pass', true], [undefined, 'claude:pass,codex:pass', false], [undefined, 'none', false],
    ['gpt', 'claude:pass', false],
  ];
  for (const [b, r, want] of table) assert.equal(satisfiesRouting(b, r), want, `${b} ${r}`);
  const map = { 'jsspec-agent': 'claude', 'jsspec-codex': 'codex', weird: 'gpt' };
  assert.equal(builderOf('JsSpec-Agent', map), 'claude');
  assert.equal(builderOf('jsspec-codex', map), 'codex');
  assert.equal(builderOf('Jessplayz2021', map), undefined);
  assert.equal(builderOf('weird', map), undefined);
  assert.equal(builderOf('__proto__', map), undefined);
  assert.equal(builderOf(undefined, map), undefined);
  assert.equal(reviewersString({ codex: 'pass', claude: 'fail' }), 'claude:fail,codex:pass');
  assert.equal(reviewersString({}), 'none');
});

test('ledger v4: entries keep version and reviewers; a re-sign carries the reviewers over; the shape check enforces them', (t) => {
  const file = path.join(tmpDir(t), 'ledger.json');
  const l = new Ledger(file);
  const k = ledgerKey('Jessplayz2021/js-spec-hub', 12, H, 'main');
  const base = { verdict: 'pass', ci: 'pass', cireason: 'none', wf: WF, basesha: BS };
  const e = l.record(k, { ...base, version: 4, reviewers: 'claude:pass,codex:pass' });
  assert.equal(e.version, 4);
  assert.equal(e.reviewers, 'claude:pass,codex:pass');
  assert.equal(new Ledger(file).final(k).reviewers, 'claude:pass,codex:pass', 'saved');
  // Re-sign for a newer pipeline: same base SHA, so the reviewers must stay.
  assert.throws(() => l.record(k, { ...base, wf: 'f'.repeat(40), version: 4, reviewers: 'claude:pass' }), /carry over the earlier reviewers/);
  assert.equal(l.record(k, { ...base, wf: 'f'.repeat(40), version: 4, reviewers: 'claude:pass,codex:pass' }).wf, 'f'.repeat(40));
  // #97: never back from v4 to v3 for the same base SHA (with or without a version field), and the
  // refused re-sign leaves the ledger as it was. A new base SHA is a new review, so v3 is fine there.
  for (const v3 of [{ version: 3 }, {}, { version: 3, reviewers: null }]) {
    assert.throws(() => l.record(k, { ...base, wf: 'e'.repeat(40), ...v3 }), /signed at marker v4; a re-sign can't go back to v3/, JSON.stringify(v3));
  }
  assert.equal(l.final(k).version, 4);
  assert.equal(l.final(k).wf, 'f'.repeat(40));
  assert.equal(new Ledger(file).history(k).length, 2, 'nothing saved');
  assert.equal(l.record(k, { ...base, basesha: 'd'.repeat(40), version: 3 }).version, 3, 'a new base SHA may be signed at v3');
  l.record(k, { ...base, basesha: 'd'.repeat(40), wf: 'f'.repeat(40), version: 3 });
  assert.equal(l.final(k).version, 3, 'v3 to v3 re-sign still works');
  assert.throws(() => l.record(ledgerKey('Jessplayz2021/js-spec-hub', 13, H, 'main'), { ...base, version: 4, reviewers: 'claude:pass,codex:fail' }), /valid reviewers/);
  assert.throws(() => l.record(ledgerKey('Jessplayz2021/js-spec-hub', 13, H, 'main'), { ...base, version: 4 }), /valid reviewers/);
  // A v3 entry has none.
  const v3 = l.record(ledgerKey('Jessplayz2021/js-spec-hub', 14, H, 'main'), base);
  assert.equal(v3.version, 3);
  assert.equal(v3.reviewers, null);
  const shape = (h) => ({ entries: { [k]: [{ result: 'pass', ...base, ...h }] } });
  assert.throws(() => checkLedgerShape(shape({ version: 4 })), /v4 entry has bad reviewers/);
  assert.throws(() => checkLedgerShape(shape({ version: 4, reviewers: 'none' })), /v4 entry has bad reviewers/);
  assert.throws(() => checkLedgerShape(shape({ version: 3, reviewers: 'claude:pass' })), /v3 entry has reviewers/);
  assert.throws(() => checkLedgerShape(shape({ version: 7 })), /marker version/);
  assert.equal(checkLedgerShape(shape({})), true, 'older entries (no version) are v3');
});
