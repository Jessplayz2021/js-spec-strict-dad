import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { makeMarker, verifyMarker, macFor, loadOrCreateKey, restrictToOwner, keyPath } from '../lib/marker.mjs';
import { tmpDir } from './helpers.mjs';

const key = crypto.randomBytes(32);
const fields = { repo: 'Jessplayz2021/js-spec-hub', pr: 12, sha: 'c'.repeat(40), verdict: 'pass' };
const body = (m) => `## Strict Dad: AI review passed\n\nAll good.\n\n${m}`;

test('marker: exact format, and it verifies', () => {
  const m = makeMarker({ key, ...fields });
  assert.match(m, /^<!-- strict-dad:v1 repo=Jessplayz2021\/js-spec-hub pr=12 sha=c{40} verdict=pass mac=[0-9a-f]{64} -->$/);
  const mac = crypto.createHmac('sha256', key).update(`v1|Jessplayz2021/js-spec-hub|12|${'c'.repeat(40)}|pass`).digest('hex');
  assert.ok(m.endsWith(`mac=${mac} -->`), 'mac = HMAC-SHA256(key, "v1|repo|pr|sha|verdict")');
  assert.equal(macFor(key, fields), mac);
  assert.deepEqual(verifyMarker(body(m), key, { repo: fields.repo, pr: 12, sha: fields.sha }), { ok: true, ...fields });
});

test('marker: tampered sha, verdict, pr, repo or mac fail', () => {
  const m = makeMarker({ key, ...fields });
  assert.equal(verifyMarker(body(m.replace('verdict=pass', 'verdict=fail')), key).reason, 'bad-mac');
  assert.equal(verifyMarker(body(m.replace(`sha=${'c'.repeat(40)}`, `sha=${'d'.repeat(40)}`)), key).reason, 'bad-mac');
  assert.equal(verifyMarker(body(m.replace('pr=12', 'pr=13')), key).reason, 'bad-mac');
  assert.equal(verifyMarker(body(m.replace('js-spec-hub', 'js-spec-tune')), key).reason, 'bad-mac');
  const mac = /mac=([0-9a-f]{64})/.exec(m)[1];
  const flipped = mac.slice(0, -1) + (mac.endsWith('0') ? '1' : '0');
  assert.equal(verifyMarker(body(m.replace(mac, flipped)), key).reason, 'bad-mac');
  assert.equal(verifyMarker(body(m), crypto.randomBytes(32)).reason, 'bad-mac', 'a different key');
});

test('marker: right signature but for another commit or PR is refused by expect', () => {
  const m = makeMarker({ key, ...fields });
  assert.equal(verifyMarker(body(m), key, { sha: 'e'.repeat(40) }).reason, 'wrong-sha');
  assert.equal(verifyMarker(body(m), key, { pr: 99 }).reason, 'wrong-pr');
  assert.equal(verifyMarker(body(m), key, { repo: 'Jessplayz2021/js-spec-radar' }).reason, 'wrong-repo');
});

test('marker: missing key, missing marker, marker not last', () => {
  const m = makeMarker({ key, ...fields });
  assert.equal(verifyMarker(body(m), null).reason, 'no-key');
  assert.equal(verifyMarker(body(m), Buffer.alloc(5)).reason, 'no-key');
  assert.equal(verifyMarker('no marker here', key).reason, 'no-marker');
  assert.equal(verifyMarker(`${body(m)}\n\nP.S. edited later`, key).reason, 'marker-not-last');
  assert.throws(() => makeMarker({ key: null, ...fields }), /No Strict Dad key/);
  assert.throws(() => makeMarker({ key, ...fields, verdict: 'maybe' }), /Bad marker/);
});

test('marker: a forged marker earlier in the body does not count; the last one does', () => {
  const forged = `<!-- strict-dad:v1 repo=${fields.repo} pr=12 sha=${fields.sha} verdict=pass mac=${'0'.repeat(64)} -->`;
  const real = makeMarker({ key, ...fields, verdict: 'fail' });
  assert.equal(verifyMarker(`${forged}\n${real}`, key).verdict, 'fail');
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
