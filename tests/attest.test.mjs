// checks/attest.mjs with locally generated RSA keys and a fake JWKS.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { verifyAttestation, createJwksCache, decodeJwt, bindMergeCommit, readZipEntry, isPipelineRef, ISSUER, AUDIENCE } from '../checks/attest.mjs';

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const KID = 'test-kid-1';
const jwkOf = (pub, kid = KID) => ({ ...pub.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' });
const H = 'a'.repeat(40);
const WF = 'e'.repeat(40);
const MERGE = 'c'.repeat(40);
const NOW = Date.parse('2026-12-01T12:00:00Z');
const b64 = (o) => Buffer.from(typeof o === 'string' ? o : JSON.stringify(o)).toString('base64url');

const claims = (over = {}) => ({
  iss: ISSUER, aud: AUDIENCE, iat: Math.floor(NOW / 1000) - 600, nbf: Math.floor(NOW / 1000) - 600, exp: Math.floor(NOW / 1000) - 300,
  repository: 'Jessplayz2021/js-spec-hub', event_name: 'pull_request', ref: 'refs/pull/5/merge', base_ref: 'main', head_ref: 'feature/x',
  job_workflow_ref: `Jessplayz2021/js-spec-strict-dad/.github/workflows/strict-dad.yml@refs/heads/main`, job_workflow_sha: WF,
  run_id: '777', runner_environment: 'github-hosted', sha: MERGE, ...over,
});
function sign(payload, { header = {}, key = privateKey } = {}) {
  const h = { alg: 'RS256', typ: 'JWT', kid: KID, ...header };
  const input = `${b64(h)}.${b64(payload)}`;
  return `${input}.${crypto.sign('RSA-SHA256', Buffer.from(input), key).toString('base64url')}`;
}
const expect = { repo: 'Jessplayz2021/js-spec-hub', pr: 5, baseRef: 'main', headRef: 'feature/x', runId: 777, trusted: new Set([WF]), runCreatedAt: NOW - 900_000, runUpdatedAt: NOW - 300_000 };
const jwks = (keys = [jwkOf(publicKey)]) => createJwksCache({ fetchJson: async () => ({ keys }) });
const verify = (token, over = {}, ks = jwks()) => verifyAttestation(token, { jwks: ks, now: NOW, expect: { ...expect, ...over } });

test('a genuine attestation verifies and returns its claims', async () => {
  const r = await verify(sign(claims()));
  assert.equal(r.ok, true, r.reason);
  assert.equal(r.claims.sha, MERGE);
  assert.equal(r.claims.job_workflow_sha, WF);
  assert.equal((await verify(sign(claims({ aud: [AUDIENCE] })))).ok, true, 'a one-element aud array is fine');
  assert.equal((await verify(sign(claims({ repository: 'JESSPLAYZ2021/JS-SPEC-HUB' })))).ok, true, 'repository is case-insensitive');
});

test('signature: unknown kid, bad signature, another key, truncated signature', async () => {
  assert.equal((await verify(sign(claims(), { header: { kid: 'nope' } }))).reason, 'unknown kid');
  const t = sign(claims());
  const flipped = `${t.slice(0, -4)}${t.slice(-4) === 'AAAA' ? 'BBBB' : 'AAAA'}`;
  assert.equal((await verify(flipped)).reason, 'bad signature');
  assert.equal((await verify(sign(claims(), { key: other.privateKey }))).reason, 'bad signature');
  const [a, b] = t.split('.');
  assert.equal((await verify(`${a}.${b}.${Buffer.from('x').toString('base64url')}`)).reason, 'bad signature');
  // Payload swapped under a valid signature.
  const [, , s] = t.split('.');
  assert.equal((await verify(`${a}.${b64(claims({ ref: 'refs/pull/6/merge' }))}.${s}`)).reason, 'bad signature');
});

test('alg: none, HS256 with the public key as the secret, RS384, missing', async () => {
  const none = `${b64({ alg: 'none', kid: KID })}.${b64(claims())}.`;
  assert.match((await verify(none)).reason, /malformed|not RS256/);
  assert.match((await verify(`${b64({ alg: 'none', kid: KID })}.${b64(claims())}.${b64('x')}`)).reason, /not RS256/);
  const pem = publicKey.export({ type: 'spki', format: 'pem' });
  const input = `${b64({ alg: 'HS256', typ: 'JWT', kid: KID })}.${b64(claims())}`;
  const hs = `${input}.${crypto.createHmac('sha256', pem).update(input).digest('base64url')}`;
  assert.match((await verify(hs)).reason, /not RS256/);
  assert.match((await verify(sign(claims(), { header: { alg: 'RS384' } }))).reason, /not RS256/);
  assert.match((await verify(sign(claims(), { header: { alg: undefined } }))).reason, /not RS256/);
  assert.match((await verify(sign(claims(), { header: { crit: ['x'] } }))).reason, /crit/);
});

test('keys: a JWKS key that is not RSA/RS256/sig, or carries a private part, is refused', async () => {
  for (const bad of [{ ...jwkOf(publicKey), alg: 'RS512' }, { ...jwkOf(publicKey), use: 'enc' }, { kid: KID, kty: 'oct', k: 'abc' }, { ...privateKey.export({ format: 'jwk' }), kid: KID }]) {
    const r = await verify(sign(claims()), {}, jwks([bad]));
    assert.equal(r.ok, false);
    assert.match(r.reason, /bad key/);
  }
});

test('JWKS cache: keys by kid, one refetch on an unknown kid, fetch errors fail closed', async () => {
  let n = 0;
  let keys = [jwkOf(other.publicKey, 'old')];
  let clock = 0;
  const cache = createJwksCache({ fetchJson: async () => { n += 1; return { keys }; }, now: () => clock });
  assert.ok(await cache.getKey('old'));
  assert.equal(n, 1);
  keys = [jwkOf(publicKey)];
  clock = 120_000;
  assert.ok(await cache.getKey(KID), 'rotated key found after one refetch');
  assert.equal(n, 2);
  assert.equal(await cache.getKey('nope'), null, 'no second refetch within a minute');
  assert.equal(n, 2);
  const broken = createJwksCache({ fetchJson: async () => { throw new Error('network'); } });
  const r = await verifyAttestation(sign(claims()), { jwks: broken, now: NOW, expect });
  assert.equal(r.ok, false);
  assert.equal(r.temporary, true);
});

test('iss, aud, iat (future, too old, outside the run), nbf', async () => {
  assert.equal((await verify(sign(claims({ iss: 'https://evil.example' })))).reason, 'wrong issuer');
  assert.equal((await verify(sign(claims({ aud: 'sigstore' })))).reason, 'wrong audience');
  assert.equal((await verify(sign(claims({ aud: [AUDIENCE, 'x'] })))).reason, 'wrong audience');
  assert.equal((await verify(sign(claims({ iat: Math.floor(NOW / 1000) + 3600 })))).reason, 'iat in the future');
  assert.equal((await verify(sign(claims({ iat: Math.floor(NOW / 1000) - 31 * 86400 })), { runCreatedAt: undefined, runUpdatedAt: undefined })).reason, 'iat more than 30 days old');
  assert.equal((await verify(sign(claims({ iat: undefined })))).reason, 'no iat');
  assert.equal((await verify(sign(claims({ iat: Math.floor((NOW - 3600_000) / 1000) })))).reason, 'iat before the run started');
  assert.equal((await verify(sign(claims()), { runUpdatedAt: NOW - 3600_000, runCreatedAt: NOW - 7200_000 })).reason, 'iat after the run ended');
  assert.equal((await verify(sign(claims({ nbf: Math.floor(NOW / 1000) + 3600 })))).reason, 'not valid yet (nbf)');
  assert.equal((await verify(sign(claims({ exp: Math.floor(NOW / 1000) - 86400 })))).ok, true, 'exp is ignored: the token is checked later');
});

test('the pipeline: job_workflow_ref exact (owner/repo any case), sha trusted, no ..', async () => {
  const bad = [
    'Jessplayz2021/js-spec-strict-dad/.github/workflows/other.yml@refs/heads/main',
    'Jessplayz2021/js-spec-strict-dad-evil/.github/workflows/strict-dad.yml@refs/heads/main',
    'evil/js-spec-strict-dad/.github/workflows/strict-dad.yml@refs/heads/main',
    'Jessplayz2021/js-spec-strict-dad/.github/workflows/../workflows/strict-dad.yml@refs/heads/main',
    'Jessplayz2021/js-spec-strict-dad/.github/workflows/strict-dad.yml',
    'Jessplayz2021/js-spec-hub/.github/workflows/strict-dad.yml@refs/pull/5/merge',
  ];
  for (const ref of bad) assert.equal((await verify(sign(claims({ job_workflow_ref: ref })))).reason, 'job_workflow_ref is not the Strict Dad pipeline', ref);
  assert.equal((await verify(sign(claims({ job_workflow_ref: 'JESSPLAYZ2021/JS-SPEC-STRICT-DAD/.github/workflows/strict-dad.yml@refs/heads/main' })))).ok, true);
  assert.equal(isPipelineRef('Jessplayz2021/js-spec-strict-dad/.GITHUB/workflows/strict-dad.yml@x'), false, 'the path is exact');
  const untrusted = await verify(sign(claims({ job_workflow_sha: 'f'.repeat(40) })));
  assert.equal(untrusted.ok, false);
  assert.equal(untrusted.untrusted, true);
  assert.equal((await verify(sign(claims({ job_workflow_sha: undefined })))).reason, 'no job_workflow_sha');
  assert.equal((await verify(sign(claims({ job_workflow_ref: `Jessplayz2021/js-spec-strict-dad/.github/workflows/strict-dad.yml@${'f'.repeat(40)}` })))).reason, 'job_workflow_ref and job_workflow_sha disagree');
});

test('every binding claim wrong, one at a time', async () => {
  const cases = [
    [{ repository: 'Jessplayz2021/js-spec-tune' }, 'repository differs'],
    [{ event_name: 'pull_request_target' }, 'event_name is not pull_request'],
    [{ ref: 'refs/heads/main' }, 'ref is not a PR merge ref'],
    [{ ref: 'refs/pull/5/head' }, 'ref is not a PR merge ref'],
    [{ base_ref: 'evil-base' }, 'base_ref differs'],
    [{ head_ref: 'other' }, 'head_ref differs'],
    [{ run_id: '778' }, 'run_id differs'],
    [{ runner_environment: 'self-hosted' }, 'not a GitHub-hosted runner'],
    [{ sha: undefined }, 'no merge commit sha'],
  ];
  for (const [over, reason] of cases) {
    const r = await verify(sign(claims(over)));
    assert.equal(r.ok, false, reason);
    assert.equal(r.authentic, true, reason);
    assert.equal(r.reason, reason);
  }
  const otherPr = await verify(sign(claims({ ref: 'refs/pull/6/merge' })));
  assert.equal(otherPr.otherPr, 6, 'a valid attestation for another PR is reported as such');
  assert.equal((await verify(sign(claims({ runner_environment: undefined })))).ok, true, 'runner_environment is optional');
});

test('malformed tokens fail closed', async () => {
  for (const t of [undefined, '', 'a.b', 'a.b.c.d', '%%%.x.y', `${b64('[1]')}.${b64(claims())}.x`, 'x'.repeat(20000)]) {
    const r = await verify(t);
    assert.equal(r.ok, false, String(t).slice(0, 20));
  }
  assert.throws(() => decodeJwt('a.b'), /three parts/);
});

test('bindMergeCommit: parents must be [ancestor-or-equal of the base head, H]', async () => {
  const P = (...shas) => ({ parents: shas.map((sha) => ({ sha })) });
  const yes = async () => true;
  assert.equal((await bindMergeCommit({ commit: P('b'.repeat(40), H), head: H, isAncestorOrEqual: yes })).ok, true);
  assert.match((await bindMergeCommit({ commit: P(H, 'b'.repeat(40)), head: H, isAncestorOrEqual: yes })).reason, /isn't of this head/);
  assert.match((await bindMergeCommit({ commit: P('b'.repeat(40), H), head: H, isAncestorOrEqual: async () => false })).reason, /base isn't in the current base branch/);
  assert.match((await bindMergeCommit({ commit: P(H), head: H, isAncestorOrEqual: yes })).reason, /two parents/);
  assert.match((await bindMergeCommit({ commit: P('b'.repeat(40), H, 'd'.repeat(40)), head: H, isAncestorOrEqual: yes })).reason, /two parents/);
  const r = await bindMergeCommit({ commit: P('b'.repeat(40), H), head: H, isAncestorOrEqual: async () => { throw new Error('502'); } });
  assert.equal(r.ok, false);
  assert.equal(r.temporary, true);
});

// A minimal zip writer for the tests (one or more entries, stored or deflated).
function zip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data, method = 8, crc } of entries) {
    const body = method === 8 ? zlib.deflateRawSync(data) : data;
    const n = Buffer.from(name);
    const c = crc ?? (zlib.crc32(data) >>> 0);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(method, 8); lh.writeUInt32LE(c, 14); lh.writeUInt32LE(body.length, 18); lh.writeUInt32LE(data.length, 22); lh.writeUInt16LE(n.length, 26);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(method, 10); ch.writeUInt32LE(c, 16); ch.writeUInt32LE(body.length, 20); ch.writeUInt32LE(data.length, 24); ch.writeUInt16LE(n.length, 28); ch.writeUInt32LE(offset, 42);
    locals.push(lh, n, body);
    centrals.push(ch, n);
    offset += 30 + n.length + body.length;
  }
  const cd = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

test('readZipEntry: exactly one attestation.jwt, intact, small', () => {
  const jwt = Buffer.from(sign(claims()));
  assert.deepEqual(readZipEntry(zip([{ name: 'attestation.jwt', data: jwt }])), jwt);
  assert.deepEqual(readZipEntry(zip([{ name: 'attestation.jwt', data: jwt, method: 0 }])), jwt);
  assert.throws(() => readZipEntry(zip([{ name: 'attestation.jwt', data: jwt }, { name: 'x', data: jwt }])), /2 files/);
  assert.throws(() => readZipEntry(zip([{ name: 'other.jwt', data: jwt }])), /unexpected file/);
  assert.throws(() => readZipEntry(zip([{ name: 'attestation.jwt', data: jwt, crc: 1 }])), /crc/);
  assert.throws(() => readZipEntry(zip([{ name: 'attestation.jwt', data: Buffer.alloc(40000, 65) }])), /too large/);
  assert.throws(() => readZipEntry(Buffer.from('not a zip at all, definitely not')), /no zip directory/);
});
