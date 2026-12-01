import test from 'node:test';
import assert from 'node:assert/strict';
import { buildStatus, buildReview, assertWritable, isAllowedRepo, CONTEXT, WriteRefused } from '../lib/writeguard.mjs';
import { createGitHub } from '../lib/github.mjs';
import { fakeFetch, FAKE_TOKEN } from './helpers.mjs';

const sha = 'f'.repeat(40);

test('allowlist: only Jessplayz2021/js-spec-* and JSspec-portfolio, never js-spec-ideas', () => {
  assert.equal(isAllowedRepo('Jessplayz2021', 'js-spec-hub'), true);
  assert.equal(isAllowedRepo('jessplayz2021', 'js-spec-radar'), true);
  assert.equal(isAllowedRepo('Jessplayz2021', 'JSspec-portfolio'), true);
  assert.equal(isAllowedRepo('Jessplayz2021', 'js-spec-ideas'), false);
  assert.equal(isAllowedRepo('Jessplayz2021', 'Everfrost-Website'), false);
  assert.equal(isAllowedRepo('someone-else', 'js-spec-hub'), false);
  assert.equal(isAllowedRepo('Jessplayz2021', 'js-spec-..'), false);
});

test('status writes: fixed context, known states, short description, same-repo target only', () => {
  const s = buildStatus({ owner: 'Jessplayz2021', name: 'js-spec-hub', sha, state: 'success', description: `ok\n${'x'.repeat(300)}`, targetUrl: 'https://github.com/Jessplayz2021/js-spec-hub/pull/1' });
  assert.equal(s.path, `/repos/Jessplayz2021/js-spec-hub/statuses/${sha}`);
  assert.equal(s.body.context, CONTEXT);
  assert.ok(s.body.description.length <= 140 && !s.body.description.includes('\n'));
  assert.equal(s.body.target_url, 'https://github.com/Jessplayz2021/js-spec-hub/pull/1');
  assert.equal(buildStatus({ owner: 'Jessplayz2021', name: 'js-spec-hub', sha, state: 'success', targetUrl: 'https://evil.example/x' }).body.target_url, undefined);
  assert.equal(buildStatus({ owner: 'Jessplayz2021', name: 'js-spec-hub', sha, state: 'success', targetUrl: 'https://github.com/Jessplayz2021/js-spec-tune/pull/1' }).body.target_url, undefined);
  assert.throws(() => buildStatus({ owner: 'Jessplayz2021', name: 'js-spec-hub', sha, state: 'approved' }), WriteRefused);
  assert.throws(() => buildStatus({ owner: 'Jessplayz2021', name: 'js-spec-ideas', sha, state: 'success' }), WriteRefused);
  assert.throws(() => buildStatus({ owner: 'Jessplayz2021', name: 'js-spec-hub', sha: 'main', state: 'success' }), WriteRefused);
});

test('review writes: COMMENT only, pinned to the commit', () => {
  const r = buildReview({ owner: 'Jessplayz2021', name: 'js-spec-hub', number: 3, sha, body: 'hi' });
  assert.deepEqual(r.body, { event: 'COMMENT', commit_id: sha, body: 'hi' });
  assert.throws(() => buildReview({ owner: 'Jessplayz2021', name: 'js-spec-hub', number: 3, sha, body: '' }), WriteRefused);
  assert.throws(() => buildReview({ owner: 'Jessplayz2021', name: 'js-spec-hub', number: 0, sha, body: 'x' }), WriteRefused);
});

test('assertWritable: refuses everything that is not exactly a status or a review', () => {
  const ok = buildStatus({ owner: 'Jessplayz2021', name: 'js-spec-hub', sha, state: 'pending' });
  assert.equal(assertWritable(ok), true);
  const bad = [
    { method: 'PUT', path: ok.path, body: ok.body },
    { method: 'POST', path: '/repos/Jessplayz2021/js-spec-hub/merges', body: {} },
    { method: 'POST', path: '/repos/Jessplayz2021/js-spec-hub/pulls/3/merge', body: {} },
    { method: 'POST', path: '/repos/Jessplayz2021/js-spec-hub/issues/3/labels', body: {} },
    { method: 'POST', path: `/repos/Jessplayz2021/js-spec-ideas/statuses/${sha}`, body: { context: CONTEXT } },
    { method: 'POST', path: `/repos/other/js-spec-hub/statuses/${sha}`, body: { context: CONTEXT } },
    { method: 'POST', path: ok.path, body: { ...ok.body, context: 'strict-dad/tests' } },
    { method: 'POST', path: '/repos/Jessplayz2021/js-spec-hub/pulls/3/reviews', body: { event: 'APPROVE' } },
  ];
  for (const b of bad) assert.throws(() => assertWritable(b), WriteRefused, JSON.stringify(b));
});

test('GitHub client: refused writes never reach fetch; the token only travels in the header', async () => {
  const { fetchImpl, calls } = fakeFetch([['POST', /statuses/, () => ({ status: 201, json: {} })], ['GET', /^\/user$/, () => ({ json: { login: 'x' } })]]);
  const gh = createGitHub({ token: FAKE_TOKEN, fetchImpl });
  await assert.rejects(gh.write({ method: 'POST', path: '/repos/Jessplayz2021/js-spec-hub/pulls/1/merge', body: {} }), WriteRefused);
  assert.equal(calls.length, 0);
  await gh.write(buildStatus({ owner: 'Jessplayz2021', name: 'js-spec-hub', sha, state: 'pending' }));
  await gh.get('/user');
  for (const c of calls) {
    assert.ok(!c.url.includes(FAKE_TOKEN));
    assert.equal(c.headers.Authorization, `Bearer ${FAKE_TOKEN}`);
    assert.ok(c.url.startsWith('https://api.github.com/'));
  }
  await assert.rejects(gh.get('https://evil.example/x'), /outside api\.github\.com/);
});
