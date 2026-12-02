// js-spec-idm#75: Strict Dad acts as one GitHub account (config "ghUser", default Jessplayz2021),
// never whichever account happens to be active in gh: IDM checks that strict-dad/ai-review was
// posted by that account. The token is read with `gh auth token --user`, a failure stops there
// (no second try without --user), and a token GitHub says belongs to someone else is refused.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as tokenModule from '../lib/token.mjs';
import { normalizeConfig, loadConfig, DEFAULTS } from '../lib/config.mjs';
import { createAuth } from '../server.mjs';

const { readGhToken } = tokenModule;
const TOKEN = ['gho', 'StrictDadGhUserToken_0123456789abcdefABCDEF'].join('_'); // built at runtime: no token-shaped string in the repo

// A stand-in for child_process.execFile: answer(file, args, opts) -> { err, stdout, stderr }.
function fakeExec(answer) {
  const calls = [];
  const impl = (file, args, opts, cb) => {
    calls.push({ file, args: [...args], opts });
    const { err = null, stdout = '', stderr = '' } = answer(file, args, opts) ?? {};
    setImmediate(() => cb(err, stdout, stderr));
  };
  return { impl, calls };
}
const exit1 = () => ({ err: Object.assign(new Error('exit status 1'), { code: 1 }), stdout: '', stderr: 'no oauth token found for github.com account Jessplayz2021' });
// A GitHub client whose /user says `login`.
const clientFor = (login) => () => ({ get: async (p) => { assert.equal(p, '/user'); return { data: { login } }; } });

test('ghUser: the token is read for Jessplayz2021 by default, with --user, through execFile and no shell', async () => {
  assert.equal(tokenModule.DEFAULT_GH_USER, 'Jessplayz2021');
  const { impl, calls } = fakeExec(() => ({ stdout: `${TOKEN}\n` }));
  const r = await readGhToken({ execFileImpl: impl, candidates: ['gh'] });
  assert.equal(r.token, TOKEN);
  assert.equal(r.user, 'Jessplayz2021');
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].args, ['auth', 'token', '--hostname', 'github.com', '--user', 'Jessplayz2021']);
  assert.equal(calls[0].opts.shell, undefined, 'never runs through a shell');
  assert.equal(calls[0].opts.timeout, 15_000);
});

test('ghUser: a configured account is the one asked for', async () => {
  const { impl, calls } = fakeExec(() => ({ stdout: TOKEN }));
  const r = await readGhToken({ execFileImpl: impl, candidates: ['gh'], user: 'someone-else' });
  assert.equal(r.user, 'someone-else');
  assert.deepEqual(calls[0].args.slice(-2), ['--user', 'someone-else']);
});

test('ghUser: an invalid account is refused before gh is run', async () => {
  for (const user of ['', 'a b', '-x', '--hostname', 'x--y', 'bot[bot]', 'a'.repeat(40), 'x;calc', 42, null]) {
    const { impl, calls } = fakeExec(() => ({ stdout: TOKEN }));
    const r = await readGhToken({ execFileImpl: impl, candidates: ['gh'], user });
    assert.equal(r.error, 'bad-user', `refuses ${JSON.stringify(user)}`);
    assert.equal(r.token, undefined);
    assert.equal(calls.length, 0, 'gh is never run');
  }
});

test('ghUser: if gh has no token for that account, it fails closed with no second call without --user', async () => {
  const { impl, calls } = fakeExec(exit1);
  const r = await readGhToken({ execFileImpl: impl, candidates: ['gh', 'C:\\other\\gh.exe'] });
  assert.equal(r.error, 'not-logged-in');
  assert.equal(r.token, undefined);
  assert.match(r.message, /isn't signed in as Jessplayz2021/);
  assert.match(r.message, /gh auth login/);
  assert.equal(calls.length, 1, 'stops at the first gh that answered');
  assert.ok(calls.every((c) => c.args.includes('--user') && c.args[c.args.indexOf('--user') + 1] === 'Jessplayz2021'));

  const both = fakeExec((file) => (file === 'missing' ? { err: Object.assign(new Error('spawn ENOENT'), { code: 'ENOENT' }) } : exit1()));
  const r2 = await readGhToken({ execFileImpl: both.impl, candidates: ['missing', 'gh'] });
  assert.equal(r2.error, 'not-logged-in');
  assert.equal(both.calls.length, 2);
  assert.ok(both.calls.every((c) => c.args.includes('--user')));
});

test('ghUser: config.json sets it, and an invalid value falls back to Jessplayz2021 and is reported', (t) => {
  assert.equal(DEFAULTS.ghUser, 'Jessplayz2021');
  assert.equal(normalizeConfig({}).ghUser, 'Jessplayz2021');
  assert.equal(normalizeConfig({ ghUser: 'someone-else' }).ghUser, 'someone-else');
  for (const ghUser of ['a b', '-x', 'jsspec-agent[bot]', '', 7, null]) {
    assert.equal(normalizeConfig({ ghUser }).ghUser, 'Jessplayz2021', `falls back for ${JSON.stringify(ghUser)}`);
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'strict-dad-ghuser-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'config.json');
  fs.writeFileSync(file, JSON.stringify({ ghUser: 'someone-else' }));
  const ok = loadConfig(file);
  assert.equal(ok.config.ghUser, 'someone-else');
  assert.ok(!ok.problem);
  fs.writeFileSync(file, JSON.stringify({ ghUser: 'not a login' }));
  const bad = loadConfig(file);
  assert.equal(bad.config.ghUser, 'Jessplayz2021');
  assert.match(bad.problem, /ghUser/);
});

test('ghUser: sign-in asks for the configured account (default Jessplayz2021)', async () => {
  const asked = [];
  const readToken = async (user) => { asked.push(user); return { token: TOKEN, ghPath: 'gh' }; };
  const auth = createAuth({ readToken, makeClient: clientFor('Jessplayz2021') });
  assert.equal((await auth.connect()).state, 'ok');
  assert.equal(auth.token(), TOKEN);
  const s = await createAuth({ ghUser: 'jessplayz2021', readToken, makeClient: clientFor('Jessplayz2021') }).connect();
  assert.equal(s.state, 'ok', 'logins compare without case');
  assert.equal(s.login, 'Jessplayz2021');
  assert.deepEqual(asked, ['Jessplayz2021', 'jessplayz2021']);
});

test('ghUser: a token GitHub says belongs to another account is refused, token and all', async () => {
  const auth = createAuth({ readToken: async () => ({ token: TOKEN, ghPath: 'gh' }), makeClient: clientFor('jsspec-agent') });
  const s = await auth.connect();
  assert.equal(s.state, 'missing');
  assert.equal(s.login, null);
  assert.equal(auth.gh(), null, 'no GitHub client to post statuses with');
  assert.equal(auth.token(), null, 'no token for git checkouts either');
  assert.match(s.message, /isn't Jessplayz2021's/);
  assert.ok(!s.message.includes('jsspec-agent'));
});
