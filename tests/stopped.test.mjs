// js-spec-idm#4, R3: while the emergency stop's marker is there, Strict Dad does nothing (lib/stopped.mjs).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readStop, stopFile, isStopped, refuseWhileStopped, STOPPED_REASON } from '../lib/stopped.mjs';
import { createGitHub } from '../lib/github.mjs';
import { createForge } from '../lib/forge.mjs';
import { buildStatus } from '../lib/writeguard.mjs';
import { buildForgeStatus } from '../lib/forgewrite.mjs';
import { tmpDir } from './helpers.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const SINCE = '2026-12-30T09:08:07.123Z';

test('marker: only a file that certainly isn\'t there means running', (t) => {
  const d = tmpDir(t), f = path.join(d, 'S.json');
  assert.equal(readStop(f), null);
  assert.equal(readStop(path.join(d, 'no', 'such', 'folder.json')), null);
  fs.writeFileSync(f, JSON.stringify({ v: 1, stoppedAt: SINCE }));
  assert.deepEqual(readStop(f), { since: SINCE });
  for (const odd of ['', 'nope', 'null', '[]', '{}', '{"stoppedAt":5}', '{"stoppedAt":"2026-13-45T21:00:00.000Z"}']) {
    fs.writeFileSync(f, odd);
    assert.deepEqual(readStop(f), { since: null }, odd);
  }
  assert.deepEqual(readStop(d), { since: null }, 'a folder in its place');
  assert.deepEqual(readStop(path.join(f, 'S.json')), { since: null }, 'a file where its folder should be');
  // Windows says "not found" for that too.
  const real = fs.lstatSync;
  t.after(() => { fs.lstatSync = real; });
  fs.lstatSync = (p, ...rest) => { try { return real(p, ...rest); } catch (err) { throw err.code === 'ENOTDIR' ? Object.assign(err, { code: 'ENOENT' }) : err; } };
  assert.deepEqual(readStop(path.join(f, 'S.json')), { since: null }, 'on Windows');
});

test('marker: the emergency stop\'s own place, and no setting moves it', () => {
  assert.equal(stopFile('H'), path.join('H', '.jsspec', 'emergency', 'STOPPED.json'));
  assert.doesNotMatch(fs.readFileSync(path.join(ROOT, 'lib/stopped.mjs'), 'utf8'), /process\.env|os\.homedir|config/);
  const server = fs.readFileSync(path.join(ROOT, 'server.mjs'), 'utf8');
  assert.match(server, /const stopped = demo \? null : \(\) => readStop\(stopFile\(\)\);/);
  assert.match(server, /createAuth\(\{ ghUser: config\.ghUser, stopped \}\)/);
  assert.match(server, /createForge\(\{ [^}]*, stopped \}\)/);
  assert.match(server, /fileExists: defaultFileExists,\n\s+stopped,/);
  assert.equal(server.match(/refuseWhileStopped\(stopped\); return run(Claude|Codex)\(/g)?.length, 3, 'and no AI is started');
  assert.match(server, /createServer\(\{ [^}]*, stopped \}\)/);
});

test('not being able to tell counts as stopped', () => {
  const broken = () => { throw new Error('x'); };
  assert.equal(isStopped(broken), true);
  assert.throws(() => refuseWhileStopped(broken), { name: 'WriteRefused', reason: STOPPED_REASON });
  assert.equal(isStopped(null), false);
  refuseWhileStopped(() => null);
});

test('the GitHub and Forge clients look again before every write', async () => {
  let stop = null;
  const sent = [];
  const fetchImpl = async (u, o) => { sent.push(o.method); return new Response('{}', { status: 201 }); };
  const req = buildStatus({ owner: 'Jessplayz2021', name: 'js-spec-hub', sha: 'a'.repeat(40), state: 'pending', description: 'x' });
  const gh = createGitHub({ token: 't', fetchImpl, stopped: () => stop });
  await gh.write(req);
  assert.deepEqual(sent, ['POST']);
  stop = { since: null };
  await assert.rejects(gh.write(req), { reason: STOPPED_REASON });
  assert.deepEqual(sent, ['POST'], 'nothing went out');
  stop = null;
  const forge = createForge({ baseUrl: 'http://127.0.0.1:3000', token: 'f'.repeat(40), fetchImpl, stopped: () => stop });
  const freq = buildForgeStatus({ name: 'js-spec-hub', sha: 'a'.repeat(40), state: 'pending', description: 'x' });
  await forge.write(freq);
  assert.equal(sent.length, 2);
  stop = { since: null };
  await assert.rejects(forge.write(freq), { reason: STOPPED_REASON });
  assert.equal(sent.length, 2, 'nothing went out');
});
