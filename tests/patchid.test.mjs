// lib/patchid.mjs: `git patch-id --stable` on the reviewed diff (round 5, C1). Uses the real git.

import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { patchId, EMPTY_PATCH_ID } from '../lib/patchid.mjs';

const NL = String.fromCharCode(10);
const diff = (line, at = 1, file = 'x.js') => [`diff --git a/${file} b/${file}`, 'index 1111111..2222222 100644', `--- a/${file}`, `+++ b/${file}`, `@@ -${at},2 +${at},3 @@`, ' a();', line, ' b();', ''].join(NL);

test('patch-id: whitespace and line numbers don\'t change it; the code and the file do', async () => {
  const a = await patchId(diff('+evil();'));
  assert.match(a, /^[0-9a-f]{40}$/);
  assert.equal(await patchId(diff('+  evil( ) ;', 10)), a);
  assert.notEqual(await patchId(diff('+safe();')), a);
  assert.notEqual(await patchId(diff('+evil();', 1, 'y.js')), a);
  const two = await patchId(diff('+evil();') + diff('+other();', 1, 'y.js'));
  assert.match(two, /^[0-9a-f]{40}$/);
  assert.equal(await patchId(''), EMPTY_PATCH_ID);
  assert.equal(await patchId('no diff here'), EMPTY_PATCH_ID);
});

test('patch-id: no shell, a timeout, and every failure throws', async () => {
  const calls = [];
  const fakeSpawn = (behave) => (cmd, args, opts) => {
    calls.push({ cmd, args, opts });
    const child = new EventEmitter();
    child.stdin = new PassThrough();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.kill = () => {};
    setImmediate(() => behave(child));
    return child;
  };
  await assert.rejects(patchId(diff('+x();'), { spawnImpl: fakeSpawn((c) => { c.stderr.end('boom'); c.emit('close', 128); }) }), /failed \(128\)/);
  await assert.rejects(patchId(diff('+x();'), { spawnImpl: fakeSpawn((c) => c.emit('close', 0)) }), /no id/);
  await assert.rejects(patchId(diff('+x();'), { spawnImpl: fakeSpawn((c) => { c.stdout.end('nonsense output\n'); setImmediate(() => c.emit('close', 0)); }) }), /no id/);
  await assert.rejects(patchId(diff('+x();'), { timeoutMs: 20, spawnImpl: fakeSpawn(() => {}) }), /timed out/);
  await assert.rejects(patchId(diff('+x();'), { spawnImpl: fakeSpawn((c) => c.emit('error', new Error('ENOENT git'))) }), /ENOENT/);
  await assert.rejects(patchId(null), /no diff/);
  assert.equal(calls[0].opts.shell, false);
  assert.deepEqual(calls[0].args, ['patch-id', '--stable']);
});
