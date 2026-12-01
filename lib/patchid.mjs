// The patch-id of a reviewed diff (round 5, C1): `git patch-id --stable` reads the diff on stdin
// and ignores whitespace and line numbers, so the same change re-pushed with whitespace edits, or
// rebased onto a no-op base commit, gets the same id. No repository, no shell, a timeout, and no
// system git config. Anything odd throws: the caller treats it as "can't review yet".

import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import os from 'node:os';

const ID = /^[0-9a-f]{40}$/;
export const EMPTY_PATCH_ID = 'empty';

/** -> Promise<40-hex patch id>, or EMPTY_PATCH_ID for a diff with no file changes. */
export function patchId(diffText, { git = 'git', timeoutMs = 30_000, spawnImpl = spawn } = {}) {
  if (typeof diffText !== 'string') return Promise.reject(new Error('no diff text'));
  if (!/^diff --git /m.test(diffText)) return Promise.resolve(EMPTY_PATCH_ID);
  return new Promise((resolve, reject) => {
    // patch-id --stable reads only stdin; no git config changes its result. System config skipped.
    const env = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_TERMINAL_PROMPT: '0' };
    for (const k of Object.keys(env)) if (/^GIT_(DIR|WORK_TREE|INDEX_FILE|OBJECT_DIRECTORY|NAMESPACE|CEILING_DIRECTORIES|CONFIG_(COUNT|KEY_\d+|VALUE_\d+|PARAMETERS))$/.test(k)) delete env[k];
    let child;
    try {
      child = spawnImpl(git, ['patch-id', '--stable'], { cwd: os.tmpdir(), env, shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    } catch (err) { reject(err); return; }
    let out = '';
    let err = '';
    let done = false;
    const finish = (fn, v) => { if (done) return; done = true; clearTimeout(timer); fn(v); };
    const timer = setTimeout(() => { try { child.kill(); } catch { /* ignore */ } finish(reject, new Error('git patch-id timed out')); }, timeoutMs);
    child.stdout.on('data', (d) => { if (out.length < 64 * 1024) out += d; });
    child.stderr.on('data', (d) => { if (err.length < 4096) err += d; });
    child.on('error', (e) => finish(reject, e));
    child.on('close', (code) => {
      if (code !== 0) { finish(reject, new Error(`git patch-id failed (${code}): ${err.trim().slice(0, 120)}`)); return; }
      const lines = out.split('\n').map((l) => l.trim()).filter(Boolean);
      const ids = lines.map((l) => l.split(/\s+/)[0]);
      if (!ids.length || ids.length > 1000 || !ids.every((x) => ID.test(x))) { finish(reject, new Error('git patch-id gave no id')); return; }
      // git splits its input where it thinks a new patch starts; several ids (in order) make one.
      finish(resolve, ids.length === 1 ? ids[0] : crypto.createHash('sha1').update(ids.join(',')).digest('hex'));
    });
    child.stdin.on('error', () => { /* reported through close */ });
    child.stdin.end(diffText);
  });
}
