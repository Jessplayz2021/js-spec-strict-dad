// A fresh, throwaway checkout of one commit, for the model to read.
//
// git runs with execFile (no shell). The token goes to git as an HTTP header through
// GIT_CONFIG_COUNT/GIT_CONFIG_KEY_n/GIT_CONFIG_VALUE_n environment variables, so it is never in
// argv, never in a remote URL, and never written to .git/config. The user's global and system
// git config are skipped too (no credential helpers, no URL rewrites, no hooks path), symlinks
// are checked out as plain files (so a PR can't point the reviewer at files outside the
// checkout), and Git LFS doesn't download anything.
//
// Before the model starts, files Claude Code treats as instructions or settings (.claude/,
// CLAUDE.md, CLAUDE.local.md, .mcp.json) and the .git folder are deleted from the checkout.

import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const SHA = /^[0-9a-f]{40}$/;
const NAME = /^[A-Za-z0-9._-]{1,100}$/;
const AGENT_FILES = new Set(['.claude', 'claude.md', 'claude.local.md', '.mcp.json']);

export function basicHeader(token) {
  return `AUTHORIZATION: basic ${Buffer.from(`x-access-token:${token}`, 'utf8').toString('base64')}`;
}

/**
 * The environment for git: a trimmed copy of ours plus the auth header as config. extraHeader
 * (F5-b, Forge): { key, value } in place of GitHub's header, from lib/forgehost.mjs forgeRemote().
 */
export function gitEnv(token, { base = process.env, emptyConfig, extraHeader = null } = {}) {
  const env = {};
  for (const [k, v] of Object.entries(base)) {
    if (/^(?:GIT_|GH_|GITHUB_)/i.test(k) || /TOKEN|SECRET|PASSWORD/i.test(k)) continue;
    env[k] = v;
  }
  Object.assign(env, {
    GIT_TERMINAL_PROMPT: '0',
    GCM_INTERACTIVE: 'never',
    GIT_LFS_SKIP_SMUDGE: '1',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: emptyConfig,
    GIT_CONFIG_COUNT: '4',
    GIT_CONFIG_KEY_0: extraHeader ? extraHeader.key : 'http.https://github.com/.extraheader',
    GIT_CONFIG_VALUE_0: extraHeader ? extraHeader.value : basicHeader(token),
    GIT_CONFIG_KEY_1: 'credential.helper',
    GIT_CONFIG_VALUE_1: '',
    GIT_CONFIG_KEY_2: 'core.symlinks',
    GIT_CONFIG_VALUE_2: 'false',
    GIT_CONFIG_KEY_3: 'protocol.file.allow',
    GIT_CONFIG_VALUE_3: 'never',
  });
  if (!emptyConfig) delete env.GIT_CONFIG_GLOBAL;
  return env;
}

const execFileP = (file, args, opts) => new Promise((resolve, reject) => {
  execFile(file, args, { windowsHide: true, timeout: 180_000, maxBuffer: 8 * 1024 * 1024, encoding: 'utf8', ...opts }, (err, stdout, stderr) => {
    if (err) {
      // Never pass git's own words on: keep only the first line, already free of the token.
      const e = new Error(`git ${args[0]} failed${err.killed ? ' (timed out)' : ''}.`);
      e.detail = String(stderr || '').split('\n')[0].slice(0, 200);
      reject(e);
    } else resolve(String(stdout));
  });
});

/** Removes agent-config files anywhere in the tree (bounded walk). Returns the repo-relative paths removed. */
export async function stripAgentFiles(dir, { maxEntries = 50_000 } = {}) {
  const removed = [];
  let seen = 0;
  const walk = async (rel) => {
    let entries;
    try { entries = await fs.readdir(path.join(dir, rel), { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if ((seen += 1) > maxEntries) return;
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (AGENT_FILES.has(e.name.toLowerCase())) {
        await fs.rm(path.join(dir, r), { recursive: true, force: true });
        removed.push(r);
      } else if (e.isDirectory() && e.name !== '.git' && e.name !== 'node_modules') {
        await walk(r);
      }
    }
  };
  await walk('');
  return removed;
}

export async function removeDir(dir) {
  if (!dir) return;
  await fs.rm(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 250 }).catch(() => {});
}

/**
 * Checks out `sha` of Jessplayz2021/<name> into a new temp folder.
 * -> { dir, removed, cleanup() }. `run(file, args, opts)` is injectable for tests.
 * remote (F5-b): a Forge repo, { url, headerKey, header } from lib/forgehost.mjs forgeRemote();
 * only http://127.0.0.1:<port>/<owner>/<name>.git, with the header for exactly that origin.
 */
export async function checkoutCommit({ owner, name, sha, token, remote = null, tmpRoot = os.tmpdir(), run = execFileP, gitPath = 'git' }) {
  if (!NAME.test(owner) || !NAME.test(name) || !SHA.test(sha)) throw new Error('Bad repo or commit for checkout.');
  let remoteUrl = `https://github.com/${owner}/${name}.git`;
  let extraHeader = null;
  if (remote !== null) {
    const m = /^(http:\/\/127\.0\.0\.1:[1-9]\d{0,4})\/([^/]+)\/([^/]+)\.git$/.exec(remote?.url ?? '');
    if (!m || m[2] !== owner || m[3] !== name || remote.headerKey !== `http.${m[1]}/.extraheader` || typeof remote.header !== 'string' || !remote.header.startsWith('AUTHORIZATION: basic ')) throw new Error('Bad Forge remote for checkout.');
    remoteUrl = remote.url;
    extraHeader = { key: remote.headerKey, value: remote.header };
  }
  const parent = await fs.mkdtemp(path.join(tmpRoot, 'strict-dad-'));
  const dir = path.join(parent, 'repo');
  const emptyConfig = path.join(parent, 'empty.gitconfig');
  const cleanup = () => removeDir(parent);
  try {
    await fs.writeFile(emptyConfig, '');
    await fs.mkdir(dir);
    const env = gitEnv(token, { emptyConfig, extraHeader });
    const opts = { cwd: dir, env };
    await run(gitPath, ['init', '-q'], opts);
    await run(gitPath, ['remote', 'add', 'origin', remoteUrl], opts);
    await run(gitPath, ['fetch', '-q', '--depth=1', '--no-tags', 'origin', sha], opts);
    await run(gitPath, ['-c', 'advice.detachedHead=false', 'checkout', '-q', '--detach', 'FETCH_HEAD'], opts);
    const head = (await run(gitPath, ['rev-parse', 'HEAD'], opts)).trim();
    if (head !== sha) throw new Error('The checkout is not the commit that was asked for.');
    await removeDir(path.join(dir, '.git'));
    const removed = await stripAgentFiles(dir);
    return { dir, removed, cleanup };
  } catch (err) {
    await cleanup();
    throw err;
  }
}
