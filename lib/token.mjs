// Getting the GitHub token from the GitHub CLI, and keeping it out of every log line.
//
// The token is read once with `gh auth token` (execFile, no shell) and only ever lives in
// memory inside the GitHub client. It is never written to disk, logged, put in an error
// message or sent to the browser.

import { execFile as nodeExecFile } from 'node:child_process';

export const GH_CANDIDATES = [
  process.env.GH_PATH,
  'C:\\Program Files\\GitHub CLI\\gh.exe',
  'C:\\Program Files (x86)\\GitHub CLI\\gh.exe',
  'gh',
].filter(Boolean);

const TOKEN_SHAPE = /^[A-Za-z0-9_]{20,255}$/;
// Anything that looks like a GitHub token, even one we were never given.
const TOKEN_PATTERN = /\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github[_]pat_[A-Za-z0-9_]{20,})\b/g;

function run(execFileImpl, file, args) {
  return new Promise((resolve) => {
    execFileImpl(file, args, { timeout: 15_000, windowsHide: true, encoding: 'utf8', maxBuffer: 64 * 1024 }, (err, stdout = '', stderr = '') => {
      resolve({ err, stdout: String(stdout), stderr: String(stderr) });
    });
  });
}

// -> { token, ghPath } or { error: 'not-installed' | 'not-logged-in', message }
export async function readGhToken({ execFileImpl = nodeExecFile, candidates = GH_CANDIDATES } = {}) {
  let sawGh = false;
  for (const file of candidates) {
    const { err, stdout } = await run(execFileImpl, file, ['auth', 'token', '--hostname', 'github.com']);
    if (err && (err.code === 'ENOENT' || err.code === 'EACCES')) continue; // not at this path
    sawGh = true;
    const token = stdout.trim();
    if (!err && TOKEN_SHAPE.test(token)) return { token, ghPath: file };
    // Deliberately not echoing stdout/stderr: if gh ever printed a token there, it stays out of our messages.
    return {
      error: 'not-logged-in',
      ghPath: file,
      message: 'The GitHub CLI is installed but not logged in. Run "gh auth login" in a terminal, then press "Check again".',
    };
  }
  return {
    error: sawGh ? 'not-logged-in' : 'not-installed',
    message: 'The GitHub CLI (gh) was not found. Install it from https://cli.github.com/, run "gh auth login", then press "Check again".',
  };
}

export function redact(text, secrets = []) {
  let out = String(text ?? '');
  for (const s of secrets) if (s && s.length >= 8) out = out.split(s).join('[redacted]');
  return out.replace(TOKEN_PATTERN, '[redacted]');
}

// A console-like logger that redacts every line. getSecrets() returns the live token list.
export function makeLogger(getSecrets = () => [], sink = console) {
  const fmt = (args) => redact(args.map((a) => (a instanceof Error ? `${a.name}: ${a.message}` : typeof a === 'string' ? a : JSON.stringify(a))).join(' '), getSecrets());
  return {
    info: (...args) => sink.log(fmt(args)),
    warn: (...args) => sink.warn(fmt(args)),
    error: (...args) => sink.error(fmt(args)),
  };
}
