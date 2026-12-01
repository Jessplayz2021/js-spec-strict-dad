// JS SPEC // STRICT DAD - the security check behind the `strict-dad/security` status.
//
// One self-contained file, Node built-ins only. The reusable workflow carries an exact copy of
// it inside its own YAML (see tools/embed.mjs), because a calling repo's GITHUB_TOKEN can't read
// this private repo. So the checker that runs is always the one in js-spec-strict-dad at the ref
// the caller named, never a file from the pull request.
//
// It only READS the pull request: git plumbing (no hooks, no external diff or textconv drivers),
// `bash -n` and shellcheck, which parse shell scripts without running them. It never installs or
// runs anything from the PR.
//
//   node security.mjs --repo <dir> --base <sha> --head <sha> [--event <file>] [--summary <file>]
//                     [--output <file>] [--json <file>]
//   node security.mjs --repo <dir> --all          every line of every tracked file counts as new
//
// Only lines the PR adds or changes are judged, so old code is grandfathered until someone
// touches it. Exit code 0 = pass (warnings allowed), 1 = at least one failure, 2 = couldn't run.

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const ALLOW_DEPENDENCY_LINE = /^[ \t>*-]*strict-dad:[ \t]*allow-dependency\b/im;
// A PR that changes what judges it can't pass on its own: only Jess can wave it through, in IDM.
export const SELF_CHECK_MESSAGE = "changes its own checks - needs Jess's explicit override in IDM";
export const TEST_SCRIPTS = Object.freeze(['test', 'pretest', 'posttest']);
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_FILES = 3000;
const MAX_FINDINGS_PER_CHECK = 200;

// ---------------------------------------------------------------- file kinds

const JS_EXT = /\.(?:m?js|cjs|jsx|mts|cts|ts|tsx)$/i;
const SH_EXT = /\.(?:sh|bash)$/i;
const SH_SHEBANG = /^#![^\n]*\b(?:ba|da|k)?sh\b/;
// Test code may legitimately mention innerHTML in a regex or build a Function to load a page's
// own code (the hub does both), so the code-pattern rules skip it. Secrets rules don't.
export function isTestPath(p) {
  return /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|e2e)\//i.test(p) || /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(p);
}
export const isJsPath = (p) => JS_EXT.test(p);

// ---------------------------------------------------------------- tiny JS lexer

const REGEX_AFTER_WORD = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);

/**
 * The same source with every comment, string, template-literal text and regex literal body
 * replaced by spaces (quotes, slashes and newlines stay, so offsets and line numbers match).
 * What's left is code, which is what the pattern rules look at: a comment saying "no innerHTML"
 * or a regex that tests for it is never a finding.
 */
export function blankJs(src) {
  const out = src.split('');
  const n = src.length;
  const blank = (i) => { if (out[i] !== '\n' && out[i] !== '\r') out[i] = ' '; };
  // Each frame is code; `tpl` frames sit between a template's text and its ${ } expression.
  const stack = [{ kind: 'code', depth: 0 }];
  let prevSig = ''; // last significant code character
  let prevWord = '';
  let i = 0;
  const regexAllowed = () => prevSig === '' || '(,=:[!&|?{};+-*%<>~^'.includes(prevSig) || (/[A-Za-z_$]/.test(prevSig) && REGEX_AFTER_WORD.has(prevWord));
  const readTemplate = () => {
    // i is just after a backtick, or just after the } that closed a ${ }
    while (i < n) {
      const c = src[i];
      if (c === '\\') { blank(i); if (i + 1 < n) blank(i + 1); i += 2; continue; }
      if (c === '`') { i += 1; prevSig = '`'; prevWord = ''; return 'closed'; }
      if (c === '$' && src[i + 1] === '{') { i += 2; stack.push({ kind: 'code', depth: 0, tpl: true }); prevSig = '{'; prevWord = ''; return 'expr'; }
      blank(i);
      i += 1;
    }
    return 'eof';
  };
  while (i < n) {
    const c = src[i];
    const d = src[i + 1];
    const frame = stack[stack.length - 1];
    if (c === '/' && d === '/') {
      while (i < n && src[i] !== '\n') { blank(i); i += 1; }
      continue;
    }
    if (c === '/' && d === '*') {
      const end = src.indexOf('*/', i + 2);
      const stop = end === -1 ? n : end + 2;
      for (let k = i; k < stop; k += 1) blank(k);
      i = stop;
      continue;
    }
    if (c === '"' || c === "'") {
      i += 1;
      while (i < n && src[i] !== c && src[i] !== '\n') {
        if (src[i] === '\\') { blank(i); i += 1; }
        if (i < n) blank(i);
        i += 1;
      }
      i += 1;
      prevSig = c; prevWord = '';
      continue;
    }
    if (c === '`') {
      i += 1;
      readTemplate();
      continue;
    }
    if (c === '/' && regexAllowed()) {
      i += 1;
      let inClass = false;
      while (i < n && src[i] !== '\n') {
        const r = src[i];
        if (r === '\\') { blank(i); i += 1; if (i < n) blank(i); i += 1; continue; }
        if (r === '[') inClass = true;
        else if (r === ']') inClass = false;
        else if (r === '/' && !inClass) break;
        blank(i);
        i += 1;
      }
      i += 1; // closing slash
      while (i < n && /[a-z]/i.test(src[i])) i += 1; // flags
      prevSig = ')'; prevWord = ''; // a regex literal is a value: a / after it divides
      continue;
    }
    if (c === '{') { frame.depth += 1; prevSig = c; prevWord = ''; i += 1; continue; }
    if (c === '}') {
      if (frame.depth === 0 && frame.tpl) {
        stack.pop();
        i += 1;
        readTemplate();
        continue;
      }
      if (frame.depth > 0) frame.depth -= 1;
      prevSig = c; prevWord = ''; i += 1;
      continue;
    }
    if (/[A-Za-z_$0-9]/.test(c)) {
      let j = i;
      while (j < n && /[A-Za-z_$0-9]/.test(src[j])) j += 1;
      prevWord = src.slice(i, j);
      prevSig = src[j - 1];
      i = j;
      continue;
    }
    if (!/\s/.test(c)) { prevSig = c; prevWord = ''; }
    i += 1;
  }
  return out.join('');
}

// ---------------------------------------------------------------- rules

const SECRET_RULES = [
  { id: 'github-token', label: 'GitHub token', re: /\bgh[pousr]_[A-Za-z0-9]{36,251}\b/g },
  { id: 'github-pat', label: 'GitHub fine-grained token', re: /\bgithub_pat_[A-Za-z0-9_]{50,255}\b/g },
  { id: 'aws-key', label: 'AWS access key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'private-key', label: 'private key', re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g, always: true },
  { id: 'slack-token', label: 'Slack token', re: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g },
  { id: 'anthropic-key', label: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { id: 'openai-key', label: 'OpenAI API key', re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{40,}/g },
  { id: 'google-key', label: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'stripe-key', label: 'Stripe live key', re: /\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b/g },
  { id: 'npm-token', label: 'npm token', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
];
// "password = 'hunter2hunter2'" style. Noisy, so it only warns.
const SECRET_ASSIGNMENT = /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b["']?\s*[:=]\s*["']([^"'\s$<>{}]{16,})["']/gi;
// Obvious placeholders and test values: the family builds fake tokens at runtime, but a doc or a
// fixture may still spell one out.
const PLACEHOLDER = /example|sample|fake|dummy|placeholder|redacted|changeme|your[_-]?|x{6}|abcdef|012345|(.)\1{5}/i;

const SENSITIVE_FILES = [
  { re: /(?:^|\/)\.env(?:\.(?!example$|sample$|template$|dist$)[^/]+)?$/i, why: 'an environment file (.env) usually holds secrets' },
  { re: /\.(?:pem|key|p12|pfx|jks|keystore|ppk)$/i, why: 'a key or certificate file' },
  { re: /(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)(?:\.[^/]*)?$/i, why: 'an SSH key file', not: /\.pub$/i },
  { re: /(?:^|\/)(?:\.netrc|_netrc|\.git-credentials|credentials\.json|\.pgpass)$/i, why: 'a credentials file' },
];

const DOM_RULES = [
  { id: 'inner-html', re: /\.\s*(?:innerHTML|outerHTML)\s*\+?=(?!=)/g, msg: 'assigns innerHTML/outerHTML. Build the DOM with createElement/textContent instead.' },
  { id: 'insert-adjacent-html', re: /\binsertAdjacentHTML\s*\(/g, msg: 'uses insertAdjacentHTML. Build the DOM with createElement/textContent instead.' },
  { id: 'document-write', re: /\bdocument\s*\.\s*write(?:ln)?\s*\(/g, msg: 'uses document.write.' },
  { id: 'eval', re: /(?<![.\w$])eval\s*\(/g, msg: 'calls eval().' },
  { id: 'new-function', re: /(?<![.\w$])Function\s*\(/g, msg: 'builds code with Function()/new Function().' },
  { id: 'string-timer', re: /\b(?:setTimeout|setInterval)\s*\(\s*["'`]/g, msg: 'passes a string to setTimeout/setInterval (that is eval).' },
  { id: 'vm-run', re: /\bvm\s*\.\s*(?:runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(|\bnew\s+vm\s*\.\s*Script\s*\(/g, msg: 'runs code through node:vm.' },
];
const SHELL_OPTION = /\bshell\s*:\s*(?:true\b|["'`])/g;
const SHELL_BINARY = /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*["'`](?:cmd|cmd\.exe|powershell|powershell\.exe|pwsh|pwsh\.exe|bash|sh)["'`]/gi;

// ---------------------------------------------------------------- helpers

const lineOf = (text, index) => {
  let line = 1;
  for (let k = text.indexOf('\n'); k !== -1 && k < index; k = text.indexOf('\n', k + 1)) line += 1;
  return line;
};
const isCodeAt = (orig, blanked, index) => orig[index] === blanked[index] && !/\s/.test(blanked[index]);

/** The names a file binds to child_process's exec/execSync, and the names it gives the module. */
export function childProcessBindings(orig, blanked) {
  const fns = new Set();
  const modules = new Set();
  const MOD = String.raw`["'](?:node:)?child_process["']`;
  const named = new RegExp(String.raw`import\s*\{([^}]*)\}\s*from\s*${MOD}`, 'g');
  const required = new RegExp(String.raw`(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\s*\(\s*${MOD}\s*\)`, 'g');
  const nsImport = new RegExp(String.raw`import\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s*${MOD}`, 'g');
  const nsRequire = new RegExp(String.raw`(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*${MOD}\s*\)`, 'g');
  const add = (list, isImport) => {
    for (const part of list.split(',')) {
      const m = (isImport ? /^\s*(exec|execSync)\s*(?:as\s+([A-Za-z_$][\w$]*))?\s*$/ : /^\s*(exec|execSync)\s*(?::\s*([A-Za-z_$][\w$]*))?\s*$/).exec(part);
      if (m) fns.add(m[2] || m[1]);
    }
  };
  for (const m of orig.matchAll(named)) if (isCodeAt(orig, blanked, m.index)) add(m[1], true);
  for (const m of orig.matchAll(required)) if (isCodeAt(orig, blanked, m.index)) add(m[1], false);
  for (const m of orig.matchAll(nsImport)) if (isCodeAt(orig, blanked, m.index)) modules.add(m[1]);
  for (const m of orig.matchAll(nsRequire)) if (isCodeAt(orig, blanked, m.index)) modules.add(m[1]);
  return { fns, modules };
}

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Pattern findings for one JS file: [{ line, rule, message, severity }]. */
export function scanJs(orig, { test = false } = {}) {
  const blanked = blankJs(orig);
  const found = [];
  const push = (index, rule, message, severity = 'fail') => found.push({ line: lineOf(orig, index), rule, message, severity });
  if (!test) {
    for (const r of DOM_RULES) for (const m of blanked.matchAll(r.re)) push(m.index, r.id, r.msg);
    for (const m of blanked.matchAll(SHELL_OPTION)) push(m.index, 'shell-true', 'runs a child process through a shell (shell: ...). Use execFile/spawn with an argument list and no shell.');
    for (const m of orig.matchAll(SHELL_BINARY)) if (isCodeAt(orig, blanked, m.index)) push(m.index, 'shell-binary', 'starts a shell (cmd/powershell/bash) as a program. Make sure no untrusted text reaches its arguments.', 'warn');
    const { fns, modules } = childProcessBindings(orig, blanked);
    const execMsg = "uses child_process exec/execSync, which always runs a string through a shell. Use execFile/spawn with an argument list.";
    if (fns.size) {
      const call = new RegExp(String.raw`(?<![.\w$])(?:${[...fns].map(escapeRe).join('|')})\s*\(`, 'g');
      for (const m of blanked.matchAll(call)) push(m.index, 'exec', execMsg);
      const imp = /\b(?:import|require)\b[^;\n]*child_process/g;
      for (const m of orig.matchAll(imp)) if (isCodeAt(orig, blanked, m.index) && /\bexec(?:Sync)?\b/.test(blanked.slice(m.index, m.index + m[0].length))) push(m.index, 'exec', execMsg);
    }
    if (modules.size) {
      const call = new RegExp(String.raw`(?<![.\w$])(?:${[...modules].map(escapeRe).join('|')})\s*\.\s*exec(?:Sync)?\s*\(`, 'g');
      for (const m of blanked.matchAll(call)) push(m.index, 'exec', execMsg);
    }
    const direct = /require\s*\(\s*["'](?:node:)?child_process["']\s*\)\s*\.\s*exec(?:Sync)?\b/g;
    for (const m of orig.matchAll(direct)) if (isCodeAt(orig, blanked, m.index)) push(m.index, 'exec', execMsg);
  }
  return found;
}

/** Secret findings for one text file: [{ line, rule, message, severity }]. Never echoes the secret. */
export function scanSecrets(text) {
  const found = [];
  for (const r of SECRET_RULES) {
    for (const m of text.matchAll(r.re)) {
      if (!r.always && PLACEHOLDER.test(m[0])) continue;
      found.push({ line: lineOf(text, m.index), rule: r.id, message: `looks like a real ${r.label}. Remove it from the PR and rotate it: it is in the branch history now.`, severity: 'fail' });
    }
  }
  for (const m of text.matchAll(SECRET_ASSIGNMENT)) {
    if (PLACEHOLDER.test(m[1]) || /^(?:process\.env|env\.)/.test(m[1])) continue;
    found.push({ line: lineOf(text, m.index), rule: 'secret-assignment', message: 'a hard-coded password/secret/key value. Read it from config or the environment instead.', severity: 'warn' });
  }
  return found;
}

export function sensitiveFileReason(p) {
  for (const s of SENSITIVE_FILES) if (s.re.test(p) && !(s.not && s.not.test(p))) return s.why;
  return null;
}

// ---------------------------------------------------------------- package.json and lockfile

const DEP_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
// Specs that skip the registry: git, URLs, local paths, GitHub shorthand (user/repo).
const NON_REGISTRY_SPEC = /^(?:git\+|git:|github:|gitlab:|bitbucket:|gist:|https?:|file:|link:|portal:|workspace:)|^\.{0,2}[/\\]|^~\/|^[\w.-]+\/[\w.-]+(?:#.*)?$/i;

const depMap = (pkg) => {
  const out = {};
  if (!pkg || typeof pkg !== 'object') return out;
  for (const f of DEP_FIELDS) {
    const m = pkg[f];
    if (m && typeof m === 'object' && !Array.isArray(m)) for (const [k, v] of Object.entries(m)) out[`${f}:${k}`] = String(v);
  }
  return out;
};
const hasDeps = (pkg) => Object.keys(depMap(pkg)).some((k) => !k.startsWith('peerDependencies:'));

/** New dependency names and non-registry specs between two package.json objects (either may be null). */
export function dependencyFindings(basePkg, headPkg, { allow = false } = {}) {
  const found = [];
  const before = depMap(basePkg);
  const after = depMap(headPkg);
  const beforeNames = new Set(Object.keys(before).map((k) => k.split(':').slice(1).join(':')));
  for (const [key, spec] of Object.entries(after)) {
    const [field, ...rest] = key.split(':');
    const name = rest.join(':');
    if (NON_REGISTRY_SPEC.test(spec.trim())) {
      found.push({ file: 'package.json', line: 0, rule: 'non-registry-dependency', message: `${field} "${name}" comes from "${spec}", not the npm registry (git/url/file sources skip the lockfile's integrity check). Not allowed, even with allow-dependency.`, severity: 'fail' });
    }
    if (!beforeNames.has(name)) {
      found.push(allow
        ? { file: 'package.json', line: 0, rule: 'new-dependency', message: `adds ${field} "${name}" (allowed by "strict-dad: allow-dependency" in the PR description).`, severity: 'warn' }
        : { file: 'package.json', line: 0, rule: 'new-dependency', message: `adds ${field} "${name}". JS Spec apps have zero dependencies; if this one is really needed, put a line "strict-dad: allow-dependency" in the PR description.`, severity: 'fail' });
    }
  }
  return found;
}

/** Lockfile sanity for the head tree. `files` is the set of tracked paths at head; read(path) -> text|null. */
export function lockfileFindings({ files, read, changed = new Set() }) {
  const found = [];
  const fail = (file, message) => found.push({ file, line: 0, rule: 'lockfile', message, severity: 'fail' });
  for (const other of ['yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'bun.lock', 'npm-shrinkwrap.json']) {
    if (files.has(other)) fail(other, `${other} found: JS Spec repos use npm and package-lock.json only.`);
  }
  const pkgText = files.has('package.json') ? read('package.json') : null;
  let pkg = null;
  if (pkgText !== null) {
    try { pkg = JSON.parse(pkgText); } catch { fail('package.json', 'package.json is not valid JSON.'); return found; }
  }
  const lockText = files.has('package-lock.json') ? read('package-lock.json') : null;
  if (lockText === null) {
    if (pkg && hasDeps(pkg)) fail('package.json', 'package.json has dependencies but there is no package-lock.json. Commit the lockfile so installs are pinned.');
    return found;
  }
  if (!pkg) { fail('package-lock.json', 'package-lock.json without a package.json.'); return found; }
  let lock;
  try { lock = JSON.parse(lockText); } catch { fail('package-lock.json', 'package-lock.json is not valid JSON.'); return found; }
  if (![2, 3].includes(lock.lockfileVersion)) fail('package-lock.json', `lockfileVersion ${JSON.stringify(lock.lockfileVersion)}: regenerate it with a current npm (version 2 or 3).`);
  if (lock.name !== undefined && pkg.name !== undefined && lock.name !== pkg.name) fail('package-lock.json', `the lockfile is for "${lock.name}" but package.json says "${pkg.name}".`);
  const root = lock.packages && lock.packages[''];
  if (!root) fail('package-lock.json', 'the lockfile has no root package entry: regenerate it with npm install.');
  else {
    for (const f of DEP_FIELDS) {
      const a = JSON.stringify(Object.entries(pkg[f] || {}).sort());
      const b = JSON.stringify(Object.entries(root[f] || {}).sort());
      if (a !== b) fail('package-lock.json', `the lockfile's ${f} don't match package.json: run npm install and commit both.`);
    }
  }
  for (const [where, entry] of Object.entries(lock.packages || {})) {
    if (where === '' || !entry || typeof entry !== 'object' || entry.link) continue;
    if (typeof entry.resolved === 'string' && !entry.resolved.startsWith('https://registry.npmjs.org/')) fail('package-lock.json', `${where} resolves to ${entry.resolved.slice(0, 120)}, not https://registry.npmjs.org/.`);
    if (typeof entry.resolved === 'string' && !(typeof entry.integrity === 'string' && /^sha512-/.test(entry.integrity))) fail('package-lock.json', `${where} has no sha512 integrity hash.`);
  }
  if (changed.has('package-lock.json') && !changed.has('package.json')) {
    found.push({ file: 'package-lock.json', line: 0, rule: 'lockfile', message: 'the lockfile changed but package.json did not. Fine for an npm update, but say so in the PR.', severity: 'warn' });
  }
  return found;
}

// ---------------------------------------------------------------- git

function git(repo, args, { allowFail = false, maxBuffer = 64 * 1024 * 1024 } = {}) {
  try {
    return execFileSync('git', ['-C', repo, '-c', 'core.quotePath=false', '-c', 'diff.external=', ...args], {
      encoding: 'buffer', maxBuffer, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_EXTERNAL_DIFF: '', GIT_CONFIG_NOSYSTEM: '1' },
    });
  } catch (err) {
    if (allowFail) return null;
    throw new Error(`git ${args[0]} failed: ${String(err.stderr || err.message).trim().slice(0, 300)}`);
  }
}

const SHA = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i;

/** Parses `git diff -U0` output for one file into the set of head line numbers it adds. */
export function addedLines(diffText) {
  const lines = new Set();
  let next = 0;
  for (const raw of diffText.split('\n')) {
    const h = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(raw);
    if (h) { next = Number(h[1]); continue; }
    if (next === 0) continue;
    if (raw.startsWith('+') && !raw.startsWith('+++')) { lines.add(next); next += 1; }
    else if (raw.startsWith(' ')) next += 1;
  }
  return lines;
}

/** What the PR changes: [{ path, status, added: Set<line> | 'all' }] plus the head file list and a reader. */
export function collectChanges({ repo, base, head, all = false }) {
  const headRef = all ? 'HEAD' : head;
  const tracked = git(repo, ['ls-tree', '-r', '-z', '--name-only', headRef]).toString('utf8').split('\0').filter(Boolean);
  const files = new Set(tracked);
  const read = (p, ref = headRef) => {
    const buf = git(repo, ['cat-file', 'blob', `${ref}:${p}`], { allowFail: true });
    if (!buf) return null;
    if (buf.length > MAX_FILE_BYTES || buf.subarray(0, 8000).includes(0)) return null;
    return buf.toString('utf8');
  };
  let changes;
  let mergeBase = null;
  if (all) {
    changes = tracked.map((p) => ({ path: p, status: 'A', added: 'all' }));
  } else {
    if (!SHA.test(base) || !SHA.test(head)) throw new Error('--base and --head must be full commit SHAs.');
    mergeBase = git(repo, ['merge-base', base, head]).toString('utf8').trim();
    const raw = git(repo, ['diff', '--no-ext-diff', '--no-textconv', '--name-status', '-z', '-M', `${mergeBase}`, head]).toString('utf8').split('\0');
    changes = [];
    for (let k = 0; k < raw.length && raw[k];) {
      const status = raw[k][0];
      if (status === 'R' || status === 'C') { changes.push({ path: raw[k + 2], from: raw[k + 1], status }); k += 3; } else { changes.push({ path: raw[k + 1], status }); k += 2; }
    }
    for (const c of changes) {
      if (c.status === 'D') continue;
      if (c.status === 'A') { c.added = 'all'; continue; }
      const d = git(repo, ['diff', '--no-ext-diff', '--no-textconv', '--no-color', '-U0', '-M', mergeBase, head, '--', c.path], { allowFail: true });
      c.added = d ? addedLines(d.toString('utf8')) : 'all';
    }
  }
  return { changes, files, read, mergeBase, headRef };
}

// ---------------------------------------------------------------- shell scripts

function which(cmd) {
  try {
    execFileSync(cmd, ['--version'], { stdio: 'ignore', windowsHide: true, timeout: 20000 });
    return true;
  } catch { return false; }
}

/** Default shell tools: `bash -n` and shellcheck on a temp copy of the file. Neither runs the script. */
export const defaultShellTools = {
  bashN(file) {
    try { execFileSync('bash', ['-n', file], { stdio: ['ignore', 'ignore', 'pipe'], timeout: 20000, windowsHide: true }); return { ok: true }; } catch (err) {
      if (err.code === 'ENOENT') return { ok: true, missing: true };
      return { ok: false, output: String(err.stderr || '').trim() };
    }
  },
  hasShellcheck: null,
  shellcheck(file) {
    if (this.hasShellcheck === null) this.hasShellcheck = which('shellcheck');
    if (!this.hasShellcheck) return { missing: true, issues: [] };
    try {
      execFileSync('shellcheck', ['--severity=warning', '--format=gcc', '--', file], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60000, windowsHide: true });
      return { issues: [] };
    } catch (err) {
      const issues = [];
      for (const l of String(err.stdout || '').split('\n')) {
        const m = /:(\d+):\d+:\s*(\w+):\s*(.*)$/.exec(l);
        if (m) issues.push({ line: Number(m[1]), level: m[2], message: m[3] });
      }
      if (!issues.length) issues.push({ line: 0, level: 'error', message: String(err.stderr || err.message).trim().slice(0, 200) });
      return { issues };
    }
  },
};

// ---------------------------------------------------------------- changes to the checks themselves

/** The .github/ paths a PR touches (renames count from either side). */
export const githubChanges = (changes) => changes.filter((c) => /^\.github\//.test(c.path) || (c.from && /^\.github\//.test(c.from)));

/** The npm test scripts (test, pretest, posttest) whose text differs between two package.json objects. */
export function testScriptChanges(basePkg, headPkg) {
  const get = (pkg, k) => (pkg && pkg.scripts && typeof pkg.scripts[k] === 'string' ? pkg.scripts[k] : null);
  return TEST_SCRIPTS.filter((k) => get(basePkg, k) !== get(headPkg, k));
}

// ---------------------------------------------------------------- the run

const CHECKS = [
  ['secrets', 'No secrets'],
  ['code', 'No innerHTML / eval / new Function in app code'],
  ['shell', 'No shell: true or exec() with string commands'],
  ['dependencies', 'No new npm dependencies without allow-dependency'],
  ['lockfile', 'Lockfile sanity'],
  ['scripts', 'Shell scripts: bash -n and shellcheck'],
  ['self', 'Changes to its own checks (.github/, npm test script)'],
];

/**
 * Runs every check. Returns { ok, checks: [{ id, title, status, findings }] }.
 * `pr` = { body } (optional).
 */
export async function runChecks({ repo, base, head, all = false, pr = {}, shellTools = defaultShellTools }) {
  const { changes, files, read, mergeBase } = collectChanges({ repo, base, head, all });
  const results = Object.fromEntries(CHECKS.map(([id, title]) => [id, { id, title, status: 'pass', findings: [], notes: [] }]));
  const add = (id, f) => {
    const r = results[id];
    if (r.findings.length < MAX_FINDINGS_PER_CHECK) r.findings.push(f);
  };
  const live = changes.filter((c) => c.status !== 'D').slice(0, MAX_FILES);
  if (changes.length > MAX_FILES) results.secrets.notes.push(`Only the first ${MAX_FILES} changed files were read.`);
  const changedPaths = new Set(changes.map((c) => c.path));
  const counts = (c, line) => c.added === 'all' || c.added.has(line);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'strict-dad-sh-'));
  try {
    for (const c of live) {
      const why = sensitiveFileReason(c.path);
      if (why) add('secrets', { file: c.path, line: 0, rule: 'sensitive-file', message: `adds ${why}. Keep it out of git (add it to .gitignore).`, severity: 'fail' });
      const text = read(c.path);
      if (text === null) continue;
      for (const f of scanSecrets(text)) if (counts(c, f.line)) add('secrets', { file: c.path, ...f });
      if (c.path === '.npmrc' && /_authToken\s*=\s*(?!\$\{)\S/.test(text)) add('secrets', { file: c.path, line: 0, rule: 'npmrc-token', message: '.npmrc holds an auth token.', severity: 'fail' });
      if (isJsPath(c.path)) {
        for (const f of scanJs(text, { test: isTestPath(c.path) })) {
          if (!counts(c, f.line)) continue;
          add(f.rule === 'exec' || f.rule === 'shell-true' || f.rule === 'shell-binary' ? 'shell' : 'code', { file: c.path, ...f });
        }
      }
      if (SH_EXT.test(c.path) || SH_SHEBANG.test(text.slice(0, 200))) {
        const copy = path.join(tmp, `${crypto.randomUUID()}${SH_EXT.test(c.path) ? path.extname(c.path) : '.sh'}`);
        fs.writeFileSync(copy, text);
        const b = shellTools.bashN(copy);
        if (b.missing) results.scripts.notes.push('bash was not found, so bash -n was skipped.');
        else if (!b.ok) add('scripts', { file: c.path, line: Number((/line (\d+)/.exec(b.output || '') || [])[1] || 0), rule: 'bash-n', message: `bash -n: ${String(b.output || 'syntax error').split('\n')[0].replace(/^.*?: line \d+: /, '').slice(0, 200)}`, severity: 'fail' });
        const s = shellTools.shellcheck(copy);
        if (s.missing) { if (!results.scripts.notes.includes('shellcheck was not found, so it was skipped.')) results.scripts.notes.push('shellcheck was not found, so it was skipped.'); } else {
          for (const i of s.issues) add('scripts', { file: c.path, line: i.line, rule: 'shellcheck', message: `shellcheck ${i.level}: ${i.message.slice(0, 200)}`, severity: 'fail' });
        }
      }
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  // Dependencies: package.json at the merge base vs head.
  const parse = (t) => { try { return t === null ? null : JSON.parse(t); } catch { return null; } };
  const headPkg = files.has('package.json') ? parse(read('package.json')) : null;
  const basePkg = all || !mergeBase ? null : parse(read('package.json', mergeBase));
  if (all) {
    for (const f of dependencyFindings(headPkg, headPkg)) add('dependencies', f);
  } else {
    for (const f of dependencyFindings(basePkg, headPkg, { allow: ALLOW_DEPENDENCY_LINE.test(String(pr.body || '')) })) add('dependencies', f);
  }
  for (const f of lockfileFindings({ files, read, changed: changedPaths })) add('lockfile', f);

  // Changes to what judges the PR: .github/ (workflows, including the Strict Dad caller) and
  // the npm test scripts. Always a failure; Jess overrides it in IDM if the change is wanted.
  if (!all) {
    for (const c of githubChanges(changes)) add('self', { file: c.path, line: 0, rule: 'workflow-change', message: `changes .github/: ${SELF_CHECK_MESSAGE}.`, severity: 'fail' });
    for (const k of testScriptChanges(basePkg, headPkg)) add('self', { file: 'package.json', line: 0, rule: 'test-script-change', message: `changes the "${k}" script: ${SELF_CHECK_MESSAGE}.`, severity: 'fail' });
  }

  for (const r of Object.values(results)) {
    r.status = r.findings.some((f) => f.severity === 'fail') ? 'fail' : r.findings.length ? 'warn' : 'pass';
  }
  const checks = CHECKS.map(([id]) => results[id]);
  return { ok: checks.every((c) => c.status !== 'fail'), checks, changedFiles: changes.length, selfChange: results.self.status === 'fail' };
}

// ---------------------------------------------------------------- output

// Anything from the PR (paths, messages quoting it) is printed through this: no control
// characters, no newlines, no backticks or pipes, so it can't break the report's markdown.
const UNSAFE = new RegExp('[\u0000-\u001f\u007f\u2028\u2029`|<>]', 'g');
export const safeText = (s, max = 200) => String(s).replace(UNSAFE, '?').slice(0, max);

export function renderMarkdown(result) {
  const icon = { pass: 'PASS', warn: 'WARN', fail: 'FAIL' };
  const lines = [`## Strict Dad: security ${result.ok ? 'passed' : 'FAILED'}`, '', `${result.changedFiles} changed file(s) checked.`, '', '| Check | Result |', '| --- | --- |'];
  for (const c of result.checks) lines.push(`| ${c.title} | ${icon[c.status]} |`);
  for (const c of result.checks) {
    if (!c.findings.length && !c.notes.length) continue;
    lines.push('', `### ${c.title}`);
    for (const f of c.findings) lines.push(`- **${f.severity === 'fail' ? 'fail' : 'warn'}** \`${safeText(f.file)}${f.line ? `:${f.line}` : ''}\` ${safeText(f.message, 400)}`);
    for (const n of c.notes) lines.push(`- note: ${safeText(n, 300)}`);
  }
  return `${lines.join('\n')}\n`;
}

export function renderText(result) {
  const out = [`Strict Dad security: ${result.ok ? 'PASS' : 'FAIL'} (${result.changedFiles} changed file(s))`];
  for (const c of result.checks) {
    out.push(`  [${c.status.toUpperCase()}] ${c.title}`);
    for (const f of c.findings) out.push(`      ${f.severity}: ${safeText(f.file)}${f.line ? `:${f.line}` : ''} ${safeText(f.message, 400)}`);
    for (const n of c.notes) out.push(`      note: ${safeText(n, 300)}`);
  }
  return out.join('\n');
}

function parseArgs(argv) {
  const opts = {};
  for (let k = 0; k < argv.length; k += 1) {
    const a = argv[k];
    if (a === '--all') opts.all = true;
    else if (/^--(repo|base|head|event|summary|output|json)$/.test(a)) { opts[a.slice(2)] = argv[k + 1]; k += 1; } else throw new Error(`Unknown option ${a}`);
  }
  return opts;
}

export async function main(argv = process.argv.slice(2), env = process.env) {
  const opts = parseArgs(argv);
  const repo = path.resolve(opts.repo || '.');
  let event = {};
  if (opts.event) { try { event = JSON.parse(fs.readFileSync(opts.event, 'utf8')); } catch { event = {}; } }
  const p = event.pull_request || {};
  const pr = { body: typeof p.body === 'string' ? p.body : '' };
  // Stop GitHub Actions from reading workflow commands (::set-output and friends) out of
  // anything printed below: file names and messages come from the PR.
  const stop = crypto.randomBytes(16).toString('hex');
  if (env.GITHUB_ACTIONS === 'true') process.stdout.write(`::stop-commands::${stop}\n`);
  let result;
  try {
    result = await runChecks({ repo, base: opts.base, head: opts.head, all: Boolean(opts.all), pr });
  } catch (err) {
    process.stdout.write(`Strict Dad security could not run: ${safeText(err.message, 400)}\n`);
    if (env.GITHUB_ACTIONS === 'true') process.stdout.write(`::${stop}::\n`);
    return 2;
  }
  process.stdout.write(`${renderText(result)}\n`);
  if (env.GITHUB_ACTIONS === 'true') process.stdout.write(`::${stop}::\n`);
  if (opts.summary) fs.appendFileSync(opts.summary, renderMarkdown(result));
  if (opts.json) fs.writeFileSync(opts.json, JSON.stringify(result, null, 2));
  if (opts.output) {
    // Only fixed words and numbers go to the step outputs, never text from the PR.
    const failed = result.checks.filter((c) => c.status === 'fail').length;
    const warned = result.checks.filter((c) => c.status === 'warn').length;
    fs.appendFileSync(opts.output, `result=${result.ok ? 'pass' : 'fail'}\nfailed=${failed}\nwarned=${warned}\nself-change=${result.selfChange ? 'yes' : 'no'}\n`);
  }
  return result.ok ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().then((code) => { process.exitCode = code; }, (err) => { process.stdout.write(`Strict Dad security crashed: ${safeText(err && err.message, 400)}\n`); process.exitCode = 2; });
}
