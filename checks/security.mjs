// JS SPEC // STRICT DAD - the security check behind the `strict-dad/security` status.
//
// One self-contained file, Node built-ins only. The reusable workflow carries an exact copy of
// it inside its own YAML (see tools/embed.mjs), because a calling repo's GITHUB_TOKEN can't read
// this private repo. So the checker that runs is always the one in js-spec-strict-dad at the ref
// the caller named, never a file from the pull request.
//
// It is a SPEED BUMP, not a sandbox: cheap pattern rules that catch the obvious and the lazy.
// Someone determined can write code these rules don't see; the AI review and Jess are the other
// two layers. What it does promise is to fail closed: a file it can't read as text, a diff it
// can't see, or too many files is a failure, never a silent skip.
//
// It only READS the pull request: git plumbing (always --text, no external diff or textconv
// drivers), `bash -n` and shellcheck, which parse shell scripts without running them.
//
//   node security.mjs --repo <dir> --base <sha> --head <sha> [--summary <file>] [--output <file>] [--json <file>]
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

// A PR that changes what judges it can't pass on its own: only Jess can wave it through, in IDM.
export const SELF_CHECK_MESSAGE = "changes its own checks - needs Jess's explicit override in IDM";
export const TEST_SCRIPTS = Object.freeze(['test', 'pretest', 'posttest']);
export const INSTALL_SCRIPTS = Object.freeze(['preinstall', 'install', 'postinstall', 'prepare']);
export const MAX_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_FILES = 3000;
const MAX_FINDINGS_PER_CHECK = 200;

// ---------------------------------------------------------------- file kinds

const JS_EXT = /\.(?:m?js|cjs|jsx|mts|cts|ts|tsx)$/i;
const SH_EXT = /\.(?:sh|bash)$/i;
const SH_SHEBANG = /^#![^\n]*\b(?:ba|da|k)?sh\b/;
// Files that must be readable as text. One of these with a NUL byte or over 2 MB is a failure:
// that's how a PR would hide code from a text scanner.
export const TEXT_EXT = /(?:\.(?:m?js|cjs|jsx|mts|cts|ts|tsx|json|md|txt|html?|css|svg|sh|bash|ya?ml|toml|ini|cfg|conf|env|bat|cmd|ps1|py|xml|csv|lock)|(?:^|\/)(?:\.gitattributes|\.gitignore|\.npmrc|\.env[^/]*|Dockerfile|Makefile|LICENSE|README))$/i;

// Only the top-level tests/ folder is test code. The hub's tests mention innerHTML in a regex and
// build a Function from its own page code, so the code-pattern rules skip tests/. Nothing under
// public/ or lib/ is ever exempt, whatever it's called. Secrets rules apply everywhere.
export const isTestPath = (p) => /^tests\//.test(p);
// Names node --test picks up by default (and the family's *.test.mjs).
export const isTestFileName = (p) => /(?:^|\/)(?:test-[^/]*|[^/]*[._-]test(?:\.[cm]?[jt]s)?|[^/]*\.(?:test|spec)\.[cm]?[jt]sx?|test\.[cm]?[jt]s)$/i.test(p);
export const isJsPath = (p) => JS_EXT.test(p);

// ---------------------------------------------------------------- tiny JS lexer

const REGEX_AFTER_WORD = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);

/**
 * Lexes just enough JavaScript to tell code from comments, strings and regex literals.
 * -> { text, problems } where `text` is the source with every comment and regex body (and, unless
 * keepStrings, every string and template text) replaced by spaces; offsets and newlines stay.
 * `problems` lists offsets where the lexer got confused (an unterminated regex literal), which
 * the checker reports: confusing the lexer is a way to hide code. `keepRegex` leaves regex bodies
 * in place: the rules also run on that view, because guessing "regex or division?" wrong would
 * otherwise blank real code (`{} / eval(x) / 1`). False positives there are accepted.
 */
export function lexJs(src, { keepStrings = false, keepRegex = false } = {}) {
  const out = src.split('');
  const problems = [];
  const n = src.length;
  const blank = (i) => { if (out[i] !== '\n' && out[i] !== '\r') out[i] = ' '; };
  const blankStr = (i) => { if (!keepStrings) blank(i); };
  const blankRe = (i) => { if (!keepRegex) blank(i); };
  const stack = [{ depth: 0 }];
  let prevSig = '';
  let prevWord = '';
  let i = 0;
  const regexAllowed = () => prevSig === '' || '(,=:[!&|?{};+-*%<>~^'.includes(prevSig) || (/[A-Za-z_$]/.test(prevSig) && REGEX_AFTER_WORD.has(prevWord));
  const readTemplate = () => {
    while (i < n) {
      const c = src[i];
      if (c === '\\') { blankStr(i); if (i + 1 < n) blankStr(i + 1); i += 2; continue; }
      if (c === '`') { i += 1; prevSig = '`'; prevWord = ''; return; }
      if (c === '$' && src[i + 1] === '{') { i += 2; stack.push({ depth: 0, tpl: true }); prevSig = '{'; prevWord = ''; return; }
      blankStr(i);
      i += 1;
    }
  };
  while (i < n) {
    const c = src[i];
    const d = src[i + 1];
    const frame = stack[stack.length - 1];
    if (c === '/' && d === '/') { while (i < n && src[i] !== '\n') { blank(i); i += 1; } continue; }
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
        if (src[i] === '\\') { blankStr(i); i += 1; }
        if (i < n) blankStr(i);
        i += 1;
      }
      i += 1;
      prevSig = c; prevWord = '';
      continue;
    }
    if (c === '`') { i += 1; readTemplate(); continue; }
    if (c === '/' && regexAllowed()) {
      const start = i;
      i += 1;
      let inClass = false;
      let closed = false;
      while (i < n && src[i] !== '\n') {
        const r = src[i];
        if (r === '\\') { blankRe(i); i += 1; if (i < n && src[i] !== '\n') blankRe(i); i += 1; continue; }
        if (r === '[') inClass = true;
        else if (r === ']') inClass = false;
        else if (r === '/' && !inClass) { closed = true; break; }
        blankRe(i);
        i += 1;
      }
      if (!closed) problems.push(start);
      i += 1;
      while (i < n && /[a-z]/i.test(src[i])) i += 1;
      prevSig = ')'; prevWord = '';
      continue;
    }
    // Postfix x++ / x-- end a value: a / after them divides.
    if ((c === '+' || c === '-') && d === c && /[\w$)\]]/.test(prevSig)) { i += 2; prevSig = ')'; prevWord = ''; continue; }
    if (c === '{') { frame.depth += 1; prevSig = c; prevWord = ''; i += 1; continue; }
    if (c === '}') {
      if (frame.depth === 0 && frame.tpl) { stack.pop(); i += 1; readTemplate(); continue; }
      if (frame.depth > 0) frame.depth -= 1;
      prevSig = c; prevWord = ''; i += 1;
      continue;
    }
    if (/[A-Za-z_$0-9\\]/.test(c)) {
      let j = i;
      while (j < n && /[A-Za-z_$0-9\\]/.test(src[j])) j += 1;
      // `a.return / 2` is a property, not the keyword: a / after it divides.
      prevWord = prevSig === '.' ? '' : src.slice(i, j);
      prevSig = src[j - 1];
      i = j;
      continue;
    }
    if (!/\s/.test(c)) { prevSig = c; prevWord = ''; }
    i += 1;
  }
  return { text: out.join(''), problems };
}

/** The source with comments, strings, template text and regex bodies blanked (code only). */
export const blankJs = (src) => lexJs(src).text;

// ---------------------------------------------------------------- rules

const SECRET_RULES = [
  { id: 'github-token', label: 'GitHub token', re: /\bgh[pousr]_[A-Za-z0-9]{36,251}\b/g, prefix: /^gh[pousr]_/ },
  { id: 'github-pat', label: 'GitHub fine-grained token', re: /\bgithub_pat_[A-Za-z0-9_]{50,255}\b/g, prefix: /^github_pat_/ },
  { id: 'aws-key', label: 'AWS access key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, prefix: /^(?:AKIA|ASIA)/ },
  { id: 'private-key', label: 'private key', re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g, always: true },
  { id: 'slack-token', label: 'Slack token', re: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g, prefix: /^xox[a-z]-/ },
  { id: 'anthropic-key', label: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g, prefix: /^sk-ant-/ },
  { id: 'openai-key', label: 'OpenAI API key', re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{40,}/g, prefix: /^sk-(?:proj-|svcacct-|admin-)?/ },
  { id: 'google-key', label: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g, prefix: /^AIza/ },
  { id: 'stripe-key', label: 'Stripe live key', re: /\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b/g, prefix: /^(?:sk|rk)_live_/ },
  { id: 'npm-token', label: 'npm token', re: /\bnpm_[A-Za-z0-9]{36}\b/g, prefix: /^npm_/ },
];
const SECRET_ASSIGNMENT = /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b["']?\s*[:=]\s*["']([^"'\s$<>{}]{16,})["']/gi;
const SEQUENCE = 'abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789';

/**
 * Is the WHOLE token body a placeholder? One repeated character, only x/X/*, or a straight run of
 * the alphabet. A placeholder-looking word inside an otherwise random token doesn't count.
 */
export function isPlaceholderBody(body) {
  const b = String(body);
  if (!b) return true;
  if (/^(.)\1*$/.test(b) || /^[xX*._-]+$/.test(b)) return true;
  const lower = b.toLowerCase().replace(/[_-]/g, '');
  return lower.length >= 8 && SEQUENCE.includes(lower);
}
const PLACEHOLDER_VALUE = /^(?:example|sample|changeme|placeholder|redacted|dummy|fake|your[-_a-z]*|<[^>]*>)$/i;

const SENSITIVE_FILES = [
  { re: /(?:^|\/)\.env(?:\.(?!example$|sample$|template$|dist$)[^/]+)?$/i, why: 'an environment file (.env) usually holds secrets' },
  { re: /\.(?:pem|key|p12|pfx|jks|keystore|ppk)$/i, why: 'a key or certificate file' },
  { re: /(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)(?:\.[^/]*)?$/i, why: 'an SSH key file', not: /\.pub$/i },
  { re: /(?:^|\/)(?:\.netrc|_netrc|\.git-credentials|credentials\.json|\.pgpass)$/i, why: 'a credentials file' },
];

// The checker's own patterns are assembled from parts, so its source never contains what it
// hunts for (no exemption for its own files: an exemption is a bypass anyone could copy).
const NAME = Object.freeze({
  ev: ['ev', 'al'].join(''),
  fn: ['Func', 'tion'].join(''),
  ctor: ['con', 'structor'].join(''),
  proto: ['getProto', 'typeOf'].join(''),
  hooks: ['ho', 'oks'].join(''),
  cp: ['child', '_process'].join(''),
});
const rx = (src, flags = 'g') => new RegExp(src, flags);
// A \u escape can only hide an identifier if it decodes to a character an identifier may hold.
// Control characters, U+007F and the like (as in a /[\x00-\x1f]/-style regex class) can't.
const ID_CHAR = rx(`^[\\p{ID_Continue}$${String.fromCharCode(0x200c, 0x200d)}]$`, 'u');
export function escapesIdentifierChar(escape) {
  const m = /^\\u(?:([0-9a-fA-F]{4})|\{([0-9a-fA-F]{1,6})\})$/.exec(escape);
  if (!m) return true;
  const cp = parseInt(m[1] ?? m[2], 16);
  if (cp > 0x10ffff) return true;
  return ID_CHAR.test(String.fromCodePoint(cp));
}

// Rules run on `code` (comments, strings, regex bodies blanked) unless `on: 'strings'`, which runs
// on the text with only comments and regex bodies blanked, for things that hide in a string key.
// `keep(match)` (optional) drops a match that can't be what the rule looks for.
const CODE_RULES = [
  { id: 'inner-html', re: /\.\s*(?:innerHTML|outerHTML)\s*(?:\+|\?\?|\|\||&&)?=(?!=)/g, msg: 'assigns innerHTML/outerHTML. Build the DOM with createElement/textContent instead.' },
  { id: 'inner-html', on: 'strings', re: /\[\s*(["'`])(?:innerHTML|outerHTML|insertAdjacentHTML)\1\s*\]/g, msg: 'reaches innerHTML/outerHTML/insertAdjacentHTML through a string key.' },
  { id: 'insert-adjacent-html', re: /\binsertAdjacentHTML\s*\(/g, msg: 'uses insertAdjacentHTML. Build the DOM with createElement/textContent instead.' },
  { id: 'document-write', re: /\bdocument\s*\.\s*write(?:ln)?\s*\(/g, msg: 'uses document.write.' },
  { id: 'eval', re: rx(String.raw`(?<![.\w$])${NAME.ev}\s*\(`), msg: 'calls eval().' },
  { id: 'eval', re: rx(String.raw`\(\s*0\s*,\s*${NAME.ev}\s*\)|[=:,(]\s*${NAME.ev}\b(?!\s*\()`), msg: 'takes a reference to eval (indirect eval).' },
  { id: 'eval', on: 'strings', re: rx(String.raw`\b(?:window|globalThis|self|global)\s*(?:\.\s*(?:${NAME.ev}|${NAME.fn})\b|\[\s*(["'\x60])(?:${NAME.ev}|${NAME.fn})\1\s*\])`), msg: 'reaches eval/Function through the global object.' },
  { id: 'new-function', re: rx(String.raw`(?<![.\w$])${NAME.fn}\s*\(`), msg: 'builds code with Function()/new Function().' },
  { id: 'new-function', on: 'strings', re: rx(String.raw`\.\s*${NAME.ctor}\s*\(|\[\s*(["'\x60])${NAME.ctor}\1\s*\]`), msg: 'calls a constructor property (a way to reach Function).' },
  { id: 'new-function', re: rx(String.raw`[=:,(]\s*${NAME.fn}\b(?!\s*\()|\bReflect\s*\.\s*(?:construct|apply)\s*\(\s*(?:${NAME.fn}|${NAME.ev})\b`), msg: 'takes a reference to Function/eval (a way to build code).' },
  { id: 'string-timer', on: 'strings', re: /\b(?:setTimeout|setInterval)\s*\(\s*(?:["'`]|[\w$.]+\s*\+)/g, msg: 'passes a string (or a concatenation) to setTimeout/setInterval (that is eval). Pass a function.' },
  { id: 'dynamic-import', on: 'strings', re: /\bimport\s*\(\s*(["'`])\s*data:/g, msg: 'imports a data: URL (code hidden in a string).' },
  { id: 'dynamic-import', re: /\bimport\s*\(\s*(?!(["'])\s*\1\s*[,)]|`[^`$]*`\s*[,)])/g, msg: 'imports a module whose name is computed. Use a plain string literal.' },
  { id: 'worker-eval', re: /\bWorker\s*\([^)]*\beval\s*:/g, msg: 'starts a Worker from a code string (eval: true).' },
  { id: 'inner-html', re: /\b(?:setHTMLUnsafe|parseHTMLUnsafe|createContextualFragment)\s*\(|\.\s*srcdoc\s*=(?!=)/g, msg: 'puts HTML into the page unescaped (setHTMLUnsafe/createContextualFragment/srcdoc).' },
  { id: 'inner-html', on: 'strings', re: /\[\s*(["'`])srcdoc\1\s*\]\s*=(?!=)|\bsetAttribute\s*\(\s*(["'`])(?:srcdoc|on(?:click|dblclick|load|error|input|change|submit|focus|blur|key\w*|mouse\w*|pointer\w*|message))\2/gi, msg: 'sets srcdoc or an on* handler attribute.' },
  { id: 'vm-run', re: /\bvm\s*\.\s*(?:runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(|\bnew\s+vm\s*\.\s*Script\s*\(/g, msg: 'runs code through node:vm.' },
  { id: 'unicode-escape', re: /\\u(?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]{1,6}\})/g, keep: (m) => escapesIdentifierChar(m[0]), msg: 'uses a \\u escape in code (outside a string): that only hides an identifier.' },
  { id: 'eval', re: /\bReflect\s*\.\s*(?:get|apply)\s*\(/g, msg: 'reads or calls through Reflect.get/apply (a way to reach eval by a computed name).' },
  { id: 'eval', re: /\b(?:globalThis|window|self|global)\s*\[/g, msg: 'reads the global object by a computed name.' },
  { id: 'eval', re: /\[\s*atob\s*\(/g, msg: 'looks up a property by a name decoded with atob.' },
  { id: 'new-function', re: rx(String.raw`${NAME.proto}[^\n]*${NAME.ctor}`), msg: 'reaches a function constructor (AsyncFunction/GeneratorFunction) through getPrototypeOf(...).constructor.' },
  { id: 'dynamic-import', on: 'strings', re: /\bURL\s*\(\s*(["'`])(?:data|blob):/gi, msg: 'builds a data:/blob: URL (code hidden in a string).' },
  { id: 'worker-eval', on: 'strings', re: /\bWorker\s*\(\s*(["'`])(?:data|blob):/gi, msg: 'starts a Worker from a data:/blob: URL.' },
  { id: 'loader-hook', re: /\bmodule\s*\.\s*register\s*\(/g, msg: 'registers a module loader hook (module.register).' },
  { id: 'git-hooks', on: 'strings', re: rx(String.raw`\.git[\\/]+${NAME.hooks}`), msg: 'touches the git hooks folder.' },
];
// Test files skip the rules above (the hub's tests legitimately mention innerHTML and build a
// Function from page code), but they must not talk to the network: only local servers.
const LOCAL_URL = String.raw`(["'\x60])https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])[:/]`;
const TEST_RULES = [
  { id: 'test-network', on: 'strings', re: new RegExp(String.raw`\bfetch\s*\((?!\s*${LOCAL_URL})`, 'g'), msg: 'a test calls fetch() on something that isn\'t a plain 127.0.0.1/localhost URL.' },
  { id: 'test-network', on: 'strings', re: new RegExp(String.raw`\bhttps?\s*\.\s*(?:request|get)\s*\((?!\s*${LOCAL_URL})(?![^)]*\bhost(?:name)?\s*:\s*(["'\x60])(?:127\.0\.0\.1|localhost)\2)`, 'g'), msg: 'a test makes an HTTP request that isn\'t clearly to 127.0.0.1/localhost.' },
  { id: 'test-network', re: /\bnet\s*\.\s*(?:connect|createConnection)\s*\(|\b(?:tls|dgram)\s*\.\s*(?:connect|createSocket)\s*\(/g, msg: 'a test opens a raw network connection.' },
];
const SHELL_RULES = [
  { id: 'shell-option', re: /\bshell\s*:(?!\s*false\b)/g, msg: 'sets a child-process shell option. Use execFile/spawn with an argument list and shell: false.' },
  { id: 'shell-option', re: /\.\s*shell\s*=(?!=)/g, msg: 'sets .shell on an options object.' },
  { id: 'shell-option', on: 'strings', re: /\[\s*(["'`])shell\1\s*\]\s*=(?!=)/g, msg: 'sets ["shell"] on an options object.' },
  // Jess's decision (option c): importing the process module is a WARNING with its own finding, so
  // it shows in the summary and the AI review is told about it. Every way of shelling out, or of
  // loading it behind the checker's back, stays a hard fail (the rules around this one).
  { id: 'process-module', on: 'strings', re: rx(NAME.cp), severity: 'warn', msg: `uses ${NAME.cp} (a warning). Every command it runs needs a close look: execFile/spawn with an argument list, never a shell.` },
  { id: 'child-process', re: /\brequire\s*\(\s*(?!(["'])\s*\1\s*\)|`[^`$]*`\s*\))/g, msg: `requires a module whose name is computed (a way to load ${NAME.cp} unseen). Use a plain string literal.` },
  { id: 'child-process', re: /\bcreateRequire\b/g, msg: `uses createRequire (a way to load modules such as ${NAME.cp} without an import).` },
  { id: 'child-process', re: /\bgetBuiltinModule\s*\(/g, msg: `uses process.getBuiltinModule (a way to load ${NAME.cp} or vm without an import).` },
  { id: 'child-process', re: /\bprocess\s*(?:\.\s*(?:binding|_linkedBinding|execve|dlopen)\b|\[)/g, msg: 'uses process.binding/execve/dlopen or a computed process property.' },
  // A type of "module" (<script type="module">, { type: 'module' }, "type": "module") is a script or
  // worker kind, never a module load: specifiers sit after import/from/require(, and computed
  // import() and require() are hard fails above, so such a string can't get into one. Only a plain
  // "module" is let off after type=/type:; inspector, wasi and node:module never are (js-spec-idm#97).
  { id: 'child-process', on: 'strings', re: /(["'`])(?:(?:node:)?(?:inspector|inspector\/promises|wasi)|node:module)\1|(?<!\btype["'`]?\s*[=:]\s*)(["'`])module\2/g, msg: 'loads node:inspector, node:wasi or node:module (ways to run code or hook the loader).' },
  { id: 'exec', re: /(?<![.\w$])(?:exec|execSync)\s*\(/g, msg: 'calls exec/execSync, which run a string through a shell.' },
  { id: 'shell-binary', on: 'strings', re: /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*["'`](?:cmd|cmd\.exe|powershell|powershell\.exe|pwsh|pwsh\.exe|bash|sh)["'`]/gi, msg: 'starts a shell (cmd/powershell/bash) as a program. Make sure no untrusted text reaches its arguments.', severity: 'warn' },
];
const SHELL_IDS = new Set(SHELL_RULES.map((r) => r.id));

// ---------------------------------------------------------------- helpers

const lineStarts = (text) => {
  const starts = [0];
  for (let k = text.indexOf('\n'); k !== -1; k = text.indexOf('\n', k + 1)) starts.push(k + 1);
  return starts;
};
const lineAt = (starts, index) => {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= index) lo = mid; else hi = mid - 1;
  }
  return lo + 1;
};

/** Pattern findings for one JS file: [{ line, rule, message, severity }], one per rule per line. */
export function scanJs(orig, { test = false } = {}) {
  const code = lexJs(orig);
  // Each rule runs on two views: regex bodies blanked, and regex bodies kept (in case the lexer
  // took a division for a regex and blanked real code).
  const views = {
    code: [code.text, lexJs(orig, { keepRegex: true }).text],
    strings: [lexJs(orig, { keepStrings: true }).text, lexJs(orig, { keepStrings: true, keepRegex: true }).text],
  };
  const starts = lineStarts(orig);
  const found = new Map();
  const push = (index, rule, message, severity = 'fail') => {
    const line = lineAt(starts, index);
    const k = `${line}:${rule}`;
    if (!found.has(k)) found.set(k, { line, rule, message, severity });
  };
  for (const r of test ? TEST_RULES : [...CODE_RULES, ...SHELL_RULES]) {
    for (const text of views[r.on === 'strings' ? 'strings' : 'code']) for (const m of text.matchAll(r.re)) if (!r.keep || r.keep(m)) push(m.index, r.id, r.msg, r.severity);
  }
  if (!test) for (const p of code.problems) push(p, 'lexer', 'has a / the checker reads as an unterminated regex literal. Rewrite the line so it parses plainly (code that confuses the checker is treated as hiding something).');
  return [...found.values()].sort((a, b) => a.line - b.line);
}
export const isShellRule = (id) => SHELL_IDS.has(id);

/** Relative files a JS file imports or requires (`./x`, `../y.txt`), resolved against its own path. */
export function importTargets(file, orig) {
  const text = lexJs(orig, { keepStrings: true }).text;
  const dir = path.posix.dirname(file);
  const out = new Set();
  for (const m of text.matchAll(/(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*|\bimport\s+|\bnew\s+Worker\s*\(\s*)(["'`])(\.{1,2}\/[^"'`\n]+)\1/g)) {
    const p = path.posix.normalize(path.posix.join(dir, m[2]));
    if (!p.startsWith('../')) out.add(p);
  }
  return out;
}

/** Secret findings for one text file: [{ line, rule, message, severity }]. Never echoes the secret. */
export function scanSecrets(text) {
  const found = [];
  const starts = lineStarts(text);
  for (const r of SECRET_RULES) {
    for (const m of text.matchAll(r.re)) {
      if (!r.always && isPlaceholderBody(m[0].replace(r.prefix, ''))) continue;
      found.push({ line: lineAt(starts, m.index), rule: r.id, message: `looks like a real ${r.label}. Remove it from the PR and rotate it: it is in the branch history now.`, severity: 'fail' });
    }
  }
  for (const m of text.matchAll(SECRET_ASSIGNMENT)) {
    if (PLACEHOLDER_VALUE.test(m[1]) || isPlaceholderBody(m[1])) continue;
    found.push({ line: lineAt(starts, m.index), rule: 'secret-assignment', message: 'a hard-coded password/secret/key value. Read it from config or the environment instead.', severity: 'warn' });
  }
  return found;
}

export function sensitiveFileReason(p) {
  for (const s of SENSITIVE_FILES) if (s.re.test(p) && !(s.not && s.not.test(p))) return s.why;
  return null;
}

// ---------------------------------------------------------------- package.json and lockfile

const DEP_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
// Specs that skip the registry: git, URLs, local paths, GitHub shorthand, npm: aliases.
const NON_REGISTRY_SPEC = /^(?:git\+|git:|github:|gitlab:|bitbucket:|gist:|https?:|file:|link:|portal:|workspace:|npm:)|^\.{0,2}[/\\]|^~\/|^[\w.-]+\/[\w.-]+(?:#.*)?$/i;

const depMap = (pkg) => {
  const out = {};
  if (!pkg || typeof pkg !== 'object') return out;
  for (const f of DEP_FIELDS) {
    const m = pkg[f];
    if (m && typeof m === 'object' && !Array.isArray(m)) for (const [k, v] of Object.entries(m)) out[`${f}:${k}`] = String(v);
  }
  return out;
};
const hasDeps = (pkg) => Object.keys(depMap(pkg)).length > 0;

/**
 * New dependency names and risky package.json fields. JS Spec apps have no dependencies, so a
 * new one always fails here; if it's really wanted, Jess overrides it in IDM (a line in the PR
 * description would be self-service, so it no longer counts).
 */
export function dependencyFindings(basePkg, headPkg) {
  const found = [];
  const before = new Set(Object.keys(depMap(basePkg)).map((k) => k.split(':').slice(1).join(':')));
  for (const [key, spec] of Object.entries(depMap(headPkg))) {
    const [field, ...rest] = key.split(':');
    const name = rest.join(':');
    if (NON_REGISTRY_SPEC.test(spec.trim())) found.push({ file: 'package.json', line: 0, rule: 'non-registry-dependency', message: `${field} "${name}" comes from "${spec}", not a plain npm registry version.`, severity: 'fail' });
    if (!before.has(name)) found.push({ file: 'package.json', line: 0, rule: 'new-dependency', message: `adds ${field} "${name}". JS Spec apps have zero dependencies; if this one is really needed, Jess overrides it in IDM.`, severity: 'fail' });
  }
  for (const f of ['overrides', 'resolutions', 'bundleDependencies', 'bundledDependencies']) {
    if (headPkg && headPkg[f] !== undefined && JSON.stringify(headPkg[f]) !== JSON.stringify(basePkg ? basePkg[f] : undefined)) {
      found.push({ file: 'package.json', line: 0, rule: 'package-field', message: `sets "${f}", which changes what npm installs.`, severity: 'fail' });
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
    if (files.has('package-lock.json')) fail('package-lock.json', 'package-lock.json could not be read as text.');
    else if (pkg && hasDeps(pkg)) fail('package.json', 'package.json has dependencies but there is no package-lock.json. Commit the lockfile so installs are pinned.');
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
      if (JSON.stringify(Object.entries(pkg[f] || {}).sort()) !== JSON.stringify(Object.entries(root[f] || {}).sort())) fail('package-lock.json', `the lockfile's ${f} don't match package.json: run npm install and commit both.`);
    }
  }
  const entries = Object.entries(lock.packages || {}).filter(([where]) => where !== '');
  if (!hasDeps(pkg) && (entries.length || Object.keys(lock.dependencies || {}).length)) {
    fail('package-lock.json', `package.json declares no dependencies, but the lockfile pins ${entries.length} package(s). npm ci would install them.`);
  }
  for (const [where, entry] of entries) {
    if (!entry || typeof entry !== 'object') { fail('package-lock.json', `${where} is not a valid entry.`); continue; }
    if (entry.link) { fail('package-lock.json', `${where} is a link entry (points at a local folder).`); continue; }
    if (typeof entry.resolved !== 'string') { fail('package-lock.json', `${where} has no "resolved" URL.`); continue; }
    if (!entry.resolved.startsWith('https://registry.npmjs.org/')) fail('package-lock.json', `${where} resolves to ${entry.resolved.slice(0, 120)}, not https://registry.npmjs.org/.`);
    if (!(typeof entry.integrity === 'string' && /^sha512-/.test(entry.integrity))) fail('package-lock.json', `${where} has no sha512 integrity hash.`);
  }
  if (changed.has('package-lock.json') && !changed.has('package.json')) {
    found.push({ file: 'package-lock.json', line: 0, rule: 'lockfile', message: 'the lockfile changed but package.json did not. Fine for an npm update, but say so in the PR.', severity: 'warn' });
  }
  return found;
}

// ---------------------------------------------------------------- changes to the checks themselves

// How npm-style commands inside a script reach other scripts. Handles: npm/pnpm/yarn run|run-script
// [-s|--silent|--if-present ...] <name>, npm test|t|tst, yarn <name>, node --run <name>,
// npm-run-all / run-s / run-p <names or globs>, and --prefix/-C/--cwd/--dir <dir> (another
// package: its package.json then counts as a file the tests run). Env assignments, cross-env and
// npx in front are skipped.
const PM = new Set(['npm', 'pnpm', 'yarn']);
const RUNNERS = new Set(['npm-run-all', 'run-s', 'run-p', 'npm-run-all2']);
const DIR_FLAGS = new Set(['--prefix', '-C', '--cwd', '--dir']);
const VALUE_FLAGS = new Set(['--max-parallel', '--workspace', '-w', '--filter', '-F', '--npm-path']);
const YARN_BUILTINS = new Set(['install', 'add', 'remove', 'upgrade', 'init', 'info', 'config', 'cache', 'global', 'link', 'unlink', 'workspace', 'workspaces', 'why', 'dlx', 'exec', 'node']);

function scriptRefs(text, scripts) {
  const names = [];
  const dirs = [];
  const expand = (pattern) => {
    if (!pattern.includes('*')) return [pattern];
    const re = new RegExp(`^${pattern.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^:]*')}$`);
    return Object.keys(scripts).filter((k) => re.test(k));
  };
  for (const raw of String(text).split(/&&|\|\||;|\|/)) {
    const tok = raw.trim().split(/\s+/).map((t) => t.replace(/^["']|["']$/g, '')).filter(Boolean);
    let i = 0;
    while (i < tok.length && (/^[A-Za-z_][\w]*=/.test(tok[i]) || tok[i] === 'cross-env' || tok[i] === 'npx' || tok[i] === 'env')) i += 1;
    const cmd = tok[i];
    const rest = tok.slice(i + 1);
    if (PM.has(cmd)) {
      const pos = [];
      let dir = null;
      for (let k = 0; k < rest.length; k += 1) {
        const t = rest[k];
        if (DIR_FLAGS.has(t)) { dir = rest[k + 1] ?? null; k += 1; continue; }
        if (/^--prefix=/.test(t)) { dir = t.slice(9); continue; }
        if (VALUE_FLAGS.has(t)) { k += 1; continue; }
        if (t === '--') break;
        if (t.startsWith('-')) continue;
        pos.push(t);
      }
      let target = null;
      if (['test', 't', 'tst'].includes(pos[0])) target = 'test';
      else if (pos[0] === 'run' || pos[0] === 'run-script') target = pos[1] ?? null;
      else if (cmd === 'yarn' && pos[0] && !YARN_BUILTINS.has(pos[0])) target = pos[0];
      if (dir) dirs.push(dir);
      else if (target) names.push(...expand(target));
    } else if (RUNNERS.has(cmd)) {
      for (let k = 0; k < rest.length; k += 1) {
        const t = rest[k];
        if (VALUE_FLAGS.has(t)) { k += 1; continue; }
        if (!t.startsWith('-')) names.push(...expand(t));
      }
    } else if (cmd === 'node' && rest[0] === '--run' && rest[1]) {
      names.push(rest[1]);
    }
  }
  return { names, dirs };
}

function scriptGraph(pkg) {
  const scripts = pkg && pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
  const seen = new Set();
  const dirs = new Set();
  // Install-time scripts run code too (npm ci, npm install): they count like the test scripts.
  const todo = [...TEST_SCRIPTS, ...INSTALL_SCRIPTS];
  while (todo.length) {
    const name = todo.pop();
    if (seen.has(name)) continue;
    seen.add(name);
    for (const pre of ['pre', 'post']) if (Object.hasOwn(scripts, `${pre}${name}`)) todo.push(`${pre}${name}`);
    const r = scriptRefs(typeof scripts[name] === 'string' ? scripts[name] : '', scripts);
    todo.push(...r.names);
    for (const d of r.dirs) dirs.add(d);
  }
  return { names: seen, dirs };
}

/** npm scripts reachable from test/pretest/posttest. */
export function reachableScripts(pkg) {
  return scriptGraph(pkg).names;
}

/** Files the reachable test scripts run directly (node tools/x.mjs, bash run.sh), and other packages they run (--prefix dir -> dir/package.json). */
export function scriptFiles(pkg) {
  const scripts = pkg && pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
  const out = new Set();
  const g = scriptGraph(pkg);
  for (const name of g.names) {
    const text = typeof scripts[name] === 'string' ? scripts[name] : '';
    for (const m of text.matchAll(/(?:^|[\s"'=])\.?\/?([\w./-]+\.(?:m?js|cjs|ts|sh|ps1|bat|cmd))\b/g)) out.add(m[1].replace(/^\.\//, ''));
  }
  for (const d of g.dirs) out.add(path.posix.normalize(`${d.replace(/\\/g, '/').replace(/\/$/, '')}/package.json`).replace(/^\.\//, ''));
  return out;
}

/**
 * Test code as far as deletions and renames go: top-level test/, tests/ or Tests/, or a file named
 * like a test anywhere (*test*.{js,mjs,cjs,ts}, *_test.*, *.spec.*, *.test.*, test.*).
 */
export const isTestRelated = (p) => /^(?:test|tests|Tests)\//.test(p)
  || /(?:^|\/)[^/]*test[^/]*\.(?:[cm]?js|ts)$/i.test(p)
  || /(?:^|\/)[^/]*(?:_test\.|\.spec\.|\.test\.)[^/]+$/i.test(p)
  || /(?:^|\/)test\.[^/]+$/i.test(p);

/** Committed dependencies or executables: node_modules/ anywhere, any .bin/ folder, or an executable file mode. */
export function trackedBinaryReason(p, mode) {
  if (/(?:^|\/)node_modules(?:\/|$)/.test(p)) return 'commits node_modules (it can replace node and every tool the tests run)';
  if (/(?:^|\/)\.bin(?:\/|$)/.test(p)) return 'commits a .bin/ folder (programs that end up on PATH)';
  if (mode === '100755') return 'commits an executable file';
  return null;
}

/**
 * Everything a PR changes about its own checks. `changes` = [{ path, from?, deleted }].
 * -> [{ file, rule, message }]
 */
export function selfChangeFindings({ changes, basePkg, headPkg }) {
  const out = [];
  // A warning, not a failure: self-change is decided from the file list by the reviewer and by IDM,
  // never from this job's status (statuses are forgeable). The Security job stays green for it.
  const add = (file, rule, what) => out.push({ file, line: 0, rule, message: `${what}: ${SELF_CHECK_MESSAGE}.`, severity: 'warn' });
  const touched = (p) => changes.some((c) => c.path === p || c.from === p);
  for (const c of changes) {
    for (const p of [c.path, c.from].filter(Boolean)) {
      // Every folder a forge reads workflows from: GitHub's, and Forgejo's (.forgejo/, then .gitea/,
      // then .github/). Any letter case: a case-insensitive file system could still check it out.
      const wf = /^\.(github|forgejo|gitea)\//i.exec(p);
      if (wf) { add(p, 'workflow-change', `changes .${wf[1].toLowerCase()}/`); break; }
      if (/(?:^|\/)\.npmrc$/.test(p)) { add(p, 'npmrc-change', 'changes .npmrc'); break; }
      if (/(?:^|\/)\.gitattributes$/.test(p)) { add(p, 'gitattributes-change', 'changes .gitattributes (it decides how git shows diffs)'); break; }
      if (/(?:^|\/)node\.config\.json$/i.test(p)) { add(p, 'node-config-change', 'changes node.config.json (Node can read test-runner options from it)'); break; }
    }
    if (!c.deleted) { const why = trackedBinaryReason(c.path, c.mode); if (why) add(c.path, 'tracked-binary', why); }
    if (c.deleted && isTestRelated(c.path)) add(c.path, 'test-deleted', 'deletes a test file');
    // Moving a test out of the test folders, or renaming it so the test runner no longer picks it up, is a deletion too.
    // Leaving a top-level test folder always counts, whatever the new name looks like.
    const inTestDir = (p) => /^(?:test|tests|Tests)\//.test(p);
    if (c.from && isTestRelated(c.from) && (!isTestRelated(c.path) || (inTestDir(c.from) && !inTestDir(c.path)) || (isTestFileName(c.from) && !isTestFileName(c.path)))) add(c.from, 'test-deleted', `moves a test out of the test suite (to ${c.path})`);
  }
  const get = (pkg, k) => (pkg && pkg.scripts && typeof pkg.scripts[k] === 'string' ? pkg.scripts[k] : null);
  const names = new Set([...reachableScripts(basePkg), ...reachableScripts(headPkg)]);
  for (const k of names) if (get(basePkg, k) !== get(headPkg, k)) add('package.json', 'test-script-change', `changes the "${k}" npm script`);
  const engines = (pkg) => JSON.stringify(pkg && pkg.engines !== undefined ? pkg.engines : null);
  if (engines(basePkg) !== engines(headPkg)) add('package.json', 'engines-change', 'changes "engines" (it picks the Node version the tests run on)');
  for (const f of new Set([...scriptFiles(basePkg), ...scriptFiles(headPkg)])) if (touched(f)) add(f, 'test-runner-change', 'changes a file the npm test scripts run');
  return out;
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
// --text: a .gitattributes "-diff" or "binary" line must never hide a file's changes.
const DIFF = ['diff', '--text', '--no-ext-diff', '--no-textconv', '--no-color'];

/** Parses `git diff -U0` output for one file into the set of head line numbers it adds. */
export function addedLines(diffText) {
  const lines = new Set();
  let next = 0;
  for (const raw of diffText.split('\n')) {
    const h = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(raw);
    if (h) { next = Number(h[1]); continue; }
    if (next === 0) continue;
    if (raw.startsWith('+') && !raw.startsWith('+++')) { lines.add(next); next += 1; } else if (raw.startsWith(' ')) next += 1;
  }
  return lines;
}

/**
 * Reads one blob. -> { text } or { problem: 'binary' | 'too-big' | 'missing', text? }
 * For a 'binary' blob, `text` still holds the content with NUL bytes removed, for the secrets scan.
 */
function readBlob(repo, ref, p) {
  const buf = git(repo, ['cat-file', 'blob', `${ref}:${p}`], { allowFail: true });
  if (!buf) return { problem: 'missing' };
  if (buf.length > MAX_FILE_BYTES) return { problem: 'too-big' };
  if (buf.includes(0)) return { problem: 'binary', text: buf.toString('latin1').replace(/\0/g, '') };
  return { text: buf.toString('utf8') };
}

/** What the PR changes: [{ path, from?, status, deleted, added: Set<line> | 'all' }] plus the head file list and a reader. */
export function collectChanges({ repo, base, head, all = false }) {
  const headRef = all ? 'HEAD' : head;
  const modes = new Map();
  for (const rec of git(repo, ['ls-tree', '-r', '-z', headRef]).toString('utf8').split('\0')) {
    const tab = rec.indexOf('\t');
    if (tab > 0) modes.set(rec.slice(tab + 1), rec.slice(0, rec.indexOf(' ')));
  }
  const tracked = [...modes.keys()];
  const files = new Set(tracked);
  const blob = (p, ref = headRef) => readBlob(repo, ref, p);
  const read = (p, ref = headRef) => { const b = blob(p, ref); return b.problem ? null : b.text; };
  let changes;
  let mergeBase = null;
  if (all) {
    changes = tracked.map((p) => ({ path: p, status: 'A', deleted: false, added: 'all', mode: modes.get(p) }));
  } else {
    if (!SHA.test(base) || !SHA.test(head)) throw new Error('--base and --head must be full commit SHAs.');
    mergeBase = git(repo, ['merge-base', base, head]).toString('utf8').trim();
    const raw = git(repo, [...DIFF, '--name-status', '-z', '-M', mergeBase, head]).toString('utf8').split('\0');
    changes = [];
    for (let k = 0; k < raw.length && raw[k];) {
      const status = raw[k][0];
      if (status === 'R' || status === 'C') { changes.push({ path: raw[k + 2], from: raw[k + 1], status, deleted: false }); k += 3; } else { changes.push({ path: raw[k + 1], status, deleted: status === 'D' }); k += 2; }
    }
    for (const c of changes) if (!c.deleted) c.mode = modes.get(c.path);
    for (const c of changes) {
      if (c.deleted) continue;
      if (c.status === 'A') { c.added = 'all'; continue; }
      const d = git(repo, [...DIFF, '-U0', '-M', mergeBase, head, '--', ...(c.from ? [c.from] : []), c.path], { allowFail: true });
      c.added = d ? addedLines(d.toString('utf8')) : 'all';
    }
  }
  return { changes, files, read, blob, mergeBase, headRef };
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

// ---------------------------------------------------------------- the run

const CHECKS = [
  ['readable', 'Every changed file could be checked'],
  ['tracked', 'No committed node_modules, .bin/ or executable files'],
  ['secrets', 'No secrets'],
  ['code', 'No innerHTML / eval / new Function in app code'],
  ['shell', `No shell options, ${NAME.cp} or exec()`],
  ['dependencies', 'No new npm dependencies'],
  ['lockfile', 'Lockfile sanity'],
  ['scripts', 'Shell scripts: bash -n and shellcheck'],
  ['self', 'Changes to its own checks (.github/, .forgejo/, .gitea/, .npmrc, .gitattributes, npm test scripts)'],
];

/** Runs every check. Returns { ok, checks: [{ id, title, status, findings, notes }], changedFiles, selfChange }. */
export async function runChecks({ repo, base, head, all = false, shellTools = defaultShellTools }) {
  const { changes, files, read, blob, mergeBase } = collectChanges({ repo, base, head, all });
  const results = Object.fromEntries(CHECKS.map(([id, title]) => [id, { id, title, status: 'pass', findings: [], notes: [] }]));
  const add = (id, f) => {
    const r = results[id];
    if (r.findings.length < MAX_FINDINGS_PER_CHECK) r.findings.push(f);
  };
  if (changes.length > MAX_FILES) {
    add('readable', { file: '(all)', line: 0, rule: 'too-many-files', message: `the PR changes ${changes.length} files; Strict Dad checks at most ${MAX_FILES}. Split it.`, severity: 'fail' });
  }
  const live = changes.filter((c) => !c.deleted).slice(0, MAX_FILES);
  const changedPaths = new Set(changes.map((c) => c.path));
  const counts = (c, line) => c.added === 'all' || c.added.has(line);
  const imported = new Set(); // relative files that a changed JS file imports or requires
  const scannedAsJs = new Set();
  const scanAsJs = (c, text) => {
    scannedAsJs.add(c.path);
    for (const f of scanJs(text, { test: isTestPath(c.path) })) {
      if (!counts(c, f.line)) continue;
      add(isShellRule(f.rule) ? 'shell' : 'code', { file: c.path, ...f });
    }
  };
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'strict-dad-sh-'));
  try {
    for (const c of live) {
      const bin = trackedBinaryReason(c.path, c.mode);
      if (bin) add('tracked', { file: c.path, line: 0, rule: 'tracked-binary', message: `${bin}. Remove it from git.`, severity: 'fail' });
      const why = sensitiveFileReason(c.path);
      if (why) add('secrets', { file: c.path, line: 0, rule: 'sensitive-file', message: `adds ${why}. Keep it out of git (add it to .gitignore).`, severity: 'fail' });
      const b = blob(c.path);
      if (b.problem) {
        const textual = TEXT_EXT.test(c.path) || isJsPath(c.path) || SH_EXT.test(c.path);
        if (b.problem === 'missing' || textual) {
          add('readable', { file: c.path, line: 0, rule: `unreadable-${b.problem}`, message: b.problem === 'too-big' ? 'is over 2 MB, so it can\'t be checked.' : b.problem === 'binary' ? 'is a text or code file but contains NUL bytes, so it can\'t be checked as text.' : 'could not be read.', severity: 'fail' });
          continue;
        }
        if (b.problem === 'too-big') { results.readable.notes.push(`${c.path}: binary file over 2 MB, not scanned for secrets.`); continue; }
        for (const f of scanSecrets(b.text)) add('secrets', { file: c.path, ...f, line: 0 });
        continue;
      }
      const text = b.text;
      for (const f of scanSecrets(text)) if (counts(c, f.line)) add('secrets', { file: c.path, ...f });
      if (/(?:^|\/)\.npmrc$/.test(c.path) && /_authToken\s*=\s*(?!\$\{)\S/.test(text)) add('secrets', { file: c.path, line: 0, rule: 'npmrc-token', message: '.npmrc holds an auth token.', severity: 'fail' });
      if (isJsPath(c.path)) {
        scanAsJs(c, text);
        for (const t of importTargets(c.path, text)) imported.add(t);
      }
      if (SH_EXT.test(c.path) || SH_SHEBANG.test(text.slice(0, 200))) {
        const copy = path.join(tmp, `${crypto.randomUUID()}${SH_EXT.test(c.path) ? path.extname(c.path) : '.sh'}`);
        fs.writeFileSync(copy, text);
        const r = shellTools.bashN(copy);
        if (r.missing) add('scripts', { file: c.path, line: 0, rule: 'bash-missing', message: 'bash was not found, so the script could not be checked.', severity: 'fail' });
        else if (!r.ok) add('scripts', { file: c.path, line: Number((/line (\d+)/.exec(r.output || '') || [])[1] || 0), rule: 'bash-n', message: `bash -n: ${String(r.output || 'syntax error').split('\n')[0].replace(/^.*?: line \d+: /, '').slice(0, 200)}`, severity: 'fail' });
        const s = shellTools.shellcheck(copy);
        if (s.missing) { if (!results.scripts.notes.includes('shellcheck was not found, so it was skipped.')) results.scripts.notes.push('shellcheck was not found, so it was skipped.'); } else {
          for (const i of s.issues) add('scripts', { file: c.path, line: i.line, rule: 'shellcheck', message: `shellcheck ${i.level}: ${i.message.slice(0, 200)}`, severity: 'fail' });
        }
      }
    }
    // A changed file that a changed JS file imports is JavaScript, whatever its name (./x.txt).
    for (let round = 0; round < 5; round += 1) {
      const next = live.filter((c) => imported.has(c.path) && !scannedAsJs.has(c.path));
      if (!next.length) break;
      for (const c of next) {
        const b = blob(c.path);
        if (b.problem) { scannedAsJs.add(c.path); add('readable', { file: c.path, line: 0, rule: `unreadable-${b.problem}`, message: 'is imported as code but could not be read as text.', severity: 'fail' }); continue; }
        scanAsJs(c, b.text);
        for (const t of importTargets(c.path, b.text)) imported.add(t);
      }
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  const parse =(t) => { try { return t === null ? null : JSON.parse(t); } catch { return null; } };
  const headPkg = files.has('package.json') ? parse(read('package.json')) : null;
  const basePkg = all || !mergeBase ? null : parse(read('package.json', mergeBase));
  for (const f of dependencyFindings(all ? headPkg : basePkg, headPkg)) add('dependencies', f);
  for (const f of lockfileFindings({ files, read, changed: changedPaths })) add('lockfile', f);
  if (!all) for (const f of selfChangeFindings({ changes, basePkg, headPkg })) add('self', f);

  for (const r of Object.values(results)) {
    r.status = r.findings.some((f) => f.severity === 'fail') ? 'fail' : r.findings.length ? 'warn' : 'pass';
  }
  const checks = CHECKS.map(([id]) => results[id]);
  return { ok: checks.every((c) => c.status !== 'fail'), checks, changedFiles: changes.length, selfChange: results.self.findings.length > 0 };
}

// ---------------------------------------------------------------- output

// Anything from the PR (paths, messages quoting it) is printed through this: no control
// characters, no newlines, no backticks or pipes, so it can't break the report's markdown.
const UNSAFE = new RegExp(`[\\u0000-\\u001f\\u007f${String.fromCharCode(0x2028, 0x2029)}\`|<>]`, 'g');
export const safeText = (s, max = 200) => String(s).replace(UNSAFE, '?').slice(0, max);

export function renderMarkdown(result) {
  const icon = { pass: 'PASS', warn: 'WARN', fail: 'FAIL' };
  const lines = [`## Strict Dad: security ${result.ok ? 'passed' : 'FAILED'}`, '', `${result.changedFiles} changed file(s) checked. These checks are a speed bump, not a sandbox.`, '', '| Check | Result |', '| --- | --- |'];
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
  // Stop GitHub Actions from reading workflow commands (::set-output and friends) out of
  // anything printed below: file names and messages come from the PR.
  const stop = crypto.randomBytes(16).toString('hex');
  if (env.GITHUB_ACTIONS === 'true') process.stdout.write(`::stop-commands::${stop}\n`);
  let result;
  try {
    result = await runChecks({ repo, base: opts.base, head: opts.head, all: Boolean(opts.all) });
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
