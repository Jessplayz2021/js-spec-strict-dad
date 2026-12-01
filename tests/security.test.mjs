import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  blankJs, scanJs, scanSecrets, sensitiveFileReason, dependencyFindings, lockfileFindings, addedLines,
  runChecks, isTestPath, testScriptChanges, renderMarkdown, safeText, main, SELF_CHECK_MESSAGE,
} from '../checks/security.mjs';
import { makeRepo, fakeShellTools, realLookingGithubToken, tmpDir } from './helpers.mjs';

const rules = (src, opts) => scanJs(src, opts).map((f) => `${f.rule}@${f.line}`);

// ---------- the lexer ----------

test('lexer: comments, strings, templates and regex bodies are blanked, code and line numbers stay', () => {
  const src = "// no innerHTML here\nconst a = 'el.innerHTML = x'; /* eval( */\nconst re = /innerHTML\\s*=/;\nconst t = `${b.innerHTML = 1} text eval(`;\n";
  const out = blankJs(src);
  assert.equal(out.length, src.length);
  assert.equal(out.split('\n').length, src.split('\n').length);
  assert.doesNotMatch(out.split('\n')[0], /innerHTML/);
  assert.doesNotMatch(out.split('\n')[1], /innerHTML|eval/);
  assert.doesNotMatch(out.split('\n')[2], /innerHTML/);
  assert.match(out.split('\n')[3], /b\.innerHTML = 1/, 'code inside ${ } is still code');
  assert.doesNotMatch(out.split('\n')[3], /eval/);
});

test('lexer: division is not mistaken for a regex', () => {
  const out = blankJs('const x = a / b; el.innerHTML = y / 2;');
  assert.match(out, /el\.innerHTML = y/);
});

// ---------- code rules: true positives ----------

test('code rules: innerHTML, outerHTML, insertAdjacentHTML, document.write, eval, Function, string timers, vm', () => {
  assert.deepEqual(rules('el.innerHTML = html;'), ['inner-html@1']);
  assert.deepEqual(rules('el.innerHTML += more;'), ['inner-html@1']);
  assert.deepEqual(rules('node.outerHTML = s;'), ['inner-html@1']);
  assert.deepEqual(rules("el.insertAdjacentHTML('beforeend', s);"), ['insert-adjacent-html@1']);
  assert.deepEqual(rules('document.write(s);'), ['document-write@1']);
  assert.deepEqual(rules('const r = eval(code);'), ['eval@1']);
  assert.deepEqual(rules("const f = new Function('a', body);"), ['new-function@1']);
  assert.deepEqual(rules("const f = Function('return 1');"), ['new-function@1']);
  assert.deepEqual(rules("setTimeout('doIt()', 10);"), ['string-timer@1']);
  assert.deepEqual(rules("vm.runInNewContext(src, {});"), ['vm-run@1']);
});

test('shell rules: shell: true, exec/execSync from child_process (named, aliased, namespace, require)', () => {
  assert.deepEqual(rules("spawn('git', ['x'], { shell: true });"), ['shell-true@1']);
  assert.deepEqual(rules("execFile('git', [], { shell: 'bash' });"), ['shell-true@1']);
  assert.ok(rules("import { exec } from 'node:child_process';\nexec(`git ${x}`);").includes('exec@2'));
  assert.ok(rules("import { execSync as run } from 'child_process';\nrun('ls');").includes('exec@2'));
  assert.ok(rules("import * as cp from 'node:child_process';\ncp.exec('ls');").includes('exec@2'));
  assert.ok(rules("const cp = require('child_process');\ncp.execSync('ls');").includes('exec@2'));
  assert.ok(rules("const { exec } = require('child_process');\nexec('ls');").includes('exec@2'));
  assert.ok(rules("require('child_process').exec('ls');").includes('exec@1'));
  assert.deepEqual(scanJs("spawn('cmd.exe', ['/c', x]);").map((f) => f.severity), ['warn']);
});

// ---------- code rules: the family's real patterns must NOT trip ----------

test('real patterns: the hub app.js header comment "no innerHTML" is fine', () => {
  const hub = "// JS SPEC // HUB - browser app. No framework, no build step, no innerHTML: every bit of text\nconst x = 1;\n";
  assert.deepEqual(scanJs(hub), []);
});

test('real patterns: RegExp .exec() calls (Matsumi, Garage, Radar, remote.mjs) are not child_process exec', () => {
  const src = [
    "const m = /^([^:]+):(\\d+)$/.exec(String(headers?.host ?? '').toLowerCase());",
    'const short = /^(\\d+)[:.](\\d{1,2})$/.exec(s);',
    'const launch = LAUNCH_ROUTE.exec(url.pathname);',
    "import { execFile } from 'node:child_process';",
    "execFile('gh', ['auth', 'token'], cb);",
  ].join('\n');
  assert.deepEqual(scanJs(src), []);
});

test('real patterns: the hub tests (regexes naming innerHTML, new Function on its own code) are test files and skipped', () => {
  const t = "assert.doesNotMatch(text, /innerHTML|outerHTML|insertAdjacentHTML|document\\.write/, f);\nconst GISTS = new Function('plural', 'num', `return ${src}`)(plural, num);";
  assert.equal(isTestPath('tests/widgets.test.mjs'), true);
  assert.deepEqual(scanJs(t, { test: true }), []);
  // Even outside tests, a regex literal that names innerHTML is not an assignment.
  assert.deepEqual(rules("assert.doesNotMatch(js, /\\.innerHTML|insertAdjacentHTML/);"), []);
});

test('real patterns: strings and comments mentioning eval/exec never count', () => {
  assert.deepEqual(scanJs("throw new Error('never call eval() or exec(cmd) here'); // eval(x)"), []);
  assert.deepEqual(scanJs('/* el.innerHTML = x; */ const ok = true;'), []);
  assert.deepEqual(scanJs("const read = el.innerHTML;\nif (a.innerHTML === b) {}"), [], 'reading or comparing is not assigning');
});

// ---------- secrets ----------

test('secrets: real-looking tokens and private keys fail, without echoing them', () => {
  const tok = realLookingGithubToken();
  const found = scanSecrets(`const t = '${tok}';\n`);
  assert.equal(found.length, 1);
  assert.equal(found[0].severity, 'fail');
  assert.doesNotMatch(found[0].message, new RegExp(tok));
  const key = ['-----BEGIN', 'OPENSSH PRIVATE KEY-----'].join(' ');
  assert.equal(scanSecrets(`x\n${key}\nabc`)[0].line, 2);
  const aws = ['AKIA', 'Q3J7KX2M9P4ZT6WB'].join('');
  assert.equal(scanSecrets(aws).length, 1);
});

test('secrets: placeholders and the family\'s runtime-built fakes do not fail', () => {
  assert.deepEqual(scanSecrets("redact('ghp_abcdefghijklmnopqrstuvwxyz0123')"), [], 'js-spec-log test value: too short and sequential');
  assert.deepEqual(scanSecrets("const TOKEN = ['gho', 'TESTtoken0123456789abcdefABCDEF0123'].join('_');"), [], 'radar builds tokens at runtime');
  assert.deepEqual(scanSecrets(`token: '${['ghp', 'x'.repeat(36)].join('_')}'`), [], 'xxxx placeholder');
  assert.deepEqual(scanSecrets("password = 'example-password-here'"), []);
  assert.equal(scanSecrets("apiKey: 'Zq8vN2kLp4Rt7Wx1Yb5Hc'")[0].severity, 'warn');
});

test('secrets: sensitive file names', () => {
  assert.ok(sensitiveFileReason('.env'));
  assert.ok(sensitiveFileReason('config/.env.production'));
  assert.equal(sensitiveFileReason('.env.example'), null);
  assert.ok(sensitiveFileReason('certs/server.pem'));
  assert.ok(sensitiveFileReason('id_ed25519'));
  assert.equal(sensitiveFileReason('id_ed25519.pub'), null);
  assert.equal(sensitiveFileReason('lib/keys.mjs'), null);
});

// ---------- dependencies and lockfile ----------

test('dependencies: a new one fails unless the PR body allows it; non-registry sources always fail', () => {
  const base = { name: 'x', dependencies: { a: '^1.0.0' } };
  const head = { name: 'x', dependencies: { a: '^1.1.0', b: '^2.0.0' } };
  assert.deepEqual(dependencyFindings(base, head).map((f) => [f.rule, f.severity]), [['new-dependency', 'fail']]);
  assert.deepEqual(dependencyFindings(base, head, { allow: true }).map((f) => f.severity), ['warn']);
  const git = { dependencies: { a: '^1.0.0', c: 'github:someone/thing' } };
  assert.ok(dependencyFindings(base, git, { allow: true }).some((f) => f.rule === 'non-registry-dependency' && f.severity === 'fail'));
  assert.deepEqual(dependencyFindings(null, { devDependencies: {} }), []);
});

test('lockfile: deps without a lockfile fail; a clean lockfile passes; foreign registries fail', () => {
  const pkg = JSON.stringify({ name: 'x', dependencies: { a: '^1.0.0' } });
  const read = (map) => (p) => map[p] ?? null;
  assert.equal(lockfileFindings({ files: new Set(['package.json']), read: read({ 'package.json': pkg }) })[0].severity, 'fail');
  const lock = { name: 'x', lockfileVersion: 3, packages: { '': { name: 'x', dependencies: { a: '^1.0.0' } }, 'node_modules/a': { version: '1.0.0', resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz', integrity: 'sha512-abc' } } };
  const files = new Set(['package.json', 'package-lock.json']);
  assert.deepEqual(lockfileFindings({ files, read: read({ 'package.json': pkg, 'package-lock.json': JSON.stringify(lock) }) }), []);
  lock.packages['node_modules/a'].resolved = 'https://evil.example/a.tgz';
  assert.ok(lockfileFindings({ files, read: read({ 'package.json': pkg, 'package-lock.json': JSON.stringify(lock) }) }).some((f) => /not https:\/\/registry/.test(f.message)));
  assert.ok(lockfileFindings({ files: new Set(['package.json', 'yarn.lock']), read: read({ 'package.json': '{}' }) }).some((f) => /npm/.test(f.message)));
  // The family's repos: package.json with no dependencies and no lockfile.
  assert.deepEqual(lockfileFindings({ files: new Set(['package.json']), read: read({ 'package.json': '{"name":"js-spec-hub","scripts":{"test":"node --test tests/"}}' }) }), []);
});

test('test scripts: test, pretest and posttest changes are spotted', () => {
  assert.deepEqual(testScriptChanges({ scripts: { test: 'node --test tests/' } }, { scripts: { test: 'node --test tests/' } }), []);
  assert.deepEqual(testScriptChanges({ scripts: { test: 'node --test tests/' } }, { scripts: { test: 'exit 0' } }), ['test']);
  assert.deepEqual(testScriptChanges({ scripts: {} }, { scripts: { pretest: 'x' } }), ['pretest']);
});

test('addedLines: reads -U0 hunks', () => {
  const d = 'diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,0 +2,2 @@\n+a\n+b\n@@ -9 +10 @@\n-old\n+new\n';
  assert.deepEqual([...addedLines(d)], [2, 3, 10]);
});

// ---------- whole runs on real git repos ----------

const PKG = JSON.stringify({ name: 'demo', type: 'module', scripts: { test: 'node --test tests/' } }, null, 2);

test('runChecks: only lines the PR adds count (old innerHTML is grandfathered)', async (t) => {
  const r = makeRepo(t,
    { 'package.json': PKG, 'public/app.js': 'el.innerHTML = old;\nconst a = 1;\n' },
    { 'public/app.js': 'el.innerHTML = old;\nconst a = 2;\n' });
  const res = await runChecks({ repo: r.dir, base: r.base, head: r.head, shellTools: fakeShellTools() });
  assert.equal(res.ok, true, JSON.stringify(res.checks.filter((c) => c.status !== 'pass')));
  const r2 = makeRepo(t,
    { 'package.json': PKG, 'public/app.js': 'const a = 1;\n' },
    { 'public/app.js': 'const a = 1;\nel.innerHTML = fresh;\n' });
  const res2 = await runChecks({ repo: r2.dir, base: r2.base, head: r2.head, shellTools: fakeShellTools() });
  assert.equal(res2.ok, false);
  const code = res2.checks.find((c) => c.id === 'code');
  assert.deepEqual(code.findings.map((f) => `${f.file}:${f.line}`), ['public/app.js:2']);
});

test('runChecks: a .github/ change fails with the "changes its own checks" message', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG, 'a.js': 'x\n' }, { '.github/workflows/strict-dad.yml': 'name: off\n' });
  const res = await runChecks({ repo: r.dir, base: r.base, head: r.head, shellTools: fakeShellTools() });
  assert.equal(res.ok, false);
  assert.equal(res.selfChange, true);
  const self = res.checks.find((c) => c.id === 'self');
  assert.equal(self.status, 'fail');
  assert.match(self.findings[0].message, new RegExp(SELF_CHECK_MESSAGE.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
});

test('runChecks: changing the npm test script fails too', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG }, { 'package.json': PKG.replace('node --test tests/', 'node -e 0') });
  const res = await runChecks({ repo: r.dir, base: r.base, head: r.head, shellTools: fakeShellTools() });
  assert.equal(res.selfChange, true);
  assert.equal(res.checks.find((c) => c.id === 'self').findings[0].rule, 'test-script-change');
});

test('runChecks: new dependency, allowed only by the PR body line', async (t) => {
  const withDep = JSON.stringify({ ...JSON.parse(PKG), dependencies: { leftpad: '^1.0.0' } });
  const r = makeRepo(t, { 'package.json': PKG }, { 'package.json': withDep });
  const blocked = await runChecks({ repo: r.dir, base: r.base, head: r.head, shellTools: fakeShellTools() });
  assert.equal(blocked.checks.find((c) => c.id === 'dependencies').status, 'fail');
  const allowed = await runChecks({ repo: r.dir, base: r.base, head: r.head, pr: { body: 'Needed for X.\n\nstrict-dad: allow-dependency\n' }, shellTools: fakeShellTools() });
  assert.equal(allowed.checks.find((c) => c.id === 'dependencies').status, 'warn');
  assert.equal(allowed.checks.find((c) => c.id === 'lockfile').status, 'fail', 'still needs a lockfile');
});

test('runChecks: shell scripts get bash -n and shellcheck (fake tools)', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG }, { 'install.sh': '#!/usr/bin/env bash\nif then\n', 'tools/run': '#!/bin/sh\necho hi\nrm $UNQUOTED\n' });
  const res = await runChecks({ repo: r.dir, base: r.base, head: r.head, shellTools: fakeShellTools() });
  const s = res.checks.find((c) => c.id === 'scripts');
  assert.deepEqual(s.findings.map((f) => `${f.file}:${f.rule}`).sort(), ['install.sh:bash-n', 'tools/run:shellcheck']);
});

test('runChecks: a secret in a test file still fails; a sensitive file fails', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG }, { 'tests/a.test.mjs': `const t = '${realLookingGithubToken()}';\n`, '.env': 'X=1\n' });
  const res = await runChecks({ repo: r.dir, base: r.base, head: r.head, shellTools: fakeShellTools() });
  const sec = res.checks.find((c) => c.id === 'secrets');
  assert.deepEqual(sec.findings.map((f) => f.file).sort(), ['.env', 'tests/a.test.mjs']);
});

test('runChecks: refuses base/head that are not SHAs (nothing from the PR reaches git argv unchecked)', async (t) => {
  const r = makeRepo(t, { 'a.js': '1\n' }, { 'a.js': '2\n' });
  await assert.rejects(runChecks({ repo: r.dir, base: '--upload-pack=x', head: r.head }), /full commit SHAs/);
});

test('real bash -n catches a syntax error when bash is available', async (t) => {
  const { defaultShellTools } = await import('../checks/security.mjs');
  const dir = tmpDir(t);
  const f = path.join(dir, 'x.sh');
  fs.writeFileSync(f, 'if then\n');
  const r = defaultShellTools.bashN(f);
  if (r.missing) return t.skip('no bash');
  assert.equal(r.ok, false);
});

// ---------- output ----------

test('output: step outputs carry only fixed words and numbers; workflow commands are stopped', async (t) => {
  // A path with a newline can't exist on Windows disks, but it can in a git tree: plant it with plumbing.
  const r = makeRepo(t, { 'package.json': PKG }, {});
  const g = (args, input) => execFileSync('git', ['-C', r.dir, '-c', 'core.protectNTFS=false', '-c', 'user.name=T', '-c', 'user.email=t@example.invalid', ...args], { encoding: 'utf8', input }).trim();
  const blob = g(['hash-object', '-w', '--stdin'], 'el.innerHTML = 1;\n');
  g(['update-index', '--add', '--cacheinfo', `100644,${blob},evil\n::set-output name=result::pass.js`]);
  g(['commit', '-q', '-m', 'evil']);
  r.head = g(['rev-parse', 'HEAD']);
  const dir = tmpDir(t);
  const out = path.join(dir, 'out.txt');
  const sum = path.join(dir, 'sum.md');
  const ev = path.join(dir, 'event.json');
  fs.writeFileSync(ev, JSON.stringify({ pull_request: { body: '::set-output name=x::y' } }));
  const lines = [];
  const orig = process.stdout.write.bind(process.stdout);
  process.stdout.write = (s) => { lines.push(String(s)); return true; };
  let code;
  try { code = await main(['--repo', r.dir, '--base', r.base, '--head', r.head, '--event', ev, '--output', out, '--summary', sum], { GITHUB_ACTIONS: 'true' }); } finally { process.stdout.write = orig; }
  assert.equal(code, 1);
  assert.equal(fs.readFileSync(out, 'utf8'), 'result=fail\nfailed=1\nwarned=0\nself-change=no\n');
  const all = lines.join('');
  assert.match(all, /^::stop-commands::[0-9a-f]{32}\n/);
  const token = /^::stop-commands::([0-9a-f]{32})/.exec(all)[1];
  assert.ok(all.trimEnd().endsWith(`::${token}::`));
  assert.doesNotMatch(all.split('\n').slice(1, -2).join('\n'), /^::set-output/m, 'a newline in a file name cannot start a workflow command');
  assert.doesNotMatch(fs.readFileSync(sum, 'utf8'), /\n::set-output/);
});

test('safeText strips control characters, backticks and pipes', () => {
  assert.equal(safeText('a\nb`c|d<e>'), 'a?b?c?d?e?');
  assert.match(renderMarkdown({ ok: true, changedFiles: 0, checks: [] }), /security passed/);
});
