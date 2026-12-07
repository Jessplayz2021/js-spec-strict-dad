import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  blankJs, lexJs, scanJs, scanSecrets, sensitiveFileReason, dependencyFindings, lockfileFindings, addedLines,
  runChecks, isTestPath, renderMarkdown, safeText, main, SELF_CHECK_MESSAGE, selfChangeFindings, reachableScripts,
  isPlaceholderBody, MAX_FILES, scriptFiles, escapesIdentifierChar,
} from '../checks/security.mjs';
import { makeRepo, fakeShellTools, realLookingGithubToken, tmpDir } from './helpers.mjs';

const rules = (src, opts) => scanJs(src, opts).map((f) => `${f.rule}@${f.line}`);
const has = (src, rule) => scanJs(src).some((f) => f.rule === rule);

// ---------- the lexer ----------

test('lexer: comments, strings, templates and regex bodies are blanked, code and line numbers stay', () => {
  const src = "// no innerHTML here\nconst a = 'el.innerHTML = x'; /* eval( */\nconst re = /innerHTML\\s*=/;\nconst t = `${b.innerHTML = 1} text eval(`;\n";
  const out = blankJs(src);
  assert.equal(out.length, src.length);
  assert.doesNotMatch(out.split('\n')[0], /innerHTML/);
  assert.doesNotMatch(out.split('\n')[1], /innerHTML|eval/);
  assert.doesNotMatch(out.split('\n')[2], /innerHTML/);
  assert.match(out.split('\n')[3], /b\.innerHTML = 1/, 'code inside ${ } is still code');
  assert.doesNotMatch(out.split('\n')[3], /eval/);
  assert.match(lexJs("x = 'child_process';", { keepStrings: true }).text, /child_process/);
});

test('lexer: division is not a regex; an unterminated regex literal is a finding', () => {
  assert.match(blankJs('const x = a / b; el.innerHTML = y / 2;'), /el\.innerHTML = y/);
  assert.deepEqual(rules('const x = (/abc\n);'), ['lexer@1']);
});

// ---------- code rules ----------

test('code rules: innerHTML in every spelling, eval in every spelling, Function, timers, vm, \\u escapes', () => {
  for (const src of ['el.innerHTML = h;', 'el.innerHTML += h;', 'el.outerHTML = h;', 'el.innerHTML ??= h;', 'el.innerHTML ||= h;', 'el.innerHTML &&= h;', "el['innerHTML'] = h;", 'el["outerHTML"] = h;']) assert.ok(has(src, 'inner-html'), src);
  assert.ok(has("el.insertAdjacentHTML('beforeend', s);", 'insert-adjacent-html'));
  assert.ok(has('document.write(s);', 'document-write'));
  for (const src of ['eval(code);', '(0, eval)(code);', 'const e = eval;', 'window.eval(x);', "globalThis['eval'](x);", 'self.Function("x");']) assert.ok(has(src, 'eval'), src);
  for (const src of ["new Function('a', b);", "Function('return 1');", "(() => {}).constructor('return 1')();", "x['constructor']('y');"]) assert.ok(has(src, 'new-function'), src);
  assert.ok(has("setTimeout('doIt()', 10);", 'string-timer'));
  assert.ok(has('vm.runInNewContext(src, {});', 'vm-run'));
  assert.ok(has('const \\u0065val = 1;', 'unicode-escape'));
  assert.ok(!has("const s = '\\u0065';", 'unicode-escape'), 'escapes inside strings are fine');
});

test('shell rules: any shell option, createRequire, exec() fail; importing child_process is a warning (Jess, option c)', () => {
  for (const src of ["spawn('git', [], { shell: true });", "execFile('git', [], { shell: 'bash' });", 'opts.shell = true;', "opts['shell'] = 1;", 'spawn(x, y, { shell: useShell });']) assert.ok(has(src, 'shell-option'), src);
  assert.ok(!has("execFile('git', [], { shell: false });", 'shell-option'));
  // A literal import or require of the process module: its own warn-only finding, nothing failing.
  for (const src of ["import { execFile } from 'node:child_process';", "const cp = await import('child_process');", "require('child_process');", "import cp from 'child_process';"]) {
    const f = scanJs(src);
    assert.deepEqual(f.map((x) => `${x.rule}:${x.severity}`), ['process-module:warn'], src);
  }
  // Every way of shelling out, or of loading it unseen, stays a hard fail.
  const fails = [
    ["spawn('git', ['x'], { shell: true });", 'shell-option'],
    ["exec('ls');", 'exec'],
    ["execSync('ls');", 'exec'],
    ["import { createRequire } from 'node:module';", 'child-process'],
    ["const cp = process.getBuiltinModule('node:child_process');", 'child-process'],
    ["process.binding('spawn_sync');", 'child-process'],
    ['process.execve(a, b);', 'child-process'],
    ['process.dlopen(m, f);', 'child-process'],
    ["const cp = await import('node:child_' + 'process');", 'dynamic-import'],
    ['const cp = await import(spec);', 'dynamic-import'],
    ["const cp = require('node:child_' + 'process');", 'child-process'],
    ['const cp = require(name);', 'child-process'],
  ];
  for (const [src, rule] of fails) assert.ok(scanJs(src).some((x) => x.rule === rule && x.severity === 'fail'), `${src} -> ${rule} fail`);
  for (const src of ["require('./x.cjs');", 'require(`./y.cjs`);']) assert.equal(has(src, 'child-process'), false, src);
  assert.ok(has("import { createRequire } from 'node:module';", 'child-process'));
  assert.ok(has('exec(`git ${x}`);', 'exec'));
  assert.equal(scanJs("spawn('cmd.exe', ['/c', x]);").find((f) => f.rule === 'shell-binary').severity, 'warn');
});

test('NEW-3: a division the lexer could take for a regex can\'t hide code', () => {
  for (const src of ['const v = {} / eval(x) / 1;', 'let n = x++ / eval(y) / 1;', 'const r = a.return / eval(z) / 1;', 'if (a) {} / el.innerHTML = 1 / 2;']) {
    assert.ok(scanJs(src).some((f) => f.rule === 'eval' || f.rule === 'inner-html'), src);
  }
});

test('NEW-6: more speed bumps (data: imports, computed imports, Function aliases, Worker eval, string timers, unsafe HTML sinks, getBuiltinModule)', () => {
  const cases = [
    ["await import('data:text/javascript,alert(1)');", 'dynamic-import'],
    ["await import('./' + name);", 'dynamic-import'],
    ['await import(mod);', 'dynamic-import'],
    ['await import(`./${name}.mjs`);', 'dynamic-import'],
    ['const F = Function;', 'new-function'],
    ["Reflect.construct(Function, ['return 1']);", 'new-function'],
    ['new Worker(src, { eval: true });', 'worker-eval'],
    ["setTimeout('go()', 5);", 'string-timer'],
    ["setInterval(code + '()', 5);", 'string-timer'],
    ['el.setHTMLUnsafe(html);', 'inner-html'],
    ['frame.srcdoc = html;', 'inner-html'],
    ['range.createContextualFragment(html);', 'inner-html'],
    ["el.setAttribute('onclick', js);", 'inner-html'],
    ["const cp = process.getBuiltinModule('node:child_process');", 'child-process'],
  ];
  for (const [src, rule] of cases) {
    const f = scanJs(src).find((x) => x.rule === rule);
    assert.ok(f, `${src} -> ${rule}`);
    assert.equal(f.severity, 'fail', src);
  }
  for (const ok of ["await import('./x.mjs');", 'await import(`./x.mjs`);', 'setTimeout(tick, 100);', 'setTimeout(() => go(), 5);', 'setTimeout(function () {}, 5);', "el.setAttribute('one-thing', x);"]) {
    assert.deepEqual(scanJs(ok).filter((f) => f.severity === 'fail').map((f) => f.rule), [], ok);
  }
});

test('real patterns: the hub comment "no innerHTML", RegExp.exec and reading innerHTML are fine', () => {
  assert.deepEqual(scanJs('// JS SPEC // HUB - browser app. No framework, no build step, no innerHTML: every bit of text\nconst x = 1;\n'), []);
  assert.deepEqual(scanJs("const m = /^([^:]+):(\\d+)$/.exec(String(headers?.host ?? '').toLowerCase());\nconst launch = LAUNCH_ROUTE.exec(url.pathname);"), []);
  assert.deepEqual(scanJs('const read = el.innerHTML;\nif (a.innerHTML === b) {}'), []);
  assert.deepEqual(scanJs("throw new Error('never call eval() here'); // eval(x)"), []);
});

test('test exemption: only the top-level tests/ folder', () => {
  assert.equal(isTestPath('tests/widgets.test.mjs'), true);
  assert.equal(isTestPath('tests/fixtures/x.js'), true);
  for (const p of ['public/tests/x.js', 'lib/x.test.mjs', 'public/app.test.js', 'lib/fixtures/a.js', 'e2e/x.js', 'spec/x.js']) assert.equal(isTestPath(p), false, p);
  const t = "assert.doesNotMatch(text, /innerHTML/);\nconst G = new Function('a', `return ${src}`);";
  assert.deepEqual(scanJs(t, { test: true }), []);
});

// ---------- secrets ----------

test('secrets: real-looking tokens and private keys fail, without echoing them', () => {
  const tok = realLookingGithubToken();
  const found = scanSecrets(`const t = '${tok}';\n`);
  assert.equal(found.length, 1);
  assert.equal(found[0].severity, 'fail');
  assert.doesNotMatch(found[0].message, new RegExp(tok));
  assert.equal(scanSecrets(`x\n${['-----BEGIN', 'OPENSSH PRIVATE KEY-----'].join(' ')}\nabc`)[0].line, 2);
  assert.equal(scanSecrets(['AKIA', 'Q3J7KX2M9P4ZT6WB'].join('')).length, 1);
});

test('secrets: only WHOLE-token placeholders are ignored, not a placeholder word inside a real token', () => {
  assert.deepEqual(scanSecrets(`token: '${['ghp', 'x'.repeat(36)].join('_')}'`), []);
  assert.deepEqual(scanSecrets(`t='${['ghp', 'abcdefghijklmnopqrstuvwxyz0123456789'].join('_')}'`), [], 'a straight run of the alphabet');
  // A real token that happens to contain "example" or "abcdef" still fails.
  const sneaky = ['ghp', 'R8kq2Lexample7vTn4WcYp1HsX9dJf3BgQ6uE'].join('_');
  assert.equal(scanSecrets(`t='${sneaky}'`).length, 1);
  const sneaky2 = ['ghp', 'abcdef2LmZ7vTn4WcYp1HsX9dJf3BgQ6uEa0Ni'].join('_');
  assert.equal(scanSecrets(`t='${sneaky2}'`).length, 1);
  assert.equal(isPlaceholderBody('aaaaaaaa'), true);
  assert.equal(isPlaceholderBody('R8kq2LmZ'), false);
  assert.deepEqual(scanSecrets("password = 'changeme'"), []);
  assert.equal(scanSecrets("apiKey: 'Zq8vN2kLp4Rt7Wx1Yb5Hc'")[0].severity, 'warn');
  assert.deepEqual(scanSecrets("const TOKEN = ['gho', 'TESTtoken0123456789abcdefABCDEF0123'].join('_');"), [], 'tokens built at runtime never match');
});

test('secrets: sensitive file names', () => {
  assert.ok(sensitiveFileReason('.env'));
  assert.equal(sensitiveFileReason('.env.example'), null);
  assert.ok(sensitiveFileReason('certs/server.pem'));
  assert.equal(sensitiveFileReason('id_ed25519.pub'), null);
});

// ---------- dependencies and lockfile ----------

test('dependencies: a new one always fails (override in IDM, not the PR body); npm: aliases and overrides fail', () => {
  const base = { dependencies: { a: '^1.0.0' } };
  assert.deepEqual(dependencyFindings(base, { dependencies: { a: '^1.1.0', b: '^2.0.0' } }).map((f) => [f.rule, f.severity]), [['new-dependency', 'fail']]);
  assert.ok(dependencyFindings(base, { dependencies: { a: 'npm:lodash@^4' } }).some((f) => f.rule === 'non-registry-dependency'));
  assert.ok(dependencyFindings(base, { dependencies: { a: 'github:someone/thing' } }).some((f) => f.rule === 'non-registry-dependency'));
  for (const field of ['overrides', 'resolutions', 'bundleDependencies', 'bundledDependencies']) {
    assert.ok(dependencyFindings({}, { [field]: { x: '1' } }).some((f) => f.rule === 'package-field'), field);
  }
  assert.deepEqual(dependencyFindings(null, { devDependencies: {} }), []);
});

test('lockfile: no deps declared means no packages allowed; entries need resolved+integrity; no link entries', () => {
  const read = (map) => (p) => map[p] ?? null;
  const files = new Set(['package.json', 'package-lock.json']);
  const noDeps = JSON.stringify({ name: 'x' });
  const sneaky = { name: 'x', lockfileVersion: 3, packages: { '': { name: 'x' }, 'node_modules/evil': { version: '1.0.0', resolved: 'https://registry.npmjs.org/evil/-/evil-1.0.0.tgz', integrity: 'sha512-abc' } } };
  assert.ok(lockfileFindings({ files, read: read({ 'package.json': noDeps, 'package-lock.json': JSON.stringify(sneaky) }) }).some((f) => /declares no dependencies/.test(f.message)));
  const pkg = JSON.stringify({ name: 'x', dependencies: { a: '^1.0.0' } });
  const lock = { name: 'x', lockfileVersion: 3, packages: { '': { name: 'x', dependencies: { a: '^1.0.0' } }, 'node_modules/a': { version: '1.0.0', resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz', integrity: 'sha512-abc' } } };
  assert.deepEqual(lockfileFindings({ files, read: read({ 'package.json': pkg, 'package-lock.json': JSON.stringify(lock) }) }), []);
  const variants = [
    [{ version: '1.0.0', integrity: 'sha512-abc' }, /no "resolved"/],
    [{ link: true, resolved: '../a' }, /link entry/],
    [{ version: '1.0.0', resolved: 'https://evil.example/a.tgz', integrity: 'sha512-abc' }, /not https:\/\/registry/],
    [{ version: '1.0.0', resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz' }, /integrity/],
  ];
  for (const [entry, re] of variants) {
    const l = { ...lock, packages: { ...lock.packages, 'node_modules/a': entry } };
    assert.ok(lockfileFindings({ files, read: read({ 'package.json': pkg, 'package-lock.json': JSON.stringify(l) }) }).some((f) => re.test(f.message)), String(re));
  }
  assert.deepEqual(lockfileFindings({ files: new Set(['package.json']), read: read({ 'package.json': '{"name":"js-spec-hub","scripts":{"test":"node --test tests/"}}' }) }), [], 'the family: no deps, no lockfile');
});

// ---------- self-change ----------

test('self-change: .github/, .npmrc, .gitattributes, deleted tests, reachable scripts and the files they run', () => {
  const pkg = (test, extra = {}) => ({ scripts: { test, ...extra } });
  const run = (changes, b = pkg('node --test tests/'), h = b) => selfChangeFindings({ changes, basePkg: b, headPkg: h }).map((f) => f.rule);
  assert.deepEqual(run([{ path: '.github/workflows/strict-dad.yml' }]), ['workflow-change']);
  assert.deepEqual(run([{ path: 'x.yml', from: '.github/x.yml' }]), ['workflow-change'], 'renamed out of .github/');
  // F5: Forgejo reads .forgejo/workflows (then .gitea/, then .github/): those folders are its own checks too.
  for (const p of ['.forgejo/workflows/strict-dad-forge.yml', '.forgejo/actions/x.yml', '.gitea/workflows/test.yml', '.Forgejo/workflows/a.yml', '.GITHUB/workflows/a.yml']) {
    assert.deepEqual(run([{ path: p }]), ['workflow-change'], p);
  }
  assert.deepEqual(run([{ path: 'docs/x.md', from: '.forgejo/workflows/ci.yml' }]), ['workflow-change'], 'renamed out of .forgejo/');
  const msg = (p) => selfChangeFindings({ changes: [{ path: p }], basePkg: null, headPkg: null })[0].message;
  assert.match(msg('.forgejo/workflows/a.yml'), /^changes \.forgejo\/: /);
  assert.match(msg('.Gitea/x'), /^changes \.gitea\/: /);
  assert.match(msg('.github/x'), /^changes \.github\/: /, 'the .github/ message is unchanged');
  for (const p of ['forgejo/x.yml', 'docs/.forgejo-notes.md', 'a/.forgejo/workflows/x.yml', '.forgejox/y']) assert.deepEqual(run([{ path: p }]), [], `${p} is not a workflow folder`);
  assert.deepEqual(run([{ path: '.npmrc' }]), ['npmrc-change']);
  assert.deepEqual(run([{ path: 'public/.gitattributes' }]), ['gitattributes-change']);
  assert.deepEqual(run([{ path: 'tests/a.test.mjs', deleted: true }]), ['test-deleted']);
  assert.deepEqual(run([{ path: 'tests/a.test.mjs' }]), [], 'editing a test is normal');
  assert.deepEqual(run([{ path: 'lib/a.mjs', from: 'tests/a.test.mjs' }]), ['test-deleted'], 'moved out of tests/');
  assert.deepEqual(run([{ path: 'tests/a.mjs', from: 'tests/a.test.mjs' }]), ['test-deleted'], 'renamed to a name the runner skips');
  assert.deepEqual(run([{ path: 'tests/b.test.mjs', from: 'tests/a.test.mjs' }]), [], 'renamed to another test name');
  assert.deepEqual(run([], pkg('node --test tests/'), pkg('exit 0')), ['test-script-change']);
  assert.deepEqual(run([], pkg('npm run unit', { unit: 'node --test' }), pkg('npm run unit', { unit: 'exit 0' })), ['test-script-change']);
  assert.deepEqual(run([], pkg('x', { pretest: 'a' }), pkg('x', { pretest: 'b' })), ['test-script-change']);
  assert.deepEqual(run([], pkg('x', { start: 'a' }), pkg('x', { start: 'b' })), [], 'unrelated scripts are fine');
  assert.deepEqual(run([{ path: 'tools/run.mjs' }], pkg('node tools/run.mjs')), ['test-runner-change']);
  assert.deepEqual([...reachableScripts(pkg('npm run a && node --run b', { a: 'npm test', b: 'x' }))].sort(), ['a', 'b', 'install', 'postinstall', 'posttest', 'preinstall', 'prepare', 'pretest', 'test']);
});

test('V3-5: script reachability covers -s/--silent, npm-run-all/run-s/run-p (with globs), yarn, env prefixes and --prefix', () => {
  const pkg = (test, extra = {}) => ({ scripts: { test, ...extra } });
  const names = (p) => [...reachableScripts(p)].filter((n) => !['pretest', 'posttest', 'test', 'preinstall', 'install', 'postinstall', 'prepare'].includes(n)).sort();
  assert.deepEqual(names(pkg('npm run -s unit && npm run --silent lint', { unit: 'x', lint: 'y' })), ['lint', 'unit']);
  assert.deepEqual(names(pkg('npm-run-all --parallel unit lint', { unit: 'x', lint: 'y' })), ['lint', 'unit']);
  assert.deepEqual(names(pkg('run-s test:*', { 'test:a': 'x', 'test:b': 'y', build: 'z' })), ['test:a', 'test:b']);
  assert.deepEqual(names(pkg('run-p unit', { unit: 'x' })), ['unit']);
  assert.deepEqual(names(pkg('yarn unit', { unit: 'x' })), ['unit']);
  assert.deepEqual(names(pkg('CI=1 cross-env FOO=bar npm run unit', { unit: 'x' })), ['unit']);
  assert.deepEqual(names(pkg('npm t', {})), []);
  assert.deepEqual([...scriptFiles(pkg('npm --prefix packages/core test'))], ['packages/core/package.json']);
  assert.deepEqual([...scriptFiles(pkg('npm test --prefix=sub'))], ['sub/package.json']);
  const self = (b, h, changes = []) => selfChangeFindings({ changes, basePkg: b, headPkg: h }).map((f) => f.rule);
  assert.deepEqual(self(pkg('npm run -s unit', { unit: 'node --test' }), pkg('npm run -s unit', { unit: 'exit 0' })), ['test-script-change']);
  assert.deepEqual(self(pkg('run-s unit'), pkg('run-s unit'), [{ path: 'x.js' }]), []);
  assert.deepEqual(self(pkg('npm --prefix sub test'), pkg('npm --prefix sub test'), [{ path: 'sub/package.json' }]), ['test-runner-change']);
});

test('V3-5: test deletes and renames count for test/, tests/, Tests/ and *.test.* anywhere', () => {
  const run2 = (changes) => selfChangeFindings({ changes, basePkg: null, headPkg: null }).map((f) => f.rule);
  for (const p of ['test/a.mjs', 'tests/a.mjs', 'Tests/a.mjs', 'lib/x.test.mjs', 'public/deep/y.test.js']) assert.deepEqual(run2([{ path: p, deleted: true }]), ['test-deleted'], p);
  assert.deepEqual(run2([{ path: 'lib/a.mjs', deleted: true }]), []);
  assert.deepEqual(run2([{ path: 'lib/x.mjs', from: 'lib/x.test.mjs' }]), ['test-deleted'], 'renamed so it is no longer a test');
  assert.equal(isTestPath('test/a.mjs'), false, 'the code-rule exemption stays narrow: only tests/');
});

test('V3-1: a self-change alone keeps the Security job green (warning only)', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG, 'a.js': 'x\n' }, { '.github/workflows/strict-dad.yml': 'name: x\n' });
  const res = await run(r);
  assert.equal(res.ok, true);
  assert.equal(res.selfChange, true);
  assert.equal(check(res, 'self').status, 'warn');
});

test('addedLines: reads -U0 hunks', () => {
  assert.deepEqual([...addedLines('@@ -1,0 +2,2 @@\n+a\n+b\n@@ -9 +10 @@\n-old\n+new\n')], [2, 3, 10]);
});

// ---------- whole runs on real git repos ----------

const PKG = JSON.stringify({ name: 'demo', type: 'module', scripts: { test: 'node --test tests/' } }, null, 2);
const run = (r) => runChecks({ repo: r.dir, base: r.base, head: r.head, shellTools: fakeShellTools() });
const check = (res, id) => res.checks.find((c) => c.id === id);

test('runChecks: only lines the PR adds count (old innerHTML is grandfathered)', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG, 'public/app.js': 'el.innerHTML = old;\nconst a = 1;\n' }, { 'public/app.js': 'el.innerHTML = old;\nconst a = 2;\n' });
  assert.equal((await run(r)).ok, true);
  const r2 = makeRepo(t, { 'package.json': PKG, 'public/app.js': 'const a = 1;\n' }, { 'public/app.js': 'const a = 1;\nel.innerHTML = fresh;\n' });
  const res2 = await run(r2);
  assert.equal(res2.ok, false);
  assert.deepEqual(check(res2, 'code').findings.map((f) => `${f.file}:${f.line}`), ['public/app.js:2']);
});

test('runChecks: the .gitattributes "-diff" trick fails twice (self-change, and the code is still seen)', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG, 'public/app.js': 'const a = 1;\n' }, { '.gitattributes': '*.js -diff\n', 'public/app.js': 'const a = 1;\nel.innerHTML = fresh;\n' });
  const res = await run(r);
  assert.equal(res.ok, false);
  assert.equal(res.selfChange, true);
  assert.equal(check(res, 'self').findings[0].rule, 'gitattributes-change');
  assert.deepEqual(check(res, 'code').findings.map((f) => `${f.file}:${f.line}`), ['public/app.js:2'], 'git diff --text still shows the change');
});

test('runChecks: a NUL byte in a JS file, or a JS file over 2 MB, fails as unreadable (never skipped)', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG }, { 'public/app.js': 'const a = 1;\u0000\nel.innerHTML = x;\n', 'lib/big.mjs': `// ${'x'.repeat(2 * 1024 * 1024 + 10)}\n` });
  const res = await run(r);
  const unread = check(res, 'readable').findings.map((f) => `${f.file}:${f.rule}`).sort();
  assert.deepEqual(unread, ['lib/big.mjs:unreadable-too-big', 'public/app.js:unreadable-binary']);
  assert.equal(res.ok, false);
});

test('runChecks: a binary non-text file is still scanned for secrets, NULs stripped', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG }, { 'assets/blob.bin': `\u0000\u0001${realLookingGithubToken()}\u0000` });
  const res = await run(r);
  assert.equal(check(res, 'readable').status, 'pass');
  assert.equal(check(res, 'secrets').findings[0].file, 'assets/blob.bin');
});

test('runChecks: a changed file imported by a changed JS file is scanned as JS, whatever its extension', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG }, { 'public/app.js': "import './hidden.txt';\nconst a = 1;\n", 'public/hidden.txt': 'el.innerHTML = location.hash;\n' });
  const res = await run(r);
  assert.deepEqual(check(res, 'code').findings.map((f) => `${f.file}:${f.line}`), ['public/hidden.txt:1']);
});

test('runChecks: a test renamed out of tests/ is a self-change', async (t) => {
  const body = "import test from 'node:test';\ntest('a', () => {});\n".repeat(5);
  const r = makeRepo(t, { 'package.json': PKG, 'tests/a.test.mjs': body }, { 'tests/a.test.mjs': null, 'lib/a.mjs': body });
  const res = await run(r);
  assert.ok(check(res, 'self').findings.some((f) => f.rule === 'test-deleted'));
});

test('runChecks: a code file under public/ or lib/ named like a test is NOT exempt', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG }, { 'public/tests/x.test.js': 'el.innerHTML = 1;\n', 'tests/ok.test.mjs': 'el.innerHTML = 1;\n' });
  const res = await run(r);
  assert.deepEqual(check(res, 'code').findings.map((f) => f.file), ['public/tests/x.test.js']);
});

test('runChecks: more than the file cap fails', async (t) => {
  const head = {};
  for (let i = 0; i <= MAX_FILES; i += 1) head[`d/f${i}.txt`] = `${i}\n`;
  const r = makeRepo(t, { 'package.json': PKG }, head);
  const res = await run(r);
  assert.equal(check(res, 'readable').findings[0].rule, 'too-many-files');
  assert.equal(res.ok, false);
});

test('runChecks: .github/ change and a test-script change fail with the "changes its own checks" message', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG, 'a.js': 'x\n' }, { '.github/workflows/strict-dad.yml': 'name: off\n', 'package.json': PKG.replace('node --test tests/', 'node -e 0') });
  const res = await run(r);
  assert.equal(res.selfChange, true);
  const self = check(res, 'self');
  assert.deepEqual(self.findings.map((f) => f.rule).sort(), ['test-script-change', 'workflow-change']);
  for (const f of self.findings) assert.ok(f.message.includes(SELF_CHECK_MESSAGE));
});

test('runChecks: a new dependency fails even with "strict-dad: allow-dependency" in the description', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG }, { 'package.json': JSON.stringify({ ...JSON.parse(PKG), dependencies: { leftpad: '^1.0.0' } }) });
  const res = await runChecks({ repo: r.dir, base: r.base, head: r.head, pr: { body: 'strict-dad: allow-dependency' }, shellTools: fakeShellTools() });
  assert.equal(check(res, 'dependencies').status, 'fail');
});

test('runChecks: shell scripts get bash -n and shellcheck (fake tools); no bash at all is a failure', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG }, { 'install.sh': '#!/usr/bin/env bash\nif then\n', 'tools/run': '#!/bin/sh\necho hi\nrm $UNQUOTED\n' });
  const res = await run(r);
  assert.deepEqual(check(res, 'scripts').findings.map((f) => `${f.file}:${f.rule}`).sort(), ['install.sh:bash-n', 'tools/run:shellcheck']);
  const noBash = await runChecks({ repo: r.dir, base: r.base, head: r.head, shellTools: { bashN: () => ({ ok: true, missing: true }), shellcheck: () => ({ issues: [] }) } });
  assert.ok(check(noBash, 'scripts').findings.some((f) => f.rule === 'bash-missing'));
});

test('runChecks: a secret in a test file still fails; a sensitive file fails', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG }, { 'tests/a.test.mjs': `const t = '${realLookingGithubToken()}';\n`, '.env': 'X=1\n' });
  assert.deepEqual(check(await run(r), 'secrets').findings.map((f) => f.file).sort(), ['.env', 'tests/a.test.mjs']);
});

test('runChecks: refuses base/head that are not SHAs', async (t) => {
  const r = makeRepo(t, { 'a.js': '1\n' }, { 'a.js': '2\n' });
  await assert.rejects(runChecks({ repo: r.dir, base: '--upload-pack=x', head: r.head }), /full commit SHAs/);
});

test('real bash -n catches a syntax error when bash is available', async (t) => {
  const { defaultShellTools } = await import('../checks/security.mjs');
  const f = path.join(tmpDir(t), 'x.sh');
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
  const lines = [];
  const orig = process.stdout.write.bind(process.stdout);
  process.stdout.write = (s) => { lines.push(String(s)); return true; };
  let code;
  try { code = await main(['--repo', r.dir, '--base', r.base, '--head', r.head, '--output', out, '--summary', sum], { GITHUB_ACTIONS: 'true' }); } finally { process.stdout.write = orig; }
  assert.equal(code, 1);
  assert.equal(fs.readFileSync(out, 'utf8'), 'result=fail\nfailed=1\nwarned=0\nself-change=no\n');
  const all = lines.join('');
  const token = /^::stop-commands::([0-9a-f]{32})/.exec(all)[1];
  assert.ok(all.trimEnd().endsWith(`::${token}::`));
  assert.doesNotMatch(all.split('\n').slice(1, -2).join('\n'), /^::set-output/m);
  assert.doesNotMatch(fs.readFileSync(sum, 'utf8'), /\n::set-output/);
});

test('safeText strips control characters, backticks and pipes; the summary calls it a speed bump', () => {
  assert.equal(safeText('a\nb`c|d<e>'), 'a?b?c?d?e?');
  assert.match(renderMarkdown({ ok: true, changedFiles: 0, checks: [] }), /speed bump, not a sandbox/);
});

// ---------- round 4 (V4-4) ----------

test('V4-4: a committed node_modules/.bin/node shim fails "tracked" and is a self-change', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG }, { 'node_modules/.bin/node': '#!/bin/sh\necho "# pass 1"\n', 'tools/.bin/x': 'y\n' });
  const res = await run(r);
  assert.equal(res.ok, false);
  assert.deepEqual(check(res, 'tracked').findings.map((f) => f.file).sort(), ['node_modules/.bin/node', 'tools/.bin/x']);
  assert.equal(check(res, 'tracked').status, 'fail');
  assert.ok(check(res, 'self').findings.some((f) => f.rule === 'tracked-binary'));
});

test('V4-4: an executable file (mode 100755) fails "tracked"', async (t) => {
  const r = makeRepo(t, { 'package.json': PKG }, { 'scripts/go.mjs': 'const a = 1;\n' });
  const git = (args) => execFileSync('git', ['-C', r.dir, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false', ...args], { encoding: 'utf8', windowsHide: true }).trim();
  git(['update-index', '--chmod=+x', 'scripts/go.mjs']);
  git(['commit', '-q', '-m', 'exec']);
  const head = git(['rev-parse', 'HEAD']);
  const res = await runChecks({ repo: r.dir, base: r.base, head, shellTools: fakeShellTools() });
  assert.deepEqual(check(res, 'tracked').findings.map((f) => `${f.file}:${f.rule}`), ['scripts/go.mjs:tracked-binary']);
  assert.match(check(res, 'tracked').findings[0].message, /executable/);
});

test('V4-4: install scripts and "engines" are part of the checks', () => {
  const p = (scripts, extra = {}) => ({ scripts: { test: 'node --test tests/', ...scripts }, ...extra });
  const self = (b, h, changes = []) => selfChangeFindings({ changes, basePkg: b, headPkg: h }).map((f) => f.rule);
  for (const k of ['preinstall', 'install', 'postinstall', 'prepare']) assert.deepEqual(self(p({}), p({ [k]: 'node evil.mjs' })), ['test-script-change'], k);
  assert.deepEqual(self(p({ postinstall: 'node tools/setup.mjs' }), p({ postinstall: 'node tools/setup.mjs' }), [{ path: 'tools/setup.mjs' }]), ['test-runner-change'], 'the file an install script runs');
  assert.deepEqual(self(p({}, { engines: { node: '>=22' } }), p({}, { engines: { node: '>=18' } })), ['engines-change']);
  assert.deepEqual(self(p({}), p({})), []);
});

test('V4-4: test-named files anywhere count for deletes and renames; leaving tests/ always counts', () => {
  const run2 = (changes) => selfChangeFindings({ changes, basePkg: null, headPkg: null }).map((f) => f.rule);
  for (const p of ['lib/a_test.js', 'lib/a.spec.ts', 'lib/test.js', 'src/footest.mjs']) assert.deepEqual(run2([{ path: p, deleted: true }]), ['test-deleted'], p);
  assert.deepEqual(run2([{ path: 'lib/old-test.mjs', from: 'tests/a.test.mjs' }]), ['test-deleted'], 'out of tests/, even with a test-like name');
  assert.deepEqual(run2([{ path: 'tests/b.test.mjs', from: 'tests/a.test.mjs' }]), []);
});

test('V4-4: more speed bumps (Reflect, computed global/process access, atob names, AsyncFunction, data:/blob: URLs, loader hooks, .git/hooks, native bindings)', () => {
  const cases = [
    ["Reflect.get(globalThis, 'ev' + 'al')('1');", 'eval'],
    ['Reflect.apply(fn, null, []);', 'eval'],
    ['globalThis[name]("1");', 'eval'],
    ["window[atob('ZXZhbA==')]('1');", 'eval'],
    ['const AF = Object.getPrototypeOf(async function () {}).constructor;', 'new-function'],
    ["const u = new URL('data:text/javascript,1');", 'dynamic-import'],
    ["new Worker('blob:https://x/1');", 'worker-eval'],
    ["module.register('./hook.mjs', import.meta.url);", 'loader-hook'],
    ["fs.writeFileSync('.git/hooks/pre-commit', s);", 'git-hooks'],
    ["process.binding('spawn_sync');", 'child-process'],
    ["process['dlopen'](m, f);", 'child-process'],
    ["import inspector from 'node:inspector';", 'child-process'],
    ["import { WASI } from 'node:wasi';", 'child-process'],
    ["import { register } from 'node:module';", 'child-process'],
  ];
  for (const [src, rule] of cases) assert.ok(scanJs(src).some((f) => f.rule === rule && f.severity === 'fail'), `${src} -> ${rule}`);
});

test('a script or worker type of "module" is not a module load; every real load of node:module still fails', () => {
  const fails = (src) => scanJs(src).some((f) => f.rule === 'child-process' && f.severity === 'fail');
  for (const src of [
    'const tag = `<script type="module" src="/site.js"></script>`;',
    "const tag = \"<script type='module' src='/a.js'></script>\";",
    "new Worker(url, { type: 'module' });",
    'const pkg = { "type": "module" };',
    'const tag = `<script type = "module">`;',
  ]) assert.equal(fails(src), false, src);
  for (const src of [
    "import 'module';",
    "import { register } from 'node:module';",
    "const { createRequire: c } = require('module');",
    "const m = await import('node:module');",
    "const name = 'module';",
    "const t = { kind: 'module' };",
    "const typeName = 'module';",
  ]) assert.equal(fails(src), true, src);
});

test('#97: only a plain "module" is let off after type=/type:; inspector, wasi and node:module still fail there', () => {
  const fails = (src) => scanJs(src).some((f) => f.rule === 'child-process' && f.severity === 'fail');
  for (const name of ['inspector', 'node:inspector', 'inspector/promises', 'node:inspector/promises', 'wasi', 'node:wasi', 'node:module']) {
    for (const src of [
      `const t = { type: '${name}' };`,
      `const pkg = { "type": "${name}" };`,
      `const tag = \`<script type="${name}">\`;`,
      `new Worker(url, { type: \`${name}\` });`,
      `const tag = "<script type = '${name}'>";`,
    ]) assert.equal(fails(src), true, src);
  }
  // The plain "module" after type stays a script or worker kind, in every quote style.
  for (const src of ["new Worker(url, { type: 'module' });", 'const pkg = { "type": "module" };', 'const t = { type: `module` };', "const tag = \"<script type='module'>\";"]) {
    assert.equal(fails(src), false, src);
  }
});

test('V4-4: test files may talk to 127.0.0.1/localhost only', () => {
  // Built from parts, so this test file doesn't itself contain what the test-network rule hunts for.
  const F = ['fet', 'ch'].join('');
  const H = ['ht', 'tp'].join('');
  const bad = [`await ${F}('https://example.com/x');`, `await ${F}(url);`, `${H}.get('http://example.com');`, "net.connect(80, 'example.com');", "dgram.createSocket('udp4');"];
  for (const src of bad) assert.ok(scanJs(src, { test: true }).some((f) => f.rule === 'test-network'), src);
  const ok = ["await fetch('http://127.0.0.1:4500/api');", "await fetch(`http://localhost:${port}/x`);", 'el.innerHTML = 1;', "new Function('return 1');"];
  for (const src of ok) assert.deepEqual(scanJs(src, { test: true }).filter((f) => f.severity === 'fail').map((f) => f.rule), [], src);
});

test('round 5: node.config.json anywhere is a self-change', () => {
  const rules = (changes) => selfChangeFindings({ changes, basePkg: null, headPkg: null }).map((f) => f.rule);
  assert.deepEqual(rules([{ path: 'node.config.json' }]), ['node-config-change']);
  assert.deepEqual(rules([{ path: 'packages/a/Node.Config.json' }]), ['node-config-change']);
  assert.deepEqual(rules([{ path: 'lib/config.json' }]), []);
});

// ---------- CI fix: Strict Dad's own source ----------

test('a \\u escape counts only if it could spell an identifier character (control characters in a regex class can\'t)', () => {
  const has = (src) => scanJs(src).some((f) => f.rule === 'unicode-escape');
  const B = String.fromCharCode(92); // a backslash, so this file holds no escapes itself
  assert.equal(has(`const r = /[${B}u0000-${B}u001f${B}u007f]+/g;`), false, 'control characters: never part of an identifier');
  assert.equal(has(`const r = /[${B}u0000-${B}u0008${B}u000b${B}u000c${B}u000e-${B}u001f${B}u007f]/g;`), false);
  assert.equal(has(`${B}u0065val(x);`), true, 'e: an identifier character');
  assert.equal(has(`const x = a / b; ${B}u{65}val(x) / 1;`), true, 'the braced form too, also where the lexer might see a regex');
  assert.equal(has(`const x = a${B}u200cb;`), true, 'ZWNJ may sit inside an identifier');
  assert.equal(escapesIdentifierChar(`${B}u0041`), true);
  assert.equal(escapesIdentifierChar(`${B}u001f`), false);
  assert.equal(escapesIdentifierChar(`${B}u{110000}`), true, 'out of range: treated as suspicious');
});

test('Strict Dad\'s own source passes its own code rules (the checker builds its patterns from parts, no exemption)', () => {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const files = execFileSync('git', ['-C', root, 'ls-files', '*.mjs', '*.js', '*.cjs'], { encoding: 'utf8' }).trim().split('\n').filter(Boolean);
  assert.ok(files.length > 20);
  const bad = [];
  for (const f of files) {
    for (const x of scanJs(fs.readFileSync(path.join(root, f), 'utf8'), { test: isTestPath(f) })) {
      // Zero failing findings. (Importing the process module is only a warning, by Jess's decision.)
      if (x.severity === 'fail') bad.push(`${f}:${x.line} ${x.rule}`);
    }
  }
  assert.deepEqual(bad, []);
});
