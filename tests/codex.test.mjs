// The Codex backend (js-spec-idm#102) with a fake CLI: no test runs the real Codex CLI.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { findCodex, checkCodexHome, buildCodexArgs, codexEnv, runCodex, parseCodexOutput, CODEX_FEATURES_OFF, HARMLESS_ITEMS } from '../lib/codex.mjs';
import { SYSTEM_PROMPT, emptyWorkDir } from '../lib/claude.mjs';
import { FAKE_TOKEN, tmpDir } from './helpers.mjs';

const ABS = (p) => path.join(os.tmpdir(), p);
const fakeFs = (dirs, exes) => ({
  readdirSync: () => dirs,
  existsSync: (p) => exes.some((e) => p.replace(/\\/g, '/').includes(`${e}/bin/windows-x86_64/codex.exe`)),
});

test('findCodex: the newest openai.chatgpt win32-x64 extension by number, with bin/windows-x86_64/codex.exe', () => {
  const dirs = ['openai.chatgpt-26.1007.21434-win32-x64', 'openai.chatgpt-26.1123.101703-win32-x64', 'openai.chatgpt-26.999.1-win32-x64', 'openai.codex-audio-26.1123.101703', 'openai.chatgpt-27.0.0-darwin-arm64'];
  const r = findCodex({ home: 'C:/Users/x', fsImpl: fakeFs(dirs, dirs) });
  assert.equal(r.version, '26.1123.101703');
  assert.match(r.path.replace(/\\/g, '/'), /openai\.chatgpt-26\.1123\.101703-win32-x64\/bin\/windows-x86_64\/codex\.exe$/);
  assert.equal(findCodex({ home: 'C:/u', fsImpl: fakeFs(dirs, ['openai.chatgpt-26.1007.21434-win32-x64']) }).version, '26.1007.21434');
  assert.match(findCodex({ home: 'C:/u', fsImpl: fakeFs(['x'], []) }).error, /No openai\.chatgpt/);
  assert.match(findCodex({ home: 'C:/u', fsImpl: { readdirSync: () => { throw new Error('no'); } } }).error, /No VS Code extensions folder/);
  assert.match(findCodex({ override: 'codex.exe' }).error, /absolute/);
  assert.equal(findCodex({ override: path.resolve('package.json') }).version, 'configured');
});

test('checkCodexHome: its own absolute folder, never the normal one, and no AGENTS.md / AGENTS.override.md in it', (t) => {
  const userHome = tmpDir(t);
  const home = tmpDir(t);
  assert.equal(checkCodexHome(home, { userHome }).ok, true);
  assert.match(checkCodexHome('', { userHome }).error, /isn't set/);
  assert.match(checkCodexHome('relative', { userHome }).error, /isn't set/);
  assert.match(checkCodexHome(path.join(home, 'missing'), { userHome }).error, /doesn't exist/);
  fs.mkdirSync(path.join(userHome, '.codex'));
  assert.match(checkCodexHome(path.join(userHome, '.codex'), { userHome }).error, /must not be your normal/);
  for (const f of ['AGENTS.md', 'AGENTS.override.md']) {
    fs.writeFileSync(path.join(home, f), 'builder instructions');
    assert.match(checkCodexHome(home, { userHome }).error, new RegExp(f.replace('.', '\\.')));
    fs.rmSync(path.join(home, f));
  }
});

test('buildCodexArgs: exec, read-only, never asks, ephemeral, no user config/rules/project docs/skills/MCP/plugins, last message to a file, prompt on stdin', () => {
  const last = ABS('sd-out/last.txt');
  const co = ABS('sd-co');
  const a = buildCodexArgs({ model: 'gpt-5.2-codex', effort: 'high', checkoutDir: co, lastMessageFile: last });
  const val = (flag) => a[a.indexOf(flag) + 1];
  const cfg = a.filter((x, i) => a[i - 1] === '-c');
  assert.equal(a[0], 'exec');
  assert.equal(val('--sandbox'), 'read-only');
  for (const f of ['--ephemeral', '--ignore-user-config', '--ignore-rules', '--skip-git-repo-check', '--json']) assert.ok(a.includes(f), f);
  assert.equal(val('--output-last-message'), last);
  assert.equal(val('--add-dir'), co);
  assert.equal(val('--model'), 'gpt-5.2-codex');
  for (const c of ['approval_policy="never"', 'project_doc_max_bytes=0', 'allow_login_shell=false', 'skills.include_instructions=false', 'skills.bundled.enabled=false', 'web_search="disabled"', 'mcp_servers={}', 'model_reasoning_effort="high"']) assert.ok(cfg.includes(c), c);
  const disabled = a.filter((x, i) => a[i - 1] === '--disable');
  for (const f of ['apps', 'plugins', 'hooks', 'memories', 'multi_agent', 'browser_use', 'computer_use']) assert.ok(disabled.includes(f), f);
  assert.deepEqual(disabled, [...CODEX_FEATURES_OFF]);
  // The same system prompt as Claude, as a TOML (JSON-compatible) string.
  const dev = cfg.find((c) => c.startsWith('developer_instructions='));
  assert.equal(JSON.parse(dev.slice('developer_instructions='.length)), SYSTEM_PROMPT);
  assert.equal(a.at(-1), '-');
  // Nothing that widens the sandbox, asks for approval, trusts a project or sets a Windows sandbox.
  const all = a.join(' ');
  for (const bad of ['dangerously', 'workspace-write', 'danger-full-access', '--full-auto', '--trust', 'windows.sandbox', '--approve-for-me', 'default_permissions', '--cd', '--profile']) assert.ok(!all.includes(bad), bad);
});

test('buildCodexArgs: nothing from outside gets in (model/effort checked, paths absolute, one sandbox flag)', () => {
  const last = ABS('sd-out/last.txt');
  for (const opts of [{ model: 'x --sandbox danger-full-access' }, { effort: 'max' }, { effort: 'high" -c x="y' }, { model: '' }]) {
    const a = buildCodexArgs({ ...opts, lastMessageFile: last });
    assert.equal(a.filter((x) => x === '--sandbox').length, 1);
    assert.equal(a[a.indexOf('--sandbox') + 1], 'read-only');
    assert.ok(!a.includes('--model'));
    assert.ok(!a.some((x) => x.startsWith('model_reasoning_effort')));
  }
  assert.throws(() => buildCodexArgs({ lastMessageFile: 'last.txt' }), /absolute/);
  assert.throws(() => buildCodexArgs({}), /absolute/);
  assert.throws(() => buildCodexArgs({ lastMessageFile: last, checkoutDir: 'relative/co' }), /absolute/);
  assert.equal(buildCodexArgs({ lastMessageFile: last }).includes('--add-dir'), false);
});

test('codexEnv: no tokens or API keys (an OPENAI_API_KEY would mean pay-as-you-go), its own CODEX_HOME, no current-folder lookups', () => {
  const home = ABS('sd-codex-home');
  const sep = path.delimiter;
  const env = codexEnv({ PATH: [ABS('bin'), '', '.', 'relative/bin', ABS('bin2')].join(sep), USERPROFILE: 'u', APPDATA: 'a', GH_TOKEN: FAKE_TOKEN, GITHUB_TOKEN: FAKE_TOKEN, OPENAI_API_KEY: 'k', CODEX_API_KEY: 'k', CODEX_HOME: 'C:/elsewhere', ANTHROPIC_API_KEY: 'k', AZURE_OPENAI_API_KEY: 'k', MY_SECRET: 's', RANDOM: 'r' }, { codexHome: home });
  assert.equal(env.USERPROFILE, 'u');
  assert.equal(env.CODEX_HOME, home);
  assert.equal(env.NoDefaultCurrentDirectoryInExePath, '1');
  assert.deepEqual(env.PATH.split(sep), [ABS('bin'), ABS('bin2')]);
  for (const k of ['GH_TOKEN', 'GITHUB_TOKEN', 'OPENAI_API_KEY', 'CODEX_API_KEY', 'ANTHROPIC_API_KEY', 'AZURE_OPENAI_API_KEY', 'MY_SECRET', 'RANDOM']) assert.equal(env[k], undefined, k);
  assert.ok(!JSON.stringify(env).includes(FAKE_TOKEN));
});

// A fake Codex CLI: a node script that records what it got and answers like codex exec --json -o.
function fakeCli(t, body) {
  const dir = tmpDir(t);
  const file = path.join(dir, 'fake-codex.mjs');
  fs.writeFileSync(file, body);
  return { dir, file };
}

test('runCodex: no shell, prompt on stdin, an empty work folder, the -o message read back; tokens never reach it', async (t) => {
  const { file } = fakeCli(t, `
import fs from 'node:fs';
let input = '';
process.stdin.on('data', (d) => { input += d; }).on('end', () => {
  const argv = process.argv.slice(2);
  const out = argv[argv.indexOf('--output-last-message') + 1];
  fs.writeFileSync(out, JSON.stringify({ argv, cwd: process.cwd(), input, files: fs.readdirSync(process.cwd()), env: process.env }));
  const ev = (o) => process.stdout.write(JSON.stringify(o) + String.fromCharCode(10));
  ev({ type: 'thread.started', thread_id: 't' }); ev({ type: 'turn.started' });
  ev({ type: 'item.completed', item: { id: 'i', type: 'agent_message', text: 'x' } });
  ev({ type: 'turn.completed', usage: {} });
});`);
  const work = await emptyWorkDir();
  t.after(() => work.cleanup());
  const outDir = tmpDir(t);
  const lastMessageFile = path.join(outDir, 'last.txt');
  const args = buildCodexArgs({ lastMessageFile, checkoutDir: ABS('sd-co') });
  const env = codexEnv({ ...process.env, GH_TOKEN: FAKE_TOKEN, OPENAI_API_KEY: 'sk-test' }, { codexHome: ABS('sd-home') });
  const r = await runCodex({ file: process.execPath, prefixArgs: [file], args, cwd: work.dir, prompt: 'review this', timeoutMs: 20000, env, lastMessageFile });
  const out = parseCodexOutput({ stdout: r.stdout, lastMessage: r.lastMessage });
  assert.equal(out.ok, true);
  const seen = JSON.parse(out.text);
  assert.deepEqual(seen.argv, args);
  assert.equal(seen.input, 'review this');
  assert.equal(fs.realpathSync(seen.cwd), fs.realpathSync(work.dir));
  assert.deepEqual(seen.files, [], 'the work folder is empty: never the checkout');
  assert.equal(seen.env.CODEX_HOME, ABS('sd-home'));
  assert.equal(seen.env.GH_TOKEN, undefined);
  assert.equal(seen.env.OPENAI_API_KEY, undefined);
  assert.ok(!JSON.stringify(seen).includes(FAKE_TOKEN));
});

test('runCodex: a hung CLI is killed at the timeout; a missing -o file is no message', async (t) => {
  const { file } = fakeCli(t, 'setInterval(() => {}, 1000);');
  const work = await emptyWorkDir();
  t.after(() => work.cleanup());
  const lastMessageFile = path.join(tmpDir(t), 'last.txt');
  const started = Date.now();
  const r = await runCodex({ file: process.execPath, prefixArgs: [file], args: [], cwd: work.dir, prompt: '', timeoutMs: 600, lastMessageFile });
  assert.equal(r.timedOut, true);
  assert.equal(r.lastMessage, null);
  assert.ok(Date.now() - started < 10_000);
});

const ev = (...list) => list.map((e) => JSON.stringify(e)).join('\n');
const MSG = { type: 'item.completed', item: { id: 'i', type: 'agent_message', text: 'review' } };
const DONE = { type: 'turn.completed', usage: {} };
const LIMIT = 'You\u2019ve hit your usage limit. Upgrade to Pro or try again later.';

test('parseCodexOutput: a finished turn plus the -o message is ok; anything else is a fail', () => {
  assert.deepEqual(parseCodexOutput({ stdout: ev({ type: 'thread.started' }, { type: 'turn.started' }, MSG, DONE), lastMessage: 'the review' }), { ok: true, text: 'the review', cost: 0, turns: 1 });
  assert.equal(parseCodexOutput({ stdout: '', lastMessage: 'x' }).ok, false);
  assert.equal(parseCodexOutput({ stdout: 'not json', lastMessage: 'x' }).ok, false);
  assert.equal(parseCodexOutput({ stdout: ev(MSG), lastMessage: 'x' }).ok, false, 'no completed turn');
  assert.equal(parseCodexOutput({ stdout: ev(MSG, DONE), lastMessage: '' }).ok, false, 'no final message');
  assert.equal(parseCodexOutput({ stdout: ev(MSG, DONE, DONE), lastMessage: 'x' }).ok, false, 'two turns');
  const other = parseCodexOutput({ stdout: ev(MSG, { type: 'turn.failed', error: { message: 'stream disconnected' } }) });
  assert.equal(other.ok, false);
  assert.ok(!other.couldntStart);
});

test('parseCodexOutput: a usage limit BEFORE any output is "couldn\'t start"; after output it is a fail', () => {
  const before = parseCodexOutput({ stdout: ev({ type: 'thread.started' }, { type: 'turn.started' }, { type: 'error', message: LIMIT }, { type: 'turn.failed', error: { message: LIMIT } }), lastMessage: '' });
  assert.equal(before.ok, false);
  assert.equal(before.couldntStart, true);
  const after = parseCodexOutput({ stdout: ev({ type: 'turn.started' }, MSG, { type: 'turn.failed', error: { message: LIMIT } }) });
  assert.equal(after.ok, false);
  assert.ok(!after.couldntStart);
  const reasoning = parseCodexOutput({ stdout: ev({ type: 'item.completed', item: { type: 'reasoning', text: '...' } }, { type: 'turn.failed', error: { message: LIMIT } }) });
  assert.ok(!reasoning.couldntStart, 'it had started thinking');
});

test('parseCodexOutput: ANY command, file change or tool call is a fail (ranCommand), even with a good message', () => {
  // The known actions, the tools Codex is still offered (view_image, request_user_input), and any
  // item type not known to be harmless, including one with no type at all (js-spec-idm#97).
  for (const type of ['command_execution', 'file_change', 'mcp_tool_call', 'web_search', 'collab_tool_call', 'view_image', 'request_user_input', 'some_new_tool', undefined, 'Not A Type!']) {
    for (const phase of ['item.started', 'item.updated', 'item.completed']) {
      const r = parseCodexOutput({ stdout: ev({ type: phase, item: { id: 'c', type, status: 'in_progress' } }, MSG, DONE), lastMessage: 'PASS' });
      assert.equal(r.ok, false, `${type} ${phase}`);
      assert.equal(r.ranCommand, true, `${type} ${phase}`);
      assert.match(r.reason, /ran a command or used a tool \((?:[a-z_]+|an unknown item)\)/, `${type} ${phase}`);
    }
  }
  // The item type Codex reports is named only when it is plain lower-case words.
  assert.match(parseCodexOutput({ stdout: ev({ type: 'item.started', item: { type: 'view_image' } }, MSG, DONE), lastMessage: 'PASS' }).reason, /\(view_image\)/);
  assert.match(parseCodexOutput({ stdout: ev({ type: 'item.started', item: { type: '<b>x</b>' } }, MSG, DONE), lastMessage: 'PASS' }).reason, /\(an unknown item\)/);
});

test('parseCodexOutput: talking, thinking, a to-do list or a non-fatal error item never trips the wire (js-spec-idm#97)', () => {
  assert.deepEqual([...HARMLESS_ITEMS].sort(), ['agent_message', 'error', 'reasoning', 'todo_list']);
  const items = [...HARMLESS_ITEMS].map((type) => ({ type: 'item.completed', item: { id: type, type, text: 'x' } }));
  const r = parseCodexOutput({ stdout: ev({ type: 'turn.started' }, ...items, MSG, DONE), lastMessage: 'the review' });
  assert.equal(r.ok, true);
  assert.ok(!r.ranCommand);
});

test('parseCodexOutput: a top-level error is a fail only when no turn completes after it (js-spec-idm#97)', () => {
  // A retried request: an error, then the turn completes. The review counts.
  const retried = parseCodexOutput({ stdout: ev({ type: 'turn.started' }, { type: 'error', message: 'Reconnecting... 1/5' }, MSG, DONE), lastMessage: 'the review' });
  assert.deepEqual(retried, { ok: true, text: 'the review', cost: 0, turns: 1 });
  // An error and no completed turn: a fail, with the error's words.
  const stopped = parseCodexOutput({ stdout: ev({ type: 'turn.started' }, MSG, { type: 'error', message: 'stream disconnected' }), lastMessage: 'the review' });
  assert.equal(stopped.ok, false);
  assert.match(stopped.reason, /stream disconnected/);
  // An error AFTER the completed turn: nothing completed after it, so a fail.
  const late = parseCodexOutput({ stdout: ev({ type: 'turn.started' }, MSG, DONE, { type: 'error', message: 'late trouble' }), lastMessage: 'the review' });
  assert.equal(late.ok, false);
  assert.match(late.reason, /late trouble/);
  // A failed turn is always a fail, even with a completed one after it, and an error before it is the reason.
  const failed = parseCodexOutput({ stdout: ev({ type: 'turn.started' }, { type: 'error', message: 'first' }, { type: 'turn.failed', error: { message: 'second' } }, MSG, DONE), lastMessage: 'the review' });
  assert.equal(failed.ok, false);
  assert.match(failed.reason, /first/);
  // A usage limit reported as an error, retried and completed, isn't "couldn't start".
  const limitRetried = parseCodexOutput({ stdout: ev({ type: 'turn.started' }, { type: 'error', message: LIMIT }, MSG, DONE), lastMessage: 'the review' });
  assert.equal(limitRetried.ok, true);
  assert.ok(!limitRetried.couldntStart);
  // A usage limit as an error with no turn at all is still "couldn't start".
  const limitOnly = parseCodexOutput({ stdout: ev({ type: 'turn.started' }, { type: 'error', message: LIMIT }), lastMessage: '' });
  assert.equal(limitOnly.ok, false);
  assert.equal(limitOnly.couldntStart, true);
});

// Planted programs: the Windows lookup under codexEnv (NoDefaultCurrentDirectoryInExePath=1,
// absolute PATH entries only; asserted above) is a manual check in the README, because proving it
// needs a shell (cmd.exe), and tests here never run one.
