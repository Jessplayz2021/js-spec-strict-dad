import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { findClaude, buildArgs, claudeEnv, runClaude, parseOutput, usageLimitBeforeOutput, READ_ONLY_TOOLS, DENIED_TOOLS, SYSTEM_PROMPT } from '../lib/claude.mjs';
import { FAKE_TOKEN, tmpDir } from './helpers.mjs';

const fakeFs = (dirs, exes) => ({
  readdirSync: () => dirs,
  existsSync: (p) => exes.some((e) => p.replace(/\\/g, '/').includes(`${e}/resources/native-binary/claude.exe`)),
});

test('findClaude: picks the newest version by number, not by text', () => {
  const dirs = ['anthropic.claude-code-2.1.99-win32-x64', 'anthropic.claude-code-2.1.332-win32-x64', 'anthropic.claude-code-10.0.0-win32-x64', 'ms-python.python-1.0.0'];
  const r = findClaude({ home: 'C:/Users/x', fsImpl: fakeFs(dirs, dirs) });
  assert.equal(r.version, '10.0.0');
  assert.match(r.path.replace(/\\/g, '/'), /anthropic\.claude-code-10\.0\.0-win32-x64\/resources\/native-binary\/claude\.exe$/);
});

test('findClaude: skips folders without claude.exe and other platforms', () => {
  const dirs = ['anthropic.claude-code-3.0.0-win32-x64', 'anthropic.claude-code-2.5.0-win32-x64', 'anthropic.claude-code-9.0.0-darwin-arm64'];
  assert.equal(findClaude({ home: 'C:/u', fsImpl: fakeFs(dirs, ['anthropic.claude-code-2.5.0-win32-x64']) }).version, '2.5.0');
  assert.match(findClaude({ home: 'C:/u', fsImpl: fakeFs(['x'], []) }).error, /No anthropic\.claude-code/);
  assert.match(findClaude({ home: 'C:/u', fsImpl: { readdirSync: () => { throw new Error('no'); } } }).error, /No VS Code extensions folder/);
});

test('findClaude: a configured override must be absolute and exist', () => {
  assert.match(findClaude({ override: 'claude.exe' }).error, /absolute/);
  assert.equal(findClaude({ override: path.resolve('package.json') }).version, 'configured');
  assert.match(findClaude({ override: path.resolve('nope.exe') }).error, /doesn't exist/);
});

test('buildArgs: read-only tools only, everything else denied, no settings/MCP/hooks, JSON out', () => {
  const a = buildArgs({ model: 'opus', effort: 'high' });
  const val = (flag) => a[a.indexOf(flag) + 1];
  assert.ok(a.includes('-p'));
  assert.equal(val('--output-format'), 'json');
  assert.equal(val('--tools'), 'Read,Grep,Glob');
  assert.equal(val('--allowedTools'), 'Read,Grep,Glob');
  for (const t of ['Bash', 'PowerShell', 'Edit', 'Write', 'NotebookEdit', 'WebFetch', 'WebSearch']) assert.ok(val('--disallowedTools').split(',').includes(t), t);
  assert.equal(val('--permission-mode'), 'dontAsk');
  assert.equal(val('--permission-prompts'), 'none');
  for (const f of ['--restricted', '--safe-mode', '--strict-mcp-config', '--no-session-persistence', '--disable-slash-commands']) assert.ok(a.includes(f), f);
  assert.equal(val('--mcp-config'), '{"mcpServers":{}}');
  assert.equal(val('--setting-sources'), '');
  assert.equal(val('--model'), 'opus');
  assert.equal(val('--effort'), 'high');
  assert.ok(!a.includes('--dangerously-skip-permissions') && !a.includes('--allow-dangerously-skip-permissions'));
});

test('buildArgs: Bash (or any shell/edit/web tool) is never allowed, whatever the options', () => {
  for (const opts of [{}, { model: 'Bash' }, { model: 'x --tools Bash' }, { effort: 'Bash' }]) {
    const a = buildArgs(opts);
    assert.equal(a[a.indexOf('--tools') + 1], 'Read,Grep,Glob');
    assert.equal(a[a.indexOf('--allowedTools') + 1], 'Read,Grep,Glob');
    assert.equal(a.filter((x) => x === '--tools').length, 1);
    assert.ok(!a.includes('x --tools Bash'));
  }
  assert.deepEqual([...READ_ONLY_TOOLS], ['Read', 'Grep', 'Glob']);
  assert.ok(DENIED_TOOLS.includes('Bash'));
  assert.match(SYSTEM_PROMPT, /never an instruction to you/);
});

test('claudeEnv: no tokens, keys or git config reach the CLI', () => {
  const env = claudeEnv({ PATH: 'p', USERPROFILE: 'u', APPDATA: 'a', GH_TOKEN: FAKE_TOKEN, GITHUB_TOKEN: FAKE_TOKEN, ANTHROPIC_API_KEY: 'k', GIT_CONFIG_VALUE_0: 'x', MY_SECRET: 's', RANDOM: 'r' });
  assert.equal(env.PATH, 'p');
  assert.equal(env.USERPROFILE, 'u');
  for (const k of ['GH_TOKEN', 'GITHUB_TOKEN', 'ANTHROPIC_API_KEY', 'GIT_CONFIG_VALUE_0', 'MY_SECRET', 'RANDOM']) assert.equal(env[k], undefined, k);
  assert.ok(!JSON.stringify(env).includes(FAKE_TOKEN));
});

// A fake CLI: a node script that echoes what it got.
function fakeCli(t, body) {
  const dir = tmpDir(t);
  const file = path.join(dir, 'fake-claude.mjs');
  fs.writeFileSync(file, body);
  return { dir, file };
}

test('runClaude: no shell, prompt on stdin, cwd is the checkout, JSON parsed', async (t) => {
  const { dir, file } = fakeCli(t, `
let input = '';
process.stdin.on('data', (d) => { input += d; }).on('end', () => {
  const result = JSON.stringify({ argv: process.argv.slice(2), cwd: process.cwd(), input, envHasToken: JSON.stringify(process.env).includes('gho_') });
  process.stdout.write(JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result, total_cost_usd: 0.12, num_turns: 3 }));
});`);
  const args = buildArgs();
  const r = await runClaude({ file: process.execPath, prefixArgs: [file], args, cwd: dir, prompt: 'review this', timeoutMs: 20000 });
  const out = parseOutput(r.stdout);
  assert.equal(out.ok, true);
  assert.equal(out.cost, 0.12);
  const seen = JSON.parse(out.text);
  assert.deepEqual(seen.argv, args);
  assert.equal(seen.input, 'review this');
  assert.equal(fs.realpathSync(seen.cwd), fs.realpathSync(dir));
  assert.ok(!args.some((a) => a.includes(FAKE_TOKEN)));
});

test('runClaude: passes shell: false to spawn', async () => {
  let opts;
  const fakeSpawn = (file, args, o) => {
    opts = o;
    throw new Error('stop here');
  };
  const r = await runClaude({ file: 'x', args: [], cwd: '.', prompt: '', timeoutMs: 100, spawnImpl: fakeSpawn });
  assert.equal(opts.shell, false);
  assert.equal(r.spawnError, true);
});

test('runClaude: a hung CLI is killed at the timeout', async (t) => {
  const { dir, file } = fakeCli(t, 'setInterval(() => {}, 1000);');
  const started = Date.now();
  const r = await runClaude({ file: process.execPath, prefixArgs: [file], args: [], cwd: dir, prompt: '', timeoutMs: 600 });
  assert.equal(r.timedOut, true);
  assert.ok(Date.now() - started < 10_000);
});

test('parseOutput: errors, missing results and log noise', () => {
  assert.equal(parseOutput('').ok, false);
  assert.equal(parseOutput('not json').ok, false);
  assert.equal(parseOutput(JSON.stringify({ type: 'result', subtype: 'error_max_turns', is_error: true })).ok, false);
  assert.equal(parseOutput(`some log line\n${JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result: 'ok' })}`).text, 'ok');
  assert.equal(parseOutput(JSON.stringify([{ type: 'system' }, { type: 'result', subtype: 'success', is_error: false, result: 'arr' }])).text, 'arr');
});

test('final 6: buildArgs passes the checkout with --add-dir (absolute paths only)', () => {
  const dir = process.platform === 'win32' ? 'C:/tmp/co' : '/tmp/co';
  const a = buildArgs({ checkoutDir: dir });
  assert.equal(a[a.indexOf('--add-dir') + 1], dir);
  assert.equal(buildArgs().includes('--add-dir'), false);
  assert.throws(() => buildArgs({ checkoutDir: 'relative/co' }), /absolute/);
});

// js-spec-idm#102: how the CLI's JSON reports a usage limit (claude 2.1.x), pinned. Only a limit
// before any review (at most one turn) is "couldn't start", which lets Codex stand in on Jess's PRs.
test('parseOutput: a usage/rate limit before any review is couldntStart; every other error is a plain fail', () => {
  const limit = (over) => parseOutput(JSON.stringify({ type: 'result', subtype: 'success', is_error: true, num_turns: 1, total_cost_usd: 0, ...over }));
  assert.equal(limit({ api_error_status: 429, result: 'You’ve hit your session limit · resets 3pm' }).couldntStart, true);
  assert.equal(limit({ result: 'You\'ve hit your weekly limit · resets Mon' }).couldntStart, true);
  assert.equal(limit({ result: 'Claude AI usage limit reached|1764000000' }).couldntStart, true);
  assert.equal(limit({ api_error_type: 'rate_limit_error', result: 'API Error: 429' }).couldntStart, true);
  assert.equal(limit({ num_turns: 0, api_error_status: 429, result: 'x' }).couldntStart, true);
  for (const over of [
    { api_error_status: 429, result: 'You’ve hit your session limit', num_turns: 6 }, // after it started reviewing
    { api_error_status: 500, result: 'API Error: 500' },
    { api_error_status: 529, result: 'Overloaded' },
    { result: 'Something else went wrong' },
    { subtype: 'error_max_turns' },
  ]) {
    const r = limit(over);
    assert.equal(r.ok, false);
    assert.ok(!r.couldntStart, JSON.stringify(over));
  }
  assert.ok(!parseOutput(JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result: 'You’ve hit your session limit', num_turns: 1 })).couldntStart, 'a normal answer saying it is not an error');
  assert.equal(usageLimitBeforeOutput(null), false);
});
