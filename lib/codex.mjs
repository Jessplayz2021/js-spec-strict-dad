// Running the Codex CLI that ships with the ChatGPT VS Code extension, headless, as Strict Dad's
// second reviewer (js-spec-idm#102). The same shape as lib/claude.mjs:
//
//   findCodex()        the newest %USERPROFILE%\.vscode\extensions\openai.chatgpt-<v>-win32-x64
//                      \bin\windows-x86_64\codex.exe, or the path in config.codexPath
//   checkCodexHome()   the reviewer's own CODEX_HOME: absolute, there, and without AGENTS.md or
//                      AGENTS.override.md (Codex puts <CODEX_HOME>\AGENTS.md in every prompt;
//                      project_doc_max_bytes=0 does NOT stop that, only another home does)
//   buildCodexArgs()   the exact argv (every flag checked against `codex exec --help` on 0.173):
//                      exec, read-only sandbox, approval never, --ephemeral, --ignore-user-config,
//                      --ignore-rules, no project docs, no skills, no MCP servers, no plugins, apps,
//                      hooks, memories, web search or other agents, the last message to a file,
//                      JSON events on stdout, the checkout through --add-dir, prompt on stdin
//   codexEnv()         a trimmed environment: no tokens, no API keys (an OPENAI_API_KEY would
//                      switch it to pay-as-you-go), CODEX_HOME set to the reviewer's own home
//   runCodex()         runClaude's runner (no shell, stdin prompt, process-tree kill, output cap),
//                      then reads the last-message file
//   parseCodexOutput() the JSON events + last message -> { ok, text, cost, turns, reason }, and
//                      whether it couldn't start (a usage limit before any output) or ran a command
//
// Commands: Codex reads files by running commands, which Claude's reviewer never does. On Windows
// with these flags Codex refuses every command ("blocked by policy": read-only, approval never, and
// no windows.sandbox configured, which --ignore-user-config guarantees), so it reviews from the diff
// in the prompt. That was checked against the real CLI with planted git/rg/node/cmd/powershell
// programs (see the README). If a future Codex runs a command anyway, its JSON events show it and
// parseCodexOutput() reports `ranCommand`: the review is a FAIL and Codex is switched off until
// Strict Dad restarts (lib/reviewer.mjs). Never set windows.sandbox for the reviewer: the
// "unelevated" sandbox on this PC let a command reach the network, delete a checkout file and run a
// planted program through cmd.exe.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { SYSTEM_PROMPT, runClaude } from './claude.mjs';

const EXT_DIR = /^openai\.chatgpt-(\d+)\.(\d+)\.(\d+)-win32-x64$/;
const EXE_PARTS = ['bin', 'windows-x86_64', 'codex.exe'];
/** Features switched off for every run (all names checked with `codex features list`). */
export const CODEX_FEATURES_OFF = Object.freeze([
  'apps', 'plugins', 'remote_plugin', 'hooks', 'memories', 'multi_agent', 'image_generation', 'browser_use',
  'browser_use_external', 'computer_use', 'in_app_browser', 'goals', 'tool_suggest', 'skill_search',
  'skill_mcp_dependency_install', 'shell_snapshot',
]);
export const CODEX_EFFORTS = Object.freeze(['minimal', 'low', 'medium', 'high', 'xhigh']);
export const LAST_MESSAGE_MAX = 400_000;

/** Newest bundled codex.exe, or the configured override. -> { path, version } | { error } */
export function findCodex({ override = '', home = os.homedir(), fsImpl = fs } = {}) {
  if (override) {
    if (!path.isAbsolute(override)) return { error: `codexPath must be an absolute path (got "${override}").` };
    return fsImpl.existsSync(override) ? { path: override, version: 'configured' } : { error: `codexPath ${override} doesn't exist.` };
  }
  const dir = path.join(home, '.vscode', 'extensions');
  let names = [];
  try { names = fsImpl.readdirSync(dir); } catch { return { error: `No VS Code extensions folder at ${dir}. Install the ChatGPT (Codex) extension, or set codexPath in config.json.` }; }
  const found = names
    .map((n) => ({ n, m: EXT_DIR.exec(n) }))
    .filter((x) => x.m)
    .map((x) => ({ name: x.n, v: x.m.slice(1, 4).map(Number) }))
    .sort((a, b) => b.v[0] - a.v[0] || b.v[1] - a.v[1] || b.v[2] - a.v[2]);
  for (const f of found) {
    const exe = path.join(dir, f.name, ...EXE_PARTS);
    if (fsImpl.existsSync(exe)) return { path: exe, version: f.v.join('.') };
  }
  return { error: `No openai.chatgpt-*-win32-x64 extension with bin\\windows-x86_64\\codex.exe under ${dir}. Install or update the ChatGPT extension, or set codexPath in config.json.` };
}

/**
 * The reviewer's CODEX_HOME must be absolute, exist, and hold no global instructions file: Codex
 * reads <CODEX_HOME>\AGENTS.md (or AGENTS.override.md) into every prompt. -> { ok } | { error }
 */
export function checkCodexHome(home, { fsImpl = fs, userHome = os.homedir() } = {}) {
  if (typeof home !== 'string' || !home || !path.isAbsolute(home)) return { error: 'codexHome isn\'t set (an absolute path to a Codex home of its own).' };
  if (path.resolve(home).toLowerCase() === path.resolve(userHome, '.codex').toLowerCase()) return { error: 'codexHome must not be your normal %USERPROFILE%\\.codex (its AGENTS.md, skills and settings would reach the reviewer).' };
  try { if (!fsImpl.statSync(home).isDirectory()) return { error: `codexHome ${home} isn't a folder.` }; } catch { return { error: `codexHome ${home} doesn't exist.` }; }
  for (const f of ['AGENTS.md', 'AGENTS.override.md']) {
    if (fsImpl.existsSync(path.join(home, f))) return { error: `codexHome has ${f}; Codex would put it in every review prompt. Remove it.` };
  }
  return { ok: true };
}

const tomlString = (s) => JSON.stringify(String(s)); // a JSON string is a valid TOML basic string

/** The exact arguments. Nothing in here comes from the pull request. */
export function buildCodexArgs({ model = '', effort = '', checkoutDir = '', lastMessageFile } = {}) {
  if (typeof lastMessageFile !== 'string' || !path.isAbsolute(lastMessageFile) || /[\r\n\0]/.test(lastMessageFile)) throw new Error('The last-message file must be an absolute path.');
  const args = [
    'exec',
    '--ephemeral',
    '--ignore-user-config',
    '--ignore-rules',
    '--skip-git-repo-check',
    '--sandbox', 'read-only',
    '--color', 'never',
    '--json',
    '--output-last-message', lastMessageFile,
    '-c', 'approval_policy="never"',
    '-c', 'project_doc_max_bytes=0',
    '-c', 'allow_login_shell=false',
    '-c', 'skills.include_instructions=false',
    '-c', 'skills.bundled.enabled=false',
    '-c', 'web_search="disabled"',
    '-c', 'mcp_servers={}',
    ...CODEX_FEATURES_OFF.flatMap((f) => ['--disable', f]),
    '-c', `developer_instructions=${tomlString(SYSTEM_PROMPT)}`,
  ];
  if (checkoutDir) {
    if (typeof checkoutDir !== 'string' || !path.isAbsolute(checkoutDir) || /[\r\n\0]/.test(checkoutDir)) throw new Error('The checkout folder must be an absolute path.');
    args.push('--add-dir', checkoutDir);
  }
  if (model && /^[A-Za-z0-9._-]{1,60}$/.test(model)) args.push('--model', model);
  if (effort && CODEX_EFFORTS.includes(effort)) args.push('-c', `model_reasoning_effort="${effort}"`);
  args.push('-'); // the prompt comes on stdin
  return args;
}

// Only what the CLI needs to find its own ChatGPT login and temp folders. No GitHub tokens, no API
// keys, nothing from the user's own Codex setup (CODEX_* is dropped; CODEX_HOME is set below).
const ENV_KEEP = /^(?:SystemRoot|SYSTEMROOT|windir|PATH|Path|PATHEXT|ComSpec|USERPROFILE|HOMEDRIVE|HOMEPATH|APPDATA|LOCALAPPDATA|TEMP|TMP|USERNAME|USERDOMAIN|COMPUTERNAME|ProgramData|ProgramFiles|ProgramFiles\(x86\)|ProgramW6432|CommonProgramFiles|NUMBER_OF_PROCESSORS|PROCESSOR_ARCHITECTURE|OS|LANG|LC_ALL)$/;
const ENV_DROP = /TOKEN|SECRET|PASSWORD|API_KEY|APIKEY|CREDENTIAL|^GIT_|^GH_|^GITHUB_|^ANTHROPIC_|^OPENAI_|^CODEX_|^AZURE_/i;

export function codexEnv(env = process.env, { codexHome = '' } = {}) {
  const out = {};
  for (const [k, v] of Object.entries(env)) if (ENV_KEEP.test(k) && !ENV_DROP.test(k)) out[k] = v;
  // PATH keeps absolute folders only: an empty or relative entry would mean "the current folder".
  for (const k of ['PATH', 'Path']) {
    if (typeof out[k] === 'string') out[k] = out[k].split(path.delimiter).filter((p) => p && path.isAbsolute(p)).join(path.delimiter);
  }
  out.CODEX_HOME = codexHome;
  // Windows: cmd.exe and CreateProcess never look in the current folder for a bare program name.
  out.NoDefaultCurrentDirectoryInExePath = '1';
  return out;
}

/** Runs the CLI (lib/claude.mjs's runner), then reads the last message. -> runner result + { lastMessage } */
export async function runCodex({ lastMessageFile, run = runClaude, ...opts }) {
  const res = await run(opts);
  let lastMessage = null;
  try {
    const st = fs.statSync(lastMessageFile);
    lastMessage = st.size > LAST_MESSAGE_MAX ? null : fs.readFileSync(lastMessageFile, 'utf8');
  } catch { lastMessage = null; }
  return { ...res, lastMessage };
}

// "You've hit your usage limit" (seen with Codex 0.173 for a usage_limit_reached answer), and the
// rate-limit wordings. Only counts before ANY review output.
const LIMIT_WORDS = /usage limit|rate limit|too many requests/i;
const OUTPUT_ITEMS = new Set(['agent_message', 'reasoning', 'command_execution', 'file_change', 'mcp_tool_call', 'web_search', 'todo_list', 'collab_tool_call']);
/**
 * Item types known to be harmless: Codex talking, thinking, keeping its to-do list, or reporting a
 * non-fatal error. ANY other item type means it did something besides talking (it must never: see
 * the top), whether it's a known action (command_execution, file_change, mcp_tool_call, web_search,
 * collab_tool_call) or a tool a newer Codex adds (view_image and request_user_input are still
 * offered to it). A new harmless type is added here only once it's checked (js-spec-idm#97).
 */
export const HARMLESS_ITEMS = Object.freeze(new Set(['agent_message', 'reasoning', 'todo_list', 'error']));

/**
 * --json events + the --output-last-message text -> { ok, text, cost, turns, reason } plus
 * couldntStart (a usage/rate limit before any review output) and ranCommand (it ran a command,
 * changed a file, used a tool, or did anything else not known to be harmless: never expected,
 * always a fail). A top-level `error` event is a failure only when no turn completes after it (a
 * retried request reports an error, then completes); a `turn.failed` always is.
 */
export function parseCodexOutput({ stdout = '', lastMessage = null } = {}) {
  const events = [];
  for (const line of String(stdout ?? '').split('\n')) {
    const t = line.trim();
    if (!t.startsWith('{')) continue;
    try { const o = JSON.parse(t); if (o && typeof o === 'object') events.push(o); } catch { /* not an event */ }
  }
  let output = false;
  let ranCommand = null;
  let completed = 0;
  let failure = null;
  // A top-level error event that no completed turn has followed yet.
  let pendingError = null;
  let messages = 0;
  for (const e of events) {
    const item = e.item && typeof e.item === 'object' ? e.item : null;
    if (item && !HARMLESS_ITEMS.has(item.type) && !ranCommand) ranCommand = typeof item.type === 'string' && /^[a-z_]{1,40}$/.test(item.type) ? item.type : 'an unknown item';
    if (item && OUTPUT_ITEMS.has(item.type)) output = true;
    if (item && item.type === 'agent_message' && e.type === 'item.completed') messages += 1;
    if (e.type === 'turn.completed') { completed += 1; pendingError = null; }
    const msg = () => String(e.error?.message ?? e.message ?? 'error');
    // A failed turn counts, and so does an error before it that no completed turn followed.
    if (e.type === 'turn.failed' && !failure) failure = pendingError ?? { msg: msg(), beforeOutput: !output };
    if (e.type === 'error' && !pendingError) pendingError = { msg: msg(), beforeOutput: !output };
  }
  failure ??= pendingError;
  if (ranCommand) return { ok: false, ranCommand: true, reason: `Codex ran a command or used a tool (${ranCommand}), which its read-only setup should have refused.` };
  if (failure) {
    const limit = LIMIT_WORDS.test(failure.msg);
    return { ok: false, couldntStart: limit && failure.beforeOutput && !completed, reason: limit ? 'Codex reported a usage or rate limit.' : `The review didn't finish (${failure.msg.replace(/\s+/g, ' ').slice(0, 80)}).` };
  }
  if (!events.length) return { ok: false, reason: 'The CLI gave no JSON events.' };
  if (completed !== 1) return { ok: false, reason: 'The review didn\'t finish (no completed turn).' };
  if (typeof lastMessage !== 'string' || !lastMessage.trim()) return { ok: false, reason: 'The CLI wrote no final message.' };
  return { ok: true, text: lastMessage, cost: 0, turns: messages };
}
