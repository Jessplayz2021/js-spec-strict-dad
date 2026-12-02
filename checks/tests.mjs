// JS SPEC // STRICT DAD - helpers for the `strict-dad/tests` job.
//
// Self-contained (Node built-ins only) and embedded in the reusable workflow like security.mjs.
// Both commands run BEFORE any code from the pull request does, and neither runs PR code:
//
//   node tests.mjs plan   [--repo <dir>] [--node <override>] [--output <file>]
//       Decides the Node version (package.json engines.node, else 26), whether to `npm ci`
//       (only when package-lock.json pins at least one package) and whether there's an
//       `npm test` to run. Writes node-version / install / test to the step outputs.
//   node tests.mjs syntax [--repo <dir>]
//       `node --check` on every tracked .js/.mjs/.cjs file (node --check parses, never runs).

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const DEFAULT_NODE = '26';
// What setup-node accepts as a version spec, and nothing that could mean anything else.
const NODE_SPEC = /^[0-9xX.*<>=^~ |-]{1,40}$/;
const NPM_DEFAULT_TEST = /no test specified/;

export function nodeVersion(pkg, override = '') {
  const o = String(override || '').trim();
  if (o) return NODE_SPEC.test(o) && /\d/.test(o) ? o : DEFAULT_NODE;
  const spec = pkg && pkg.engines && typeof pkg.engines.node === 'string' ? pkg.engines.node.trim() : '';
  return spec && NODE_SPEC.test(spec) && /\d/.test(spec) ? spec : DEFAULT_NODE;
}

export function plan({ repo = '.', override = '' } = {}) {
  let pkg = null;
  try { pkg = JSON.parse(fs.readFileSync(path.join(repo, 'package.json'), 'utf8')); } catch { pkg = null; }
  let install = 'none';
  try {
    const lock = JSON.parse(fs.readFileSync(path.join(repo, 'package-lock.json'), 'utf8'));
    const pinned = Object.keys((lock && lock.packages) || {}).filter((k) => k !== '');
    const old = Object.keys((lock && lock.dependencies) || {});
    if (pinned.length || old.length) install = 'ci';
  } catch { /* no lockfile, or not JSON: the security check reports that */ }
  const t = pkg && pkg.scripts && typeof pkg.scripts.test === 'string' ? pkg.scripts.test : '';
  return { nodeVersion: nodeVersion(pkg, override), install, test: t && !NPM_DEFAULT_TEST.test(t) ? 'yes' : 'no' };
}

export function trackedScripts(repo = '.') {
  const out = execFileSync('git', ['-C', repo, '-c', 'core.quotePath=false', 'ls-files', '-z', '--', '*.js', '*.mjs', '*.cjs'], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, windowsHide: true });
  return out.split('\0').filter((f) => f && !/(?:^|\/)node_modules\//.test(f));
}

export function syntax({ repo = '.', files = trackedScripts(repo), nodePath = process.execPath, log = (s) => process.stdout.write(`${s}\n`) } = {}) {
  const bad = [];
  for (const f of files) {
    try {
      execFileSync(nodePath, ['--check', path.join(repo, f)], { stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true, timeout: 60000 });
    } catch (err) {
      const first = String(err.stderr || err.message).split('\n').find((l) => /Error/.test(l)) || 'syntax error';
      bad.push({ file: f, error: first.slice(0, 200) });
    }
  }
  const clean = (s) => String(s).replace(/[\u0000-\u001f\u007f]/g, '?');
  log(`node --check: ${files.length} file(s), ${bad.length} with syntax errors.`);
  for (const b of bad) log(`  ${clean(b.file)}: ${clean(b.error)}`);
  return { checked: files.length, bad };
}

export function main(argv = process.argv.slice(2), env = process.env) {
  const [cmd, ...rest] = argv;
  const opts = {};
  for (let k = 0; k < rest.length; k += 2) opts[String(rest[k]).replace(/^--/, '')] = rest[k + 1];
  const repo = path.resolve(opts.repo || '.');
  if (cmd === 'plan') {
    const p = plan({ repo, override: opts.node || '' });
    process.stdout.write(`Node ${p.nodeVersion}, install: ${p.install}, npm test: ${p.test}\n`);
    if (opts.output) fs.appendFileSync(opts.output, `node-version=${p.nodeVersion}\ninstall=${p.install}\ntest=${p.test}\n`);
    return 0;
  }
  if (cmd === 'syntax') {
    // Paths come from the PR: keep workflow commands switched off while printing them.
    const stop = `strict-dad-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    if (env.GITHUB_ACTIONS === 'true') process.stdout.write(`::stop-commands::${stop}\n`);
    const r = syntax({ repo });
    if (env.GITHUB_ACTIONS === 'true') process.stdout.write(`::${stop}::\n`);
    return r.bad.length ? 1 : 0;
  }
  process.stdout.write('Usage: node tests.mjs plan|syntax [--repo dir] [--node spec] [--output file]\n');
  return 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  process.exitCode = main();
}
