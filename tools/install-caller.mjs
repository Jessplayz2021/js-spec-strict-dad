// Prepares the tiny caller workflow for one JS Spec repo. Never pushes, never opens a PR.
//
//   node tools/install-caller.mjs js-spec-hub
//       prints .github/workflows/strict-dad.yml for that repo
//   node tools/install-caller.mjs js-spec-hub --write "C:\path\to\local\js-spec-hub"
//       writes it into that local checkout (which must be a git checkout of that repo), so you
//       can commit it on a branch and open the PR yourself
//   options: --windows   run the tests job on windows-latest (Windows minutes count double)
//            --ref <ref> call the pipeline at another ref of js-spec-strict-dad (default main)

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const OWNER = 'Jessplayz2021';
const REPO_NAME = /^(?:js-spec-[A-Za-z0-9._-]+|JSspec-portfolio)$/;
const REF = /^[A-Za-z0-9._/-]{1,100}$/;
export const CALLER_PATH = '.github/workflows/strict-dad.yml';

export function callerYaml({ windows = false, ref = 'main' } = {}) {
  if (!REF.test(ref) || ref.includes('..')) throw new Error(`Bad ref "${ref}".`);
  let text = fs.readFileSync(path.join(ROOT, 'templates', 'caller.yml'), 'utf8');
  text = text.replace('/.github/workflows/strict-dad.yml@main', `/.github/workflows/strict-dad.yml@${ref}`);
  if (windows) text = `${text.trimEnd()}\n    with:\n      tests-runs-on: windows-latest\n`;
  return text;
}

/** owner/name from a git remote URL, or null. */
export function remoteRepo(url) {
  const m = /github\.com[/:]([^/]+)\/([^/]+?)(?:\.git)?\/?$/.exec(String(url).trim());
  return m ? `${m[1]}/${m[2]}` : null;
}

export function parseArgs(argv) {
  const opts = { repo: null, write: null, windows: false, ref: 'main' };
  for (let k = 0; k < argv.length; k += 1) {
    const a = argv[k];
    if (a === '--write') { opts.write = argv[k + 1]; k += 1; } else if (a === '--ref') { opts.ref = argv[k + 1]; k += 1; } else if (a === '--windows') opts.windows = true;
    else if (!a.startsWith('--') && !opts.repo) opts.repo = a;
    else throw new Error(`Unknown option ${a}`);
  }
  if (!opts.repo) throw new Error('Name the repo, for example: node tools/install-caller.mjs js-spec-hub');
  const name = opts.repo.replace(new RegExp(`^${OWNER}/`, 'i'), '');
  if (!REPO_NAME.test(name)) throw new Error(`"${opts.repo}" isn't a JS Spec repo (js-spec-* or JSspec-portfolio owned by ${OWNER}).`);
  opts.repo = name;
  return opts;
}

export function install(opts, { git = (args) => execFileSync('git', args, { encoding: 'utf8', windowsHide: true }).trim(), log = console.log } = {}) {
  const yaml = callerYaml(opts);
  if (!opts.write) {
    log(yaml);
    return { wrote: null };
  }
  const dir = path.resolve(opts.write);
  let origin;
  try { origin = git(['-C', dir, 'remote', 'get-url', 'origin']); } catch { throw new Error(`${dir} isn't a git checkout with an origin remote.`); }
  const found = remoteRepo(origin);
  if (!found || found.toLowerCase() !== `${OWNER}/${opts.repo}`.toLowerCase()) throw new Error(`${dir} is a checkout of ${found ?? 'something else'}, not ${OWNER}/${opts.repo}.`);
  const file = path.join(dir, ...CALLER_PATH.split('/'));
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, yaml);
  log(`Wrote ${file}.`);
  log('Next: commit it on a branch, push, and open a PR. That PR touches .github/, so');
  log('strict-dad/security fails on purpose ("changes its own checks"): Jess overrides it in IDM.');
  return { wrote: file };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    install(parseArgs(process.argv.slice(2)));
  } catch (err) {
    console.error(err.message);
    process.exitCode = 1;
  }
}
