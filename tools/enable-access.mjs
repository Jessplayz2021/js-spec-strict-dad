// Lets Jess's other private repos use this repo's reusable workflow.
//
// A reusable workflow in a private repo can only be called from other repos when the repo's
// Settings > Actions > General > "Access" is set to "Accessible from repositories owned by the
// user 'Jessplayz2021'". This sets exactly that, through the GitHub CLI you're already logged
// in with. Dry run unless you add --apply.
//
//   node tools/enable-access.mjs            show the current setting and the command it would run
//   node tools/enable-access.mjs --apply    change it

import { execFile } from 'node:child_process';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const REPO = 'Jessplayz2021/js-spec-strict-dad';
export const ENDPOINT = `repos/${REPO}/actions/permissions/access`;
export const APPLY_ARGS = Object.freeze(['api', '-X', 'PUT', ENDPOINT, '-f', 'access_level=user']);
export const READ_ARGS = Object.freeze(['api', ENDPOINT, '--jq', '.access_level']);

const runGh = (args) => new Promise((resolve) => {
  execFile(process.env.GH_PATH || 'gh', args, { windowsHide: true, timeout: 30000, encoding: 'utf8' }, (err, stdout = '', stderr = '') => resolve({ ok: !err, stdout: String(stdout).trim(), stderr: String(stderr).trim() }));
});

export async function enableAccess({ apply = false, gh = runGh, log = console.log } = {}) {
  const now = await gh([...READ_ARGS]);
  if (!now.ok) {
    log(`Couldn't read the setting: ${now.stderr.split('\n')[0] || 'gh failed'}. Is the GitHub CLI logged in (gh auth status)?`);
    return { ok: false };
  }
  log(`Current access level for ${REPO}: ${now.stdout || '(unknown)'}`);
  if (now.stdout === 'user') {
    log('Already "user": your other repos can call the Strict Dad workflow. Nothing to do.');
    return { ok: true, changed: false };
  }
  log(`Command: gh ${APPLY_ARGS.join(' ')}`);
  if (!apply) {
    log('Dry run: nothing changed. Run again with --apply to change it.');
    return { ok: true, changed: false, dryRun: true };
  }
  const r = await gh([...APPLY_ARGS]);
  if (!r.ok) {
    log(`GitHub refused: ${r.stderr.split('\n')[0] || 'gh failed'}`);
    return { ok: false };
  }
  const after = await gh([...READ_ARGS]);
  log(`Done. Access level is now: ${after.stdout || '(unknown)'}`);
  return { ok: after.stdout === 'user', changed: true };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  enableAccess({ apply: process.argv.includes('--apply') }).then((r) => { process.exitCode = r.ok ? 0 : 1; });
}
