import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { callerYaml, parseArgs, install, remoteRepo } from '../tools/install-caller.mjs';
import { enableAccess, APPLY_ARGS } from '../tools/enable-access.mjs';
import { plan, nodeVersion, syntax } from '../checks/tests.mjs';
import { normalizeConfig } from '../lib/config.mjs';
import { tmpDir } from './helpers.mjs';

test('install-caller: only JS Spec repos, prints by default, writes only into a matching checkout', (t) => {
  assert.equal(parseArgs(['js-spec-hub']).repo, 'js-spec-hub');
  assert.equal(parseArgs(['Jessplayz2021/JSspec-portfolio']).repo, 'JSspec-portfolio');
  assert.throws(() => parseArgs(['Everfrost-Website']), /isn't a JS Spec repo/);
  assert.throws(() => parseArgs([]), /Name the repo/);
  const printed = [];
  assert.equal(install(parseArgs(['js-spec-hub']), { log: (s) => printed.push(s) }).wrote, null);
  assert.match(printed[0], /uses: Jessplayz2021\/js-spec-strict-dad\/\.github\/workflows\/strict-dad\.yml@main/);
  const dir = tmpDir(t);
  const git = (args) => { assert.deepEqual(args.slice(2), ['remote', 'get-url', 'origin']); return 'https://github.com/Jessplayz2021/js-spec-hub.git'; };
  const r = install(parseArgs(['js-spec-hub', '--write', dir]), { git, log: () => {} });
  assert.equal(fs.readFileSync(r.wrote, 'utf8'), callerYaml());
  assert.equal(path.relative(dir, r.wrote).replace(/\\/g, '/'), '.github/workflows/strict-dad.yml');
  assert.throws(() => install(parseArgs(['js-spec-tune', '--write', dir]), { git, log: () => {} }), /checkout of Jessplayz2021\/js-spec-hub, not/);
  assert.equal(remoteRepo('git@github.com:Jessplayz2021/js-spec-hub.git'), 'Jessplayz2021/js-spec-hub');
  assert.throws(() => parseArgs(['js-spec-hub', '--windows']), /Unknown option/, 'the pipeline takes no inputs');
  assert.doesNotMatch(callerYaml(), /with:/);
  assert.throws(() => callerYaml({ ref: '../x' }), /Bad ref/);
});

test('enable-access: dry run by default; --apply runs exactly the documented PUT', async () => {
  const calls = [];
  const gh = async (args) => { calls.push(args); return { ok: true, stdout: calls.length > 2 ? 'user' : 'none', stderr: '' }; };
  const dry = await enableAccess({ gh, log: () => {} });
  assert.equal(dry.dryRun, true);
  assert.equal(calls.length, 1, 'only the read');
  calls.length = 0;
  await enableAccess({ apply: true, gh, log: () => {} });
  assert.deepEqual(calls[1], [...APPLY_ARGS]);
  assert.deepEqual([...APPLY_ARGS], ['api', '-X', 'PUT', 'repos/Jessplayz2021/js-spec-strict-dad/actions/permissions/access', '-f', 'access_level=user']);
});

test('tests helper: Node version from engines, else 26; npm ci only for a lockfile that pins packages', (t) => {
  assert.equal(nodeVersion({ engines: { node: '>=22.0.0' } }), '>=22.0.0');
  assert.equal(nodeVersion({ engines: { node: '>=25.5.0' } }), '>=25.5.0');
  assert.equal(nodeVersion({}), '26');
  assert.equal(nodeVersion({ engines: { node: '$(curl evil)' } }), '26');
  assert.equal(nodeVersion({}, '24'), '24');
  const dir = tmpDir(t);
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ engines: { node: '>=22.0.0' }, scripts: { test: 'node --test tests/' } }));
  assert.deepEqual(plan({ repo: dir }), { nodeVersion: '>=22.0.0', install: 'none', test: 'yes' });
  fs.writeFileSync(path.join(dir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': {} } }));
  assert.equal(plan({ repo: dir }).install, 'none', 'a lockfile with no packages needs no install');
  fs.writeFileSync(path.join(dir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/a': {} } }));
  assert.equal(plan({ repo: dir }).install, 'ci');
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ scripts: { test: 'echo "Error: no test specified" && exit 1' } }));
  assert.equal(plan({ repo: dir }).test, 'no');
});

test('tests helper: node --check flags a syntax error and passes good files', (t) => {
  const dir = tmpDir(t);
  fs.writeFileSync(path.join(dir, 'good.mjs'), 'export const a = 1;\n');
  fs.writeFileSync(path.join(dir, 'bad.mjs'), 'export const = ;\n');
  const r = syntax({ repo: dir, files: ['good.mjs', 'bad.mjs'], log: () => {} });
  assert.equal(r.checked, 2);
  assert.deepEqual(r.bad.map((b) => b.file), ['bad.mjs']);
});

test('config: typos fall back to safe defaults; the owner is fixed', () => {
  const c = normalizeConfig({ owner: 'someone', dailyCap: -1, maxDiffKB: 'big', timeoutMinutes: 999, repos: ['js-spec-hub', 'evil/repo'], claudePath: ' C:/x/claude.exe ' });
  assert.equal(c.owner, 'Jessplayz2021');
  assert.equal(c.dailyCap, 20);
  assert.equal(c.maxDiffKB, 300);
  assert.equal(c.timeoutMinutes, 15);
  assert.deepEqual(c.repos, ['js-spec-hub']);
  assert.equal(c.claudePath, 'C:/x/claude.exe');
  assert.deepEqual(c.skipRepos, ['js-spec-ideas']);
});
