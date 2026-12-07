// F5: the Forge pipeline (.forgejo/workflows/strict-dad.yml) and the Forge caller template.
// Line-based, like tests/workflow.test.mjs. Nothing runs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { embed, extract, EMBEDS, WORKFLOWS, FORGE_WORKFLOW, WORKFLOW } from '../tools/embed.mjs';
import { isForgePipeline, forgeCallerText, SHA_PLACEHOLDER, FORGE_PIPELINE_PATH, FORGE_REQUIRED_JOBS } from '../checks/forge-ci.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const readRel = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const text = fs.readFileSync(FORGE_WORKFLOW, 'utf8');
/** The pipeline without the embedded checker bodies. */
const bare = (() => {
  const out = [];
  let skip = null;
  for (const l of text.split('\n')) {
    if (skip) { if (l.trim() === skip) { skip = null; out.push(l); } continue; }
    out.push(l);
    const m = /<<'(STRICT_DAD_[A-Z]+_EOF)'/.exec(l);
    if (m) skip = m[1];
  }
  return out.join('\n');
})();
/** Top-level jobs: { id: lines[] } */
const jobs = (() => {
  const lines = bare.split('\n');
  const out = {};
  let cur = null;
  for (const l of lines.slice(lines.indexOf('jobs:') + 1)) {
    const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(l);
    if (m) { cur = m[1]; out[cur] = []; continue; }
    if (cur) out[cur].push(l);
  }
  return out;
})();

test('the Forge pipeline is where checks/forge-ci.mjs looks, and it says it is one', () => {
  assert.equal(path.relative(ROOT, FORGE_WORKFLOW).split(path.sep).join('/'), FORGE_PIPELINE_PATH);
  assert.equal(isForgePipeline(text), true);
  assert.deepEqual(WORKFLOWS, [WORKFLOW, FORGE_WORKFLOW], 'embed.mjs refreshes both pipelines');
});

test('the Forge pipeline carries exact copies of checks/ (run node tools/embed.mjs after editing them)', () => {
  assert.equal(embed(text, readRel), text);
  const found = extract(text);
  assert.deepEqual(Object.keys(found).sort(), Object.keys(EMBEDS).sort());
  for (const [marker, rel] of Object.entries(EMBEDS)) assert.equal(found[marker], readRel(rel), rel);
});

test('Security runs first and never runs PR code; Tests waits for it; both on our runner only', () => {
  assert.deepEqual(Object.keys(jobs), ['security', 'tests']);
  assert.ok(jobs.security.includes('    name: Security') && jobs.tests.includes('    name: Tests'));
  assert.deepEqual(FORGE_REQUIRED_JOBS, ['Tests', 'Security']);
  for (const j of Object.values(jobs)) {
    assert.ok(j.includes('    runs-on: docker'), 'the docker label (our runner), nothing else');
    assert.equal(j.filter((l) => /runs-on:/.test(l)).length, 1);
    assert.ok(j.some((l) => /^ {4}timeout-minutes: \d+$/.test(l)));
  }
  assert.ok(jobs.tests.includes('    needs: security'));
  assert.ok(!jobs.security.join('\n').includes('npm '), 'Security never installs or runs anything from the PR');
});

test('no third-party actions, no secrets, no OIDC, no PR text inside a script', () => {
  assert.doesNotMatch(bare, /^\s*-?\s*uses:/m, 'no actions at all: plain git');
  assert.doesNotMatch(bare, /secrets\.|pull_request_target|enable-openid-connect|permissions:|workflow_dispatch|^\s+with:/m);
  assert.match(bare, /^on:\n {2}workflow_call:\n\njobs:/m, 'only callable, with no inputs');
  // No ${{ }} inside a run: block (PR text could become shell code); values come in through env:.
  const lines = bare.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const m = /^(\s*)run: ?(\|)?(.*)$/.exec(lines[i]);
    if (!m) continue;
    const block = [m[3]];
    if (m[2]) for (let k = i + 1; k < lines.length && (lines[k] === '' || lines[k].length - lines[k].trimStart().length > m[1].length); k += 1) block.push(lines[k]);
    assert.doesNotMatch(block.join('\n'), /\$\{\{/, `line ${i + 1}: no expressions in run:`);
  }
});

test('the job token reaches git only through GIT_CONFIG_* in the fetch steps, and is dropped before PR code', () => {
  const tokenLines = bare.split('\n').filter((l) => /github\.token|FORGE_JOB_TOKEN/.test(l));
  assert.deepEqual(tokenLines.filter((l) => /github\.token/.test(l)).map((l) => l.trim()), ['FORGE_JOB_TOKEN: ${{ github.token }}', 'FORGE_JOB_TOKEN: ${{ github.token }}']);
  for (const l of tokenLines.filter((x) => !/github\.token/.test(x))) {
    assert.match(l.trim(), /^export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="http\.\$SERVER\/\.extraHeader" GIT_CONFIG_VALUE_0="Authorization: token \$FORGE_JOB_TOKEN" GIT_TERMINAL_PROMPT=0$|^unset GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0 FORGE_JOB_TOKEN$/, l);
  }
  assert.doesNotMatch(bare, /https?:\/\/[^\s"]*@|\$FORGE_JOB_TOKEN@|git config|persist|credential/i, 'no token in a URL or on disk');
  for (const j of Object.values(jobs)) {
    const s = j.join('\n');
    assert.ok(s.indexOf('unset GIT_CONFIG_COUNT') < s.indexOf('checkout -q "$HEAD_SHA"'), 'the token is gone before the PR is checked out');
    assert.match(s, /\[ "\$\(git rev-parse refs\/strict-dad\/head\)" = "\$HEAD_SHA" \] \|\|/, 'the fetched head is the head the run is for');
  }
  // In Tests, PR code (npm ci, npm test) runs only after the fetch step, never in it.
  const t = jobs.tests.join('\n');
  assert.ok(t.indexOf('Fetch the PR head') < t.indexOf('npm ci') && t.indexOf('Fetch the PR head') < t.indexOf('run: npm test'));
});

test('the caller template is exactly the file Strict Dad and IDM accept', () => {
  assert.equal(readRel('templates/strict-dad-forge.yml'), forgeCallerText(SHA_PLACEHOLDER));
  assert.equal(SHA_PLACEHOLDER, '__PIPELINE_SHA__');
});
