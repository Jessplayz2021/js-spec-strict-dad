// Sanity checks on the workflow files, without a YAML library: they're line-based and strict.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { embed, extract, embedProblems, EMBEDS, WORKFLOW } from '../tools/embed.mjs';
import { tmpDir } from './helpers.mjs';
import { isAttestingPipeline } from '../checks/attest.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const readRaw = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');
/** The workflow text with the embedded checker bodies taken out (those are checked separately). */
const withoutEmbeds = (text) => {
  const lines = text.split('\n');
  const out = [];
  let skipping = null;
  for (const l of lines) {
    if (skipping) { if (l.trim() === skipping) { skipping = null; out.push(l); } continue; }
    out.push(l);
    const m = /<<'(STRICT_DAD_[A-Z]+_EOF)'/.exec(l);
    if (m) skipping = m[1];
  }
  return out.join('\n');
};
const read = (rel) => (rel.endsWith('.yml') ? withoutEmbeds(readRaw(rel)) : readRaw(rel));
const FILES = ['.github/workflows/strict-dad.yml', '.github/workflows/self-test.yml', 'templates/caller.yml'];

/** Top-level job blocks of a workflow: { name: lines[] } */
function jobs(text) {
  const lines = text.split('\n');
  const start = lines.indexOf('jobs:');
  const out = {};
  let cur = null;
  for (const l of lines.slice(start + 1)) {
    const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(l);
    if (m) { cur = m[1]; out[cur] = []; continue; }
    if (/^\S/.test(l)) break;
    if (cur) out[cur].push(l);
  }
  return out;
}

/** Every run: script (inline or block), with the embedded heredoc bodies left out. */
function runBlocks(text) {
  const lines = text.split('\n');
  const blocks = [];
  for (let i = 0; i < lines.length; i += 1) {
    const m = /^(\s*)(?:- )?run:\s*(.*)$/.exec(lines[i]);
    if (!m) continue;
    if (m[2] && m[2] !== '|' && m[2] !== '>') { blocks.push(m[2]); continue; }
    const indent = m[1].length;
    const body = [];
    for (let k = i + 1; k < lines.length; k += 1) {
      const l = lines[k];
      if (l.trim() && l.search(/\S/) <= indent) break;
      body.push(l);
    }
    blocks.push(body.join('\n'));
  }
  return blocks;
}

test('the embedded checks match checks/ exactly (run "node tools/embed.mjs" after editing them)', () => {
  const text = readRaw('.github/workflows/strict-dad.yml');
  assert.equal(embed(text, read), text);
  const found = extract(text);
  for (const [marker, rel] of Object.entries(EMBEDS)) assert.equal(found[marker], read(rel), rel);
});

test('the embedded scripts are safe to embed (no ${{, no heredoc terminator, no tabs or CRs)', () => {
  for (const rel of Object.values(EMBEDS)) assert.deepEqual(embedProblems(rel, read(rel)), [], rel);
  assert.ok(embedProblems('x', 'const a = "${{ github.token }}";').length);
});

test('unpacking the heredoc in bash writes a byte-identical copy of the checker', (t) => {
  let bash = 'bash';
  try { execFileSync(bash, ['--version'], { stdio: 'ignore' }); } catch { return t.skip('no bash'); }
  const lines = fs.readFileSync(WORKFLOW, 'utf8').split('\n');
  const startIdx = lines.findIndex((l) => l.includes("<<'STRICT_DAD_SECURITY_EOF'"));
  const indent = lines[startIdx].search(/\S/);
  const endIdx = lines.findIndex((l, k) => k > startIdx && l === `${' '.repeat(indent)}STRICT_DAD_SECURITY_EOF`);
  const script = lines.slice(startIdx - 1, endIdx + 1).map((l) => l.slice(indent)).join('\n');
  const dir = tmpDir(t);
  fs.writeFileSync(path.join(dir, 'unpack.sh'), `${script}\n`);
  execFileSync(bash, ['unpack.sh'], { cwd: dir, env: { ...process.env, RUNNER_TEMP: '.' } });
  assert.equal(fs.readFileSync(path.join(dir, 'strict-dad', 'security.mjs'), 'utf8'), read('checks/security.mjs'));
});

test('no workflow uses pull_request_target or workflow_run (which hand PR code a write token)', () => {
  for (const f of FILES) assert.doesNotMatch(read(f), /pull_request_target|workflow_run/, f);
});

test('no run: script interpolates ${{ }} at all: values reach scripts only through env:', () => {
  for (const f of FILES) {
    for (const block of runBlocks(read(f))) {
      const outside = block.split('\n').filter((l) => !/STRICT_DAD_[A-Z]+_EOF/.test(l)).join('\n');
      assert.doesNotMatch(outside, /\$\{\{/, `${f}: ${outside.slice(0, 120)}`);
    }
  }
  // And the PR's own text never appears anywhere, even in env:.
  for (const f of FILES) assert.doesNotMatch(read(f), /github\.event\.pull_request\.(?:title|body|head\.ref|head\.label)|github\.head_ref|github\.event\.(?:comment|review|issue)\./, f);
});

test('every action is pinned to a full commit SHA', () => {
  for (const f of FILES) {
    for (const m of read(f).matchAll(/^\s*(?:- )?uses:\s*(\S+)/gm)) {
      const ref = m[1];
      if (ref.startsWith('./')) continue;
      if (ref.startsWith('Jessplayz2021/js-spec-strict-dad/.github/workflows/')) continue; // our own reusable workflow
      assert.match(ref, /^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/, `${f}: ${ref}`);
    }
  }
});

test('permissions: nothing by default, and every job says what it needs', () => {
  const text = read('.github/workflows/strict-dad.yml');
  assert.match(text, /^permissions: \{\}$/m);
  const js = jobs(text);
  assert.deepEqual(Object.keys(js).sort(), ['attest', 'report', 'security', 'skipped', 'start', 'tests']);
  for (const [name, lines] of Object.entries(js)) assert.ok(lines.some((l) => /^ {4}permissions:/.test(l)), `${name} has no permissions block`);
});

test('only jobs that never check out or run PR code can write statuses', () => {
  const js = jobs(read('.github/workflows/strict-dad.yml'));
  for (const [name, lines] of Object.entries(js)) {
    const body = lines.join('\n');
    const writes = /statuses:\s*write/.test(body);
    const touchesPr = /actions\/checkout|^\s*run: npm /m.test(body);
    assert.ok(!(writes && touchesPr), `${name} both writes statuses and touches PR code`);
    assert.doesNotMatch(body, /contents:\s*write|pull-requests:\s*write|issues:\s*write|actions:\s*write/, name);
    // Only Attest may ask for an OIDC token, and it never checks out or runs anything from the PR.
    if (name !== 'attest') assert.doesNotMatch(body, /id-token/, name);
  }
  const attest = js.attest.join('\n');
  assert.match(attest, /name: Attest/);
  assert.match(attest, /needs: \[tests, security\]/);
  assert.match(attest, /needs\.tests\.result == 'success' && needs\.security\.result == 'success'/);
  assert.match(attest, /id-token: write/);
  assert.match(attest, /audience=strict-dad-attest/);
  assert.match(attest, /name: strict-dad-attestation/);
  assert.doesNotMatch(attest, /actions\/checkout|npm |statuses/);
  assert.match(attest, /overwrite: true/, 'a re-run replaces the attestation instead of failing on the name');
  assert.equal(isAttestingPipeline(fs.readFileSync(new URL('../.github/workflows/strict-dad.yml', import.meta.url), 'utf8')), true, 'the reviewer recognises this pipeline as v4 (C6)');
  assert.match(js.tests.join('\n'), /run: npm test/);
  assert.match(js.tests.join('\n'), /actions\/checkout/);
  assert.match(js.start.join('\n'), /statuses: write/);
  assert.match(js.report.join('\n'), /statuses: write/);
});

test('statuses are set with the run\'s own GITHUB_TOKEN (creator github-actions[bot]), never a PAT or secret', () => {
  const text = read('.github/workflows/strict-dad.yml');
  assert.doesNotMatch(text, /secrets\./);
  const tokens = [...text.matchAll(/GH_TOKEN:\s*(.+)/g)].map((m) => m[1].trim());
  assert.ok(tokens.length >= 2);
  for (const t of tokens) assert.equal(t, '${{ github.token }}');
  assert.match(text, /context="\$1"/);
  for (const ctx of ['strict-dad/tests', 'strict-dad/security']) assert.ok(text.includes(ctx), ctx);
  const code = text.split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
  assert.doesNotMatch(code, /strict-dad\/ai-review/, 'the workflow never sets the AI review status');
});

test('checkouts never keep the token on disk', () => {
  const text = read('.github/workflows/strict-dad.yml');
  const n = (text.match(/actions\/checkout@/g) ?? []).length;
  assert.equal((text.match(/persist-credentials: false/g) ?? []).length, n);
});

test('fork PRs and other events are skipped, not run with a half-working token', () => {
  const text = read('.github/workflows/strict-dad.yml');
  assert.match(text, /github\.event\.pull_request\.head\.repo\.full_name == github\.repository/);
  assert.match(text, /github\.event\.pull_request\.head\.repo\.full_name != github\.repository/);
});

test('self-change never fails the Security job (V3-1): the report job only notes it on success', () => {
  const text = read('.github/workflows/strict-dad.yml');
  assert.match(text, /post success strict-dad\/security "Passed; changes its own checks \(Jess decides in IDM\)"/);
  assert.doesNotMatch(text, /post failure strict-dad\/security "[^"]*changes its own checks/);
  assert.match(text, /self-change: \$\{\{ steps\.check\.outputs\.self-change \}\}/);
});

test('caller template: calls @main, minimal permissions, never cancels runs', () => {
  const text = read('templates/caller.yml');
  assert.match(text, /uses: Jessplayz2021\/js-spec-strict-dad\/\.github\/workflows\/strict-dad\.yml@main/);
  assert.match(text, /permissions:\n {2}contents: read\n {2}statuses: write\n {2}id-token: write\n\n/);
  // No inputs that could change what Tests or Security do.
  assert.doesNotMatch(read('.github/workflows/strict-dad.yml'), /inputs\./);
  assert.doesNotMatch(text, /^\s+with:/m);
  assert.doesNotMatch(text, /^\s*(?:concurrency|cancel-in-progress):/m, 'no cancelled runs: every run must pass');
  assert.doesNotMatch(read('.github/workflows/self-test.yml'), /^\s*(?:concurrency|cancel-in-progress):/m);
  assert.match(text, /^ {2}pull_request:$/m);
});
