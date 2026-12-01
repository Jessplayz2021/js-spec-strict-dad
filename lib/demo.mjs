// Demo mode: a made-up GitHub and a made-up Claude, all in memory. Nothing leaves the PC and
// no real CLI runs. Also handy for the tests.

import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { BEGIN, END } from './verdict.mjs';

const sha = (n) => n.repeat(40).slice(0, 40);
export const DEMO_WORKFLOW_SHA = sha('d0');
const BASE_SHA = sha('ba');
const PKG = JSON.stringify({ name: 'demo', scripts: { test: 'node --test tests/' } });

export const DEMO_PRS = Object.freeze([
  { repo: 'js-spec-hub', number: 41, sha: sha('a1'), title: 'Hub: show the Strict Dad tile', user: 'Jessplayz2021', labels: [], diff: 'diff --git a/lib/widgets.mjs b/lib/widgets.mjs\n+export const X = 1;\n', files: [{ filename: 'lib/widgets.mjs', status: 'modified', additions: 1, deletions: 0, changes: 1, patch: '+export const X = 1;' }] },
  { repo: 'js-spec-radar', number: 7, sha: sha('b2'), title: 'Radar: faster inbox', user: 'Jessplayz2021', labels: [{ name: 'agent: loki' }], ref: 'loki/inbox', diff: 'diff --git a/tests/inbox.test.mjs b/tests/inbox.test.mjs\n-  assert.equal(x, 1);\n+  // assert.equal(x, 1);\n', files: [{ filename: 'tests/inbox.test.mjs', status: 'modified', additions: 1, deletions: 1, changes: 2, patch: '-  assert.equal(x, 1);\n+  // assert.equal(x, 1);' }] },
  { repo: 'js-spec-matsumi', number: 12, sha: sha('c3'), title: 'Matsumi: CSV export', user: 'Jessplayz2021', labels: [], diff: 'diff --git a/public/app.js b/public/app.js\n+el.textContent = name;\n', files: [{ filename: 'public/app.js', status: 'modified', additions: 1, deletions: 0, changes: 1, patch: '+el.textContent = name;' }] },
]);

/** A fake GitHub client with the same shape as lib/github.mjs's. `writes` collects every write. */
export function demoGitHub({ prs = DEMO_PRS, login = 'Jessplayz2021' } = {}) {
  const writes = [];
  const find = (repo, number) => prs.find((p) => p.repo === repo && p.number === number);
  const bySha = (repo, s) => prs.find((p) => p.repo === repo && p.sha === s);
  const prObj = (p) => ({
    number: p.number, state: 'open', draft: false, created_at: '2026-12-01T09:00:00Z', title: p.title, body: 'Demo pull request.', user: { login: p.user, type: 'User' }, labels: p.labels,
    head: { sha: p.sha, ref: p.ref ?? 'feature/demo', repo: { full_name: `Jessplayz2021/${p.repo}` } }, base: { ref: 'main', sha: BASE_SHA, repo: { full_name: `Jessplayz2021/${p.repo}` } },
  });
  const run = (p) => ({ id: 1000 + p.number, head_sha: p.sha, event: 'pull_request', path: '.github/workflows/strict-dad.yml', status: 'completed', conclusion: 'success', created_at: '2026-12-01T10:00:00Z', head_repository: { full_name: 'Jessplayz2021/' + p.repo }, referenced_workflows: [{ path: `Jessplayz2021/js-spec-strict-dad/.github/workflows/strict-dad.yml@main`, sha: DEMO_WORKFLOW_SHA }] });
  return {
    writes,
    async get(p) {
      if (p === '/user') return { data: { login } };
      if (p === '/repos/Jessplayz2021/js-spec-strict-dad/commits/main') return { data: { sha: DEMO_WORKFLOW_SHA } };
      if (p.startsWith('/search/issues')) {
        const q = decodeURIComponent(/q=([^&]+)/.exec(p)?.[1] ?? '');
        const s = /repo:Jessplayz2021\/(\S+) is:pr ([0-9a-f]{40})/.exec(q);
        const hit = s && bySha(s[1], s[2]);
        return { data: { total_count: hit ? 1 : 0, incomplete_results: false, items: hit ? [{ number: hit.number }] : [] } };
      }
      let m = /^\/repos\/Jessplayz2021\/([^/]+)\/pulls\/(\d+)$/.exec(p);
      if (m) { const pr = find(m[1], Number(m[2])); if (pr) return { data: prObj(pr) }; }
      m = /^\/repos\/Jessplayz2021\/([^/]+)\/compare\/[0-9a-f]{40}\.\.\.([0-9a-f]{40})/.exec(p);
      if (m) { const pr = bySha(m[1], m[2]); if (pr) return { data: { files: pr.files } }; }
      throw Object.assign(new Error('Not found in the demo.'), { status: 404 });
    },
    async getAll(p) {
      if (p.startsWith('/user/repos')) return [...new Set(prs.map((x) => x.repo))].map((name) => ({ name, owner: { login: 'Jessplayz2021' }, archived: false }));
      let m = /^\/repos\/Jessplayz2021\/([^/]+)\/pulls\?/.exec(p);
      if (m) return prs.filter((x) => x.repo === m[1]).map(prObj);
      m = /^\/repos\/Jessplayz2021\/([^/]+)\/actions\/runs\?head_sha=([0-9a-f]{40})/.exec(p);
      if (m) { const pr = bySha(m[1], m[2]); return pr ? [run(pr)] : []; }
      m = /^\/repos\/Jessplayz2021\/([^/]+)\/commits\/([0-9a-f]{40})\/pulls/.exec(p);
      if (m) { const pr = bySha(m[1], m[2]); return pr ? [prObj(pr)] : []; }
      if (/\/actions\/runs\/\d+\/jobs/.test(p)) return [{ name: 'strict-dad / Tests', status: 'completed', conclusion: 'success' }, { name: 'strict-dad / Security', status: 'completed', conclusion: 'success' }];
      return [];
    },
    async diff(p) {
      const m = /^\/repos\/Jessplayz2021\/([^/]+)\/compare\/[0-9a-f]{40}\.\.\.([0-9a-f]{40})$/.exec(p);
      const text = (m && bySha(m[1], m[2])?.diff) ?? '';
      return { text, tooLarge: false, bytes: text.length };
    },
    async raw(owner, name, file) { return file === 'package.json' ? PKG : null; },
    async write(req) {
      writes.push(req);
      const r = /\/repos\/Jessplayz2021\/([^/]+)\/pulls\/(\d+)\/reviews$/.exec(req.path);
      return r ? { html_url: `https://github.com/Jessplayz2021/${r[1]}/pull/${r[2]}#pullrequestreview-${writes.length}` } : {};
    },
  };
}

/** A fake CLI run: answers with a verdict block using the nonce from the prompt. */
export async function demoRunClaude({ prompt }) {
  await new Promise((r) => setTimeout(r, 1500));
  const nonce = new RegExp(`^${BEGIN} ([0-9a-f]+)$`, 'm').exec(prompt)?.[1] ?? '';
  const weakened = /\+\s*\/\/\s*assert/.test(prompt);
  const verdict = weakened
    ? { verdict: 'FAIL', summary: 'Demo: a PR that comments out an assertion.', findings: [{ severity: 'high', file: 'tests/inbox.test.mjs', line: 3, title: 'Assertion commented out', detail: 'PRs must not weaken tests.' }] }
    : { verdict: 'PASS', summary: 'Demo: a small, tidy change.', findings: [{ severity: 'low', file: 'lib/demo.mjs', line: 1, title: 'Name could be clearer', detail: '' }] };
  const result = `Looked at the diff.\n\n${BEGIN} ${nonce}\n${JSON.stringify(verdict)}\n${END} ${nonce}\n`;
  return { code: 0, stdout: JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result, total_cost_usd: 0, num_turns: 2 }), stderr: '', timedOut: false };
}

export async function demoCheckout() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'strict-dad-demo-'));
  await fs.mkdir(path.join(dir, 'lib'));
  await fs.writeFile(path.join(dir, 'lib', 'demo.mjs'), 'export const X = 1;\n');
  return { dir, removed: [], cleanup: () => fs.rm(dir, { recursive: true, force: true }) };
}
