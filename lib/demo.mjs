// Demo mode: a made-up GitHub and a made-up Claude, all in memory. Nothing leaves the PC and
// no real CLI runs. Also handy for the tests.

import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { BEGIN, END } from './verdict.mjs';

const sha = (n) => n.repeat(40).slice(0, 40);

export const DEMO_PRS = Object.freeze([
  { repo: 'js-spec-hub', number: 41, sha: sha('a1'), title: 'Hub: show the Strict Dad tile', user: 'Jessplayz2021', labels: [], diff: 'diff --git a/lib/widgets.mjs b/lib/widgets.mjs\n+export const X = 1;\n' },
  { repo: 'js-spec-radar', number: 7, sha: sha('b2'), title: 'Radar: faster inbox', user: 'Jessplayz2021', labels: [{ name: 'agent: loki' }], ref: 'loki/inbox', diff: 'diff --git a/tests/inbox.test.mjs b/tests/inbox.test.mjs\n-  assert.equal(x, 1);\n+  // assert.equal(x, 1);\n' },
  { repo: 'js-spec-matsumi', number: 12, sha: sha('c3'), title: 'Matsumi: CSV export', user: 'Jessplayz2021', labels: [], diff: 'diff --git a/public/app.js b/public/app.js\n+el.textContent = name;\n' },
]);

/** A fake GitHub client with the same shape as lib/github.mjs's. `writes` collects every write. */
export function demoGitHub({ prs = DEMO_PRS, login = 'Jessplayz2021' } = {}) {
  const writes = [];
  const statuses = new Map(); // sha -> [status]
  const find = (repo, number) => prs.find((p) => p.repo === repo && p.number === number);
  const prObj = (p) => ({
    number: p.number, state: 'open', draft: false, title: p.title, body: 'Demo pull request.', user: { login: p.user, type: 'User' }, labels: p.labels,
    head: { sha: p.sha, ref: p.ref ?? 'feature/demo', repo: { full_name: `Jessplayz2021/${p.repo}` } }, base: { ref: 'main', repo: { full_name: `Jessplayz2021/${p.repo}` } },
  });
  return {
    writes,
    async get(p) {
      if (p === '/user') return { data: { login } };
      const m = /^\/repos\/Jessplayz2021\/([^/]+)\/pulls\/(\d+)$/.exec(p);
      if (m) { const pr = find(m[1], Number(m[2])); if (pr) return { data: prObj(pr) }; }
      throw Object.assign(new Error('Not found in the demo.'), { status: 404 });
    },
    async getAll(p) {
      if (p.startsWith('/user/repos')) return [...new Set(prs.map((x) => x.repo))].map((name) => ({ name, owner: { login: 'Jessplayz2021' }, archived: false }));
      let m = /^\/repos\/Jessplayz2021\/([^/]+)\/pulls\?/.exec(p);
      if (m) return prs.filter((x) => x.repo === m[1]).map(prObj);
      m = /\/commits\/([0-9a-f]{40})\/statuses/.exec(p);
      if (m) return [...(statuses.get(m[1]) ?? [])].reverse();
      m = /^\/repos\/Jessplayz2021\/([^/]+)\/pulls\/(\d+)\/files/.exec(p);
      if (m) return [{ filename: 'lib/demo.mjs', status: 'modified', additions: 1, deletions: 0 }];
      return [];
    },
    async diff(owner, repo, number) {
      const text = find(repo, number)?.diff ?? '';
      return { text, tooLarge: false, bytes: text.length };
    },
    async write(req) {
      writes.push(req);
      const m = /\/statuses\/([0-9a-f]{40})$/.exec(req.path);
      if (m) {
        const list = statuses.get(m[1]) ?? [];
        list.push({ ...req.body, creator: { login }, updated_at: new Date().toISOString() });
        statuses.set(m[1], list);
        return {};
      }
      const r = /\/repos\/Jessplayz2021\/([^/]+)\/pulls\/(\d+)\/reviews$/.exec(req.path);
      return { html_url: `https://github.com/Jessplayz2021/${r[1]}/pull/${r[2]}#pullrequestreview-${writes.length}` };
    },
  };
}

/** A fake CLI run: answers with a verdict block using the nonce from the prompt. */
export async function demoRunClaude({ prompt }) {
  await new Promise((r) => setTimeout(r, 1500));
  const nonce = new RegExp(`^${BEGIN} ([0-9a-f]+)$`, 'm').exec(prompt)?.[1] ?? '';
  const weakened = /\+\s*\/\/\s*assert/.test(prompt);
  const verdict = weakened
    ? { verdict: 'FAIL', summary: 'Demo: an agent PR that comments out an assertion.', findings: [{ severity: 'high', file: 'tests/inbox.test.mjs', line: 3, title: 'Assertion commented out', detail: 'Agent PRs must not weaken tests.' }] }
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
