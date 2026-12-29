// Demo mode: a made-up GitHub, a made-up Claude and a made-up Codex, all in memory. Nothing leaves the PC and
// no real CLI runs. The made-up runs carry attestations signed with a demo RSA key that only
// the demo's own key set knows. Also handy for the tests (signAttestation, zipOne).

import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { BEGIN, END } from './verdict.mjs';
import { createJwksCache, ISSUER, AUDIENCE, ARTIFACT_FILE } from '../checks/attest.mjs';

const sha = (n) => n.repeat(40).slice(0, 40);
export const DEMO_WORKFLOW_SHA = sha('d0');
const BASE_SHA = sha('ba');
const PKG = JSON.stringify({ name: 'demo', scripts: { test: 'node --test tests/' } });
/** A pipeline (strict-dad.yml) with the v4 Attest job, as the demo and the tests serve it. */
export const DEMO_PIPELINE_YAML = ['on:', '  workflow_call:', 'jobs:', '  attest:', '    name: Attest', '    permissions:', '      id-token: write', '    steps:', '      - run: curl "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=strict-dad-attest"', '      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9', '        with:', '          name: strict-dad-attestation', ''].join(String.fromCharCode(10));
/** A GitHub-hosted job as the jobs API reports it. */
export const hostedJob = (name, over = {}) => ({ name, status: 'completed', conclusion: 'success', runner_group_name: 'GitHub Actions', runner_group_id: 0, runner_name: 'GitHub Actions 1000000001', labels: ['ubuntu-latest'], ...over });

// ---------------------------------------------------------------- attestation helpers

const DEMO_KID = 'strict-dad-demo';
const demoKeys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
/** The demo's own key set: only demo attestations verify against it. */
export const demoJwks = createJwksCache({ fetchJson: async () => ({ keys: [{ ...demoKeys.publicKey.export({ format: 'jwk' }), kid: DEMO_KID, alg: 'RS256', use: 'sig' }] }) });

/** Signs a GitHub-shaped OIDC token (RS256) with `privateKey`. Demo and tests only. */
export function signAttestation(claims, { privateKey = demoKeys.privateKey, kid = DEMO_KID } = {}) {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const input = `${b64({ alg: 'RS256', typ: 'JWT', kid })}.${b64(claims)}`;
  return `${input}.${crypto.sign('RSA-SHA256', Buffer.from(input), privateKey).toString('base64url')}`;
}

/** A one-file zip (deflated), the way GitHub serves an artifact. */
export function zipOne(data, name = ARTIFACT_FILE) {
  const buf = Buffer.from(data);
  const body = zlib.deflateRawSync(buf);
  const n = Buffer.from(name);
  const crc = zlib.crc32(buf) >>> 0;
  const lh = Buffer.alloc(30);
  lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(8, 8); lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(body.length, 18); lh.writeUInt32LE(buf.length, 22); lh.writeUInt16LE(n.length, 26);
  const ch = Buffer.alloc(46);
  ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(8, 10); ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(body.length, 20); ch.writeUInt32LE(buf.length, 24); ch.writeUInt16LE(n.length, 28);
  const cd = Buffer.concat([ch, n]);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(1, 8); end.writeUInt16LE(1, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(30 + n.length + body.length, 16);
  return Buffer.concat([lh, n, body, cd, end]);
}

/** Claims the real pipeline's Attest job would get for this run. */
export function attestationClaims({ repo, pr, baseRef, headRef, runId, wf, mergeSha, iat }) {
  const t = Math.floor(iat / 1000);
  return {
    iss: ISSUER, aud: AUDIENCE, iat: t, nbf: t - 300, exp: t + 300,
    repository: repo, event_name: 'pull_request', ref: `refs/pull/${pr}/merge`, base_ref: baseRef, head_ref: headRef,
    job_workflow_ref: 'Jessplayz2021/js-spec-strict-dad/.github/workflows/strict-dad.yml@refs/heads/main', job_workflow_sha: wf,
    run_id: String(runId), runner_environment: 'github-hosted', sha: mergeSha,
  };
}

export const mergeShaFor = (head) => crypto.createHash('sha1').update(`merge:${head}`).digest('hex');
export const treeShaFor = (head) => crypto.createHash('sha1').update(`tree:${head}`).digest('hex');

// ---------------------------------------------------------------- the made-up GitHub

export const DEMO_PRS = Object.freeze([
  { repo: 'js-spec-hub', number: 41, sha: sha('a1'), title: 'Hub: show the Strict Dad tile', user: 'Jessplayz2021', labels: [], diff: 'diff --git a/lib/widgets.mjs b/lib/widgets.mjs\n+export const X = 1;\n', files: [{ filename: 'lib/widgets.mjs', status: 'modified', additions: 1, deletions: 0, changes: 1, patch: '+export const X = 1;' }] },
  { repo: 'js-spec-radar', number: 7, sha: sha('b2'), title: 'Radar: faster inbox', user: 'Jessplayz2021', labels: [{ name: 'agent: loki' }], ref: 'loki/inbox', diff: 'diff --git a/tests/inbox.test.mjs b/tests/inbox.test.mjs\n-  assert.equal(x, 1);\n+  // assert.equal(x, 1);\n', files: [{ filename: 'tests/inbox.test.mjs', status: 'modified', additions: 1, deletions: 1, changes: 2, patch: '-  assert.equal(x, 1);\n+  // assert.equal(x, 1);' }] },
  { repo: 'js-spec-matsumi', number: 12, sha: sha('c3'), title: 'Matsumi: CSV export', user: 'Jessplayz2021', labels: [], diff: 'diff --git a/public/app.js b/public/app.js\n+el.textContent = name;\n', files: [{ filename: 'public/app.js', status: 'modified', additions: 1, deletions: 0, changes: 1, patch: '+el.textContent = name;' }] },
  // Built by the Claude agent's account: Claude AND Codex must both pass (js-spec-idm#102).
  { repo: 'js-spec-council', number: 3, sha: sha('d4'), title: 'Council: agenda list', user: 'jsspec-agent', labels: [{ name: 'agent: claude' }], ref: 'claude/agenda', diff: 'diff --git a/lib/agenda.mjs b/lib/agenda.mjs\n+export const items = [];\n', files: [{ filename: 'lib/agenda.mjs', status: 'modified', additions: 1, deletions: 0, changes: 1, patch: '+export const items = [];' }] },
]);

/** A fake GitHub client with the same shape as lib/github.mjs's. `writes` collects every write. */
export function demoGitHub({ prs = DEMO_PRS, login = 'Jessplayz2021', now = Date.now() } = {}) {
  const writes = [];
  const iso = (ms) => new Date(ms).toISOString();
  const find = (repo, number) => prs.find((p) => p.repo === repo && p.number === number);
  const bySha = (repo, s) => prs.find((p) => p.repo === repo && p.sha === s);
  const headRef = (p) => p.ref ?? 'feature/demo';
  const prObj = (p) => ({
    number: p.number, state: 'open', draft: false, created_at: iso(now - 3600_000), title: p.title, body: 'Demo pull request.', user: { login: p.user, type: 'User' }, labels: p.labels,
    head: { sha: p.sha, ref: headRef(p), repo: { full_name: `Jessplayz2021/${p.repo}` } }, base: { ref: 'main', sha: BASE_SHA, repo: { full_name: `Jessplayz2021/${p.repo}` } },
  });
  const runId = (p) => 1000 + p.number;
  const run = (p) => ({ id: runId(p), head_sha: p.sha, event: 'pull_request', path: '.github/workflows/strict-dad.yml', status: 'completed', conclusion: 'success', created_at: iso(now - 600_000), updated_at: iso(now - 300_000), head_repository: { full_name: `Jessplayz2021/${p.repo}` }, referenced_workflows: [{ path: 'Jessplayz2021/js-spec-strict-dad/.github/workflows/strict-dad.yml@main', sha: DEMO_WORKFLOW_SHA }] });
  return {
    writes,
    async get(p) {
      if (p === '/user') return { data: { login } };
      let m = /^\/repos\/Jessplayz2021\/([^/]+)\/pulls\/(\d+)\/reviews\/(\d+)$/.exec(p); // a review it was sent earlier (the chat reads it back)
      if (m) { const w = writes[Number(m[3]) - 1]; if (w?.path === `/repos/Jessplayz2021/${m[1]}/pulls/${m[2]}/reviews`) return { data: { body: w.body.body } }; }
      m = /^\/repos\/Jessplayz2021\/([^/]+)\/pulls\/(\d+)$/.exec(p);
      if (m) { const pr = find(m[1], Number(m[2])); if (pr) return { data: prObj(pr) }; }
      m = /^\/repos\/Jessplayz2021\/([^/]+)\/compare\/([0-9a-f]{40})\.\.\.([0-9a-f]{40})/.exec(p);
      if (m && m[3] === BASE_SHA) return { data: { status: m[2] === BASE_SHA ? 'identical' : 'diverged' } };
      if (m) { const pr = bySha(m[1], m[3]); if (pr) return { data: { files: pr.files } }; }
      m = /^\/repos\/Jessplayz2021\/([^/]+)\/git\/commits\/([0-9a-f]{40})$/.exec(p);
      if (m) {
        const pr = bySha(m[1], m[2]);
        if (pr) return { data: { sha: pr.sha, tree: { sha: treeShaFor(pr.sha) } } };
        const merged = prs.find((x) => x.repo === m[1] && mergeShaFor(x.sha) === m[2]);
        if (merged) return { data: { sha: m[2], parents: [{ sha: BASE_SHA }, { sha: merged.sha }] } };
      }
      m = /^\/repos\/Jessplayz2021\/([^/]+)\/git\/trees\/([0-9a-f]{40})\?recursive=1$/.exec(p);
      if (m) {
        const pr = prs.find((x) => x.repo === m[1] && treeShaFor(x.sha) === m[2]);
        if (pr) return { data: { truncated: false, tree: pr.files.map((f) => ({ path: f.filename, mode: '100644', type: 'blob' })) } };
      }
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
      m = /^\/repos\/Jessplayz2021\/([^/]+)\/actions\/runs\/(\d+)\/artifacts/.exec(p);
      if (m) return [{ id: Number(m[2]), name: 'strict-dad-attestation', expired: false }];
      if (/\/actions\/runs\/\d+\/jobs/.test(p)) return ['Tests', 'Security', 'Attest'].map((j) => hostedJob(`strict-dad / ${j}`));
      return [];
    },
    async artifactZip(owner, name, id) {
      const pr = prs.find((x) => x.repo === name && runId(x) === id);
      if (!pr) throw Object.assign(new Error('No such artifact in the demo.'), { status: 404 });
      const claims = attestationClaims({ repo: `Jessplayz2021/${pr.repo}`, pr: pr.number, baseRef: 'main', headRef: headRef(pr), runId: id, wf: DEMO_WORKFLOW_SHA, mergeSha: mergeShaFor(pr.sha), iat: now - 360_000 });
      return zipOne(signAttestation(claims));
    },
    async diff(p) {
      const m = /^\/repos\/Jessplayz2021\/([^/]+)\/compare\/[0-9a-f]{40}\.\.\.([0-9a-f]{40})$/.exec(p);
      const text = (m && bySha(m[1], m[2])?.diff) ?? '';
      return { text, tooLarge: false, bytes: text.length };
    },
    async raw(owner, name, file) {
      if (name === 'js-spec-strict-dad' && file === '.github/workflows/strict-dad.yml') return DEMO_PIPELINE_YAML;
      return file === 'package.json' ? PKG : null;
    },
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

/** A made-up chat answer (lib/chat.mjs): says it's the demo, and names the PR it was asked about. */
export async function demoRunChat({ prompt }) {
  await new Promise((r) => setTimeout(r, 1500));
  const pr = /^Jess now says \(about ([^)\n]+)\):$/m.exec(prompt)?.[1];
  const answer = !pr ? 'Demo answer: one PR failed, and I am not angry, just disappointed. Press "Ask" next to it and I\'ll tell you why.'
    : /Assertion commented out/.test(prompt)
      ? `Demo answer about ${pr}: it failed because somebody commented out an assertion.\n\n- What: tests/inbox.test.mjs, line 3 no longer checks anything.\n- Why it matters: the test still goes green when the inbox is broken.\n- The fix: put the assertion back, then fix whatever it was complaining about.\n\nPush that and I'll look again. I'd have preferred not to need to.`
      : `Demo answer about ${pr}: that one passed. Small, tidy, one naming quibble. Don't let it go to your head.`;
  return { code: 0, stdout: JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result: answer, total_cost_usd: 0, num_turns: 1 }), stderr: '', timedOut: false };
}

/** A fake Codex run: the CLI's JSON events, and the final message it would write with -o. */
export async function demoRunCodex({ prompt }) {
  await new Promise((r) => setTimeout(r, 1500));
  const nonce = new RegExp(`^${BEGIN} ([0-9a-f]+)$`, 'm').exec(prompt)?.[1] ?? '';
  const verdict = { verdict: 'PASS', summary: 'Demo (Codex): reviewed from the diff; nothing blocking.', findings: [] };
  const lastMessage = `Read the diff.\n\n${BEGIN} ${nonce}\n${JSON.stringify(verdict)}\n${END} ${nonce}\n`;
  const events = [{ type: 'thread.started', thread_id: 'demo' }, { type: 'turn.started' }, { type: 'item.completed', item: { id: 'item_0', type: 'agent_message', text: lastMessage } }, { type: 'turn.completed', usage: { input_tokens: 1, output_tokens: 1 } }];
  return { code: 0, stdout: events.map((e) => JSON.stringify(e)).join('\n'), stderr: '', timedOut: false, lastMessage };
}

export async function demoCheckout() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'strict-dad-demo-'));
  await fs.mkdir(path.join(dir, 'lib'));
  await fs.writeFile(path.join(dir, 'lib', 'demo.mjs'), 'export const X = 1;\n');
  return { dir, removed: [], cleanup: () => fs.rm(dir, { recursive: true, force: true }) };
}
