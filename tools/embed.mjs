// Copies checks/*.mjs into the reusable workflow, between their heredoc lines.
//
//   node tools/embed.mjs           rewrite .github/workflows/strict-dad.yml and .forgejo/workflows/strict-dad.yml
//   node tools/embed.mjs --check   exit 1 if a workflow's copies differ from checks/ (the tests do this too)
//
// Why embed at all: a calling repo's GITHUB_TOKEN can only read the calling repo, so a job there
// can't check out this private repo to fetch the checker. GitHub itself fetches the reusable
// workflow file (thanks to the Actions access setting), so whatever is written inside that file
// arrives with it, at exactly the ref the caller named. Nothing in the pull request can change it.
// Forge (F5) is the same: Forgejo reads the pipeline at the commit the caller pins.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const WORKFLOW = path.join(ROOT, '.github', 'workflows', 'strict-dad.yml');
export const FORGE_WORKFLOW = path.join(ROOT, '.forgejo', 'workflows', 'strict-dad.yml');
export const WORKFLOWS = Object.freeze([WORKFLOW, FORGE_WORKFLOW]);
export const EMBEDS = Object.freeze({
  STRICT_DAD_SECURITY_EOF: 'checks/security.mjs',
  STRICT_DAD_TESTS_EOF: 'checks/tests.mjs',
});

/** Problems that would break the YAML block or the heredoc, or let Actions rewrite the script. */
export function embedProblems(name, source) {
  const out = [];
  if (source.includes('${{')) out.push(`${name} contains "\${{", which GitHub Actions would evaluate inside run:.`);
  if (source.includes('\t')) out.push(`${name} contains a tab character.`);
  if (source.includes('\r')) out.push(`${name} has CR line endings.`);
  for (const marker of Object.keys(EMBEDS)) if (source.split('\n').some((l) => l.trim() === marker)) out.push(`${name} contains a line that ends the heredoc (${marker}).`);
  return out;
}

/** The workflow text with every embed refreshed from `read(relPath)`. */
export function embed(workflowText, read) {
  const lines = workflowText.split('\n');
  const out = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    out.push(line);
    const m = /^(\s*)cat > .*<<'(STRICT_DAD_[A-Z]+_EOF)'\s*$/.exec(line);
    if (!m) continue;
    const [, indent, marker] = m;
    const rel = EMBEDS[marker];
    if (!rel) throw new Error(`Unknown heredoc marker ${marker}.`);
    const end = lines.findIndex((l, k) => k > i && l === `${indent}${marker}`);
    if (end === -1) throw new Error(`No closing ${marker} line.`);
    const source = read(rel);
    const problems = embedProblems(rel, source);
    if (problems.length) throw new Error(problems.join(' '));
    for (const s of source.replace(/\n$/, '').split('\n')) out.push(s === '' ? '' : `${indent}${s}`);
    out.push(lines[end]);
    i = end;
  }
  return out.join('\n');
}

/** The embedded copies, as { marker: text }. */
export function extract(workflowText) {
  const lines = workflowText.split('\n');
  const found = {};
  for (let i = 0; i < lines.length; i += 1) {
    const m = /^(\s*)cat > .*<<'(STRICT_DAD_[A-Z]+_EOF)'\s*$/.exec(lines[i]);
    if (!m) continue;
    const end = lines.findIndex((l, k) => k > i && l === `${m[1]}${m[2]}`);
    found[m[2]] = `${lines.slice(i + 1, end).map((l) => l.slice(m[1].length)).join('\n')}\n`;
    i = end;
  }
  return found;
}

const readRel = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  for (const file of WORKFLOWS) {
    const current = fs.readFileSync(file, 'utf8');
    const next = embed(current, readRel);
    const rel = path.relative(ROOT, file);
    if (process.argv.includes('--check')) {
      if (next !== current) {
        console.error(`${rel}: the embedded checks are out of date. Run: node tools/embed.mjs`);
        process.exitCode = 1;
      } else console.log(`${rel}: embedded checks match checks/.`);
    } else {
      fs.writeFileSync(file, next);
      console.log(next === current ? `${rel}: already up to date.` : `Updated ${rel}.`);
    }
  }
}
