# JS SPEC // STRICT DAD

> The reviewer nobody gets past.

Every JS Spec pull request goes through three things:

| What | Who runs it | What it checks |
| --- | --- | --- |
| `strict-dad/tests` | GitHub Actions | `node --check` on every `.js/.mjs/.cjs`, then `npm test` |
| `strict-dad/security` | GitHub Actions | cheap, strict pattern checks on what the PR changes |
| `strict-dad/ai-review` | the local reviewer on Jess's PC | verifies the two above **from the workflow run itself**, runs an independent read-only Claude Code review, and signs the whole result |

**Statuses are hints for people, not proof.** Any workflow can post a status as `github-actions[bot]`, and Loki (ChatGPT's GitHub connector) acts as Jess's own account. So the reviewer is the single signer of a complete verdict: every review comment ends with a marker signed by a key that only exists on Jess's PC (marker v2, below). IDM merges only on a valid signed pass, and re-checks the workflow run itself as well.

Plain Node, zero dependencies, ES modules, `node:test`. Part of **JS Spec**, the family of small local apps by [Jessplayz2021](https://github.com/Jessplayz2021).

## What's in here

```
.github/workflows/strict-dad.yml   the reusable workflow (with the checkers embedded in it)
.github/workflows/self-test.yml    runs the pipeline on this repo's own PRs
templates/caller.yml               the tiny workflow every other repo gets
checks/security.mjs                the security checker (source of truth; embedded into the workflow)
checks/tests.mjs                   test-job helper: pick the Node version, node --check
server.mjs, lib/, public/          the local reviewer and its status page (port 4189, demo 4199)
tools/enable-access.mjs            lets your other private repos call this workflow
tools/install-caller.mjs           writes the caller workflow into a local checkout
tools/embed.mjs                    copies checks/*.mjs into the workflow after you edit them
START-STRICT-DAD.bat               double-click to start the reviewer
```

## The checks

### strict-dad/tests

1. Checks out the PR head (token not kept on disk).
2. Picks Node: the repo's `package.json` `engines.node` (e.g. `>=22.0.0`), else **26**.
3. `node --check` on every tracked `.js/.mjs/.cjs` (parses, never runs).
4. `npm ci` **only** if `package-lock.json` pins at least one package (the family has none).
5. `npm test`, if there's a real test script.

It runs on `ubuntu-latest`. A caller can ask for `windows-latest` or `ubuntu-24.04` (`node tools/install-caller.mjs <repo> --windows`); anything else, such as a self-hosted runner, falls back to `ubuntu-latest`. Windows minutes cost double.

### strict-dad/security

`checks/security.mjs` is a **speed bump, not a sandbox**: cheap pattern rules that catch the obvious and the lazy. Someone determined can write code it doesn't see. The AI review and Jess are the other two layers. What it does promise is to **fail closed**: a file it can't read, a diff it can't see, or too many files is a failure, never a silent skip.

It judges only **lines the PR adds or changes** (against the merge base, always with `git diff --text`, so a `.gitattributes` `-diff` line can't hide anything). Old code is grandfathered until someone touches it.

| Check | Fails on |
| --- | --- |
| Every changed file could be checked | a text or code file with NUL bytes or over 2 MB; more than 3,000 changed files. A binary non-text file is still scanned for secrets with NULs stripped. |
| No secrets | GitHub tokens (`ghp_`, `gho_`, `ghs_` and friends, `github_pat_`), AWS keys, private-key blocks, Slack, Anthropic, OpenAI, Google, Stripe live and npm tokens; adding `.env`, `*.pem`, `*.key`, `id_rsa`-style files, `.netrc`, `credentials.json`; an `.npmrc` auth token. Only a **whole-token** placeholder is ignored (one repeated character, `xxxx`, or a straight run of the alphabet); a real-looking token that happens to contain "example" still fails. Tokens built at runtime (`['gho', '...'].join('_')`) never match. Applies to test files too. A hard-coded `password = '...'` warns. |
| No innerHTML / eval / new Function | in app code: `innerHTML`/`outerHTML` assigned with `=`, `+=`, `??=`, `\|\|=` or `&&=`, or reached through a string key (`el['innerHTML']`); `insertAdjacentHTML`; `document.write`; `eval(`, `(0, eval)`, `const e = eval`, `window.eval`, `globalThis['eval']`, `self.Function`; `Function(`/`new Function(`; `.constructor(`; string `setTimeout`/`setInterval`; `node:vm` runners; `\u` escapes in code (outside strings); and any line the lexer can't parse as plain JavaScript (an unterminated regex literal). Comments, strings and regex literals are blanked first, so the hub's `// no innerHTML` comment isn't a finding. |
| No shell options, child_process or exec() | any `shell:` option that isn't `false`, `.shell =`, `['shell'] =`; **any** mention of `child_process` in code or strings (imports, `require`, `import()`); `createRequire`; a bare `exec(`/`execSync(` call. Starting `cmd`/`powershell`/`bash` as a program warns. |
| No new npm dependencies | a dependency name that wasn't in `package.json` before (always: if it's really wanted, Jess overrides it in IDM; a line in the PR description no longer counts, since that would be self-service); git/URL/file/`user/repo`/`npm:` alias specs; `overrides`, `resolutions` or `bundle(d)Dependencies`. |
| Lockfile sanity | dependencies without `package-lock.json`; `yarn.lock`/`pnpm-lock.yaml`/`bun.lock`; an invalid lockfile, `lockfileVersion` not 2 or 3, a root entry not matching `package.json`; **any** package pinned when `package.json` declares none; entries without `resolved`, `link: true` entries, anything outside `https://registry.npmjs.org/` or without a `sha512` integrity. |
| Shell scripts | changed `.sh`/`.bash` files and files with a shell shebang: `bash -n` (no bash at all is a failure), then `shellcheck --severity=warning`. |
| Changes to its own checks | anything under `.github/`, any `.npmrc` or `.gitattributes`, a deleted file under `tests/`, a changed `test`/`pretest`/`posttest` script **or any npm script they reach** (`npm run x`, `node --run x`), or a file those scripts run directly (`node tools/run-tests.mjs`). **Always a failure**: "Changes its own checks - needs Jess's explicit override in IDM". |

Only the top-level `tests/` folder counts as test code for the pattern rules. Nothing under `public/` or `lib/` is ever exempt, whatever it's called. The full report is on the run's summary page.

### strict-dad/ai-review

The local reviewer posts **one** review comment per (head, base) pair, findings ranked critical > high > medium > low > info, each with `file:line`, ending in the signed marker. The status is `success` only when the AI verdict is pass **and** its own CI check is pass.

## How a pull request is kept from changing its own checks

- **The checker isn't in the PR.** A calling repo's `GITHUB_TOKEN` can't read this private repo, so `tools/embed.mjs` copies `checks/security.mjs` and `checks/tests.mjs` **into** `strict-dad.yml`. GitHub fetches that file from `js-spec-strict-dad` itself. A test fails if the embedded copies and `checks/` drift.
- **PR code never holds a token that can set a status.** Only the `start` and `report` jobs have `statuses: write`, and they never check out or run anything. The `tests` job, the only one that runs PR code, gets `contents: read` and nothing else. The workflow default is `permissions: {}`.
- **PR text never reaches a script.** No `run:` block contains `${{ }}`. Anything printed from the PR runs behind `::stop-commands::`. No `pull_request_target`, no `workflow_run`, and the only actions are GitHub's own, pinned by SHA.
- **But the caller lives in the PR's branch.** A PR could edit `.github/workflows/strict-dad.yml` to skip the jobs, fake them, or call some other workflow. That's why:
  - the reviewer doesn't trust statuses. It reads the **workflow run**: path `.github/workflows/strict-dad.yml`, event `pull_request`, `head_sha` = the PR head, conclusion success. Its `referenced_workflows` must include `Jessplayz2021/js-spec-strict-dad/.github/workflows/strict-dad.yml` at an **allowlisted commit SHA** (the current `main` of this repo, plus `trustedWorkflowShas` in config). And its jobs `strict-dad / Tests` and `strict-dad / Security` must have succeeded. A caller pinned to some other branch or fork, or one that skipped a job, fails that check. This also answers "callers use `@main`": the version that ran is checked by SHA, whatever ref the caller wrote;
  - any change to `.github/`, `.npmrc`, `.gitattributes` or the test scripts is signed `ci=fail` ("changes its own checks"); only Jess can override it, in IDM;
  - no run, or no signed pass, means **not passed**.

**After merging a change to this repo's `main`**, the allowlisted SHA changes. Runs that used the old version no longer verify, so re-run the Strict Dad workflow on open PRs, or add the old SHA to `trustedWorkflowShas` for a while.

## Marker v2 and the ledger

The reviewer reviews a frozen pair: it reads the PR, notes the head SHA (H), base branch (B) and base SHA (BS), takes the diff **and** the file list from `GET /compare/BS...H` (never from `/pulls/n`, which can move), then reads the PR again and stops if H or B changed. The new pair gets its own review. It then checks CI as above and looks for self-changes, then runs the AI review on exactly that diff in a checkout of exactly H. The last thing in the comment:

```
<!-- strict-dad:v2 repo=<owner/name lowercase> pr=<n> head=<H> base=<B> basesha=<BS> verdict=<pass|fail> ci=<pass|fail> wf=<sha or none> mac=<64 hex> -->
mac = lowercase hex HMAC-SHA256(key, "v2|repo|pr|head|base|basesha|verdict|ci|wf")
```

The key is 32 random bytes, created on first run as 64 hex characters in `%USERPROFILE%\.jsspec\strict-dad.key` and locked with `icacls <file> /inheritance:r /grant:r <you>:F`. It's never logged or sent anywhere. The model can't forge a marker: all of its text is HTML-escaped before it reaches the comment, and a comment with two markers is rejected.

**The ledger** (`data/ledger.json`) keeps one history per `repo|pr|head|base`. "Already reviewed" is decided there, never by a status. A signed **fail is permanent** for that pair: a later pass is refused unless Jess clears the entry on this PC (`POST /api/ledger/clear`, written to `data/ledger-audit.log`). A ledger file that can't be read stops the reviewer from starting rather than forgetting a fail. A new push or a new base branch is a new pair.

**Checking it (IDM).** Preferred: ask the reviewer, so IDM never needs the key:

```
POST http://127.0.0.1:4189/api/verify
X-Strict-Dad: 1
Content-Type: application/json

{ "repo": "Jessplayz2021/js-spec-hub", "pr": 12, "head": "<40-hex head sha>", "base": "main", "marker": "<the review comment body, or just the marker>" }
-> { "valid": true, "verdict": "pass", "ci": "pass", "wf": "<sha>", "basesha": "<sha>" }
-> { "valid": false, "reason": "bad-mac" | "no-marker" | "malformed-marker" | "duplicate-marker" | "marker-not-last" | "wrong-head" | "wrong-base" | "wrong-pr" | "wrong-repo" | "not-in-ledger" | "ledger-has-fail" | "not-a-pass" | "ledger-mismatch" | "no-key" | ..., ... }
```

All five fields are required with exact types (`pr` an integer, `head` 40 lowercase hex); anything else, or an extra field, is **400**. A body over 128 KB is **413**. It only works from this PC (not over Tailscale) and with the app header, and it only verifies: nothing can be signed through it. `valid` is true only when the MAC is good, every field matches the request, and the ledger's entries for that pair are a pass with no fail. Fallback when the reviewer isn't running (IDM should warn): read the key and use `verifyMarker()` from `lib/marker.mjs`, which needs `{ repo, pr, head, base }` and checks the same marker rules. It can't see the ledger, which is why it's only the fallback.

```js
import fs from 'node:fs';
import { verifyMarker, keyPath } from './lib/marker.mjs';
const key = Buffer.from(fs.readFileSync(keyPath(), 'utf8').trim(), 'hex');
const r = verifyMarker(commentBody, key, { repo: 'Jessplayz2021/js-spec-hub', pr: 12, head: currentHead, base: currentBase });
// merge only if r.ok && r.verdict === 'pass' && r.ci === 'pass' (plus IDM's own CI re-check)
```

**What the key does and doesn't protect.** Loki works in the cloud and can't reach a file on this PC, so it can't sign a fake review. But **any process running on this PC as the same Windows user can read the key**, including local AI agents like Claude Code. The `icacls` lock keeps other Windows users out, not your own programs. Stronger options for later:

- run the reviewer under a **dedicated low-privilege Windows account** that alone can read the key, with IDM using only `/api/verify` (never the file);
- or run it on the **JS Spec OS mini PC** as a separate OS user, with the verify endpoint reachable over Tailscale.

## Fail closed

Anything uncertain means **no**. Each case has its own test.

**The reviewer signs `fail`, never `pass`, when:**
- it can't inspect every relevant file: GitHub's compare file cap (300) is hit, the diff is over `maxDiffKB` or GitHub won't send it, a text or code file comes back without a readable diff (binary, too large, truncated), or there's no file list at all (the CLI doesn't run);
- CI verification can't be completed: an API error, a rate limit, a partial page of runs or jobs, the run or a job missing, in progress, skipped or failed, `referenced_workflows` absent, or an untrusted Strict Dad version (signed `ci=fail`, and the CLI doesn't run unless the PR changes its own checks);
- `package.json` can't be read for the self-change check (signed `ci=fail`);
- the CLI errors, times out, or answers without exactly one well-formed verdict block carrying this run's nonce.

**Waiting isn't a verdict.** While a commit's Strict Dad run is still going, or hasn't appeared yet, the reviewer waits and signs nothing. It starts once the run has finished, or once `missingCiMinutes` (20) pass with no run at all, which is then a signed `ci=fail`.

**Infrastructure failure isn't a verdict either.** If the reviewer itself crashes mid-review (GitHub down while reading the PR or the compare, a write refused), it sets an `error` status, records nothing in the ledger, and can retry. So can missing setup (no signing key, no CLI).

**`/api/verify` says `valid: false` with a reason** for anything it can't confirm: bad types, a missing, malformed, duplicated or non-final marker, a bad MAC, a field mismatch, no ledger entry, any fail in the ledger, or an internal error.

**Absence is never success.** No run, no comment, no marker or no ledger entry is never a pass.

## The local reviewer

`START-STRICT-DAD.bat` (or `npm start`) opens **http://127.0.0.1:4189**: what's waiting for CI, queued and running, and the last results, with Pause, "Check GitHub now", and Retry for errors. `npm run demo` runs it on **4199** with made-up PRs and a made-up Claude: nothing goes to GitHub and no CLI runs.

1. Every 2 minutes it lists open PRs in your `js-spec-*` repos and `JSspec-portfolio` (never `js-spec-ideas`), skipping drafts and forks.
2. A (head, base) pair that isn't in the ledger is queued once its Strict Dad run has finished (see "Waiting isn't a verdict").
3. One at a time: freeze, compare, re-check, verify CI, check for self-changes, AI review, sign, post the comment, record it in the ledger, set the status.
4. Caps: at most `dailyCap` (20) and `perRepoDailyCap` (8) AI runs a day. Only reviews where the CLI actually ran count, and the counts survive restarts.

The checkout: `git init` then `git fetch --depth=1 origin <sha>`. The token goes to git as an `http.extraheader` through `GIT_CONFIG_*` environment variables only. It's never in argv, a URL or `.git/config`. Global and system git config are skipped, symlinks check out as plain files, LFS downloads nothing, and `.git`, `.claude/`, `CLAUDE.md`, `CLAUDE.local.md` and `.mcp.json` are deleted before the model starts.

The CLI: the newest `%USERPROFILE%\.vscode\extensions\anthropic.claude-code-<version>-win32-x64\resources\native-binary\claude.exe` (by version number), or `claudePath` in `config.json`. The exact arguments (prompt on stdin, cwd = the checkout, no shell, the whole process tree killed after `timeoutMinutes`):

```
claude.exe -p --output-format json --input-format text
  --tools Read,Grep,Glob --allowedTools Read,Grep,Glob
  --disallowedTools Bash,PowerShell,Edit,Write,MultiEdit,NotebookEdit,WebFetch,WebSearch,Task,Agent,Skill,SlashCommand,KillShell,BashOutput,TodoWrite,Monitor
  --permission-mode dontAsk --permission-prompts none
  --restricted --safe-mode
  --strict-mcp-config --mcp-config {"mcpServers":{}} --setting-sources ""
  --no-session-persistence --disable-slash-commands --no-chrome
  --system-prompt <Strict Dad's reviewer rules>
  [--model <config.model>] [--effort <config.effort>]
```

`--restricted` drops every command-running tool, ignores user, project and local settings files (so a PR's `.claude/settings.json` hooks can't run) and keeps the file tools inside the checkout. `--safe-mode` turns off CLAUDE.md, hooks, plugins and MCP. The CLI gets a trimmed environment: no `GH_TOKEN`, `GITHUB_TOKEN`, `ANTHROPIC_API_KEY` or `GIT_*`.

### Prompt-injection defences

- **Everything the PR controls goes inside the fence.** That's the base branch name, title, author, description, removed agent-file paths, file list and diff, between two random fence lines; the model is told, before and after, that it's untrusted data. Outside the fence there are only values Strict Dad made or checked itself: the repo name from the allowlist, the PR number, a 40-hex SHA, counts and yes/no flags.
- **The verdict block is bound to this run.** The model must end with exactly one block carrying a **random nonce** that only appears outside the fence. Anything else fails.
- **Strict Dad decides, not the model's word.** A `PASS` with a critical or high finding is a fail. Every finding needs `file:line`, checked against the checkout. A PR containing Strict Dad's verdict marker words fails, and so does a self-change.
- **One rule for every PR: it must not weaken tests or checks.** Loki posts as Jess, so labels and authors can't tell an agent's PR from Jess's.
- **The comment is built by Strict Dad from the parsed JSON.** Model text is HTML-escaped. `@mentions`, `[` and `]`, bare `https://` and `www.` links, leading `#` and `---`/`***` lines are defused, and anything token-shaped is redacted.
- **The service writes only two things.** It sets the `strict-dad/ai-review` status and posts one `COMMENT` review, through `lib/writeguard.mjs`, only on `Jessplayz2021/js-spec-*` (not `js-spec-ideas`) and `JSspec-portfolio`.

## Setup

**1. Let your other repos call this workflow (once).**

```
node tools/enable-access.mjs           # shows the current setting and the command (dry run)
node tools/enable-access.mjs --apply   # gh api -X PUT repos/Jessplayz2021/js-spec-strict-dad/actions/permissions/access -f access_level=user
```

**2. Merge this repo's `main`.** Callers use `@main`, and the reviewer trusts the current `main` SHA.

**3. Add the caller workflow to each repo (one PR per repo).**

```
node tools/install-caller.mjs js-spec-hub                                    # print it
node tools/install-caller.mjs js-spec-hub --write "C:\path\to\js-spec-hub"   # write it into a local checkout
```

It never pushes. That PR touches `.github/`, so it's signed `ci=fail` **on purpose**; Jess overrides it in IDM. Keep the caller's job id `strict-dad`, because the reviewer looks for jobs named `strict-dad / Tests` and `strict-dad / Security`.

**4. Start the reviewer.** Double-click `START-STRICT-DAD.bat`. Needs Node 22+, `gh auth login`, and the Claude Code VS Code extension signed in. Optional `config.json` (copy `config.example.json`):

| Setting | Default | |
| --- | --- | --- |
| `repos` | `[]` | only these repo names (empty = every `js-spec-*` you own + `JSspec-portfolio`) |
| `skipRepos` | `["js-spec-ideas"]` | never review these |
| `pollSeconds` | 120 | how often to look |
| `dailyCap`, `perRepoDailyCap` | 20, 8 | AI runs per day, in total and per repo |
| `maxDiffKB` | 300 | bigger diffs are a signed fail ("split it") |
| `timeoutMinutes` | 15 | the CLI is killed after this, and that's a signed fail |
| `missingCiMinutes` | 20 | how long to wait for a Strict Dad run to appear |
| `trustedWorkflowShas` | `[]` | extra `js-spec-strict-dad` commit SHAs whose pipeline is trusted (current `main` always is) |
| `claudePath`, `model`, `effort` | `""` | CLI overrides |

The hub tile: health `/health`, summary `/api/summary` (kind `generic`: counts only).

## Soft gate now, hard gate with GitHub Pro (honestly)

On GitHub Free, private repos can't use branch protection or rulesets: the gate is IDM's Merge button, and agents are told never to merge. That's a **soft gate**.

With **GitHub Pro**, a branch ruleset (Settings > Rules > Rulesets > New branch ruleset, default branch, **Active**) can add: Restrict deletions, Block force pushes, Require a pull request, and **Require status checks to pass**. But be clear about what status checks prove there:

- a required check pinned to the GitHub Actions app (`integration_id` 15368) is satisfied by **any** Actions workflow that posts that context, including one a PR adds or edits. It does **not** prove the Strict Dad pipeline ran;
- `strict-dad/ai-review` is a plain commit status from Jess's account, which Loki can also post.

The rule that would bind it to *this* workflow is "Require workflows to pass" (a ruleset `workflows` rule pointing at `Jessplayz2021/js-spec-strict-dad/.github/workflows/strict-dad.yml` at a pinned ref). GitHub offers that for **organization** rulesets, not for repos on a personal account. So even on Pro, the real gate stays IDM's marker-v2 check (a signed pass plus its own re-check of the workflow run). Rulesets on top just stop accidental merges from the GitHub web page. If these repos ever move into an organization, add the required-workflows rule targeting this repo's `strict-dad.yml` at a pinned SHA.

## Costs

- **GitHub Actions**: private repos on Free get **2,000 minutes a month** (Linux 1x, Windows 2x). Each job is billed rounded up to a whole minute, and a run has four, so one push costs about **4-6 minutes**: roughly 300-500 PR pushes a month. Editing the PR description re-runs it too.
- **AI review**: on your PC through the Claude Code CLI with **your Claude subscription**, not an API key (`ANTHROPIC_API_KEY` is removed from its environment). Reviews that fail before the AI step (red CI, unreadable files) don't use it.

## Privacy

- Code goes to Claude **only** through the local CLI on your PC, under your own Claude account.
- The GitHub token comes from `gh auth token`, stays in memory, and is redacted from every log line. The signing key stays in `%USERPROFILE%\.jsspec\`.
- `data/` (git-ignored) holds `state.json` (today's counts, the last 60 results), `ledger.json` and `ledger-audit.log`. It never holds tokens.
- The status page binds to 127.0.0.1, with a Host guard, a strict CSP and no `innerHTML`. Actions (poll, pause, retry, verify, ledger clear) only work on this PC.

## Out of scope

- **Pull requests from forks.** The pipeline skips them and the reviewer ignores them.
- **Merging.** Strict Dad never merges, approves or requests changes.
- **This repo's own PRs** run the pipeline from the PR's own commit (`self-test.yml`), so their `referenced_workflows` SHA is a merge commit, not `main`. The reviewer only trusts it if that SHA is in `trustedWorkflowShas`. Any change to the checks is a `.github/` change anyway, so it needs Jess's override.

## Development

```
npm test                                      # node:test, Windows-friendly
node tools/embed.mjs                          # after editing checks/*.mjs (a test fails until you do)
npm run demo                                  # the reviewer with made-up data on 4199
node checks/security.mjs --repo <dir> --all   # scan a whole repo, every line counts as new
```
