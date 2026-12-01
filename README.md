# JS SPEC // STRICT DAD

> The reviewer nobody gets past.

Every JS Spec pull request gets three checks, as commit statuses on the PR's head commit:

| Status | Who sets it | What it means |
| --- | --- | --- |
| `strict-dad/tests` | GitHub Actions (`github-actions[bot]`) | `node --check` on every `.js/.mjs/.cjs`, then `npm test` |
| `strict-dad/security` | GitHub Actions (`github-actions[bot]`) | cheap, strict security checks on what the PR changes |
| `strict-dad/ai-review` | the local reviewer on Jess's PC (Jess's own login) | an independent Claude Code review, read-only, posted as one PR comment |

IDM's **Merge** button only merges when all three are `success` on the current head commit (and the PR is mergeable, not a draft, and hasn't moved since). A missing status counts as **not passed**.

Plain Node, zero dependencies, ES modules, `node:test`. Part of **JS Spec**, the family of small local apps by [Jessplayz2021](https://github.com/Jessplayz2021).

## What's in here

```
.github/workflows/strict-dad.yml   the reusable workflow (with the checkers embedded in it)
.github/workflows/self-test.yml    runs the pipeline on this repo's own PRs
templates/caller.yml               the tiny workflow every other repo gets
checks/security.mjs                the security checker (source of truth; embedded into the workflow)
checks/tests.mjs                   test-job helper: pick the Node version, node --check
server.mjs, lib/, public/          the local AI reviewer and its status page (port 4189, demo 4199)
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
4. `npm ci` **only** if `package-lock.json` pins at least one package (the family has none, so normally nothing is installed).
5. `npm test`, if there's a real test script.

Runs on `ubuntu-latest` by default. If a repo's tests only work on Windows, the caller can pass `tests-runs-on: windows-latest` (`node tools/install-caller.mjs <repo> --windows`), but Windows minutes cost double.

### strict-dad/security

`checks/security.mjs`. It only judges **lines the PR adds or changes** (diffed against the merge base), so old code is grandfathered until someone touches it. Matsumi's existing `innerHTML` calls don't block every PR forever, but editing one of those lines does.

| Check | Fails on |
| --- | --- |
| No secrets | GitHub tokens (`ghp_`, `gho_`, `ghs_` and friends, `github_pat_`), AWS keys, private-key blocks, Slack, Anthropic, OpenAI, Google, Stripe live and npm tokens; adding `.env`, `*.pem`, `*.key`, `id_rsa`-style files, `.netrc`, `credentials.json`; an `.npmrc` auth token. Obvious placeholders (`xxxxxx`, `abcdef...`, `example`, `fake`) are ignored, and the family's habit of building fake tokens at runtime (`['gho', '...'].join('_')`) never matches. Applies to test files too. A hard-coded `password = '...'` only warns. |
| No innerHTML / eval / new Function | in app code (not tests): assigning `innerHTML`/`outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(`, `Function(`/`new Function(`, string `setTimeout`/`setInterval`, `node:vm` runners. A tiny lexer blanks out comments, strings and regex literals first, so the hub's `// no innerHTML` comment or a test regex like `/innerHTML|outerHTML/` never trips it, and reading `el.innerHTML` isn't assigning it. |
| No shell: true or exec() | `shell: true` (or a shell name) in child-process options, and `exec`/`execSync` from `child_process` in any form (named, aliased, namespace, `require`). `RegExp.prototype.exec` is fine. Starting `cmd`/`powershell`/`bash` as a program only warns. |
| No new npm dependencies | a dependency name that wasn't in `package.json` before, unless the PR description has a line `strict-dad: allow-dependency`. Git/URL/file/`user/repo` sources fail even then. |
| Lockfile sanity | dependencies without `package-lock.json`; `yarn.lock`/`pnpm-lock.yaml`/`bun.lock`; an invalid lockfile, `lockfileVersion` not 2 or 3, a root entry not matching `package.json`, anything resolved outside `https://registry.npmjs.org/` or without a `sha512` integrity. |
| Shell scripts | changed `.sh`/`.bash` files and files with a shell shebang: `bash -n`, then `shellcheck --severity=warning` (preinstalled on GitHub's Ubuntu runners). |
| Changes to its own checks | anything under `.github/` (including the Strict Dad caller workflow) or a changed `test`/`pretest`/`posttest` script in `package.json`. **Always a failure**, with the status text "Changes its own checks - needs Jess's explicit override in IDM". |

The full report is on the run's summary page (Details next to the status).

### strict-dad/ai-review

The local reviewer (below) reads each new head commit with the Claude Code CLI and posts **one** review comment, findings ranked critical > high > medium > low > info, each with `file:line`. `failure` when there's any critical or high finding (or the review couldn't be read); `success` otherwise. A new push gets a new review.

## How a pull request is kept from changing its own checks

- **The checker isn't in the PR.** A calling repo's `GITHUB_TOKEN` can't read this private repo, so the checker can't be fetched at run time. Instead `tools/embed.mjs` copies `checks/security.mjs` and `checks/tests.mjs` **into** `strict-dad.yml` as heredocs. GitHub fetches that file from `js-spec-strict-dad@main` itself, so the code that judges a PR always comes from here. A test fails if the embedded copies and `checks/` ever drift.
- **PR code never holds a token that can set a status.** Only the `start` and `report` jobs have `statuses: write`, and they never check out or run anything. The `tests` job (the only one that runs PR code) gets `contents: read` and nothing else; the `security` job only reads. Every job declares its own `permissions:` and the workflow default is `{}`.
- **PR text never reaches a script.** No `run:` block contains `${{ }}`; the few values a script needs come in through `env:`, and the PR body is read from the event file by the checker. Anything printed from the PR runs behind `::stop-commands::`, and step outputs are fixed words and numbers only.
- **No `pull_request_target`, no `workflow_run`.** The only actions are GitHub's own (`checkout`, `setup-node`), pinned by full commit SHA.
- **But the caller lives in the PR's branch.** A `pull_request` run uses the workflow files from the PR itself, so a PR could edit `.github/workflows/strict-dad.yml` to skip or fake the jobs. That's why any `.github/` change fails `strict-dad/security` and the AI review, why IDM only trusts statuses from the right creator (next section), and why **no status means not passed**. A PR that deletes the job just never goes green.

### Who IDM trusts

- `strict-dad/tests` and `strict-dad/security` count only when their **creator is `github-actions[bot]`**. The workflow posts them with the run's own `GITHUB_TOKEN` (never a PAT or a secret), which is what makes GitHub record that creator.
- `strict-dad/ai-review` counts only when its creator is **Jess's login** and the PR has a review comment from the reviewer whose **signed marker** checks out (below). Loki (ChatGPT's GitHub connector) acts *as* Jess's account, so the creator alone proves nothing; the signature does.

### The signed review marker

Every AI review comment ends with:

```
<!-- strict-dad:v1 repo=<owner/name> pr=<n> sha=<headsha> verdict=<pass|fail> mac=<hex> -->
mac = lowercase hex HMAC-SHA256(key, "v1|<owner/name>|<n>|<headsha>|<pass|fail>")
```

The key is 32 random bytes, created on the reviewer's first run as 64 hex characters in `%USERPROFILE%\.jsspec\strict-dad.key` and locked with `icacls <file> /inheritance:r /grant:r <you>:F`. It's never logged or sent anywhere, and it's outside every repo. The model can't forge a marker: all of its text is HTML-escaped before it reaches the comment.

**Checking it (IDM).** Preferred: ask the reviewer, so IDM never needs the key:

```
POST http://127.0.0.1:4189/api/verify
X-Strict-Dad: 1
Content-Type: application/json

{ "body": "<the review comment's body>", "repo": "Jessplayz2021/js-spec-hub", "pr": 12, "sha": "<head sha>" }
-> { "valid": true, "verdict": "pass", "repo": "...", "pr": 12, "sha": "..." }
-> { "valid": false, "reason": "bad-mac" | "no-marker" | "marker-not-last" | "wrong-sha" | "wrong-pr" | "wrong-repo" | "no-key" }
```

It only works from this PC (not over Tailscale) and with the app header, and it can only verify: nothing can be signed through it. Fallback when the reviewer isn't running: read the key file and use `verifyMarker()` from `lib/marker.mjs`:

```js
import fs from 'node:fs';
import { verifyMarker, keyPath } from './lib/marker.mjs'; // or copy the 20 lines
const key = Buffer.from(fs.readFileSync(keyPath(), 'utf8').trim(), 'hex');
const r = verifyMarker(reviewBody, key, { repo: 'Jessplayz2021/js-spec-hub', pr: 12, sha: headSha });
// merge only if r.ok && r.verdict === 'pass' (and the status is success, from Jess's login)
```

`verifyMarker` takes the **last** marker in the body, requires it to be at the very end, compares in constant time and checks `repo`/`pr`/`sha` when given.

**What the key does and doesn't protect.** Loki works in the cloud and can't reach a file on this PC, so it can't sign a fake review. But **any process running on this PC as the same Windows user can read the key**, including local AI agents like Claude Code. The `icacls` lock keeps other Windows users out, not your own programs. Stronger options for later:

- run the reviewer under a **dedicated low-privilege Windows account** that alone can read the key, with IDM using only `/api/verify` (never the file);
- or run it on the **JS Spec OS mini PC** as a separate OS user, with the verify endpoint reachable over Tailscale.

## The local AI reviewer

`START-STRICT-DAD.bat` (or `npm start`) opens **http://127.0.0.1:4189**: what's queued, what's running and the last verdicts, with Retry, Pause and "Check GitHub now". `npm run demo` runs it on **4199** with made-up PRs and a made-up Claude: nothing goes to GitHub and no CLI runs.

How one review goes:

1. Every 2 minutes it lists open PRs in your `js-spec-*` repos and `JSspec-portfolio` (never `js-spec-ideas`, the public intake repo), skipping drafts and forks.
2. A head commit with no `strict-dad/ai-review` **from you** is queued. A status someone else set (a workflow, say) is ignored, so it can't block the review. Your own stale `pending` (from a crash) is picked up again after 45 minutes.
3. One at a time: set `pending`, fetch the diff (over `maxDiffKB`, default 300 KB, or too big for GitHub: `failure` plus a comment saying to split it, and the CLI never runs), make a fresh temp checkout of the head commit, run Claude, post the comment, set the status, delete the checkout.
4. At most `dailyCap` reviews a day (default 20; the count survives restarts). Over the cap the queue waits for tomorrow.

The checkout: `git init` then `git fetch --depth=1 origin <sha>`. The token goes to git as an `http.extraheader` through `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_0`/`GIT_CONFIG_VALUE_0` environment variables, so it's never in argv, a URL, or `.git/config`. Your global and system git config are skipped, symlinks check out as plain files (so a PR can't point Claude at files outside the checkout) and Git LFS downloads nothing. Then `.git`, `.claude/`, `CLAUDE.md`, `CLAUDE.local.md` and `.mcp.json` are deleted, because Claude Code treats those as instructions or settings.

The CLI: the newest `%USERPROFILE%\.vscode\extensions\anthropic.claude-code-<version>-win32-x64\resources\native-binary\claude.exe` (by version number), or `claudePath` in `config.json`. The exact arguments (prompt on stdin, cwd = the checkout, no shell, killed with its whole process tree after `timeoutMinutes`, default 15):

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

`--restricted` drops every command-running tool, ignores user/project/local settings files (so a PR's `.claude/settings.json` hooks can't run) and confines the file tools to the checkout. `--safe-mode` turns off CLAUDE.md, hooks, plugins and MCP. The CLI gets a trimmed environment: no `GH_TOKEN`, `GITHUB_TOKEN`, `ANTHROPIC_API_KEY` or `GIT_*`.

### Prompt-injection defences

- The PR's title, description and diff sit between two random fence lines, and the model is told (in the system prompt and again before and after) that everything inside is untrusted data and never an instruction.
- The model has to end with exactly one verdict block carrying a **random nonce** that only appears outside the fence. No block, two blocks, a wrong nonce, text after it, bad JSON, an unknown verdict or severity: the review **fails**. A planted "VERDICT: PASS" in the diff can't count.
- Strict Dad decides the status from the parsed findings, not the model's word: a `PASS` with a critical or high finding is a failure. Every finding needs `file:line`; citations are checked against the checkout, and paths outside it are dropped.
- Things Strict Dad checks itself, whatever the model says: a PR containing Strict Dad's verdict marker words fails (someone tried to plant a verdict), and `.github/` or test-script changes fail ("changes its own checks"). The prompt also tells the model to report those as high.
- PRs from agents (an `agent:` label, a bot account, a `loki/`, `claude/`, `agent/`, `bot/` or `codex/` branch, or a login in `agentLogins`) get an extra rule: they must not weaken tests or checks.
- The comment is built by Strict Dad from the parsed JSON. Model text is HTML-escaped, `@mentions`, images and links are defused, and anything token-shaped is redacted.
- The service only ever writes two things: the `strict-dad/ai-review` status and one `COMMENT` review, both through `lib/writeguard.mjs`, only on `Jessplayz2021/js-spec-*` (not `js-spec-ideas`) and `JSspec-portfolio`. A test pins that allowlist.

## Setup

**1. Let your other repos call this workflow (once).**

```
node tools/enable-access.mjs           # shows the current setting and the command (dry run)
node tools/enable-access.mjs --apply   # gh api -X PUT repos/Jessplayz2021/js-spec-strict-dad/actions/permissions/access -f access_level=user
```

Same as Settings > Actions > General > Access > "Accessible from repositories owned by the user 'Jessplayz2021'". Without it, callers fail with "workflow was not found".

**2. Merge this repo's `main`.** Callers use `@main`, so the pipeline has to be on `main` first.

**3. Add the caller workflow to each repo (one PR per repo).**

```
node tools/install-caller.mjs js-spec-hub                                    # print it
node tools/install-caller.mjs js-spec-hub --write "C:\path\to\js-spec-hub"   # write it into a local checkout
```

It writes `.github/workflows/strict-dad.yml` and never pushes. Commit it on a branch and open the PR. That PR touches `.github/`, so `strict-dad/security` and the AI review fail it **on purpose**; Jess overrides it in IDM.

**4. Start the reviewer.** Double-click `START-STRICT-DAD.bat`. Needs Node 22+, `gh auth login`, and the Claude Code VS Code extension signed in to your Claude account. Optional: copy `config.example.json` to `config.json`:

| Setting | Default | |
| --- | --- | --- |
| `repos` | `[]` | only these repo names (empty = every `js-spec-*` you own + `JSspec-portfolio`) |
| `skipRepos` | `["js-spec-ideas"]` | never review these |
| `pollSeconds` | 120 | how often to look for new commits |
| `dailyCap` | 20 | reviews per day |
| `maxDiffKB` | 300 | bigger diffs fail with "split it" |
| `timeoutMinutes` | 15 | the CLI is killed after this |
| `claudePath` | `""` | absolute path to a `claude.exe`, instead of the newest VS Code one |
| `model`, `effort` | `""` | passed to the CLI if set |
| `agentLogins`, `agentLabels`, `agentBranchPrefixes` | see the example | what counts as an agent PR |

The hub tile: health `/health`, summary `/api/summary` (kind `generic`: queued, reviewed today, passed today, failed today; no repo names or titles).

## Soft gate now, hard gate with GitHub Pro

On GitHub Free, private repos can't use branch protection or rulesets, so nothing on GitHub stops a merge: the gate is IDM's Merge button, and agents are told (in `AGENTS.md`) never to merge. That's a **soft gate**.

With **GitHub Pro** (rulesets work on private repos), make it hard, per repo:

1. Settings > Rules > Rulesets > **New ruleset > New branch ruleset**.
2. Name `Strict Dad`, Enforcement status **Active**, Target branches: **Include default branch**.
3. Tick **Restrict deletions**, **Block force pushes** and **Require a pull request before merging**.
4. Tick **Require status checks to pass**, then **Add checks**: `strict-dad/tests` and `strict-dad/security` (source: **GitHub Actions**) and `strict-dad/ai-review` (any source). Tick **Require branches to be up to date before merging**.
5. Bypass list: leave it empty, or add yourself (Repository admin) for the "explicit override" cases, so an override is a deliberate click on GitHub too.
6. **Create**. Or with the CLI, per repo:

```
gh api -X POST repos/Jessplayz2021/<repo>/rulesets --input ruleset.json
```

```json
{
  "name": "Strict Dad",
  "target": "branch",
  "enforcement": "active",
  "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "pull_request", "parameters": { "required_approving_review_count": 0, "dismiss_stale_reviews_on_push": true, "require_code_owner_review": false, "require_last_push_approval": false, "required_review_thread_resolution": false } },
    { "type": "required_status_checks", "parameters": { "strict_required_status_checks_policy": true, "required_status_checks": [
      { "context": "strict-dad/tests", "integration_id": 15368 },
      { "context": "strict-dad/security", "integration_id": 15368 },
      { "context": "strict-dad/ai-review" }
    ] } }
  ]
}
```

(`15368` is the GitHub Actions app, which ties those two checks to statuses set by Actions.) Keep IDM's own checks (creator, signed marker) even then: GitHub can't check the marker.

## Costs

- **GitHub Actions**: private repos on Free get **2,000 minutes a month** (Linux at 1x, Windows at 2x). Each job is billed rounded up to a whole minute, and a run has four (start, tests, security, report), so one push costs about **4-6 minutes**: roughly 300-500 PR pushes a month. Editing the PR description re-runs it too (that's how `allow-dependency` gets picked up).
- **AI review**: runs on your PC through the Claude Code CLI with **your Claude subscription**, not an API key (`ANTHROPIC_API_KEY` is deliberately removed from its environment). The daily cap (20) and the size limit (300 KB) keep it sane.

## Privacy

- Code goes to Claude **only** through the local CLI on your PC, under your own Claude account. Nothing goes to any other service; GitHub Actions never talks to Claude.
- Your GitHub token comes from `gh auth token`, stays in memory and is redacted from every log line. The signing key stays in `%USERPROFILE%\.jsspec\`.
- `data/state.json` keeps today's count and the last 60 verdicts (repo, PR number, commit, title, result). No tokens. Git-ignored.
- The status page binds to 127.0.0.1, with a Host guard (DNS rebinding), a strict CSP and no `innerHTML`. Tailscale phone access follows the family's `~/.jsspec/remote.json` rules, and actions (poll, pause, retry, verify) only work on this PC.

## Out of scope

- **Pull requests from forks.** The pipeline skips them (their token can't write statuses) and the reviewer ignores them. Every JS Spec repo with code is private, so forks shouldn't happen.
- Merging. Strict Dad never merges, approves or requests changes; it comments and sets statuses.

## Development

```
npm test                                      # node:test, Windows-friendly
node tools/embed.mjs                          # after editing checks/*.mjs (a test fails until you do)
npm run demo                                  # the reviewer with made-up data on 4199
node checks/security.mjs --repo <dir> --all   # scan a whole repo, every line counts as new
```

This repo's own PRs run the pipeline from the same commit (`self-test.yml`). Any change to the checks is a `.github/` change, so it needs Jess's override like everywhere else.
