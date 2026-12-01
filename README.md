# JS SPEC // STRICT DAD

> The reviewer nobody gets past.

Every JS Spec pull request goes through three things:

| What | Who runs it | What it checks |
| --- | --- | --- |
| `strict-dad/tests` | GitHub Actions | `node --check` on every `.js/.mjs/.cjs`, then `npm test` |
| `strict-dad/security` | GitHub Actions | cheap, strict pattern checks on what the PR changes |
| `strict-dad/ai-review` | the local reviewer on Jess's PC | verifies the two above **from the workflow runs themselves**, runs an independent read-only Claude Code review, and signs the whole result |

**Statuses are hints for people, not proof.** Any workflow can post a status as `github-actions[bot]`, and Loki (ChatGPT's GitHub connector) acts as Jess's own account. So the reviewer is the single signer of a complete verdict: every review comment ends with a **marker v3** signed by a key that only exists on Jess's PC. IDM merges only on a valid signed marker, and re-checks the workflow runs itself as well.

Plain Node, zero dependencies, ES modules, `node:test`. Part of **JS Spec**, the family of small local apps by [Jessplayz2021](https://github.com/Jessplayz2021).

## What's in here

```
.github/workflows/strict-dad.yml   the reusable workflow (with the checkers embedded in it)
.github/workflows/self-test.yml    runs the pipeline on this repo's own PRs
templates/caller.yml               the tiny workflow every other repo gets
checks/security.mjs                the security checker and the shared self-change rules (embedded into the workflow)
checks/tests.mjs                   test-job helper: pick the Node version, node --check
server.mjs, lib/, public/          the local reviewer and its status page (port 4189, demo 4199)
tools/enable-access.mjs            lets your other private repos call this workflow
tools/install-caller.mjs           writes the caller workflow into a local checkout
tools/embed.mjs                    copies checks/*.mjs into the workflow after you edit them
START-STRICT-DAD.bat               double-click to start the reviewer
```

**For IDM:** the self-change rules (`selfChangeFindings`, `reachableScripts`, `scriptFiles`, `isTestPath`, `isTestRelated`, `isTestFileName`, `SELF_CHECK_MESSAGE`) live in `checks/security.mjs`. That file is canonical and self-contained: it imports only Node built-ins, never the rest of Strict Dad. It has to stay a single file because it is embedded into the workflow. Vendor it from a tagged commit.

## The checks

### strict-dad/tests

1. Checks out the PR head (token not kept on disk).
2. Picks Node: the repo's `package.json` `engines.node` (e.g. `>=22.0.0`), else **26**.
3. `node --check` on every tracked `.js/.mjs/.cjs` (parses, never runs).
4. `npm ci` **only** if `package-lock.json` pins at least one package (the family has none).
5. `npm test`, if there's a real test script.

It runs on `ubuntu-latest`. A caller can ask for `windows-latest` or `ubuntu-24.04` (`node tools/install-caller.mjs <repo> --windows`); anything else, such as a self-hosted runner, falls back to `ubuntu-latest`.

### strict-dad/security

`checks/security.mjs` is a **speed bump, not a sandbox**: cheap pattern rules that catch the obvious and the lazy. Someone determined can write code it doesn't see. The AI review and Jess are the other two layers. What it does promise is to **fail closed**: a file it can't read, a diff it can't see, or too many files is a failure, never a silent skip.

It judges only **lines the PR adds or changes** (against the merge base, always `git diff --text`, so a `.gitattributes` `-diff` line can't hide anything). Old code is grandfathered until someone touches it.

| Check | Fails on |
| --- | --- |
| Every changed file could be checked | a text or code file with NUL bytes or over 2 MB; more than 3,000 changed files. A binary non-text file is still scanned for secrets with NULs stripped. |
| No secrets | GitHub, AWS, private-key, Slack, Anthropic, OpenAI, Google, Stripe and npm tokens. Also adding `.env`, `*.pem`, `*.key`, `id_rsa`-style files, `.netrc` or `credentials.json`, and an `.npmrc` auth token. Only a **whole-token** placeholder is ignored. Applies to test files too. |
| No innerHTML / eval / new Function | in app code: `innerHTML`/`outerHTML` (`=`, `+=`, `??=`, `\|\|=`, `&&=`, string keys), `insertAdjacentHTML`, `setHTMLUnsafe`/`parseHTMLUnsafe`, `createContextualFragment`, `srcdoc`, `setAttribute('on…'/'srcdoc')`, `document.write`; `eval` in any spelling (`(0, eval)`, `const e = eval`, `window.eval`, `globalThis['eval']`); `Function`/`new Function`, `= Function`, `Reflect.construct(Function`, `.constructor(`; string or concatenated `setTimeout`/`setInterval`; `node:vm`; `Worker(…, { eval: true })`; `import('data:…')` and computed `import(…)`; `\u` escapes in code. Also any line the lexer can't parse plainly. The rules run twice: once with regex literals blanked, and once with them kept, so `{} / eval(x) / 1` can't hide. A changed file that a changed JS file imports or requires (`import './x.txt'`) is scanned as JS too. |
| No shell options, child_process or exec() | any `shell:` that isn't `false`, `.shell =`, `['shell'] =`; **any** `child_process` mention; `createRequire`; `process.getBuiltinModule`; a bare `exec(`. Starting `cmd`/`powershell`/`bash` as a program warns. |
| No new npm dependencies | any new dependency name (if it's really wanted, Jess overrides it in IDM; a PR-description line isn't enough, since anyone writing the PR could add one); git/URL/file/`user/repo`/`npm:` specs; `overrides`, `resolutions`, `bundle(d)Dependencies`. |
| Lockfile sanity | dependencies without `package-lock.json`; other lockfiles; a malformed lockfile; **any** pinned package when `package.json` declares none; entries without `resolved`, `link` entries, foreign registries, missing `sha512` integrity. |
| Shell scripts | `bash -n` (no bash at all is a failure), then `shellcheck --severity=warning`. |
| Changes to its own checks | **a warning, never a failure.** It's decided from the compare file list by the reviewer and by IDM, never from this job's status. The status says "Passed; changes its own checks (Jess decides in IDM)". It covers `.github/`, any `.npmrc` or `.gitattributes`, deleted or renamed-away tests (`test/`, `tests/`, `Tests/`, `*.test.*`), and a changed `test`/`pretest`/`posttest` script or any script those reach: `npm run [-s\|--silent] x`, `npm test`, `yarn x`, `node --run x`, `npm-run-all`/`run-s`/`run-p` (with globs), and env/`cross-env`/`npx` prefixes. It also covers files those scripts run directly, and `--prefix dir` packages (`dir/package.json`). |

Only the top-level `tests/` folder is exempt from the code-pattern rules; nothing under `public/` or `lib/` ever is.

### strict-dad/ai-review

The local reviewer posts **one** review comment per (head, base) pair, findings ranked critical > high > medium > low > info, each with `file:line`, ending in the signed marker. The status is `success` only when the AI verdict is pass **and** `cireason=none`.

## How a pull request is kept from changing its own checks

- **The checker isn't in the PR.** `tools/embed.mjs` copies `checks/security.mjs` and `checks/tests.mjs` **into** `strict-dad.yml`, which GitHub fetches from `js-spec-strict-dad` itself. A test fails if they drift.
- **PR code never holds a token that can set a status.** Only `start` and `report` have `statuses: write`, and they never check out or run anything. The workflow default is `permissions: {}`.
- **PR text never reaches a script.** No `run:` block contains `${{ }}`; PR output runs behind `::stop-commands::`; no `pull_request_target`; actions pinned by SHA.
- **The caller lives in the PR's branch, so the reviewer trusts runs, not statuses, and binds them to this PR and base (`lib/ci.mjs`):**
  - **no other PR (any state) shares the head commit**: checked with `/commits/H/pulls` and an issue search. An incomplete search counts as "can't verify";
  - **every** `pull_request` run for H on the caller path completed successfully, and came from the PR's own head repository;
  - **at least one of them started after T**, the newest `base_ref_changed`/`reopened` event on the PR's complete timeline (or the PR's creation). A run against an older base doesn't count;
  - in every run, **every** reference into `jessplayz2021/js-spec-strict-dad` is exactly `.github/workflows/strict-dad.yml` (compared case-insensitively, no `..`) at a SHA listed in **`trusted-pipeline.json`**. There is at least one, and all runs used the same SHA;
  - in every run, the jobs named exactly `strict-dad / Tests` and `strict-dad / Security` succeeded.
- Callers never cancel runs (no `concurrency`), because a cancelled run would block "every run must pass".

### The trust anchor: trusted-pipeline.json

The trusted pipeline versions come **only** from `%USERPROFILE%\.jsspec\trusted-pipeline.json` (or `trustedPipelineFile` in config), shaped `{ "shas": ["<40 hex>", ...] }`.
- **Strict Dad only reads it.** IDM appends the merge commit after it merges a `js-spec-strict-dad` PR; Jess can add one on the PC.
- **No SHA is ever trusted because a branch points at it.** The reviewer doesn't read `main` or any other ref by name.
- **Missing, malformed, or a run on a version not in it:** nothing is signed. The review waits.
- **Never put a PR's merge commit SHA in it.** That would trust the PR's own copy of the pipeline. Round 2's live test used a scratch `config.json` with one; no `config.json` is committed, since it's git-ignored.

## Marker v3

```
<!-- strict-dad:v3 repo=<owner/name lowercase> pr=<n> head=<H> base=<B> basesha=<BS> verdict=<pass|fail> ci=<pass|fail> cireason=<none|self-change|failed> wf=<sha or none> mac=<64 hex> -->
mac = lowercase hex HMAC-SHA256(key, "v3|repo|pr|head|base|basesha|verdict|ci|cireason|wf")
```

- `ci=pass` if and only if `cireason=none`.
- `cireason=self-change` means every CI check was green and correctly bound, and the only problem is that the PR touches its own checks (or the repo is js-spec-strict-dad). `wf` then names the pipeline that ran.
- `cireason=failed` means a real CI failure.
- **The AI verdict is independent:** Strict Dad never turns it into a fail because the PR touches sensitive paths. Jess decides those in IDM. A planted verdict marker in the PR still fails the AI verdict.
- v2 markers are not accepted anywhere.

The reviewer reviews a frozen pair:
1. It reads the PR: head H, base B, base SHA BS.
2. It takes the diff **and** the file list from `GET /compare/BS...H`, never from `/pulls/n`, which can move.
3. It reads the PR again and stops if H or B changed.
4. It verifies CI as above and looks for self-changes.
5. It runs the AI on exactly that diff, in a checkout of exactly H.

The key is 32 random bytes in `%USERPROFILE%\.jsspec\strict-dad.key`, locked with `icacls`, never logged or sent. The model can't forge a marker: its text is HTML-escaped, and a comment with two markers is rejected.

### The ledger

`data/ledger.json` holds one entry per `repo|pr|head|base`, and its final entry is the **whole signed tuple** `{ verdict, ci, cireason, wf, basesha }`.
- **Recorded before posting.** The tuple is written together with the exact signed comment, **before** the comment is posted. If posting fails, the same signed comment is re-sent later; the commit is never reviewed twice. A review too long for GitHub is cut to fit, with the marker whole and last.
- **A signed tuple is final.** A different tuple for the same key is refused until Jess clears the entry on the PC. Clearing is audited in `data/ledger-audit.log`. It needs a one-time, 2-minute token that the server gives only to a same-origin request from its own status page (the **Clear** button), plus the app header. Any program on this PC as the same user could still imitate that request; this guard only stops one-shot scripts.
- **Damaged or unsaveable ledger.** A ledger file with the wrong shape stops the reviewer from starting. Saves retry Windows file locks with back-off, and a ledger that still can't be saved stops all reviews until restart.
- **"Already reviewed"** comes from the ledger only, never from a status.

### /api/verify (for IDM)

```
POST http://127.0.0.1:4189/api/verify
X-Strict-Dad: 1
Content-Type: application/json

{ "repo": "Jessplayz2021/js-spec-hub", "pr": 12, "head": "<40-hex head sha>", "base": "main", "marker": "<the review comment body, or just the marker>" }
-> { "valid": true, "verdict": "pass", "ci": "fail", "cireason": "self-change", "wf": "<sha>", "basesha": "<sha>" }
-> { "valid": false, "reason": "bad-mac" | "no-marker" | "malformed-marker" | "duplicate-marker" | "marker-not-last" | "wrong-head" | "wrong-base" | "wrong-pr" | "wrong-repo" | "not-in-ledger" | "ledger-mismatch" | "no-key" | "error" | ..., ... }
```

- **Request rules.** All five fields are required with exact types; anything else, or an extra field, is **400**, and over 128 KB is **413**. It works only from this PC, with the app header, and it only verifies: nothing can be signed through it.
- **What `valid` means.** `valid: true` means the marker is **authentic and current**: the MAC is good, every field matches the request, and the ledger's final tuple equals the marker's tuple exactly. Whether that tuple is mergeable is IDM's rule (`verdict=pass` and `cireason=none`, or `self-change` plus Jess's sign-off).
- **Fallback.** If the reviewer is down, IDM reads the key and `data/ledger.json` read-only and applies `verifyMarker()` from `lib/marker.mjs` plus the same tuple rule.

**What the key does and doesn't protect.** Loki works in the cloud and can't reach a file on this PC. But **any process running as the same Windows user can read the key**, including local AI agents. Stronger options for later: run the reviewer under a dedicated low-privilege Windows account, with IDM using only `/api/verify`, or on the JS Spec OS mini PC as a separate user.

## Fail closed

Anything uncertain means **no**. Each case has its own test.

**Never signed: the reviewer waits and retries.** It sets a `pending` status with the reason, records nothing in the ledger, and looks again in 5 minutes. This happens when:
- a Strict Dad run for the commit is still going, or was cancelled;
- any GitHub API call fails or is rate-limited, or a list comes back partial or paginated-but-incomplete: workflow runs, jobs, the PR timeline, `/commits/H/pulls`, or the search (`incomplete_results`);
- `trusted-pipeline.json` is missing or malformed, or a run used a pipeline SHA that isn't in it;
- `package.json` can't be read;
- no run has started since the base was last set, or no run exists at all, but only for the first `missingCiMinutes` (20).

**Signed fail:**
- **`cireason=failed`, CLI not run:** another PR shares the head; a run failed; a run came from another repository; a reference isn't exactly `strict-dad.yml`; the runs used different SHAs; a required job is missing, skipped or failed; no run against the current base after `missingCiMinutes`.
- **`verdict=fail`:** something can't be inspected (the 300-file compare cap, a diff over `maxDiffKB` or one GitHub won't send, a text file without a readable patch); or the CLI errors, times out, or answers without exactly one well-formed verdict block with this run's nonce.

**Infrastructure failure isn't a verdict.** A reviewer crash (GitHub down mid-review, a write refused, the ledger unsaveable) leaves an `error` status and nothing final in the ledger. A signed comment that didn't post is re-sent.

**`/api/verify` says `valid: false`** for anything it can't confirm. **Absence is never success.**

## The local reviewer

`START-STRICT-DAD.bat` (or `npm start`) opens **http://127.0.0.1:4189**: waiting, queued, running and recent results, with Pause, "Check GitHub now", Retry (errors only; the CI gate still applies) and Clear (signed results, confirmed and audited). `npm run demo` runs it on **4199** with made-up PRs and a made-up Claude.

- **Caps:** at most `dailyCap` (20) and `perRepoDailyCap` (8) AI runs a day. Only reviews where the CLI actually ran count.
- **The checkout:** `git init` + `git fetch --depth=1 origin <sha>`.
  - The token goes in as an `http.extraheader` through `GIT_CONFIG_*` environment variables only.
  - Global and system git config are skipped, symlinks check out as plain files, and LFS downloads nothing.
  - `.git`, `.claude/`, `CLAUDE.md`, `CLAUDE.local.md` and `.mcp.json` are deleted before the model starts.
- **The CLI:** the newest VS Code extension's `claude.exe` by version number, or `claudePath`. Prompt on stdin, cwd = the checkout, no shell, the whole process tree killed after `timeoutMinutes`. The exact arguments:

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

### Prompt-injection defences

- **The PR stays inside the fence.** Everything the PR controls (base branch name, title, author, description, removed agent-file paths, file list, diff) goes between two random fence lines. Outside the fence there are only values Strict Dad made or checked.
- **The verdict block needs this run's nonce.** It must be the one and only block, at the end, carrying a random nonce that appears only outside the fence. Anything else fails.
- **Strict Dad reads the findings, not the model's word.** A `PASS` with a critical or high finding fails. Citations are checked against the checkout. A PR that contains Strict Dad's verdict-marker words fails.
- **One rule for every PR:** it must not weaken tests or checks.
- **The comment is built from parsed JSON.** HTML, `@mentions`, `[` and `]`, bare links, headings and `---` rules are defused, and tokens are redacted.
- **The service writes only two things,** both through `lib/writeguard.mjs`: the `strict-dad/ai-review` status and one `COMMENT` review.

## Setup

1. `node tools/enable-access.mjs --apply` (once).
2. Merge this repo's `main`.
3. Create `%USERPROFILE%\.jsspec\trusted-pipeline.json` with that merge commit, `{ "shas": ["<sha of main>"] }`. Later merges are appended by IDM.
4. Switch `self-test.yml` to call `Jessplayz2021/js-spec-strict-dad/.github/workflows/strict-dad.yml@main`, since a PR's own copy is never trusted. Until then this repo's PRs can't get a CI pass from the reviewer. It uses the PR's own copy only so the pipeline could be tested before it existed on `main`.
5. Add the caller to each repo with `node tools/install-caller.mjs <repo> --write <checkout>`, one PR each. Keep the job id `strict-dad`. Those PRs are `cireason=self-change` by design; Jess signs them off in IDM.
6. Start `START-STRICT-DAD.bat`. Needs Node 22+, `gh auth login`, and the Claude Code extension signed in.

| Setting | Default | |
| --- | --- | --- |
| `repos`, `skipRepos` | all `js-spec-*` + `JSspec-portfolio`; skip `js-spec-ideas` | which repos |
| `pollSeconds` | 120 | how often to look |
| `dailyCap`, `perRepoDailyCap` | 20, 8 | AI runs per day |
| `maxDiffKB` | 300 | bigger diffs are a signed fail |
| `timeoutMinutes` | 15 | the CLI is killed after this (a signed fail) |
| `missingCiMinutes` | 20 | how long a missing run is waited for |
| `trustedPipelineFile` | `""` (= `%USERPROFILE%\.jsspec\trusted-pipeline.json`) | the only source of trusted pipeline SHAs |
| `claudePath`, `model`, `effort` | `""` | CLI overrides |

## Soft gate now, hard gate with GitHub Pro (honestly)

On GitHub Free, private repos can't use rulesets: the gate is IDM's Merge button.
- **What a Pro ruleset adds:** "Require status checks" can block accidental merges.
- **What it doesn't prove:** a required check pinned to the GitHub Actions app (`integration_id` 15368) is satisfied by **any** Actions workflow posting that context, and `strict-dad/ai-review` is a plain status Loki can also post. So it doesn't prove the Strict Dad pipeline ran.
- **The binding rule is org-only:** "Require workflows to pass" (a `workflows` rule targeting `Jessplayz2021/js-spec-strict-dad/.github/workflows/strict-dad.yml` at a pinned SHA) exists for **organization** rulesets only. On a personal account, IDM's marker-v3 check stays the real gate.

## Costs and privacy

- **Actions minutes:** each push costs about 4-6 minutes on GitHub Free's 2,000 a month. Callers no longer cancel superseded runs, so rapid pushes cost a little more.
- **AI review:** it uses your Claude subscription locally (no API key). Reviews that fail before the AI step don't use it.
- **What goes where:** code reaches Claude only through the local CLI. The token stays in memory. `data/` (state, ledger, audit log) never holds tokens.

## Development

```
npm test                                      # node:test, Windows-friendly
node tools/embed.mjs                          # after editing checks/*.mjs (a test fails until you do)
npm run demo                                  # the reviewer with made-up data on 4199
node checks/security.mjs --repo <dir> --all   # scan a whole repo
```
