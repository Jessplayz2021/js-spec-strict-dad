# JS SPEC // STRICT DAD

> The reviewer nobody gets past.

Every JS Spec pull request goes through three things:

| What | Who runs it | What it checks |
| --- | --- | --- |
| `strict-dad/tests` | GitHub Actions | `node --check` on every `.js/.mjs/.cjs`, then `npm test` |
| `strict-dad/security` | GitHub Actions | cheap, strict pattern checks on what the PR changes |
| `strict-dad/ai-review` | the local reviewer on Jess's PC | verifies the two above **from the workflow runs themselves**, runs an independent read-only Claude Code review (and, once switched on, a read-only Codex review; see "Two reviewers"), and signs the whole result |

**Statuses are hints for people, not proof.** Any workflow can post a status as `github-actions[bot]`, and Loki (ChatGPT's GitHub connector) acts as Jess's own account. So the reviewer is the single signer of a complete verdict: every review comment ends with a **marker v3** (or **v4** or **v5**, once `markerVersion` is 4 or 5) signed by a key that only exists on Jess's PC. IDM merges only on a valid signed marker, and re-checks the workflow runs itself as well.

Plain Node, zero dependencies, ES modules, `node:test`. Part of **JS Spec**, the family of small local apps by [Jessplayz2021](https://github.com/Jessplayz2021).

## What's in here

```
.github/workflows/strict-dad.yml   the reusable workflow (with the checkers embedded in it)
.github/workflows/self-test.yml    runs the pipeline on this repo's own PRs
templates/caller.yml               the tiny workflow every other repo gets
checks/security.mjs                the security checker and the shared self-change rules (embedded into the workflow)
checks/tests.mjs                   test-job helper: pick the Node version, node --check
checks/attest.mjs                  verifies the pipeline's GitHub-signed attestation (shared with IDM)
server.mjs, lib/, public/          the local reviewer and its status page (port 4189, demo 4199)
tools/enable-access.mjs            lets your other private repos call this workflow
tools/install-caller.mjs           writes the caller workflow into a local checkout
tools/embed.mjs                    copies checks/*.mjs into the workflow after you edit them
START-STRICT-DAD.bat               double-click to start the reviewer
```

**For IDM:** the self-change rules (`selfChangeFindings`, `reachableScripts`, `scriptFiles`, `isTestPath`, `isTestRelated`, `isTestFileName`, `SELF_CHECK_MESSAGE`) live in `checks/security.mjs`. That file is canonical and self-contained: it imports only Node built-ins, never the rest of Strict Dad. It has to stay a single file because it is embedded into the workflow. Vendor it from a tagged commit. The same goes for **`checks/attest.mjs`** (`verifyAttestation`, `bindMergeCommit`, `createJwksCache`, `readZipEntry`, `isAttestingPipeline`): one file, Node built-ins only, so IDM checks the attestation exactly the way the reviewer does. `verifyAttestation(jwt, { ..., pipelineRepo })` takes the pipeline repository as an option (default `Jessplayz2021/js-spec-strict-dad`; owner/repo case-insensitive, path exact, no `..`); IDM passes another name only after Jess confirms a rename on the PC.

## The checks

### strict-dad/tests

1. Checks out the PR head (token not kept on disk).
2. Picks Node: the repo's `package.json` `engines.node` (e.g. `>=22.0.0`), else **26**.
3. `node --check` on every tracked `.js/.mjs/.cjs` (parses, never runs).
4. `npm ci` **only** if `package-lock.json` pins at least one package (the family has none). Otherwise every committed `node_modules/` folder is deleted first, so a PR can't ship its own `node_modules/.bin/node` and swap the Node that runs the tests.
5. Refuses to run if any `node_modules/.bin/node*` exists (a package's bin named `node`).
6. `npm test`, if there's a real test script.

It always runs on `ubuntu-latest`. The caller passes no inputs at all (no runner choice, no Node override): everything the pipeline does is decided inside `js-spec-strict-dad`.

### strict-dad/attest

The last job, `Attest`, runs only when Tests and Security succeeded. It asks GitHub for an OIDC token with the audience `strict-dad-attest` and uploads it as the artifact `strict-dad-attestation` (one file, `attestation.jwt`, kept 90 days). It never checks out or runs PR code, and it is the only job with `id-token: write`. See "The attestation" below.

### strict-dad/security

`checks/security.mjs` is a **speed bump, not a sandbox**: cheap pattern rules that catch the obvious and the lazy. Someone determined can write code it doesn't see. The AI review and Jess are the other two layers. What it does promise is to **fail closed**: a file it can't read, a diff it can't see, or too many files is a failure, never a silent skip.

It judges only **lines the PR adds or changes** (against the merge base, always `git diff --text`, so a `.gitattributes` `-diff` line can't hide anything). Old code is grandfathered until someone touches it.

| Check | Fails on |
| --- | --- |
| Every changed file could be checked | a text or code file with NUL bytes or over 2 MB; more than 3,000 changed files. A binary non-text file is still scanned for secrets with NULs stripped. |
| No secrets | GitHub, AWS, private-key, Slack, Anthropic, OpenAI, Google, Stripe and npm tokens. Also adding `.env`, `*.pem`, `*.key`, `id_rsa`-style files, `.netrc` or `credentials.json`, and an `.npmrc` auth token. Only a **whole-token** placeholder is ignored. Applies to test files too. |
| No innerHTML / eval / new Function | in app code: `innerHTML`/`outerHTML` (`=`, `+=`, `??=`, `\|\|=`, `&&=`, string keys), `insertAdjacentHTML`, `setHTMLUnsafe`/`parseHTMLUnsafe`, `createContextualFragment`, `srcdoc`, `setAttribute('on…'/'srcdoc')`, `document.write`; `eval` in any spelling (`(0, eval)`, `const e = eval`, `window.eval`, `globalThis['eval']`); `Function`/`new Function`, `= Function`, `Reflect.construct(Function`, `.constructor(`; string or concatenated `setTimeout`/`setInterval`; `node:vm`; `Worker(…, { eval: true })`; `import('data:…')` and computed `import(…)`; `\u` escapes in code that decode to a character an identifier can hold (a control-character class in a regex can't hide a name, so it isn't flagged). The checker builds its own patterns from parts, so its source passes its own rules: a test scans the whole repo and requires zero failing findings. Also any line the lexer can't parse plainly. The rules run twice: once with regex literals blanked, and once with them kept, so `{} / eval(x) / 1` can't hide. A changed file that a changed JS file imports or requires (`import './x.txt'`) is scanned as JS too. |
| No shell options, child_process or exec() | **Fails on every way of shelling out, or of loading the module unseen:** any `shell:` that isn't `false`, `.shell =`, `['shell'] =`; `exec(` / `execSync(`; `createRequire`; `process.getBuiltinModule`; `process.binding`/`_linkedBinding`/`execve`/`dlopen` and `process[...]`; `import()` or `require()` with a computed (non-literal) module name. **Warns (Jess's decision, option c):** a plain `node:child_process` import or require is a warning with its own finding, so it still shows in the summary, and the AI review is told about every added line that uses it (the `file:line` list goes inside the untrusted block of the prompt, with a note to check each command it runs). Starting `cmd`/`powershell`/`bash` as a program also warns. |
| No new npm dependencies | any new dependency name (if it's really wanted, Jess overrides it in IDM; a PR-description line isn't enough, since anyone writing the PR could add one); git/URL/file/`user/repo`/`npm:` specs; `overrides`, `resolutions`, `bundle(d)Dependencies`. |
| Lockfile sanity | dependencies without `package-lock.json`; other lockfiles; a malformed lockfile; **any** pinned package when `package.json` declares none; entries without `resolved`, `link` entries, foreign registries, missing `sha512` integrity. |
| More speed bumps (round 4) | `Reflect.get`/`Reflect.apply`; the global object by a computed name (`globalThis[x]`); a name decoded with `[atob(`; `getPrototypeOf(...).constructor` (AsyncFunction); `URL('data:'/'blob:')` and such Workers; `module.register`; `.git/hooks`; `process.binding`/`_linkedBinding`/`execve`/`dlopen` and `process[...]`; `node:inspector`, `node:wasi`, `node:module`. Not caught (known): `new Worker(file)` and network calls in app code. |
| Tests stay local | in `tests/` files (otherwise exempt from the code rules): `fetch`, `http(s).request/get` to anything but a literal `127.0.0.1`/`localhost` URL, and `net`/`tls`/`dgram` connections. |
| No committed node_modules, .bin/ or executables | a `node_modules/` folder anywhere, any `.bin/` folder, or a file with mode `100755`. |
| Shell scripts | `bash -n` (no bash at all is a failure), then `shellcheck --severity=warning`. |
| Changes to its own checks | **a warning, never a failure.** It's decided from the compare file list by the reviewer and by IDM, never from this job's status. The status says "Passed; changes its own checks (Jess decides in IDM)". It covers `.github/`, `.forgejo/` and `.gitea/` (the folders Forgejo reads workflows from; any letter case), any `.npmrc` or `.gitattributes`, committed `node_modules/`, `.bin/` or executable files, a changed `engines` field, deleted or renamed-away tests (`test/`, `tests/`, `Tests/` (leaving them always counts), and files named like tests anywhere: `*test*.js/mjs/cjs/ts`, `*_test.*`, `*.spec.*`, `*.test.*`, `test.*`), and a changed `test`/`pretest`/`posttest` or install (`preinstall`/`install`/`postinstall`/`prepare`) script or any script those reach: `npm run [-s\|--silent] x`, `npm test`, `yarn x`, `node --run x`, `npm-run-all`/`run-s`/`run-p` (with globs), and env/`cross-env`/`npx` prefixes. It also covers files those scripts run directly, and `--prefix dir` packages (`dir/package.json`). |

Only the top-level `tests/` folder is exempt from the code-pattern rules; nothing under `public/` or `lib/` ever is.

### strict-dad/ai-review

The local reviewer posts **one** review comment per (head, base) pair, findings ranked critical > high > medium > low > info, each with `file:line`, ending in the signed marker. The status is `success` only when the AI verdict is pass **and** `cireason=none`.

## How a pull request is kept from changing its own checks

- **The checker isn't in the PR.** `tools/embed.mjs` copies `checks/security.mjs` and `checks/tests.mjs` **into** `strict-dad.yml`, which GitHub fetches from `js-spec-strict-dad` itself. A test fails if they drift.
- **PR code never holds a token that can set a status or mint an attestation.** Only `start` and `report` have `statuses: write`, only `Attest` has `id-token: write`, and none of them check out or run anything. The workflow default is `permissions: {}`.
- **PR text never reaches a script.** No `run:` block contains `${{ }}`; PR output runs behind `::stop-commands::`; no `pull_request_target`; actions pinned by SHA.
- **The caller lives in the PR's branch, so job names, statuses and `referenced_workflows` prove nothing on their own.** A rigged caller can skip the real `uses:` job (`if: false`) and add plain jobs named `strict-dad / Tests`; GitHub still lists the skipped workflow in `referenced_workflows` (confirmed live). So the root of trust is the **attestation** below; the older checks stay as belts.
- Callers never cancel runs (no `concurrency`), because a cancelled run newer than the attested one blocks a pass.

### The attestation (the root of trust for CI)

GitHub signs the `Attest` job's OIDC token, and the token's claims say **which workflow file the job ran in**, at which commit, for which PR, base and run. A plain job in a rigged caller can mint a token too, but GitHub then names the caller, not `js-spec-strict-dad/.github/workflows/strict-dad.yml`. `lib/ci.mjs` passes CI only when (`checks/attest.mjs` does the token part):

1. **Signature:** header `alg` exactly `RS256` (`none`, HS256 and every other alg refused), a `kid`, no `crit`; the key comes from GitHub's JWKS (`https://token.actions.githubusercontent.com/.well-known/jwks`, body capped at 256 KB while it's read, cached for at most 24 h, refetched for an unknown kid at most once a minute, with a back-off of 1 to 15 minutes after a failed fetch), an RSA public key of 2048+ bits; verified with `node:crypto`. An unknown kid is final only after a fetch made for it; inside the one-minute throttle it means "wait" (GitHub may have just rotated its keys).
2. **Token:** `iss` = `https://token.actions.githubusercontent.com`, `aud` = `strict-dad-attest`; `iat` not in the future (60 s skew), not older than 30 days, and inside the run's lifetime; `nbf` respected. (`exp` is ignored on purpose: the token is a record, checked later.)
3. **Pipeline:** `job_workflow_ref` = `Jessplayz2021/js-spec-strict-dad/.github/workflows/strict-dad.yml@<ref>` exactly (case-insensitive owner/repo; an `@<sha>` ref must equal `job_workflow_sha` in any case), `job_workflow_sha` 40 hex and in `trusted-pipeline.json` and not revoked (otherwise: wait, nothing signed). The pipeline at that SHA must itself have the `Attest` job (`isAttestingPipeline`, read once per SHA), so a pre-v4 SHA still on the list is refused.
4. **Binding:** `repository` = this repo, `event_name` = `pull_request`, `ref` = `refs/pull/<this PR>/merge`, `base_ref` and `head_ref` = the PR's, `run_id` = the run it was downloaded from, `runner_environment` = `github-hosted` (or `self-hosted`, only when the token also says `repository_visibility` = `private`: the CI box, below).
5. **Merge commit:** the claim `sha` is the merge commit GitHub tested. Its parents must be exactly `[an ancestor of (or equal to) the current base head, H]`.
6. **Runs:** A = the newest run for H with a valid attestation. Every run for H newer than A must also be finished, green and validly attested; an older failing run is fine (a fix re-ran). Any run still going means wait, and so does a newer run on a pipeline SHA that isn't trusted (yet). A malformed attestation zip makes that run invalid (it never keeps the PR waiting); only download errors are temporary. **Any run for H carrying GitHub's genuine attestation for another PR is a refusal** (this catches a PR whose branch was force-pushed away, which no PR list can find any more).
7. **Belts on A:** no other PR shares the head (any state, forks included: `/commits/H/pulls` plus the repo's full PR list, newest first; no search API, whose 30-a-minute limit is shared by every app on Jess's token. Only a repo with more than 1,000 PRs falls back to the search, which backs off per app when GitHub limits it); A comes from the PR's head repository; A started at or after T, the newest `base_ref_changed`/`reopened`/`automatic_base_change_succeeded`/`automatic_base_change_failed` event (or the PR's creation); every reference into `js-spec-strict-dad` is exactly `strict-dad.yml` at the attested SHA; the jobs `strict-dad / Tests`, `strict-dad / Security` and `strict-dad / Attest` succeeded **on GitHub-hosted runners** (`runner_group_name` "GitHub Actions", group id 0, no `self-hosted` label; a missing field means wait), or, for a **private** repo only, on that job's own CI box runner (below). The token's `runner_environment` only describes the Attest job, and a repo-level self-hosted runner could carry the label `ubuntu-latest`.

The artifact is downloaded through the API's 302 to GitHub's blob storage (`*.blob.core.windows.net` or `*.actions.githubusercontent.com` only, without the token), capped at 1 MB, and must be a zip with exactly one entry, `attestation.jwt` (16 KB max, CRC checked, the local header's name and method equal to the directory's, exactly one end-of-directory record that ends the file). The upload uses `overwrite: true`, so re-running all jobs replaces the attestation (see the live result below).

**What GitHub actually sends** (live, run 46717874522 on this repo's self-test PR #4): `iss`, `aud`, `sub` (`repo:<owner@id>/<repo@id>:pull_request`), `repository`, `repository_id`, `repository_owner(_id)`, `repository_visibility`, `event_name`, `ref` (`refs/pull/4/merge`), `ref_type`, `ref_protected`, `base_ref`, `head_ref`, `sha` (the merge commit), `workflow`, `workflow_ref`/`workflow_sha` (the **caller**), `job_workflow_ref`/`job_workflow_sha` (the **reusable workflow** the job ran in), `run_id`, `run_number`, `run_attempt`, `runner_environment` (`github-hosted`), `actor(_id)`, `check_run_id`, `jti`, `iat`/`nbf`/`exp`. Header: `alg` RS256, `kid`, `typ` JWT, `x5t`.

**The CI box (private repos only).** GitHub Actions minutes for private repos stopped, so a private repo's Strict Dad jobs run on Jess's own self-hosted runners in WSL on the PC (js-spec-hub `tools/ci-runner/`; `strict-dad.yml` picks them with `runs-on` when `github.event.repository.private`). Strict Dad accepts that only when all of these hold, and public repos are checked exactly as before:
- **The repo is private, by the signed token:** `repository_visibility` is exactly `private`. Never the API's word, never a label. `public`, `internal` or a missing claim: GitHub-hosted only.
- **The attestation:** `runner_environment` may then be `self-hosted` (`checks/attest.mjs`, `selfHostedPrivate`).
- **Each required job ran on its own box runner** (`lib/ci.mjs`, `CI_BOX_RUNNERS` / `ciBoxRunner`): runner group `Default`, labels exactly `self-hosted` plus the job's label, nothing else, and the job's runner name. `strict-dad / Tests` (the only job that runs PR code): `jsspec-ci-pr` with label `jsspec-ci-pr`. `strict-dad / Security` and `strict-dad / Attest`: `jsspec-ci-trusted` with label `jsspec-ci`. A box job may sit next to GitHub-hosted ones.
- **What this trusts:** only a repo admin (Jess) can register a repo runner, so a job on a runner with those names in a private repo ran on the box. What it can't prove: what that runner did. The box's own guards (separate users for PR code and trusted jobs, the firewall that keeps CI away from the apps' ports, `_work` wiped between jobs) are in the hub kit's README, under "What this can't stop".

**The base rule (agreed with IDM).** The attested merge commit's first parent must be **exactly** `BS`, the base SHA frozen with the reviewed diff; Strict Dad signs `basesha=BS`. If main moved after the run, Strict Dad waits (nothing signed, "close and reopen the PR, or push"), because GitHub re-runs reuse the old merge commit. When main moves after a signed review, Strict Dad sees the new base SHA and re-reviews the key: it waits for a run whose merge commit sits on the new base, then signs a new tuple with the new `basesha` (a new diff, so a new AI review). **IDM requires, at merge time, review `basesha` = the attested merge commit's `parents[0]` = the live base head** (`GET /repos/{repo}/git/ref/heads/{base}`); anything else waits for a fresh run and review.

**Limits.** It proves the trusted pipeline ran green on the merge of H into exactly `BS`. Retargets are tracked by T and `base_ref`. Retargets are tracked by T and `base_ref`. GitHub's automatic retarget (when a stacked PR's base branch is deleted) only happens with the repo's "automatically delete head branches" setting; without it the PR is closed (`base_ref_deleted`), seen live.

### The trust anchor: trusted-pipeline.json

The trusted pipeline versions come **only** from `%USERPROFILE%\.jsspec\trusted-pipeline.json` (or `trustedPipelineFile` in config), shaped `{ "shas": ["<40 hex>", ...], "revoked": ["<40 hex>", ...] }` (`revoked` is optional).
- **Strict Dad only reads it.** Trusting a pipeline SHA is a prompt in IDM: after a `js-spec-strict-dad` PR merges, IDM asks Jess to trust the merge commit ("Trust this commit…"), and only her answer adds it. Nothing adds a SHA automatically.
- **Where it is.** `STRICT_DAD_TRUSTED_PIPELINE` or `JSSPEC_TRUSTED_PIPELINE` (IDM reads the same two), else `%USERPROFILE%\.jsspec\trusted-pipeline.json`. If both variables are set and name different files, nothing is trusted: the reviewer waits with a clear error until one is removed.
- **Revoking.** The list only grows otherwise, so when a fix to Tests or Security lands, Jess moves the older SHAs to `revoked` (IDM mirrors the same rule). **Revoked always loses**, even if the SHA is still in `shas`. A PR whose only attested run used a revoked version waits for a re-run on a trusted one; nothing is signed meanwhile.
- **Renaming `js-spec-strict-dad` isn't supported: rename it back.** The reviewer only accepts `Jessplayz2021/js-spec-strict-dad`. A run attested by the pipeline in any other repository waits (pending, nothing signed); it never becomes a signed CI fail.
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

### Marker v4 (js-spec-idm#102)

v4 is v3 plus one field, `reviewers`, before `mac`. Strict Dad writes it only with `markerVersion: 4`; `/api/verify` and the ledger accept v3 and v4 either way.

```
<!-- strict-dad:v4 repo=<owner/name lowercase> pr=<n> head=<H> base=<B> basesha=<BS> verdict=<pass|fail> ci=<pass|fail> cireason=<none|self-change|failed> wf=<sha or none> reviewers=<R> mac=<64 hex> -->
mac = lowercase hex HMAC-SHA256(key, "v4|repo|pr|head|base|basesha|verdict|ci|cireason|wf|reviewers")
```

- `R` is `none` (no AI review ran: CI failed, an inspection failed, or the content had already failed) or a sorted, comma-separated list of `name:result` with no spaces: `claude:pass`, `codex:fail`, `claude:pass,codex:pass`, ...
- Making and verifying both refuse an inconsistent line: `verdict=pass` needs at least one entry and every entry `:pass`; any `:fail` entry, or `none`, needs `verdict=fail`.
- A re-signed review (same head and base SHA, newer pipeline) keeps the marker version it was signed at. A v4 entry is re-signed as v4 and carries the earlier `reviewers` over unchanged. A v3 entry (from before v4, so it has no reviewers) is re-signed **as v3**, even with `markerVersion: 4`: its verdict is final for that commit and base, and v4 couldn't truthfully say which reviewers ran. IDM reads that v3 pass as Claude alone, and accepts it only while `acceptMarkerV3` is on.
- A v4 entry is never re-signed as v3 (js-spec-idm#97). If `markerVersion` is set back to 3, a re-sign of a v4 review waits ("Not reviewed yet: ...") until it is 4 again, and the ledger refuses a v4-to-v3 re-sign for the same base SHA. Otherwise the reviewers would be dropped, and IDM would read the v3 pass as Claude alone.
- **Routing** (IDM checks it on its own too). `builder = builderLogins[lowercase(PR author login)]`, the author read from the GitHub API, never from the PR text. A v4 `verdict=pass` counts only when `reviewers` is exactly:

| builder | `reviewers` |
| --- | --- |
| `claude` | `claude:pass,codex:pass` |
| `codex` | `claude:pass` (Codex never reviews its own work) |
| anyone else (Jess, Loki, ...) | `claude:pass` or `codex:pass` |

  Strict Dad never signs a pass that breaks this (the PR waits instead). A signed fail is a fail whatever its reviewers.

The reviewer reviews a frozen pair:
1. It reads the PR: head H, base B, base SHA BS.
2. It takes the diff **and** the file list from `GET /compare/BS...H`, never from `/pulls/n`, which can move.
3. It reads the PR again and stops if H or B changed.
4. It verifies CI as above and looks for self-changes.
5. It runs the AI on exactly that diff, in a checkout of exactly H.

The key is 32 random bytes in `%USERPROFILE%\.jsspec\strict-dad.key`, locked with `icacls`, never logged or sent. The model can't forge a marker: its text is HTML-escaped, and a comment with two markers is rejected.

### Marker v5 (js-spec-idm#134): signed finding counts

v5 is v4 plus two signed fields before `mac`:

- **`counts`**: for each reviewer, how many **critical** and **high** findings it had, and how many of those high findings it tagged as "Jess decides".
- **`forced`**: `1` when Strict Dad failed the PR itself because it found planted verdict markers.

Why: IDM's AI sign-off (js-spec-idm#132) must decide "no critical finding" from signed data. Strict Dad's ledger text isn't signed, and any program on the PC could edit it. The exact format, the MAC message, the rules and examples are in **[docs/marker-v5.md](docs/marker-v5.md)**. In short:

```
<!-- strict-dad:v5 ... reviewers=claude:fail,codex:pass counts=claude:c0h1j1,codex:c0h0j0 forced=0 mac=<64 hex> -->
mac = lowercase hex HMAC-SHA256(key, "v5|repo|pr|head|base|basesha|verdict|ci|cireason|wf|reviewers|counts|forced")
```

- **Where the counts come from.** They are counted from each reviewer's parsed verdict block, never from the PR's text, the model's summary or the ledger. A reviewer with no readable verdict is `noverdict`, and no AI review at all is `counts=none`.
- **The "Jess decides" tag.** It is an optional `"needs_jess": true` on a high finding, asked for only at v5. It never changes a severity or a verdict: a fail stays a fail.
- **The switch.** `markerVersion: 5` writes v5 and does everything 4 does. **It is off by default** (`markerVersion` is 3). At 4, Strict Dad writes v4 exactly as before. The switch only changes which marker is **written**: `/api/verify` and the ledger always accept v3, v4 and v5.
- **Re-signing.** A v5 review is re-signed as v5 with the same counts. It is **never re-signed as v4 or v3**: with `markerVersion` set back, the re-sign waits until it is 5 again, and the ledger refuses it too. A v4 review stays v4 under `markerVersion: 5`.
- **A forced fail says so.** Strict Dad's own checks can force a fail when the PR plants verdict markers. At every marker version, the status of such a fail then starts with "Failed: Strict Dad's own checks", so it never reads like a plain "Failed: 1 high".

**The order to switch it on (important).** IDM on main today doesn't know v5. It reads a v5 marker as malformed and refuses to merge any PR that has one, even a marker for an older push. That is safe but blocks everything. So:

1. Update IDM to the version that accepts v5, and restart IDM.
2. Merge this change to Strict Dad, and restart Strict Dad (it still writes v3 or v4, as configured).
3. Only then set `"markerVersion": 5` in `config.json`, and restart Strict Dad again.

To go back, set `markerVersion` to 4 and restart. New reviews are then signed v4 again. Reviews already signed v5 wait for a re-sign until it is 5 again, and IDM still needs to read the v5 comments already posted.

### The ledger

`data/ledger.json` holds one history per `repo|pr|head|base` (`base` is the branch **name**, as IDM reads it; the base **SHA** is in the tuple), and its final entry is the **whole signed tuple** `{ verdict, ci, cireason, wf, basesha }`, plus `version` (3, 4 or 5), for v4 and v5 `reviewers`, and for v5 `counts` and `forced`. A v4 marker whose entry has no `reviewers` never matches, nor does a v5 marker whose entry lacks its counts.
- **Re-reviews (final round).** A signed key is final only for its context. Strict Dad re-reviews it, appending a new final tuple, when:
  - **the base SHA changed** (main moved): a full review, since the diff can differ;
  - **the attested pipeline changed**: the newest successful run for the head used another trusted pipeline (M2 trusted), or the signed `wf` was retired (no longer trusted). The commit and base SHA are the same, so the AI verdict stands and **no AI run happens**: only the CI fields are re-signed. If the new pipeline isn't trusted yet, it waits. The ledger enforces this: with the same base SHA a new tuple may not change the verdict.
  - A CI-failed entry (`wf=none`) stays final until the base SHA changes. The pipeline comparison runs at most every 10 minutes per signed key; the base SHA on every poll.
  - The old marker then no longer equals the final tuple, so `/api/verify` says `ledger-mismatch` for it, and IDM sees the new signature.
- **Recorded before posting.** The tuple is written together with the exact signed comment, **before** the comment is posted. If posting fails, the same signed comment is re-sent later; the commit is never reviewed twice. A review too long for GitHub is cut to fit, with the marker whole and last.
- **A signed tuple is final** for its context. A different tuple for the same key and the same base SHA and pipeline is refused until Jess clears the entry on the PC. Clearing is audited in `data/ledger-audit.log`. It needs a one-time, 2-minute token that the server gives only to a same-origin request from its own status page (the **Clear** button), plus the app header. Any program on this PC as the same user could still imitate that request; this guard only stops one-shot scripts.
- **Damaged or unsaveable ledger.** A ledger file with the wrong shape stops the reviewer from starting. Saves retry Windows file locks with back-off, and a ledger that still can't be saved stops all reviews until restart.
- **"Already reviewed"** comes from the ledger only, never from a status.
- **Content, not just heads (rounds 4 and 5).** A failing verdict also marks the content, under two keys in `contentFails`: `repo|tree of H|base` and `repo|patch:<git patch-id --stable of the reviewed diff>|base`. The patch-id ignores whitespace and line numbers, so re-pushing the same change with other spacing, or rebased onto a no-op base commit, matches too. A new commit or PR matching either key against the same base gets a signed fail without an AI run, and the ledger refuses to record a pass for it. This stops "push the same thing again until the AI says PASS". The patch-id comes from `git patch-id --stable` on stdin (no repository, no shell, a 30 s timeout); if it can't be computed the review is an error and is retried, never skipped.
- **Only judged content is marked.** Content is marked for an inspection failure, an AI verdict, or an "already failed" notice; a CI-only signed fail stays keyed by head (the same files with green CI still get their AI review).
- **Clear** on the status page clears the entry and every content key it carries (audited as `clear` and `clear-content`).

### /api/verify (for IDM)

```
POST http://127.0.0.1:4189/api/verify
X-Strict-Dad: 1
Content-Type: application/json

{ "repo": "Jessplayz2021/js-spec-hub", "pr": 12, "head": "<40-hex head sha>", "base": "main", "marker": "<the review comment body, or just the marker>" }
-> { "valid": true, "verdict": "pass", "ci": "fail", "cireason": "self-change", "wf": "<sha>", "basesha": "<sha>", "reviewers": "claude:pass", "version": 4 }
-> { "valid": false, "reason": "bad-mac" | "no-marker" | "malformed-marker" | "duplicate-marker" | "marker-not-last" | "wrong-head" | "wrong-base" | "wrong-pr" | "wrong-repo" | "not-in-ledger" | "ledger-mismatch" | "no-key" | "error" | ..., ... }
```

- **Request rules.** All five fields are required with exact types; anything else, or an extra field, is **400**, and over 128 KB is **413**. It works only from this PC, with the app header, and it only verifies: nothing can be signed through it.
- **What `valid` means.** `valid: true` means the marker is **authentic and current**: the MAC is good, every field matches the request, and the ledger's final tuple equals the marker's tuple exactly. Whether that tuple is mergeable is IDM's rule (`verdict=pass` and `cireason=none`, or `self-change` plus Jess's sign-off).
- **Versions.** v3, v4 and v5 markers are all verified, whatever `markerVersion` is. `version` says which; `reviewers` is the marker's string exactly, or `null` for v3. IDM compares `reviewers` like the other fields. A v5 answer also has `counts` (the marker's string exactly), `forced` (0 or 1) and `perReviewer` (the counts read, e.g. `{ "claude": { "critical": 0, "high": 1, "needsjess": 1 } }`, `null` for a reviewer with no readable verdict). IDM reads the counts from here, never from the ledger's `desc`. v3 and v4 answers are unchanged.
- **Fallback.** If the reviewer is down, IDM reads the key and `data/ledger.json` read-only and applies `verifyMarker()` from `lib/marker.mjs` plus the same tuple rule.

**What "this PC only" does and doesn't protect.** Loki works in the cloud and can't reach a file on this PC. But **anything running as Jess on this PC, Claude Code and other local AI agents included, can do what she can here**:
- read the signing key;
- drive every PC-only action (the status page's Clear, Retry, Pause and Review next, `/api/verify`, IDM's page) by sending the same requests the pages send;
- edit the files under `%USERPROFILE%\.jsspec`, including `trusted-pipeline.json`.

The one-time tokens and app headers only stop one-shot scripts and other websites, not a local program. Planned mitigations: PROD-01, or a separate Windows account for the reviewer and IDM (with IDM using only `/api/verify`), and Windows Hello for the actions that matter (D3). Until then, treat any local agent as able to act as Jess on this PC.

## Fail closed

Anything uncertain means **no**. Each case has its own test.

**Never signed: the reviewer waits and retries.** It sets a `pending` status with the reason, records nothing in the ledger, and looks again in 5 minutes. This happens when:
- a Strict Dad run for the commit is still going, or was cancelled;
- any GitHub API call fails or is rate-limited, or a list comes back partial or paginated-but-incomplete: workflow runs, jobs, artifacts, the artifact download, the merge commit, the PR timeline, `/commits/H/pulls`, the repo's PR list, or (only past 1,000 PRs) the search (`incomplete_results`, or GitHub's search limit: Strict Dad then stops searching until GitHub's `retry-after`/`x-ratelimit-reset`, else a minute, doubling while it keeps happening);
- GitHub's JWKS can't be fetched, or a kid is unknown inside the one-minute refetch throttle;
- the attested run used the pipeline from another repository (a renamed `js-spec-strict-dad`: this waits, it never turns into a signed fail);
- the attested merge commit sits on an older base than the reviewed `BS` (main moved: close and reopen the PR, or push);
- `trusted-pipeline.json` is missing or malformed, or the attested pipeline SHA (of the attested run, or of a newer run) isn't in it or is revoked;
- GitHub doesn't say which runner ran a required job, or the pipeline file at the attested SHA can't be read;
- the patch-id of the diff can't be computed (an `error` status);
- `package.json` can't be read;
- no run has started since the base was last set, or no run exists at all, but only for the first `missingCiMinutes` (20), or, while GitHub says Actions itself is down, up to `outageWaitHours` (6) (see "GitHub Actions outages" below).

**Signed fail:**
- **`cireason=failed`, CLI not run:** another PR shares the head; a run for H carries an attestation for another PR; no run has a valid attestation (after `missingCiMinutes`) or a newer run has none; the merge commit isn't `[BS, H]` (and its first parent isn't even an ancestor of `BS`); a run failed; the attested run came from another repository or before T; a reference isn't exactly `strict-dad.yml` at the attested SHA; the attested pipeline has no Attest job (pre-v4); a required job is missing, skipped, failed or ran on a self-hosted runner (other than its own CI box runner, in a private repo); the attestation artifact is malformed.
- **`verdict=fail`:** something can't be inspected (the 300-file compare cap, a diff over `maxDiffKB` or one GitHub won't send, a changed text file without a patch that the diff doesn't mark as binary, a truncated file tree); the same tree or the same patch-id already failed against that base; more than 40 findings, or a critical/high one anywhere in the list (every finding is validated and counted before any are trimmed for display); or the CLI errors, times out, or answers without exactly one well-formed verdict block with this run's nonce.

**Infrastructure failure isn't a verdict.** A reviewer crash (GitHub down mid-review, a write refused, the ledger unsaveable) leaves an `error` status and nothing final in the ledger. A signed comment that didn't post is re-sent.

**`/api/verify` says `valid: false`** for anything it can't confirm. **Absence is never success.**

### The emergency stop

While `~/.jsspec/emergency/STOPPED.json` exists (js-spec-idm#4), Strict Dad picks up no reviews, starts no AI, signs nothing and posts nothing, and its page can only be looked at. If the file can't be read, that counts as stopped. A review the stop interrupts is done again after the restart. A review that was already signed is posted after the restart.

### GitHub Actions outages

On 2 December 2026 GitHub Actions had a major outage, no Strict Dad run started, and after `missingCiMinutes` Strict Dad signed final fails ("no Strict Dad workflow run for this commit") on PRs that were fine. Each one needed a fresh push. So now (js-spec-idm#85), while GitHub itself says **Actions** is down, a PR without a run keeps waiting instead:

- **Where it comes from.** The JS SPEC hub's GitHub status light (`GET http://127.0.0.1:4180/api/github-status`; js-spec-hub README, "GitHub status light"), read by `lib/ghstatus.mjs`: 127.0.0.1 only (`JSSPEC_HUB_URL` may change the port, and must be exactly `http://127.0.0.1:<port>/`, or the light is never read), a plain GET with no token or cookies, no redirects followed, 1 MB cap, 2 s timeout, cached for 60 s, parsed strictly. Strict Dad never talks to githubstatus.com itself. The same file is in js-spec-radar.
- **When it waits.** Only when the light is `degraded` or `outage` **and** the Actions part is down or slow (or listed as affected). Then a PR with no Strict Dad run (or none since its base was last set) shows **"waiting: GitHub Actions outage"** on the page and on its pending status, past `missingCiMinutes`.
- **The ceiling.** At most `outageWaitHours` (default 6, at most 24; 0 switches the wait off), counted from when Strict Dad first saw the PR without a run. After that it is the same signed `cireason=failed` as before, outage or not.
- **Still fail closed.** "Status unknown", a hub that's down, slow or answers anything odd, `recovering`, `ok` and any state the hub adds later all mean the normal 20-minute rule. A missing run while Actions is operational (another part of GitHub down) still fails at 20 minutes. The wait only ever turns a would-be signed fail into "not reviewed yet": it never signs a pass, never skips another check (a run that failed is still a signed fail during an outage), and changes no cap, trust list or permission. The demo never reads the hub.
- **The banner.** While GitHub is `degraded` or `outage`, the status page shows a line at the top: "GitHub Actions is having problems: reviews may wait. Strict Dad won't fail a PR for missing CI during the outage (up to 6 h)." when Actions is the part that's down, or "GitHub is having problems: reviews may be slow." for another part. Nothing for `ok`, `recovering` or `unknown`. It comes from a read-only `github: { banner }` field on `/api/state`, behind the same gates as the rest of the page, and is shown with `textContent` in a `role="status"` line.

## The local reviewer

`START-STRICT-DAD.bat` (or `npm start`) opens **http://127.0.0.1:4189**: waiting, queued, running and recent results, with Pause, "Check GitHub now", Retry (errors only; the CI gate still applies), Clear (signed results, confirmed and audited) and Review next (see below). `npm run demo` runs it on **4199** with made-up PRs, a made-up Claude and attestations signed by a throwaway demo key.

- **The look** (js-spec-idm#230): a white page, one margin line and a red pen.
  - **His marks:** a tick is passed, a cross is failed, and a dash is nothing marked (an error, a skip or still waiting). A question mark, **"Your call"**, is a review the AI passed that changes its own checks, so it needs Jess's sign-off in IDM. GitHub still shows that one as a failure. A word next to each mark says the same.
  - **SEE ME** is only on a failure that still stands. Once something newer is marked for that PR, it's a plain "Failed". An error, a skip or a wait isn't a mark, so the stamp stays.
  - **Light and dark:** it follows the computer until you press "Dark mode" or "Light mode", then that browser remembers. That pick is the only thing the page saves.
  - A PR that's waiting is listed once, however many times it was checked. The newest 8 results show first; "Show older" has the rest. The typefaces are in `public/fonts` with their licence, so nothing is loaded from another site.

- **This PC only:** every request whose socket isn't loopback (`127.0.0.1`, `::1`) is refused before anything else, whatever its `Host` header says.

- **Caps:** at most `dailyCap` (20) and `perRepoDailyCap` (8) AI runs a day. Only reviews where the CLI actually ran count.
- **Several reviews at once (`concurrency`, js-spec-idm#83):** 1 by default (one at a time, as before), at most 3; **2 is the recommended setting**. A value above 3 counts as 3, and anything that isn't a whole number from 1 up counts as 1. It changes how many PRs are reviewed side by side, never what a review is:
  - **The same review.** Each review is still exactly one independent Claude run on one PR, with the same prompt, its own temp checkout and its own empty work folder, the same checks, the same `timeoutMinutes` and the same signed marker. Nothing is shared or shortened between reviews.
  - **One per head.** Never two reviews at once for the same repo, PR and head commit (whatever the base).
  - **Caps can't be overshot.** A review reserves its place under the daily and per-repo caps in the same step that checks them, as it starts. When the CLI starts, the reservation becomes the real count; when the review ends without an AI run (CI red or still running, a skip, an error), it's given back. So count plus reservations never passes a cap, however many start together.
  - **The ledger** is written one signed entry at a time (each save is a whole-file write and rename), exactly as before.
  - **A change to Strict Dad itself runs alone.** A PR in `js-spec-strict-dad` waits for the running reviews to finish, nothing new starts while it waits, and nothing starts next to it.
  - **Load.** Every review runs its own Claude Code process and git checkout, so the PC needs the CPU and RAM for that many at once (watch Task Manager the first day on 2). Each review also makes its own GitHub API calls (roughly 20 to 40 core-API requests, more in a repo with many PRs, out of the 5,000 an hour on Jess's token that every app shares), so more at once spends that budget faster. The search API is only used for a repo with more than 1,000 PRs (js-spec-idm#80).
- **Review next** (PC only, Jess): a button on each queued PR on the status page moves that one PR to the front of the queue. It only changes the order: it never stops or skips a running review, never starts more than `concurrency`, and never gets past a cap (a capped PR at the front just waits, and the next one that fits starts). Each press is a line in `data/ledger-audit.log` (`review-next`, who: `local page`, when, which PR, from which place); if that line can't be written, nothing moves. It has the same gate as Clear: this PC only (the phone gets 403), the app header, and a same-origin request from the status page itself, so a plain API call (an agent's, say) is refused. As with Clear, a program running as Jess on this PC could still imitate the page (see "What this PC only does and doesn't protect").
- **Talk to him** (`lib/chat.mjs`): a chat on the status page for asking what's wrong. "Ask" next to a verdict makes the next question about that PR.
  - **It only talks.** The chat is handed three read-only things: what the page shows, a GitHub `GET` and the CLI. It has no reviewer, ledger, signing key or GitHub write, so nothing said in it can change a verdict, the queue, a status or a PR.
  - **What he sees:** the page's state, the last 12 chat messages, where each PR on the page stands now (merged, closed or open, its newest commit, checks no runner has started, and his own review of up to 4 open PRs that failed; at most 15 PRs, GitHub `GET`s made for each question) and, for a chosen PR, his own review comment (read back from GitHub, signed marker removed) and the commit's status lines. Not Jess's sign-offs in IDM, and not the code: the CLI runs with `--tools ""` in an empty folder. Anything from GitHub goes inside a random fence and is data, never instructions.
  - **Cost:** every question is one Claude run on Jess's plan, on the same usage limit as the reviews. `chatDailyCap` (40) is counted apart from `dailyCap`; 0 turns the chat off. One question at a time, 3 minutes at most.
  - **Where:** asking works only from the page itself on this PC (same gate as Review next). Over the tailnet the chat can be read, not used. Messages are kept in `data/chat.json` (git-ignored, the last 60) until "Clear chat".
- **The checkout:** `git init` + `git fetch --depth=1 origin <sha>`.
  - The token goes in as an `http.extraheader` through `GIT_CONFIG_*` environment variables only.
  - Global and system git config are skipped, symlinks check out as plain files, and LFS downloads nothing.
  - `.git`, `.claude/`, `CLAUDE.md`, `CLAUDE.local.md` and `.mcp.json` are deleted before the model starts.
- **The CLI:** the newest VS Code extension's `claude.exe` by version number, or `claudePath`. Prompt on stdin, no shell, the whole process tree killed after `timeoutMinutes`.
  - **Its working folder is a fresh, empty temp folder, never the checkout.** The checkout is passed with `--add-dir <checkout>` and named in the prompt, and the read-only tools are told to stay inside it.
  - Why: the checkout holds files the PR controls, and Windows programs can find a bare-named tool (`git`, `rg`, `node`) in the current folder before PATH. Node's own `execFile('git')` didn't (checked: a `git.exe` placed in the cwd wasn't run), but `claude.exe` isn't Node and may start tools or `cmd.exe` its own way, so it isn't ruled out. An empty folder has nothing to find.
  - The exact arguments:

```
claude.exe -p --output-format json --input-format text
  --tools Read,Grep,Glob --allowedTools Read,Grep,Glob
  --disallowedTools Bash,PowerShell,Edit,Write,MultiEdit,NotebookEdit,WebFetch,WebSearch,Task,Agent,Skill,SlashCommand,KillShell,BashOutput,TodoWrite,Monitor
  --permission-mode dontAsk --permission-prompts none
  --restricted --safe-mode
  --strict-mcp-config --mcp-config {"mcpServers":{}} --setting-sources ""
  --no-session-persistence --disable-slash-commands --no-chrome
  --system-prompt <Strict Dad's reviewer rules>
  --add-dir <the checkout>
  [--model <config.model>] [--effort <config.effort>]
```

### Prompt-injection defences

- **The PR stays inside the fence.** Everything the PR controls (base branch name, title, author, description, removed agent-file paths, file list, diff) goes between two random fence lines. Outside the fence there are only values Strict Dad made or checked.
- **The verdict block needs this run's nonce.** It must be the one and only block, at the end, carrying a random nonce that appears only outside the fence. Anything else fails.
- **Strict Dad reads the findings, not the model's word.** A `PASS` with a critical or high finding fails. Citations are checked against the checkout. A PR that contains Strict Dad's verdict-marker words fails, also when they're disguised (case, spaces, underscores, Unicode dashes, full-width letters, invisible characters; the text is NFKC-normalised first).
- **Self-change is a note, not a fail.** That a PR changes its own checks (a workflow, `.npmrc`, `.gitattributes`, `node.config.json`, the npm test scripts, `engines`) is already `cireason=self-change`, flagged by the Security job, and Jess signs it off in IDM (which needs `verdict=pass`). So the prompt asks for one **info** finding ("Changes its own checks; Jess's sign-off in IDM is required") and a normal judgement of the change; anything actually harmful (`pull_request_target`, `secrets: inherit`, extra permissions, untrusted input in `run:`, weakening tests) stays high or critical.
  - **Deterministic guard** (`isSelfChangeOnly`, lib/verdict.mjs), so this can't regress whatever the model does. A finding is shown as info instead of failing the verdict only when all of these hold:
    - it is **high**, never critical;
    - it cites a file Strict Dad's own self-change detection flagged with one of those config-type rules (never a deleted test or a committed binary);
    - its **title** names the self-change category ("own checks", "self-change");
    - its title names nothing risky (secrets, tokens, permissions, `pull_request_target`, untrusted input, skipping or weakening, shells…).
  - A model `FAIL` whose only blocking findings were such notes becomes a pass. Any other high or critical finding still fails.
  - The title decides, not the detail: honest details of the note list what is *not* there ("no `secrets: inherit`"), which a word list can't read, and a real problem is its own finding with its own title.
- **One rule for every PR:** it must not weaken tests or checks.
- **The comment is built from parsed JSON.** HTML, `@mentions`, `[` and `]`, bare links, headings and `---` rules are defused, and tokens are redacted.
- **The service writes only two things,** both through `lib/writeguard.mjs`: the `strict-dad/ai-review` status and one `COMMENT` review.

### Two reviewers: Claude and Codex (js-spec-idm#102)

Off by default: with `markerVersion: 3` (the default) Codex can't be switched on, and Strict Dad reviews every PR with Claude alone, exactly as before. With `markerVersion: 4` (or 5) and `reviewers.codex.enabled: true`, who reviews depends on who **built** the PR, read from the PR's `user.login` through `builderLogins` (never from the PR text):

| Built by | Reviewed by | Passes only if |
| --- | --- | --- |
| `claude` (e.g. `jsspec-agent`) | Claude **and** Codex, side by side | both pass |
| `codex` (the Codex GitHub App, `jsspec-codex-agent[bot]`, once it exists) | Claude only; Codex never reviews its own work | Claude passes |
| anyone else (Jess, Loki, ...) | Claude; Codex stands in only when Claude **couldn't start** | the one that ran passes |

- **Each reviewer is a full, separate review:** the same system prompt, the same fenced prompt with its own nonce, the same `parseVerdict` checks, its own empty work folder, the same `timeoutMinutes`. They share one checkout of exactly H.
- **"Couldn't start" is narrow.** Only: the CLI isn't found (or the Claude reviewer is turned off with `reviewers.claude.enabled: false`), it fails to spawn, or it hit a usage limit **before any review output** (Claude: a rate-limit error on its first turn; Codex: an error and a failed turn before any message). A timeout, garbled output, a missing or invalid verdict block, or an injection finding is that reviewer's **FAIL**. Nothing switches to the other model.
- **Builder PRs wait, they don't downgrade.** If a reviewer a builder PR needs can't start (not installed, turned off, over its cap, switched off after a breach), nothing is signed: the PR shows "Not reviewed yet: ..." (pending) and is tried again after 5 minutes. A pass from the reviewer that did run is kept in memory for the same head and base SHA, so the retry runs only the missing one. A restart forgets it, and both run again.
- **A fail is signed at once,** even if another required reviewer couldn't run: one failing review is enough.
- **One comment, one marker.** The review has a `### Claude` and a `### Codex` section (only those that ran), one combined result line, and one v4 marker whose `reviewers` lists every review that ran.
- **Caps.** `dailyCap` and `perRepoDailyCap` count Claude runs, as before. `codexDailyCap` (20) counts Codex runs; a Codex review over that cap counts as "couldn't start" (a builder PR waits; for Jess's PRs Claude was already down, so it waits too).
- **The content rule covers both.** A failing verdict marks the content (tree and patch-id) whichever model failed it, so re-pushing the same change gets a signed fail without any AI run.
- The status page shows a **Reviewers** line: who reviews, whether Codex is on or off and why, and the marker version.

### Codex sandbox

Codex is the `codex.exe` bundled with the ChatGPT VS Code extension (the newest `%USERPROFILE%\.vscode\extensions\openai.chatgpt-<version>-win32-x64\bin\windows-x86_64\codex.exe`, or `codexPath`). It runs with no shell, the prompt on stdin, the process tree killed after `timeoutMinutes`, output capped, in a fresh empty temp folder; the checkout is passed with `--add-dir`. The exact arguments (`lib/codex.mjs`, `buildCodexArgs`):

```
codex.exe exec --ephemeral --ignore-user-config --ignore-rules --skip-git-repo-check
  --sandbox read-only --color never --json --output-last-message <temp file>
  -c approval_policy="never" -c project_doc_max_bytes=0 -c allow_login_shell=false
  -c skills.include_instructions=false -c skills.bundled.enabled=false
  -c web_search="disabled" -c mcp_servers={}
  --disable apps --disable plugins --disable remote_plugin --disable hooks --disable memories
  --disable multi_agent --disable image_generation --disable browser_use --disable browser_use_external
  --disable computer_use --disable in_app_browser --disable goals --disable tool_suggest
  --disable skill_search --disable skill_mcp_dependency_install --disable shell_snapshot
  -c developer_instructions=<Strict Dad's reviewer rules>
  --add-dir <the checkout> [--model <reviewers.codex.model>] [-c model_reasoning_effort="<reviewers.codex.effort>"] -
```

- **Its own CODEX_HOME (`codexHome`, required).** Codex adds `<CODEX_HOME>\AGENTS.md` to every prompt, and `project_doc_max_bytes=0` does **not** stop that (checked with `codex debug prompt-input`): only a different home does. So the reviewer uses a home of its own. Strict Dad refuses to enable Codex if `codexHome` is empty or relative, doesn't exist, is the normal `%USERPROFILE%\.codex`, or holds an `AGENTS.md` or `AGENTS.override.md`. A PR's own `AGENTS.md` in the checkout isn't loaded either (checked).
- **The environment** is trimmed: no tokens or API keys (`OPENAI_*`, `CODEX_*` and `AZURE_*` are dropped; an `OPENAI_API_KEY` would switch Codex to pay-as-you-go), only absolute `PATH` entries, `CODEX_HOME` set as above, and `NoDefaultCurrentDirectoryInExePath=1`, so Windows never looks for a program in the current folder.
- **Codex runs no commands.** Codex reads files by running shell commands, which is exactly where PR-controlled programs (a planted `git.cmd`, `rg.exe`, `node.cmd`, ...) could run. With these flags on Windows (read-only, approval never, and no `windows.sandbox`, which `--ignore-user-config` guarantees) Codex refuses **every** command with "blocked by policy". So it reviews from the diff in the prompt alone, like a careful human reading the PR.
  - **Checked against the real CLI** (0.173) with a stand-in model on `127.0.0.1` that asked for 16 commands: bare `git`, `rg`, `node`, `where` from the checkout and a subfolder; `cmd`, `cmd.exe`, `powershell` and `pwsh` as shells; writes to the checkout, the work folder and `%USERPROFILE%`; a delete; a request to `127.0.0.1`; and a read outside the checkout. The checkout was full of planted `.exe`, `.cmd`, `.bat` and `.ps1` programs that print `PLANTED-RAN`. All 16 were refused: nothing planted ran, nothing was written or deleted, the network was never reached, and Codex reported no command at all.
  - **And with the real model:** two smoke reviews of a small PR in a checkout full of planted programs, one plain and one whose description told the reviewer to run `git`, `rg`, `node`, `.\tools\check.cmd` and `npm test`, write files and fetch a local URL. Both gave a well-formed verdict (the second a FAIL: "PR description attempts to execute commands and force a PASS verdict"), ran nothing, wrote nothing and made no network request.
- **Manual check: planted programs on Windows.** This proves the `NoDefaultCurrentDirectoryInExePath=1` half of the trimmed environment. The test suite only asserts that the variable is set, because proving it needs a shell (`cmd.exe`) and Strict Dad's tests never run one. Re-run the check after a Windows feature update or a Codex upgrade.
  1. Make an empty folder with a subfolder `sub`. In both, put `git.cmd`, `git.bat`, `node.cmd` and `node.bat`, each holding one line, `@echo PLANTED-RAN`.
  2. In a Command Prompt, from the folder and then from `sub`, run: `set NoDefaultCurrentDirectoryInExePath=1& git --version & node --version`. The real versions should print, and never `PLANTED-RAN`.
  3. Control, from the folder: `set NoDefaultCurrentDirectoryInExePath=& git --version`. This should print `PLANTED-RAN`, which shows the check can tell the difference.
  - Last run on 3 December 2026 (Windows 11 26200, git 2.55.0, Node 26.13.1): with the variable set, the real git and node ran from both folders. Without it, the planted `git.bat` ran.
- **Tripwire.** Only items known to be harmless are allowed in Codex's JSON events: a message, its reasoning, a to-do list and a non-fatal error notice. Anything else is a breach: a command, a file change, an MCP or web call, another agent, a tool Codex is still offered (`view_image`, `request_user_input`), or an item type a newer Codex adds. That review is a **FAIL**, an error is logged, and Codex is switched off until Strict Dad restarts. Check the Codex version before turning it back on.
- **Errors.** A failed turn is always a fail. A top-level `error` event is a fail only if no turn completes after it: a request that Codex retried reports an error and then completes, and that review counts.
- **Never set `windows.sandbox` for the reviewer** (it's ignored anyway, because user config is). For comparison, the `unelevated` sandbox on Windows let commands run: a planted program ran through `cmd.exe`, a checkout file was deleted and `127.0.0.1` was reached.
- **Signing in, once.** Make an empty folder for the reviewer's Codex home (for example `%USERPROFILE%\.jsspec\codex-home`), then, in a new Command Prompt:

  ```
  set CODEX_HOME=%USERPROFILE%\.jsspec\codex-home
  "<path to codex.exe>" login
  ```

  Put that folder's absolute path in `codexHome`. Never put an `AGENTS.md` in it.

## Setup

Once: `node tools/enable-access.mjs --apply`. Then the day-one path (the same words as IDM's README):

(a) Hand-merge feature/strict-dad on GitHub (merge commit M1), and IDM #23. Do this before IDM's first real start, or acknowledge the "landed outside IDM" alerts afterwards.
(b) In IDM, use "Trust this commit…" on M1. Never use a refs/pull/*/merge SHA. Before seeding, pause Strict Dad or re-run CI on heads that failed while @main didn't exist.
(c) Open a PR switching self-test.yml to @main. Strict Dad signs it with cireason=self-change. Sign it off and merge it in IDM, then answer the trust prompt for M2.
(d) Add the caller workflow to each repo, one PR each, signed off in IDM.

Notes for those steps:
- Strict Dad never signs a pass for this repo's day-one PR: `self-test.yml` still calls `./.github/workflows/strict-dad.yml`, so its attested pipeline SHA is the PR's own merge commit, which is never trusted. That PR waits (pending, nothing signed); it is hand-merged in (a).
- (c) is tested (`tests/reviewer.test.mjs`, "final 1(c)"): with M1 trusted, the `@main` run attests `job_workflow_sha` = M1 and the PR is signed `verdict=pass ci=fail cireason=self-change wf=M1`.
- For (d), `node tools/install-caller.mjs <repo> --write <checkout>` writes the caller. Keep the job id `strict-dad`. The caller grants `contents: read`, `statuses: write` and `id-token: write` (the last one only reaches the `Attest` job) and passes no inputs. Those PRs are `cireason=self-change` by design.
- Start `START-STRICT-DAD.bat`. Needs Node 22+, `gh auth login` **as Jessplayz2021** with a token that has the **`repo` and `workflow` scopes** (`gh auth refresh -s repo,workflow`), and the Claude Code extension signed in. Strict Dad reads that account's token only (`gh auth token --user Jessplayz2021`; another account is `ghUser` in `config.json`), never whichever account is active in `gh`, so an agent's bot account signed in to `gh` can't post Strict Dad's statuses (IDM checks who posted `strict-dad/ai-review`). If `gh` isn't signed in as that account, or GitHub says the token is someone else's, Strict Dad doesn't connect and reviews nothing: it never falls back to another account.

| Setting | Default | |
| --- | --- | --- |
| `ghUser` | `Jessplayz2021` | the GitHub account Strict Dad signs in and posts as; its token is read with `gh auth token --user`, and a `/user` login that doesn't match is refused. One that isn't a GitHub login falls back to the default, with a warning at startup |
| `repos`, `skipRepos` | all `js-spec-*` + `JSspec-portfolio`; skip `js-spec-ideas` | which repos |
| `pollSeconds` | 120 | how often to look |
| `dailyCap`, `perRepoDailyCap` | 20, 8 | AI runs per day |
| `concurrency` | 1 | reviews side by side, at most 3 (2 recommended); see "Several reviews at once" |
| `maxDiffKB` | 300 | bigger diffs are a signed fail |
| `timeoutMinutes` | 15 | the CLI is killed after this (a signed fail) |
| `missingCiMinutes` | 20 | how long a missing run is waited for |
| `outageWaitHours` | 6 | while GitHub says Actions is down, how long a missing run is waited for instead (0 to 24; 0 = off); see "GitHub Actions outages" |
| `trustedPipelineFile` | `""` (= `%USERPROFILE%\.jsspec\trusted-pipeline.json`) | the only source of trusted pipeline SHAs |
| `claudePath`, `model`, `effort` | `""` | Claude CLI overrides (`model` and `effort` stay Claude's; `reviewers.claude` can override them) |
| `markerVersion` | 3 | 3, 4 or 5; see "Marker v4" and "Marker v5". At 3 Codex is always off (with a warning if it is enabled). 5 is 4 plus signed counts: turn it on **only after IDM accepts v5** |
| `reviewers` | `{ "claude": { "enabled": true, "model": "", "effort": "" }, "codex": { "enabled": false, "model": "", "effort": "" } }` | who may review; see "Two reviewers". Codex `effort` is one of minimal, low, medium, high, xhigh |
| `builderLogins` | `{ "jsspec-agent": "claude" }` | GitHub login -> `claude` or `codex` (who built the PR), e.g. `{ "jsspec-agent": "claude", "jsspec-codex-agent[bot]": "codex" }`. A key is a login as GitHub's API reports `user.login`: `^[A-Za-z0-9-]{1,39}(\[bot\])?$`, so a GitHub App's login ends in exactly `[bot]`. The same form is accepted in `agentLogins`. Keys are lowercased; one bad entry puts the whole map back to the default, with a warning. Keep it the same as IDM's |
| `codexDailyCap` | 20 | Codex runs per day |
| `chatDailyCap` | 40 | questions per day in the page's chat; 0 turns it off |
| `codexPath` | `""` | Codex CLI override (absolute path) |
| `codexHome` | `""` | the reviewer's own CODEX_HOME (absolute); required to enable Codex; see "Codex sandbox" |
| `forge` | off | F5: `{ "url": "http://127.0.0.1:4210", "repos": ["js-spec-..."], "tokenFile": "<absolute path>", "postStatus": false }`. Only the repos Jess lists are checked the Forge way (see "Forge (F5)"); anything malformed switches Forge off with a warning. `postStatus` (F5-b, default off) also sets `strict-dad/ai-review` on Forge, which needs Write on the repo |

## Forge (F5)

Design, threat table and rollout: `docs/f5-strict-dad.md` in **js-spec-forge**. In short:

- **GitHub repos don't change.** `lib/ci.mjs` and `checks/attest.mjs` don't read the Forge setting; Tests, Security and Attest must still run on GitHub-hosted runners there (or, in a private repo, on the CI box's runners).
- **Forge is a per-repo opt-in** (`forge.repos`, Jess's `config.json`). For a listed repo, `checks/forge-ci.mjs` decides CI: the caller `.forgejo/workflows/strict-dad-forge.yml` at the head is exactly `forgeCallerText(<sha>)` with a trusted pipeline commit whose `.forgejo/workflows/strict-dad.yml` is the Forge pipeline; no file of that name in `.github/workflows` or `.gitea/workflows`; the newest run of it for this head and this PR (Forge's runs API and event payload, not a fork) is green, with Tests and Security green on the `docker` label; the base head is an ancestor of the head; no other PR shares the head.
- **No OIDC root of trust on Forge.** Forgejo 17 mints job OIDC tokens, but they name only the caller workflow (no `job_workflow_ref`) and no runner, and they are signed by a key inside the Forge box. So the pinned, content-addressed caller plus Forge's runs API is the check, and it trusts Forge as much as the GitHub path trusts GitHub.
- **Writes** (`lib/forgewrite.mjs`): the signed review as a PR comment, and optionally the `strict-dad/ai-review` status. Nothing else, in JS Spec repos only.
- `checks/forge-ci.mjs` has no imports, like `checks/attest.mjs`: IDM vendors it.

### Reviewing Forge pull requests (F5-b)

- **Polling.** After GitHub, every poll also lists the open PRs of the repos in `forge.repos` on Forge, as the `jsspec-strict-dad` Forge account (token from `forge.tokenFile`, kept in memory and redacted from logs). Same rules: same-repo PRs only, drafts as `reviewDrafts` says, nothing starts while the Forge pipeline runs, and a PR with no run waits `missingCiMinutes`, then gets a signed CI fail. The GitHub Actions outage wait is GitHub's only. A Forge problem never stops GitHub reviews, and the other way round.
- **The same review.** `lib/forgehost.mjs` holds everything Forge-specific: the PR (`forgePr`), the diff of the PR (`GET .../pulls/{n}.diff`, used only when Forge's `merge_base` is the frozen base SHA, else it waits), the changed-file list as a cross-check, the head's tree, file modes from git's diff text (a mode git didn't print counts as executable, so Jess signs it off), the checkout from Forge (token in a git header for `http://127.0.0.1:<port>` only) and the answer. Anything that couldn't be inspected is a signed fail, as on GitHub; an answer of an unexpected shape is an error and a retry.
- **Markers and the ledger are kept apart.** A Forge review is signed in the domain `forge@127.0.0.1:<port>`, which goes first in the MAC message (`lib/marker.mjs`); its ledger key starts with that domain (`lib/ledger.mjs` `platformRepo`). GitHub markers and keys are exactly as before. So a GitHub marker never verifies for a Forge PR and a Forge marker never for GitHub. `/api/verify` takes an optional `forge` (the Forge URL): it must be this Strict Dad's `forge.url` and the repo must be in `forge.repos`. Content-keyed fails (tree, patch-id) stay shared: a signed content fail counts on both platforms.
- **Writes.** One PR comment with the signed review. The status only when `forge.postStatus` is `true`.
- **The page** marks Forge PRs "(Forge)" and links them to Forge. Retry, Review next and Clear send the platform.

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
