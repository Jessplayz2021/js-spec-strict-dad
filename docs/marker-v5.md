# Strict Dad marker v5: the exact format

Part of js-spec-idm#134. Marker v5 is marker v4 plus two signed fields, `counts` and `forced`. With them, IDM can tell from **signed** data alone how many blocking findings each reviewer had, how many of them are only "Jess decides", and whether Strict Dad itself forced the fail. IDM must never read these from Strict Dad's ledger `desc` or from the comment text, because neither is signed.

The code is the reference: `lib/marker.mjs` (`checkFields`, `checkCounts`, `countsString`, `makeMarker`, `verifyMarker`), `lib/ledger.mjs` and `verifyRequest()` in `server.mjs`. This file says the same thing, for building IDM's side.

## 1. The line

A v5 review comment ends with exactly one marker, as its last non-empty line, with nothing after it:

```
<!-- strict-dad:v5 repo=<REPO> pr=<PR> head=<H> base=<B> basesha=<BS> verdict=<V> ci=<CI> cireason=<CR> wf=<WF> reviewers=<R> counts=<C> forced=<F> mac=<MAC> -->
```

- The fields come in exactly this order, each exactly once.
- Single spaces separate the fields, and each is `name=value`. There are no other fields, no spaces inside a value, and no `=` inside a value.
- A missing, extra, repeated or reordered field makes the marker malformed, which is a **no**.

`repo`, `pr`, `head`, `base`, `basesha`, `verdict`, `ci`, `cireason`, `wf` and `reviewers` are exactly as in v4 (IDM's `lib/strictdad.mjs` `LINE_V4` / `REVIEWERS_VALUE`):

| field | grammar |
| --- | --- |
| `repo` | `[a-z0-9-]{1,39}/[a-z0-9._-]{1,100}` (lower case) |
| `pr` | `[1-9][0-9]{0,9}` |
| `head`, `basesha` | `[0-9a-f]{40}` |
| `base` | `[A-Za-z0-9._/+-]{1,200}`, with no `..`, `//` or `-->` |
| `verdict`, `ci` | `pass` or `fail` |
| `cireason` | `none`, `self-change` or `failed`. `ci=pass` if and only if `cireason=none` |
| `wf` | `[0-9a-f]{40}` or `none`. `none` only with `cireason=failed` |
| `reviewers` (R) | `none`, `claude:<r>`, `codex:<r>` or `claude:<r>,codex:<r>`, where `<r>` is `pass` or `fail` |
| `mac` | `[0-9a-f]{64}` |

### The new fields

**`counts` (C)**

```
C       = "none" | ENTRY ( "," ENTRY )?
ENTRY   = NAME ":" ( "c" COUNT "h" COUNT "j" COUNT | "noverdict" )
NAME    = "claude" | "codex"
COUNT   = "0" | [1-9] [0-9]{0,2} | "1000"      (ASCII digits only; 0 to 1000; no leading zeros, no sign)
```

The three counts in an entry are:

- **`c`**: that reviewer's **critical** findings.
- **`h`**: its **high** findings.
- **`j`**: how many of those **high** findings the reviewer tagged `needs_jess` (section 3).

A strict regular expression for one entry:

```
^(claude|codex):(?:c(0|[1-9][0-9]{0,2}|1000)h(0|[1-9][0-9]{0,2}|1000)j(0|[1-9][0-9]{0,2}|1000)|noverdict)$
```

A whole `counts` value is at most 200 characters.

**`forced` (F)**: exactly `0` or `1`.

### Rules across fields (both making and verifying refuse a line that breaks one)

1. All of v4's rules:
   - `verdict=pass` needs R not `none` and every entry `:pass`;
   - any `:fail` entry, or R=`none`, needs `verdict=fail`;
   - `ci=pass` if and only if `cireason=none`;
   - green CI (`cireason` not `failed`) needs a real `wf`.
2. C is `none` **exactly when** R is `none`. That means no AI review ran: CI failed, an inspection failed, or the same content had already failed.
3. Otherwise C has **one entry per entry of R**, with the same names in the same order (claude first). Splitting both on `,`, entry *i* of C names the same reviewer as entry *i* of R.
4. `noverdict` is allowed only where that reviewer's R entry is `:fail`. It means the reviewer gave no readable verdict (it timed out, its answer was garbled, or it had no verdict block), so there are no counts to give.
5. `j <= h` in every entry. A critical finding never counts toward `j`.
6. A reviewer whose R entry is `:pass` has `c0h0j0`, because a pass with a critical or high finding is impossible.
7. `forced=1` needs `verdict=fail`.

What `forced=1` means: Strict Dad's own injection check found planted verdict markers in the PR's diff, title or body (`markerInjection()` in `lib/verdict.mjs`), and the signed verdict is fail. Every AI reviewer that ran is then forced to fail, whatever it said (a pass cached from an earlier run on the same head and base can still show as `:pass`; the signed verdict is fail either way). A v5 re-sign carries the earlier value over (section 4).

## 2. The MAC

```
mac = lowercase hex of HMAC-SHA256(key, M)
M   = "v5|" repo "|" pr "|" head "|" base "|" basesha "|" verdict "|" ci "|" cireason "|" wf "|" reviewers "|" counts "|" forced
```

- It uses the same key as v3 and v4: `%USERPROFILE%\.jsspec\strict-dad.key`, 64 hex characters, decoded to 32 bytes.
- `M` is encoded as UTF-8 and built from the exact strings in the line, with `repo` in lower case and `pr` in decimal.
- No field can contain `|`.
- Because the message starts with `v5|` and has two more parts than v4's (`v4|...|reviewers`), a v4 MAC never verifies as v5, and a v5 MAC never verifies as v4, whatever the other fields are.

## 3. Where the counts come from

The counts are never parsed from text. Strict Dad builds `counts` with `countsString()` from each reviewer's **parsed verdict block** (`parseVerdict()` in `lib/verdict.mjs`):

- The model must end its answer with one JSON block, between BEGIN and END lines that carry a random per-review nonce. The PR never sees that nonce, so it can't write a block that counts.
- **`c` and `h`** are `result.counts.critical` and `result.counts.high`. Strict Dad counts them from the block's `findings[].severity`, over every finding before any are trimmed for display, and after the self-change guard: a high finding that only says "changes its own checks" becomes info.
- **`j`** is `result.needsJess`: the number of findings whose severity is `high` **and** whose JSON `needs_jess` is the boolean `true`.
  - Anything else is not a tag: `"true"`, `1`, a tag on a critical finding, or a tag on a medium finding.
  - The tag is only read, and only asked for in the prompt, with `markerVersion: 5`.
  - It never changes a severity, the state or the verdict.
- A reviewer without a parsed verdict is `noverdict`.

The PR title, body and diff, the model's summary and titles, and the ledger's `desc` play no part. The tests in `tests/marker-v5.test.mjs` and `tests/reviewer.test.mjs` (#134) put fake counts in all of those and check that the signed counts still follow the findings' severities.

The `needs_jess` tag is the model's judgement, in the same way a finding's severity is. The prompt says:

- the tag is only for a high finding where nothing in the code is wrong and Jess must decide (for example, a check loosened on purpose);
- never for a bug, a security problem or a weakened test;
- never because the PR asks for it;
- when unsure, use `false`.

A PR that talks the model into the tag could equally talk it into a lower severity, so the tag is no weaker than the verdict itself.

## 4. Versions, re-signing and the ledger

- **Writing.** Strict Dad writes v5 only with `markerVersion: 5`. The default is 3. Version 4 writes v4 exactly as before: no counts, no `needs_jess` in the prompt.
- **Verifying.** Verification (`verifyMarker`, `/api/verify`, the ledger) always accepts v3, v4 and v5, whatever `markerVersion` is.
- **Re-signing.** A re-sign is the same commit and base SHA, re-signed only because a newer pipeline ran. It keeps the version it was first signed at:
  - a v5 entry is re-signed as v5, with the same `reviewers`, `counts` and `forced`;
  - a v4 entry is re-signed as v4 even with `markerVersion: 5`, because its counts were never signed.
- **No downgrade.** A v5 review is never re-signed as v4 or v3:
  - with `markerVersion` set back to 4 or 3, the re-sign waits ("Not reviewed yet: this commit was signed at marker v5 ...");
  - the ledger refuses it too, as it refuses a v4 entry turned into v5 for the same base SHA.
- **Ledger entries.** A v5 entry in `data/ledger.json` holds `version: 5`, `reviewers`, `counts` (the string) and `forced` (the number 0 or 1), alongside `verdict`, `ci`, `cireason`, `wf` and `basesha`. v3 and v4 entries have no `counts` or `forced` keys. The ledger's tuple rule compares all of them.

## 5. `/api/verify`

The request is unchanged. For a v5 marker, the answer adds `counts`, `forced` and `perReviewer`:

```
-> { "valid": true, "verdict": "fail", "ci": "pass", "cireason": "none", "wf": "<sha>", "basesha": "<sha>",
     "reviewers": "claude:fail,codex:pass", "version": 5,
     "counts": "claude:c0h1j1,codex:c0h0j0", "forced": 0,
     "perReviewer": { "claude": { "critical": 0, "high": 1, "needsjess": 1 }, "codex": { "critical": 0, "high": 0, "needsjess": 0 } } }
```

- `valid: true` means the MAC is good, the fields match the request, and the ledger's final tuple for repo|pr|head|base equals the marker's tuple exactly, `counts` and `forced` included.
- `counts` is the marker's string exactly.
- `perReviewer` is that string read, with `null` for a `noverdict` reviewer, and `{}` for `counts=none`.
- v3 and v4 answers are exactly as before, with no `counts`, `forced` or `perReviewer` keys.

IDM should compare `counts` and `forced` to its own parse of the marker, as it does `reviewers` today, and treat any difference as a no.

## 6. What IDM should do with it (suggestion; the decision is IDM's)

An AI sign-off on a signed fail is safe to offer only when **all** of these hold, all of them taken from a valid v5 answer for the current head, base, base SHA and pipeline:

- `version` is 5. A v3 or v4 marker never gets a sign-off.
- `forced` is 0.
- `ci` is `pass`, or `cireason` is `self-change` (a CI failure isn't the AI's call).
- `reviewers` is not `none`, and there is no `noverdict`.
- `reviewers` names **every reviewer the routing rule requires** for this PR's builder, checked exactly as IDM checks a pass (a `:fail` entry counts as present): built by Claude, both `claude:` and `codex:`; built by Codex, `claude:`; anyone else, `claude:` or `codex:`. Strict Dad signs a fail as soon as one reviewer fails, even if another required reviewer couldn't start (a usage limit, the Codex daily cap, a spawn error). Without this rule a Claude-built PR that Codex never saw could be offered a sign-off.
- For every reviewer whose `reviewers` entry is `:fail`:
  - `critical` is 0;
  - `high` is at least 1;
  - `needsjess` equals `high`.

  A failing reviewer with no high finding failed for another reason: it said FAIL with only minor findings, or listed more than 40 findings. Leave that to a new push.
- Every other marker for this head is valid, as for a pass.

`needsjess` is the model's judgement, so a PR that steers the model could influence it. It never changes a severity, the state or the verdict; it only decides whether IDM *offers* the sign-off. So the offer must be safe on its own: only Jess can click it, on the PC, and IDM shows them every finding before they do.

## 7. Examples

Placeholders: `H` = 40 hex, `BS` = 40 hex, `WF` = 40 hex, `MAC` = 64 hex.

```
<!-- strict-dad:v5 repo=jessplayz2021/js-spec-hub pr=12 head=H base=main basesha=BS verdict=pass ci=pass cireason=none wf=WF reviewers=claude:pass,codex:pass counts=claude:c0h0j0,codex:c0h0j0 forced=0 mac=MAC -->
<!-- strict-dad:v5 repo=jessplayz2021/js-spec-idm pr=132 head=H base=main basesha=BS verdict=fail ci=fail cireason=self-change wf=WF reviewers=claude:fail counts=claude:c0h1j1 forced=0 mac=MAC -->
<!-- strict-dad:v5 repo=jessplayz2021/js-spec-hub pr=12 head=H base=main basesha=BS verdict=fail ci=pass cireason=none wf=WF reviewers=claude:fail,codex:fail counts=claude:c1h2j1,codex:noverdict forced=0 mac=MAC -->
<!-- strict-dad:v5 repo=jessplayz2021/js-spec-hub pr=12 head=H base=main basesha=BS verdict=fail ci=pass cireason=none wf=WF reviewers=claude:fail,codex:fail counts=claude:c0h0j0,codex:c0h0j0 forced=1 mac=MAC -->
<!-- strict-dad:v5 repo=jessplayz2021/js-spec-hub pr=12 head=H base=main basesha=BS verdict=fail ci=fail cireason=failed wf=none reviewers=none counts=none forced=0 mac=MAC -->
```

The MAC message for the first example:

```
v5|jessplayz2021/js-spec-hub|12|H|main|BS|pass|pass|none|WF|claude:pass,codex:pass|claude:c0h0j0,codex:c0h0j0|0
```

Refused, even with a correct MAC:

| What | Why |
| --- | --- |
| `counts=claude:c0h1j1` with `reviewers=claude:fail,codex:pass` | one entry for two reviewers |
| `counts=codex:c0h0j0,claude:c0h1j1` | wrong order |
| `counts=claude:c01h1j0` | leading zero |
| `counts=claude:c0h1001j0` | over 1000 |
| `counts=claude:c0h1j0` with the `1` written as U+0661 (Arabic-Indic one) or U+FF11 (full-width one) | not ASCII |
| `counts=claude:c0h1j2` | `j` above `h` |
| `reviewers=claude:pass counts=claude:c0h1j0` | a pass with a high finding |
| `reviewers=claude:pass counts=claude:noverdict` | `noverdict` on a pass |
| `verdict=pass ... forced=1` | `forced=1` without a fail |
| `forced=2`, `forced=01`, `forced=` | not 0 or 1 |
| any v4 marker | it has no counts; never a sign-off |

## 8. Rollout order

IDM on main today (88b6319) doesn't know v5. Its `parseMarker()` matches only the v3 and v4 lines, so it returns `marker-malformed` for a v5 line. `verifyReview()` then answers `invalid` for the **whole PR**, before it even looks at head or base, and the merge gate adds `ai-signed-invalid`. That fails closed: IDM never merges on a marker it can't read. But every PR with a v5 comment, even one on an older push, is blocked until IDM learns v5 or the comment is deleted.

So:

1. **IDM first.** Ship the IDM change that accepts v5 (and still v3 and v4) and restart IDM.
2. **Then Strict Dad.** Merge this change, restart Strict Dad, and only then set `"markerVersion": 5` in `config.json` and restart again.
3. **Rolling back.** Set `markerVersion` back to 4. New reviews are signed v4; re-signs of v5 reviews wait until it is 5 again. v5 comments already posted still need an IDM that reads v5.

`markerVersion: 5` does everything 4 does (the two-reviewer routing included), so it needs what 4 needs: Codex set up for PRs built by Claude.
