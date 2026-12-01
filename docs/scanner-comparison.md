# Scanner Comparison: AgentFence vs. zizmor vs. CodeQL

**Date:** 2026-11-30 · **Repo state:** `main` @ `0d6e0fe` (rules `AF001`–`AF008`)

This document reports a reproducible comparison against two excellent general-purpose GitHub
Actions scanners. It exists because the interesting question is not "which scanner finds more" —
it is **which defect classes each scanner is able to represent**. Read the fairness notes before
quoting any number here.

---

## TL;DR

Every scanner in this run is competent at GitHub Actions hygiene. Only one of them models an AI
agent as a program with inputs and capabilities.

- **Neither zizmor nor CodeQL has a single rule that references an AI-agent action.** No source for
  `github.event.issue.body` flowing into a `prompt:` input, no sink for agent output reaching a
  shell, no model of `allowed_tools` / `sandbox` as a capability boundary, no analysis of
  `.mcp.json`. This is a **modeling gap, not an extraction or configuration failure** — see
  [Root cause](#root-cause-not-assumed).
- **The agentic classes are exactly where the other two are silent**, and hygiene is exactly where
  they are stronger. We do not claim otherwise.
- **AgentFence is a specialist.** On real upstream workflows (Corpus B, below) zizmor finds _more_
  than we do. That is expected and we would rather say it than bury it.

---

## Environment

| Scanner    | Version                                     | Mode                                                                                                  |
| ---------- | ------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| AgentFence | `main` @ `0d6e0fe`, rules `AF001`–`AF008`   | `--format json`, run from repository root                                                             |
| zizmor     | 1.33.1                                      | `zizmor --format json .` (default persona, default config)                                            |
| CodeQL     | CLI 2.27.6, `codeql/actions-queries@0.6.41` | standalone `database create --language=actions` + `database analyze`, `actions-security-extended.qls` |

Host: macOS (Darwin 27.2, arm64). All three ran against the **same directory**, a git repo
containing the 17-file corpus in
[`packages/analyzer/test/benchmark-corpus/`](../packages/analyzer/test/benchmark-corpus) plus the
two MCP config files at their conventional paths (`.mcp.json`, `.cursor/mcp.json`).

### Reproduce

```bash
# corpus
rm -rf /tmp/bench && mkdir -p /tmp/bench/.github/workflows
cp packages/analyzer/test/benchmark-corpus/*.yml /tmp/bench/.github/workflows/
cp packages/analyzer/test/benchmark-corpus/ghaw-read-only.md /tmp/bench/.github/workflows/
cp packages/analyzer/test/benchmark-corpus/mcp-unpinned.json /tmp/bench/.mcp.json
cp packages/analyzer/test/benchmark-corpus/mcp-pinned.json /tmp/bench/.cursor/mcp.json 2>/dev/null || \
  (mkdir -p /tmp/bench/.cursor && cp packages/analyzer/test/benchmark-corpus/mcp-pinned.json /tmp/bench/.cursor/mcp.json)
cd /tmp/bench && git init -q && git add -A && git commit -qm fixture

npx --yes agentfence-cli --format json .          # AgentFence
zizmor --format json .                            # zizmor
codeql database create db --language=actions --source-root=. --overwrite
codeql pack download codeql/actions-queries
codeql database analyze db --format=sarif-latest --output=out.sarif --rerun --no-download \
  "codeql/actions-queries:codeql-suites/actions-security-extended.qls"
```

---

## Corpus A — synthetic vulnerable/hardened pairs

10 vulnerable files, 7 hardened controls (17 files total). Each vulnerable file encodes one defect
class; its hardened sibling is the same workflow with that class fixed. **A scanner that cannot
distinguish the pair has no signal on that class.**

CodeQL was not re-run for the three files added in 0.1.7, so its column covers the original 14
files only and its totals are left unchanged rather than extrapolated. zizmor and AgentFence were
re-run over all 17.

### Findings per file

| File                                 | zizmor |   CodeQL | AgentFence |
| ------------------------------------ | -----: | -------: | ---------: |
| `agent-shell-vulnerable`             |      2 |        1 |          1 |
| `checkout-credentials-vulnerable`    |      4 |        1 |          4 |
| `checkout-head-ref-vulnerable`       |      3 |      n/a |          1 |
| `claude-base-action-vulnerable`      |      1 |        1 |          4 |
| `claude-env-intermediary-vulnerable` |      2 |        1 |          3 |
| `codex-prompt-vulnerable`            |      1 |        1 |          4 |
| `gemini-p2s-vulnerable`              |      3 |        1 |          3 |
| `partial-expression`                 |      1 |        1 |          3 |
| `ghaw-read-only.md`                  |      0 |        0 |          1 |
| `.mcp.json` (unpinned server)        |      0 |        0 |          1 |
| **vulnerable total**                 | **17** |  **7**\* |     **25** |
| `agent-shell-hardened`               |      1 |        1 |          0 |
| `checkout-credentials-hardened`      |      3 |        1 |          0 |
| `checkout-head-ref-hardened`         |      2 |      n/a |          0 |
| `checkout-fork-ci-baseline`          |      2 |      n/a |          0 |
| `claude-env-intermediary-hardened`   |      1 |        1 |          0 |
| `codex-prompt-hardened`              |      1 |        1 |          0 |
| `.cursor/mcp.json` (pinned)          |      0 |        0 |          0 |
| **hardened total**                   | **10** |  **4**\* |      **0** |
| **corpus total**                     | **27** | **11**\* |     **25** |

\* CodeQL totals cover the original 14 files (11 YAML workflows); the three files added in 0.1.7
were not re-scanned with CodeQL.

### Which rules fired

**zizmor on vulnerable files:** `unpinned-uses` ×8, `dangerous-triggers` ×3,
`template-injection` ×2 (both `Informational`), `artipacked` ×1.

**CodeQL on vulnerable files:** `actions/unpinned-tag` ×7 — one per file, and nothing else.

**AgentFence on vulnerable files:** `AF001` ×5, `AF002` ×2, `AF003` ×1, `AF004` ×7, `AF005` ×6,
`AF006` ×2, `AF007` ×1, `AF008` ×1.

### The part that matters: the hardened controls

CodeQL emitted `actions/unpinned-tag` on **all four hardened workflow controls** — the same single
rule it emitted on every vulnerable file. Its output is **identical for vulnerable and hardened
input**, so on this corpus it carries no signal about the defect the pair encodes.

zizmor fired on 4 of 5 controls (`unpinned-uses` ×5, `dangerous-triggers` ×1). Those are legitimate
hygiene observations, not false positives in the usual sense — but they do not track the class
either.

AgentFence fired **zero** findings on all four hardened workflow controls and the hardened MCP
config, while firing 24 on the vulnerable set. Within its own rule set: precision 1.0, and the
pairs separate cleanly.

### `env:` intermediary — the bypass that motivated this tool

`claude-env-intermediary-vulnerable.yml` moves `${{ github.event.issue.body }}` out of the shell and
into `env: ISSUE_BODY`, then passes `$ISSUE_BODY` to the agent's `prompt:` input. The shell quoting
is genuinely safe.

- **zizmor:** `dangerous-triggers` (the `pull_request_target` trigger) and `unpinned-uses`. Neither
  is about the prompt. **No dataflow finding.**
- **CodeQL:** `actions/unpinned-tag`. **No dataflow finding.**
- **AgentFence:** `AF001` critical, with a trace
  `github.event.issue.body → env.ISSUE_BODY → prompt`.

zizmor's `template-injection` is the closest thing to a dataflow rule here, and it fires only on
expression interpolation inside `run:` shell strings. Once the value moves to `env:` and is
consumed by a `with:` input, the condition it tests for no longer exists — the injection moved into
a channel neither scanner models: natural-language instructions to an interpreter that has `Bash`.

---

## Root cause, not assumed

We verified this is a modeling gap rather than a broken run.

**CodeQL ran cleanly and its Actions dataflow engine works.** It extracted 11/11 files and emitted
23 rule descriptors across `code-injection`, `untrusted-checkout`, `envvar-injection`,
`cache-poisoning`, `artifact-poisoning`, `secrets-in-artifacts`, and more. To confirm the engine
itself was not at fault, we wrote a Models-as-Data pack
(`ext/manual/ai-actions.model.yml`) declaring `input.prompt` a `code-injection` sink for the four
AI-agent actions and `output.final-message` / `output.summary` as sources, then vendored
`CodeInjectionCritical.ql` and `CodeInjectionMedium.ql` verbatim (only `@id` renamed) into a pack
that declares the extension.

Result on the 9-file agentic subset: **all 6 vulnerable files detected, all 3 hardened controls
still clean, zero false positives** — including the `github.event.comment.body → env.ISSUE_BODY`
env-intermediary flow and `gemini → steps.gemini.outputs.summary`.

Two things follow, and we report both because they cut against our own pitch:

1. **CodeQL's Actions taint engine is fully capable of flagging every fixture here.** It does not,
   because `grep -rn '"prompt"'` across `codeql/actions-all` returns **zero matches** — `prompt` is
   not a modeled sink anywhere, and none of the 322 auto-generated composite-action models cover
   these actions. `CodeInjectionSink` is defined as an expression inside a `run:` step _or_ a
   Models-as-Data sink, so with no MaD entry an agent's `prompt:` input is structurally not a sink.
   **This is a modeling gap a user can fix, not an architectural limitation.**
2. **Supplying the model is not a one-flag affair.** `--additional-packs=<modelpack>` alone does
   **not** apply extensions to the shipped queries — data extensions are scoped to the query pack's
   own dependency closure, and `codeql/actions-queries` does not depend on a third-party pack. The
   shipped `CodeInjectionCritical.ql` run against our model pack returned **0 rows**; the same query
   text vendored into a pack that declares `dataExtensions` returned **4 rows**. So the honest
   statement is: _out of the box, CodeQL does not see these flows; a user willing to vendor queries
   and maintain a model pack can make it see them._

Adding these models upstream is a legitimate contribution, and we would welcome it — the goal here
is coverage of the class, not defending a moat.

**zizmor has no agentic rule to miss.** Its audit list
([docs.zizmor.sh/audits](https://docs.zizmor.sh/audits/)) contains no rule referencing an AI-agent
action, a prompt input, or an MCP config. `template-injection` is scoped to `run:` shell strings by
design.

---

## Fairness notes — required reading before quoting anything

1. **CodeQL's Actions support is a public preview.** `codeql/actions-queries` is **v0.6.41**, whose
   own changelog records _"0.4.0 — Initial public preview release."_ The shipped Actions security
   suite is **~24 queries** (45 with experimental + bughalla), against the several hundred available
   for `javascript-all` / `java-all`. Judging Actions support by the yardstick applied to CodeQL's
   code languages is not apples-to-apples.
2. **This was a standalone CLI run, not `codeql-action`.** The GitHub-integrated path adds
   orchestration, baseline dedup, and **out-of-band model packs** that a bare CLI does not have. A
   repo running `codeql-action` with the `actions` language may see different results.
3. **zizmor ships an `artipacked` rule and it fired on our corpus.** `AF008` is _not_ "zizmor knows
   nothing about persisted credentials" — zizmor flags the generic defect anywhere it appears, which
   is broader than what we check. `AF008` is narrower and different: it fires on the **combination**
   of a persisted credential and a modeled agent step in the same job, i.e. the case where the
   reader of that credential is code an attacker may be steering. Complementary, not superior.
4. **zizmor and CodeQL both find hygiene we deliberately do not report.** On this corpus zizmor
   surfaced 13 `unpinned-uses` and 4 `dangerous-triggers`; CodeQL surfaced 11 `unpinned-tag`.
   AgentFence reports none of those, by design — they are real, valuable, and already well covered.
   Use those tools for them.
5. **Corpus A is synthetic and authored by us.** It is labeled, deterministic, and reproducible, but
   it is our own construction and tests what we designed it to test. Do not read it as a market
   measurement. See Corpus B for the honest reality check.

---

## Corpus B — real upstream workflows (reality check)

Eight workflow files pinned from the upstream repositories of the AI actions AgentFence models
(`anthropics/claude-code-action`, `openai/codex-action`, `google-github-actions/run-gemini-cli`, and
others), unmodified, scanned 2026-11-30.

| Scanner    | Findings | Composition                                                                              |
| ---------- | -------: | ---------------------------------------------------------------------------------------- |
| zizmor     |   **15** | `unpinned-uses` ×7, `artipacked` ×5, `excessive-permissions` ×2, `dangerous-triggers` ×1 |
| CodeQL     |    **5** | `actions/unpinned-tag` ×3, `actions/missing-workflow-permissions` ×2                     |
| AgentFence |    **6** | `AF005` ×3, `AF004` ×1, `AF008` ×2                                                       |

**On real, maintained, security-conscious upstream code, zizmor finds two and a half times as much
as AgentFence.** That is the correct result for a generalist versus a specialist, and it is the
honest answer to "which is better". These are mature repositories whose hygiene is already good and
whose remaining findings are mostly hygiene; our rule set is deliberately narrow, and a narrow rule
set finds fewer things. Note also that zizmor's `artipacked` fires **five** times here — it covers
the generic persisted-credential defect far more broadly than `AF008` does.

What AgentFence contributes on Corpus B is the class the others do not name: `AF004` on
`claude-code-action` (a public event starting a privileged agent with no static trust gate), and
`AF008` on the two workflows that leave `persist-credentials` enabled beside an agent step — while
staying silent on `run-gemini-cli`, which sets `persist-credentials: false`. A true positive and a
true negative, on code we do not control. Neither of those two findings is expressible in the other
two scanners' rule languages.

---

## What each tool is actually for

|                                                                  | zizmor        | CodeQL (`actions`) | AgentFence                     |
| ---------------------------------------------------------------- | ------------- | ------------------ | ------------------------------ |
| GitHub Actions hygiene (pinning, triggers, permissions, secrets) | **strongest** | strong             | not the goal                   |
| Shell/template injection in `run:`                               | strong        | strong             | `AF002` (agent-output → shell) |
| Generic credential persistence (`artipacked`)                    | **yes**       | partial            | only beside an agent step      |
| Untrusted event text → agent `prompt:`                           | no            | no                 | **`AF001`**                    |
| Agent output → shell (`P2S`)                                     | no            | no                 | **`AF002`**                    |
| Trust gate on public agent triggers                              | no            | no                 | **`AF004`**                    |
| Capability boundary (`allowed_tools`, `sandbox`)                 | no            | no                 | **`AF001`/`AF005`/`AF006`**    |
| Committed MCP / agent settings (`.mcp.json`, `.claude/`)         | no            | no                 | **`AF007`**                    |
| Runs with zero network egress                                    | yes           | no (DB + packs)    | yes                            |

**Run all three.** They are not competitors for the same job, and the honest pitch for AgentFence is
"the missing layer", not "the better scanner". If your workflows contain no AI-agent step and no
committed MCP config, AgentFence will find nothing for you and zizmor is the right tool.

---

## Corpus A file count note

The 17 corpus files live in
[`packages/analyzer/test/benchmark-corpus/`](../packages/analyzer/test/benchmark-corpus). The two
MCP configs are stored there as `mcp-unpinned.json` / `mcp-pinned.json` and must be placed at
`.mcp.json` and `.cursor/mcp.json` for any scanner to see them (see reproduce snippet). CodeQL
reported "11 out of 11 GitHub Actions files": the 11 YAML workflows as they stood before 0.1.7. It does not parse the
`.md` agentic workflow or the MCP JSON configs, which is why both score 0 there rather than
being absent from the corpus.

---

## AF003 precision: a correction we shipped in 0.1.7

The first version of `AF003` gated on the checkout **ref** alone. Any `actions/checkout` that
resolved to contributor-controlled content in a job with write scopes or secrets was reported
critical. Measured against 60 real repositories drawn from the discovery set behind this document,
that produced **426 AF003 findings; tightening the rule removed 410 of them, a 96.2% reduction**.

The mechanism we had skipped is GitHub's per-event token model:

| Trigger               | Default checkout resolves to | Token for a fork contributor | Repository secrets |
| --------------------- | ---------------------------- | ---------------------------- | ------------------ |
| `pull_request`        | PR merge ref (contributor)   | **read-only**                | **withheld**       |
| `pull_request_target` | base ref (trusted)           | write scope                  | available          |
| `workflow_run`        | default branch (trusted)     | write scope                  | available          |

Contributor code and a privileged token therefore only coincide when the trigger runs with
**base-context privileges** _and_ the ref explicitly points at contributor code. A `pull_request`
checkout is contributor code behind a neutered token: it can neither push nor read secrets, which
is why it is the mainstream PR CI shape across the ecosystem. A fail-closed `author_association`
gate on the job removes the external reachability the same way.

`AF003` now requires both halves and honours the job-level actor gate. On the same 60 repositories:

| Metric (60 real repos) | 0.1.6 | 0.1.7 | Change |
| ---------------------- | ----: | ----: | -----: |
| `AF003` findings       |   426 |    16 | −96.2% |
| Critical findings      | 1,025 |   619 | −39.6% |
| All findings           | 1,657 | 1,320 | −20.3% |

**How this was verified.** The 16 remaining findings were each read in the raw file: every one is an explicit
`github.event.pull_request.head.*`, `refs/pull/...`, or `workflow_run.head_*` ref under
`pull_request_target` or `workflow_run`, in a job with no actor gate. Repositories that hardened the
pattern — `author_association` allowlists, `persist-credentials: false`, same-repo-only checks — went
silent, which is the behaviour a hardened control should produce.

The 410 removed findings were classified by mechanism (contributor ref under a `pull_request`
trigger, where GitHub caps the fork token to read-only and withholds secrets) and spot-checked
against the raw workflows, not hand-labeled as a corpus. We are therefore claiming a 96.2%
reduction in **findings**, not a measured false-positive rate: establishing the latter needs an
independently labeled corpus, which we do not have.

Three corpus fixtures now pin the invariant so it cannot regress silently: `checkout-head-ref-vulnerable`
(true positive), `checkout-head-ref-hardened` (actor-gated), and `checkout-fork-ci-baseline` (the
false-positive class itself). Before 0.1.7 the corpus had **no `AF003` fixture at all**, which is how
the rule shipped with 96.2% of its output in one class being wrong.

We are publishing this because a scanner that quietly narrows its own rules is not auditable. The
earlier numbers in this document were produced with the loose rule; the corpus totals above are the
corrected ones.

---

## Limits of this comparison

- Corpus A is ours; Corpus B is small (8 files) and pinned to a single date.
- Rule _counts_ are not severity-weighted and say nothing about real exploitability in any specific
  repository.
- Both competitors are actively developed; re-run before quoting. Pin the versions above.
- AgentFence does not execute workflows, LLMs, or MCP servers, and proves nothing about runtime
  safety. See [rule reference](rule-reference.md) and [evaluation review protocol](evaluation-review.md).
