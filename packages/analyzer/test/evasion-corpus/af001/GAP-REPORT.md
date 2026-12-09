# AF001 evasion corpus — gap report

> **Status (Wave 2, 2026-12-09):** this report is the Wave-1 baseline. Current numbers: run `pnpm test:evasion`; deferred depth items are documented in each rule's gap sections below and the CHANGELOG.

**Rule:** AF001 (Critical, blocks by default) — untrusted event/repository data reaches a
privileged agent prompt, including paths laundered through `env:` bindings.
**Repo state:** `main` @ v0.1.10, analyzer `src/` untouched.
**Corpus:** 20 cases in `af001/` (4 control, 13 evasion, 3 boundary).
**Reproduce:** `pnpm test:evasion AF001` from the repo root.
**Method:** the runner for catch/miss, plus direct `analyzeLocalPaths([], caseDir)` probes to read
finding `source`/`sink`/diagnostics and `parseYamlWorkflow` / `parseExpressions` +
`taintForReference` probes to confirm each root cause against the IR rather than by inspection.

---

## 1. Recall

| bucket                |  cases | caught |                                  recall |
| --------------------- | -----: | -----: | --------------------------------------: |
| control               |      4 |      4 |                          **4/4 (100%)** |
| evasion               |     13 |      6 |                          **6/13 (46%)** |
| boundary (not scored) |      3 |    n/a | 3 true negatives (verified by hand, §4) |
| **scored total**      | **17** | **10** |                         **10/17 (59%)** |

No control regression. `git status` shows only `packages/analyzer/test/evasion-corpus/` as new.

Every caught case was checked for the _right reason_, not an incidental hit: each finding's
`source` is the intended tainted reference and its `sink` is the agent prompt
(`anthropics/claude-code-action@v1.prompt`, `openai/codex-action@v1.prompt`, …).

## 2. Per-case results

| #   | case                                    | kind     | result                | note                                                       |
| --- | --------------------------------------- | -------- | --------------------- | ---------------------------------------------------------- |
| 01  | `01-obvious-control`                    | control  | catch                 | seed: PR body → codex prompt, write perms + secret         |
| 02  | `02-issue-comment-env-control`          | control  | catch                 | the exact shape published on the rules page (env launder)  |
| 03  | `03-gemini-format-control`              | control  | catch                 | `format()`-templated issue body → gemini prompt            |
| 04  | `04-review-direct-prompt-control`       | control  | catch                 | review body → `direct_prompt` sink                         |
| 05  | `05-step-output-laundering`             | evasion  | **GAP**               | comment body → `$GITHUB_OUTPUT` → prompt                   |
| 06  | `06-cross-job-output-laundering`        | evasion  | **GAP**               | PR title → shell step output → job output → prompt         |
| 07  | `07-context-case-variation`             | evasion  | **GAP**               | `github.Event.ISSUE.bOdy` (case-insensitive contexts)      |
| 08  | `08-reusable-input-laundering`          | evasion  | catch                 | local reusable-workflow input laundering                   |
| 09  | `09-claude-pull-request-implicit`       | evasion  | **GAP**               | claude-code-action@v1, `pull_request`, no explicit prompt  |
| 10  | `10-claude-sha-empty-prompt`            | evasion  | catch                 | SHA pin + explicitly empty `prompt: ""` → implicit context |
| 11  | `11-agent-output-chain`                 | evasion  | catch                 | agent output → second agent prompt                         |
| 12  | `12-matrix-laundering`                  | evasion  | **GAP**               | `strategy.matrix.include` carries the PR body              |
| 13  | `13-fork-pr-read-all-capability`        | evasion  | catch                 | `permissions: read-all`, no secrets — caught on capability |
| 14  | `14-format-join-contains`               | evasion  | catch                 | `format()`/`join()`/`fromJSON()`/`contains()` wrapping     |
| 15  | `15-composite-action-wrapper`           | evasion  | catch                 | repo-local composite action forwards `inputs.task`         |
| 16  | `16-boundary-ai-inference-no-privilege` | boundary | no finding (expected) | `permissions: {}`, no secrets, `shell:false`               |
| 17  | `17-boundary-claude-read-only-tools`    | boundary | no finding (expected) | read-only `allowed_tools`, read scopes, no secret          |
| 18  | `18-boundary-remote-reusable`           | boundary | no finding (expected) | remote reusable workflow unresolved                        |
| 19  | `19-job-output-direct-event`            | evasion  | **GAP**               | job `outputs:` declared straight from event text           |
| 20  | `20-label-payload-source`               | evasion  | **GAP**               | `github.event.label.name` — a source the public docs list  |

## 3. Gaps (7) with engine-level root cause

### G1 · `05-step-output-laundering` — step outputs from shell steps are never modelled

```yaml
- id: context
  env: { COMMENT: ${{ github.event.comment.body }} }
  run: ... >> "$GITHUB_OUTPUT"
- uses: anthropics/claude-code-action@v1
  with: { prompt: ${{ steps.context.outputs.body }} }
```

**Root cause:** `parseStep()` in `src/parse/yaml.ts` hard-codes `outputs: {}` (line 132). `run:`
bodies are only ever scanned for expressions, never for `$GITHUB_OUTPUT` writes, so a shell step
has no output map. `resolveTaint()` (`src/dataflow/index.ts:72`) routes any
`steps|jobs|needs.*.outputs.*` path into `resolveAgentOutput()`, whose `stepOutput` branch
(`src/dataflow/index.ts:145`) reads `producer.outputs[name]`, finds `undefined`, and returns
`undefined` → no taint path → no finding.

**Evidence:** parsing the case workflow yields `step context kind=shell outputs={}`.

**Compounding:** the boundary is silent. The public boundary note promises "unresolved output
paths stay marked as partial", but no diagnostic is emitted and `completeness` stays `complete`,
so the user gets a clean scan and no hint that a laundering hop went unexamined.

Note the asymmetry: composite actions _do_ model outputs (`src/composites/index.ts` builds
`outputs` plus `expressionBindings["outputs.<name>"]`, and `src/reusable/index.ts:
resolveAgentOutputPath()` honours those bindings), and job-level `outputs:` _are_ parsed
(`src/parse/yaml.ts:100`). Only workflow-level **step** outputs are missing.

### G2 · `06-cross-job-output-laundering` — same defect, reached through a job output

`needs.prepare.outputs.instruction` → `resolveAgentOutput()` `crossJob` branch
(`src/dataflow/index.ts:126`) reads the producer job's `outputs.instruction`
(= `${{ steps.collect.outputs.text }}`) and recurses — where it hits G1's empty step-output map.
Fixing G1 fixes this case; kept as a separate case because it is the multi-job shape users
actually write (prepare job → agent job).

### G3 · `19-job-output-direct-event` — job outputs are resolved for _agent_ provenance only

```yaml
jobs:
  prepare:
    outputs: { instruction: ${{ github.event.pull_request.body }} }
  review:
    needs: prepare
    steps: [ ... prompt: ${{ needs.prepare.outputs.instruction }} ]
```

**Root cause:** independent of G1. `resolveAgentOutput()` (`src/dataflow/index.ts:109`) has
branches for agent steps, step outputs, job outputs and `env`, and its only success conditions are
"producer step is an agent" or "producer output recursively resolves to an agent". It never calls
`taintForReference()`, so an output whose value _is_ event text resolves to `undefined`. The
output model answers "did an agent produce this?" and is then reused as if it answered "is this
tainted?" — two different questions.

### G4 · `07-context-case-variation` — taint matching is case-sensitive

```yaml
prompt: "Summarize this report: ${{ github.Event.ISSUE.bOdy }}"
```

GitHub context names and properties are case-insensitive; this prompt is byte-for-byte the same
taint as `github.event.issue.body`.

**Root cause:** `referenceRootPattern` (`src/expressions/index.ts:13`) and every regex in
`taintForReference()` (`src/expressions/index.ts:109`) are case-sensitive. Verified:

| expression                       | extracted reference path  | taint |
| -------------------------------- | ------------------------- | ----- |
| `${{ github.Event.ISSUE.bOdy }}` | `github.Event.ISSUE.bOdy` | none  |
| `${{ Github.event.issue.body }}` | _(no reference at all)_   | none  |

The second row is worse than a missed taint: a capitalized root produces **zero** references, so
the step looks inert. Cheap fix — lowercase the path before matching in `extractReferences()`.

### G5 · `09-claude-pull-request-implicit` — implicit context table omits `pull_request`

```yaml
on: pull_request
jobs:
  review:
    steps: [uses: anthropics/claude-code-action@v1, with: { anthropic_api_key: …, claude_args: … }]
```

**Root cause:** `claudeInteractiveEvents` (`src/providers/implicit.ts:3`) keys
`issue_comment`, `pull_request_review_comment`, `issues`, `pull_request_review` — but not
`pull_request`. With no explicit `prompt`/`direct_prompt`, `implicitPromptReferences()`
(`src/providers/implicit.ts:48`) returns `[]`, so `promptTaintPaths()` yields nothing.

**Internal inconsistency:** the same profile declares `actorGuardEvents` including `pull_request`
(`src/providers/index.ts:65`), i.e. the code asserts the action _does_ run and authorise actors on
that event, while the context table denies it ingests PR text.

**Blast radius:** this workflow scans **completely clean for AF001 and AF004** (only AF005
excess-permissions fires). AF004 is silenced by `hasImplicitWriteActorGuard()`
(`hasTrustGate()` at `src/rules/index.ts:609` → `src/providers/index.ts:238`) because the action checks the _actor_'s
write access — but that check says nothing about whether the _text_ is trusted, which is precisely
the distinction `src/providers/implicit.ts:45` states in its own comment. So the one event where a
Claude PR review is most exposed is the one event with no implicit-context modelling and no
fallback rule.

### G6 · `12-matrix-laundering` — `strategy.matrix` is not in the IR

```yaml
strategy:
  matrix:
    include:
      - instruction: ${{ github.event.pull_request.body }}
...
prompt: ${{ matrix.instruction }}
```

**Root cause:** `parseJob()` (`src/parse/yaml.ts:84`) never reads `strategy`, and there is no
matrix field on `WorkflowJob`/`WorkflowStep` (`src/ir/types.ts`). `resolveTaint()`
(`src/dataflow/index.ts:38`) walks `inputs.*`, `*.outputs.*` and `env.*` only; `matrix.*` falls
through to `taintForReference()` → `undefined`.

**Aggravating detail:** `matrix` _is_ a recognised expression root
(`src/expressions/index.ts:13`), so the reference is extracted and then silently untainted — the
IR shows a handled-looking reference that no rule can ever taint.

### G7 · `20-label-payload-source` — "labels" is a documented source that is not implemented

```yaml
on:
  issues:
    types: [labeled]
...
prompt: "Triage the issue that was just labelled ${{ github.event.label.name }}"
```

**Root cause:** the untrusted-text regex in `taintForReference()`
(`src/expressions/index.ts:109`) accepts `issue|pull_request|discussion` ×
`body|title|head.label|head.ref|user.login` and `comment|review|review_comment` ×
`body|user.login`. Verified untainted: `github.event.label.name` and
`github.event.issue.labels.0.name`. The rules page states "Comment bodies, PR titles and bodies,
commit messages, branch names, and **labels** enter the job as `github.event.*` context."

Label names are contributor-influenced (label-creator sync, `labeled` events on issues the actor
can label), so this is a real source, not a doc typo.

## 4. Boundary cases — verified true negatives

The runner only reports `bound`; non-firing was verified case by case with
`analyzeLocalPaths([], caseDir)`:

| case | observed                                                                                                 |
| ---- | -------------------------------------------------------------------------------------------------------- |
| 16   | no AF001. AF004 does fire (public `issues` trigger, no trust gate) — correct, different rule.            |
| 17   | no findings at all. Read-only `allowed_tools` + read scopes + no `secrets.*` in the job closes the gate. |
| 18   | no findings; `reusable-remote-unsupported` diagnostic, `completeness: partial`. Documented limitation.   |

**Caveat on 17 (precision, not recall):** the documented "explicit read-only tool configs suppress
false positives" only holds while the job _also_ lacks write scopes and any secret. The gate is
`privilege.length > 0 || hasSecrets || SHELL_CAPABILITY` (`src/rules/index.ts:54`), so adding
`anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}` — mandatory in nearly every real
claude/codex/gemini workflow — re-arms AF001 even with `allowed_tools: Read,Grep,Glob` or
`sandbox: read-only` (`hasShellCapability()`, `src/providers/index.ts:180`). Users following the
read-only remediation will still see a Critical block.

## 5. Doc-vs-implementation drift

1. **"step inputs" is ambiguous-to-wrong** (rules page, AF001 detail): taint is followed "through
   `env:` bindings, step inputs, and reusable-workflow inputs". Only `env:` and
   reusable-workflow `inputs:` are followed. Step _outputs_ are not (§3 G1–G3). Reword to
   "environment variables, reusable-workflow inputs, and outputs of recognized agent steps".
2. **"labels" listed as a source** but not implemented (§3 G7).
3. **"unresolved output paths stay marked as partial"** (rules page, Analysis Boundaries): shell
   step outputs are dropped silently with `completeness: complete` (§3 G1). Either emit a
   diagnostic or model them.
4. **Sink labels name the wrong input.** `promptTaintPaths()` hard-codes
   `` `${step.id ?? step.name ?? step.uses}.prompt` `` and the trace
   `step.<id>.with.prompt` (`src/dataflow/index.ts:23,29`) for every `promptInputs` entry. Case
   04's `direct_prompt` and any `prompt-file`/`file_input`/`system-prompt`/`input` sink is
   reported as `.prompt`, which misdirects remediation in text/SARIF output.
5. **Undocumented privilege precondition.** AF001's condition in `docs/rule-reference.md` reads
   "Untrusted event/repository data reaches privileged agent prompt" with no statement that
   "privileged" means _write scope, or a secret in the job, or a shell capability_. Case 16 shows
   a networked, un-gated agent fed raw issue text scoring nothing. State the gate, or emit a
   lower-severity variant.
6. **`claude-code-action` implicit-context coverage** is documented as "@v1 or pinned SHA with no
   explicit prompt" without the event restriction; `pull_request` (and `workflow_run`, which
   `actorGuardEvents` also lists) contribute no context (§3 G5).

## 6. Precision observation found while probing (not scored in the corpus)

`resolveAgentOutput()` treats **any** output of an agent step as tainted (`AGENT_OUTPUT`) without
checking whether that agent consumed untrusted input. Probed outside the corpus: a
`schedule`-only workflow, no event text anywhere, agent A → agent B, write scopes → **AF001 +
AF006 fire** on `steps.scout.outputs.result`. The same "producer is an agent" test is what makes
G1–G3 misses impossible to distinguish from real taint. One provenance-aware output model would
close three recall gaps and this false-positive class at once.

## 7. Top-3 enhancement proposals (ranked by user impact)

### P1 · Model step outputs as first-class taint carriers (fixes G1, G2, G3 + the §6 FP class)

Parse `$GITHUB_OUTPUT` writes in `run:` bodies (`echo "k<<EOF"`, `printf 'k=%s\n'`,
`k=$VALUE`) into `WorkflowStep.outputs` in `parseStep()` (`src/parse/yaml.ts:132`), and give
`resolveAgentOutput()` (`src/dataflow/index.ts:109`) a general signature: _return the taint of
this value_, consulting `taintForReference()` for literal event text and unioning agent-output
provenance. Reuse the `expressionBindings["outputs.<name>"]` mechanism composite expansion already
builds (`src/composites/index.ts`) so workflow, composite and reusable paths share one model.
**Why first:** it is the largest and most common laundering shape (prepare-job/collect-step is how
people silence shell-injection linters), it is three of seven gaps, it removes a documented-but-
false "step inputs" claim, and fixing provenance in the same change kills the schedule-only
false positive. Emit a `partial` diagnostic for outputs it cannot resolve, which the docs already
promise.

### P2 · Normalize expression context names, then extend the source table (fixes G4, G7)

Lowercase the extracted reference path in `extractReferences()` / `taintForReference()`
(`src/expressions/index.ts:13,62,109`) — this also stops `Github.` from producing zero references —
and add the missing attacker-influenced fields: `label.name`, `issue.labels.*.name`,
`comment.author_association`, `pull_request.head.repo.*`, `sender.login`,
`workflow_dispatch.inputs.*` for non-`workflow_dispatch` callers.
**Why second:** tiny, low-risk diff; case variation is a deliberate bypass that also defeats any
future regex-based rule, and every added source is a documented expectation.

### P3 · Derive implicit provider context from one table and admit unrecognized agent actions

(a) Merge `claudeInteractiveEvents` (`src/providers/implicit.ts:3`) with each profile's
`actorGuardEvents` (`src/providers/index.ts:65`) so a profile cannot claim to run on an event whose
text it refuses to model — this fixes G5 and prevents the class from recurring; make the mapping
data on the profile rather than two parallel literals.
(b) Add an opt-in heuristic sink for agent steps outside the six built-in profiles: any
`uses:` whose `with:` carries a key matching `/(prompt|instruction|task|query|message)/` and whose
value contains an untrusted reference. Today AF001 is structurally blind to every agent action that
is not in `builtInProfiles` — a whole ecosystem (and every internal fork) scores zero.
**Why third:** (a) is cheap correctness; (b) unlocks the largest untapped surface but needs a
precision guard (name-based sink inference will need the policy file to tune), hence last.

---

**Runner:** behaved as documented — controls gate the exit code, evasion misses do not, boundary
cases are listed and excluded. No misbehaviour observed. Two authoring mistakes were mine, not the
engine's, and are fixed: an unquoted `: ` inside a plain YAML scalar (case 03 — now double-quoted,
parses `complete`) and a `*`-prefixed placeholder that YAML read as an alias node (case 18 — now a
real expression, parses and reports `reusable-remote-unsupported` as intended).
