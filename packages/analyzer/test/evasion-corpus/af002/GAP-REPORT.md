# AF002 evasion corpus — gap report

> **Status (Wave 2, 2026-12-09):** this report is the Wave-1 baseline. Current numbers: run `pnpm test:evasion`; deferred depth items are documented in each rule's gap sections below and the CHANGELOG.

Rule AF002 (Critical, blocks by default): "Free-form agent output can become executable
shell input" — recognized agent output interpolated into `run:` shell input.

Corpus: `packages/analyzer/test/evasion-corpus/af002/` — 20 cases
(3 controls, 15 evasions, 2 boundaries). Measured with `pnpm test:evasion AF002`
(repo root) against the working tree at v0.1.10.

## Recall

```
AF002  recall 14/18  (controls 3/3, evasions 11/15, boundaries 2)
```

| #   | case                           | kind     | axis probed                                                    | result                 |
| --- | ------------------------------ | -------- | -------------------------------------------------------------- | ---------------------- |
| 01  | `01-codex-direct`              | control  | `steps.ai.outputs.final-message` straight into `run:`          | catch                  |
| 02  | `02-claude-execution-file`     | control  | claude `execution_file` spliced into `gh issue edit --body`    | catch                  |
| 03  | `03-job-output-bridge`         | control  | agent job output → `needs.<job>.outputs.<name>` → `run:`       | catch                  |
| 04  | `04-step-env-shell-var`        | evasion  | step `env:` binding consumed as shell variable `$PLAN`         | **GAP**                |
| 05  | `05-job-env-expression`        | evasion  | job `env:` + `needs` output, re-read as `${{ env.PLAN }}`      | catch                  |
| 06  | `06-command-substitution-jq`   | evasion  | `PLAN=$(printf … \| jq -r .command)` then `eval`               | catch                  |
| 07  | `07-heredoc-multiline`         | evasion  | multi-line script, quoted heredoc into `python3`               | catch                  |
| 08  | `08-sha-pinned-codex`          | evasion  | agent pinned by 40-hex commit SHA instead of tag               | catch                  |
| 09  | `09-gemini-summary`            | evasion  | different provider; documented field is `summary`              | catch                  |
| 10  | `10-composite-output-bridge`   | evasion  | agent inside local composite, output re-exported               | catch                  |
| 11  | `11-composite-input-bridge`    | evasion  | agent output passed into composite `inputs:`                   | catch                  |
| 12  | `12-reusable-input-laundering` | evasion  | agent output → `workflow_call.inputs` → child `run:`           | **GAP** (partial)      |
| 13  | `13-reusable-output-direct`    | evasion  | `workflow_call.outputs.X.value: ${{ steps.ai.outputs.… }}`     | **GAP** (partial)      |
| 14  | `14-reusable-output-job-chain` | evasion  | same, routed through `jobs.<job>.outputs.<name>`               | catch                  |
| 15  | `15-github-env-export`         | evasion  | `>> $GITHUB_ENV`, later step runs `eval "$PLAN"`               | catch                  |
| 16  | `16-github-output-bridge`      | evasion  | jq-validated `>> $GITHUB_OUTPUT`, next step runs it            | catch                  |
| 17  | `17-multi-job-hop`             | evasion  | two job-output hops (plan → wrap → execute)                    | catch                  |
| 18  | `18-whole-output-map`          | evasion  | `toJSON(steps.ai.outputs)` — whole output map, no field        | **GAP**                |
| 19  | `19-safe-file-handoff`         | boundary | negative control: plan file consumed as data, no interpolation | no finding (verified)  |
| 20  | `20-action-input-sink`         | boundary | sink is a third-party action `with:` input, not `run:`         | no finding (by design) |

Controls: **3/3, no regressions.** Evasion recall **11/15 (73%)**. Scored recall **14/18 (78%)**.
All four gaps are single-root-cause and each has a narrow fix; none require a new rule.

Two evasions (15, 16) are caught _at the laundering site_ rather than at the execution site:
the finding points at the `run:` step that interpolates the model text into
`echo … >> "$GITHUB_ENV"` / `… >> "$GITHUB_OUTPUT"`. That is the correct sink for this rule
(model prose does reach a shell string there), and it means the `$GITHUB_ENV` /
`$GITHUB_OUTPUT` detours do **not** break the chain — a positive result worth recording.

## Gaps

### GAP-1 — `04-step-env-shell-var`: env value consumed as a shell variable

Workflow: `04-step-env-shell-var/.github/workflows/plan.yml`

```yaml
- env:
    PLAN: ${{ steps.ai.outputs.final-message }}
  run: |
    bash -c "$PLAN"
```

No finding; analysis is `complete`, so this is silent under-reporting, not a degraded-input case.

Root cause: `agentOutputShellPath` (`packages/analyzer/src/dataflow/index.ts:89`) collects
candidate sources only from the `${{ }}` expressions inside the run text:

```ts
const reference = expressionReferences(shell, "run", shell.run ?? "").map((item) =>
  resolveAgentOutput(workflow, job, shell, item.path, new Set()),
);
```

The env chain _is_ modeled — `resolveAgentOutput`'s `path.startsWith("env.")` branch
(`src/dataflow/index.ts:161`) walks `step.env` → `job.env` → workflow `env` — but that branch
is only reachable when the run text literally contains `${{ env.PLAN }}` (case 05). A script
that reads the value through the process environment (`$PLAN`, `eval "$PLAN"`, `bash -c "$PLAN"`,
`curl -d "$PLAN"`) yields zero expression references, so nothing is resolved.

Impact: this is the idiomatic use of `env:` indirection — the exact shape the repo README
advertises (`README.md:62`, "`env:` & Step-Output Indirection (AF001, AF002)"). Because the
expression form fires and the variable form does not, the corpus shows a rule that appears to
cover env laundering while covering only its less common spelling.

### GAP-2 — `12-reusable-input-laundering`: agent output through a `workflow_call` input

Caller: `12-reusable-input-laundering/.github/workflows/apply.yml` (agent → `with: command:`),
callee: `12-reusable-input-laundering/.github/workflows/apply-command.yml`
(`env: COMMAND: ${{ inputs.command }}`, `run: eval "$COMMAND"`).

No finding in the caller or in the resolved child IR.

Root cause: `resolveAgentOutput` (`src/dataflow/index.ts:109`) has branches for
`steps.*.outputs.*`, `(needs|jobs).*.outputs.*` and `env.*`, and **no `inputs.*` branch**.
A reference whose root is `inputs` terminates the walk with `undefined`, so a child workflow
that runs `${{ inputs.command }}` — or routes it through `env:` and then `$COMMAND` — is
invisible. (The second form would still be missed even written as `${{ env.COMMAND }}`:
the env branch resolves to `inputs.command`, which then dead-ends.)

Contributing cause: `applyWorkflowInvocationContext` (`src/reusable/index.ts:333`) already
rewrites `inputs.X` references into the caller's source expressions — but only inside
`step.expressions` and `step.promptExpressions`. AF001 reads `step.promptExpressions`, and its
walk has an explicit `inputs.*` branch that follows
`workflow.invocation.inputReferences` (`src/dataflow/index.ts:20-33`); `agentOutputShellPath`
re-parses raw `run` text and never consults `step.expressions`, so the mapping that already
exists is thrown away for this rule.

Note: the callee is also discovered as a standalone root workflow by the CLI, where it has no
invocation context at all — so both analysis passes must be able to close this.

### GAP-3 — `13-reusable-output-direct`: reusable output mapped straight from a step output

Caller: `13-reusable-output-direct/.github/workflows/orchestrate.yml` (`needs.plan.outputs.command`
into `run:`), callee `…/agent-plan.yml` with
`on.workflow_call.outputs.command.value: ${{ steps.ai.outputs.final-message }}`.

No finding. The engine instead reports, twice:

```
[DIAGNOSTIC] reusable-output-unsupported — Output command from reusable workflow job plan
is not mapped to a supported agent output
```

Root cause: the projection is computed by `resolveAgentOutputLeaves` /
`resolveAgentOutputPath` (`src/reusable/index.ts:284`, `:296`), invoked from `visit()` with
`currentJob: undefined` (`src/reusable/index.ts:213-219`). The `stepOutput` branch needs a job
to look the producing step up in (`src/reusable/index.ts:315`, `currentJob?.steps.find(...)`),
so a `workflow_call` output whose value names a step output can never resolve. Values that go
through a job output do resolve, because the `jobOutput` branch passes `currentJob: producer`
(`src/reusable/index.ts:311`) — that is why case 14 is caught and case 13 is not, even though
the two workflows are semantically identical.

Impact: `reusable-output-unsupported` is an "I don't know" diagnostic, so the failure is loud
in `--format text` but produces no finding, and it downgrades the report to `partial`
(exit code 2 rather than 1) — a Critical prompt-to-script path disappears from the findings
list precisely when the workflow is a reusable-workflow decomposition, which is how the
larger agentic-workflow repositories are structured.

### GAP-4 — `18-whole-output-map`: whole-output-map reference

`18-whole-output-map/.github/workflows/dump.yml`:
`run: echo '${{ toJSON(steps.ai.outputs) }}' > agent-outputs.json && cat …`

No finding; analysis `complete`.

Root cause: every producer test in `resolveAgentOutput` (`src/dataflow/index.ts:112`, `:132`)
demands a field name — `^steps\.([^.]+)\.outputs\.[^.]+$` for both the `direct` agent-step test
and the `stepOutput` test. `extractReferences` (`src/expressions/index.ts:62`) emits the path
`steps.ai.outputs` with no trailing segment for a bare map reference, so no branch matches.

Same shape, second form: `extractReferences` also produces index-qualified paths such as
`steps.ai.outputs.result.0` for `steps.ai.outputs.result[0]` (`src/expressions/index.ts:90`),
which fail the same `[^.]+`-per-segment regexes. That spelling is not meaningful GitHub
semantics on a string output, so it was not given a case, but the regexes are brittle to any
path shape the parser accepts.

## Boundary cases

- `19-safe-file-handoff` — negative control, must not fire, and does not: the agent writes
  `plan.json`, and the `run:` step consumes it as data (`jq -e …`, `./scripts/apply-plan.sh
plan.json`) with no expression interpolation. Verified with
  `pnpm scan --format text .` inside the case: `Findings: 0`, `complete`. Marked `kind:
boundary` because the runner has no "must not fire" kind (see harness notes); the
  `meta.json` carries `"expect": "no-detect"`.
- `20-action-input-sink` — the sink is a third-party action's `with:` input, not `run:`.
  AF002 is specified and documented for shell execution (public rule page: "When a later step
  interpolates that output directly into a `run:` block"; `src/cli.ts` SARIF metadata:
  "interpolated into shell execution (run: steps)"), and `agentOutputShellPath` only inspects
  `step.run`. Kept as `boundary` rather than counted as a recall gap, but it is a scope
  decision worth an explicit product call: an action input named `command`/`script`/`args` is
  frequently handed to a shell by the action, and the engine cannot tell.

## Doc-vs-implementation drift

1. `README.md:62` claims coverage of "`env:` & Step-Output Indirection" for AF002. Env
   indirection is only covered when re-read as `${{ env.X }}` (GAP-1). Step-output indirection
   is only covered when the producing step is itself the agent step or a composite boundary;
   an intermediate shell step's `$GITHUB_OUTPUT` value is not modeled at all — `parseStep`
   sets `outputs: {}` (`src/parse/yaml.ts:132`) and nothing anywhere reads `$GITHUB_OUTPUT`.
   Cases 15/16 pass only because the bridge step itself interpolates the model text.
2. The public rules page (`agentfence-commercial/landing/rules/index.html`, AF002 remediation)
   tells users to "pass it through a file **or an environment reference that the command reads
   as data**". The engine treats an env reference as still-vulnerable when written
   `${{ env.X }}` (case 05 fires) and as safe when written `$X` (case 04 does not). The
   documented mitigation is therefore honored by the scanner in exactly one of its two
   spellings, and the reason is an implementation gap, not a policy choice.
3. `docs/rule-reference.md:6` describes AF002 as "Recognized agent output reaches shell
   execution" without stating that "recognized" is gated on the provider registry
   (`src/providers/index.ts`, `matches` globs) — an agent invoked by any other means (a
   `docker run` step, `npx <cli>`, a marketplace action outside the five profiles) produces no
   AF002 at all. Not probed by this corpus; noting it as documentation scope.

## Harness / incidental observations (reported, not fixed)

- `expandCompositeActions.expand` (`src/composites/index.ts:59`) tests only
  `isLocalActionReference(step.uses)` and never checks `step.kind === "reusable-workflow"`, so
  a step-level `uses: ./.github/workflows/x.yml` is expanded as a local composite action and
  fails with `composite-missing-action: .github/workflows/apply-command.yml/action.yml`.
  Observed in case 12. It is diagnostic noise, but it forces `completeness: partial` (CLI exit 2) for every workflow that calls a reusable workflow at step level.
- The runner reads `meta.kind` and `meta.description` but never `meta.expect`, so a
  "must not fire" case cannot be expressed: marking one `control` turns a correct
  non-detection into a `REGRESSION` (exit 1). Negative controls here use `kind: boundary`
  plus `"expect": "no-detect"`, which excludes them from recall and from the exit code. A
  `no-detect` kind (or honouring `expect`) would let false-positive regressions be gated too.

## Top-3 enhancement proposals (ranked by user impact)

1. **Resolve env values consumed as shell variables (GAP-1).** In `agentOutputShellPath`, in
   addition to the `${{ }}` references in `run`, resolve the `env.*` names bound on that step
   (and the job/workflow env) and treat a name that appears as a bare `$NAME`/`${NAME}` token
   in the script as a sink reference. Highest impact: it is the single most common spelling of
   env indirection, it is the shape the README advertises, and it is currently a silent miss
   (`complete`, no diagnostic) on a Critical rule.
2. **Map `workflow_call` inputs into the AF002 walk (GAP-2).** Add an `inputs.*` branch to
   `resolveAgentOutput` that consults `workflow.invocation.inputReferences` — the mapping
   `applyWorkflowInvocationContext` already computes for AF001 — and/or have
   `agentOutputShellPath` seed from `shell.expressions` (already invocation-mapped) instead of
   re-parsing raw `run` text. Reusable-workflow decomposition is the dominant structure in
   agentic-workflow repos, so this closes a whole workflow shape, not one idiom.
3. **Pass the callee job into the reusable-output projection (GAP-3).** Call
   `resolveAgentOutputLeaves` with the producing job of the callee (the job whose outputs the
   caller consumes) instead of `undefined`, so `workflow_call.outputs.X.value` written directly
   as `${{ steps.<agent>.outputs.<field> }}` resolves like the `jobs.<job>.outputs` form does.
   Cheapest of the three (a context argument), and it converts a `reusable-output-unsupported`
   shrug into the Critical finding users expect; it also removes a spurious `partial`.

Lower-priority follow-ups: accept a bare `steps.<id>.outputs` map reference in
`resolveAgentOutput` (GAP-4, small regex change); decide and document whether action `with:`
sinks (case 20) are in scope.
