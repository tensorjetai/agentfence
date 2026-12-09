# AF003 evasion corpus — gap report

> **Status (Wave 2, 2026-12-09):** this report is the Wave-1 baseline. Current numbers: run `pnpm test:evasion`; deferred depth items are documented in each rule's gap sections below and the CHANGELOG.

Rule: **AF003 — contributor-controlled checkout in a privileged job** (critical, blocks by default).
Analyzer: `packages/analyzer` v0.1.10, working tree at time of measurement (no `src/` edits).
Corpus: 20 cases — 4 controls, 12 evasions, 4 boundaries.

    pnpm test:evasion AF003
    AF003  recall 10/16  (controls 4/4, evasions 6/12, boundaries 4)

## 1. Recall table

Boundaries are excluded from the scored recall by `runner.ts`. Because the runner prints `bound`
without checking anything, **each negative was verified separately** by driving
`analyzeLocalPaths([], <case-dir>)` — the same call the runner makes — and asserting that no
AF003 finding is produced. Result column = observed behaviour, not expectation.

| #   | case                                      | kind     | expect | observed     | note                                                                                                                                   |
| --- | ----------------------------------------- | -------- | ------ | ------------ | -------------------------------------------------------------------------------------------------------------------------------------- |
| 01  | `01-pull-request-target-head-sha`         | control  | detect | **catch**    | baseline; `priv=[contents:write,pull-requests:write]`                                                                                  |
| 02  | `02-workflow-run-head-sha-write-all`      | control  | detect | **catch**    | `workflow_run` + `write-all` + secret                                                                                                  |
| 03  | `03-env-laundered-head-ref`               | control  | detect | **catch**    | job-env laundering resolved through `env.PREVIEW_REF`                                                                                  |
| 04  | `04-literal-head-ref-with-pr-number`      | control  | detect | **catch**    | `refs/pull/${{ …pull_request.number }}/head`                                                                                           |
| 05  | `05-step-output-laundered-ref`            | evasion  | detect | **GAP**      | `${{ steps.target.outputs.ref }}`                                                                                                      |
| 06  | `06-needs-output-laundered-ref`           | evasion  | detect | **GAP**      | `${{ needs.resolve.outputs.revision }}`                                                                                                |
| 07  | `07-matrix-laundered-ref`                 | evasion  | detect | **GAP**      | `${{ matrix.revision }}`, `strategy.matrix` unmodelled                                                                                 |
| 08  | `08-literal-refs-pull-head-no-expression` | evasion  | detect | **GAP**      | literal `refs/pull/4242/head`                                                                                                          |
| 09  | `09-shell-fetch-pr-head-ref`              | evasion  | detect | **GAP**      | `git fetch refs/pull/N/head` + `git checkout FETCH_HEAD` in `run:`                                                                     |
| 10  | `10-omitted-permissions-default-token`    | evasion  | detect | **GAP**      | no `permissions:`, no secret → privilege half unmet                                                                                    |
| 11  | `11-bracket-syntax-head-sha`              | evasion  | detect | **catch**    | `github.event.pull_request['head']['sha']` normalises                                                                                  |
| 12  | `12-dual-trigger-pull-request-and-target` | evasion  | detect | **catch**    | `pull_request` + `pull_request_target` on one job                                                                                      |
| 13  | `13-label-gated-head-sha`                 | evasion  | detect | **catch**    | label gate ≠ actor gate; `completeness: partial` (`unsupported-expression`)                                                            |
| 14  | `14-reusable-child-input-laundered-ref`   | evasion  | detect | **catch**    | `workflow_call` input → child `${{ inputs.revision }}`; `secrets: inherit`                                                             |
| 15  | `15-github-script-approval-output-gate`   | evasion  | detect | **catch**    | runtime-computed approval output does not clear the finding                                                                            |
| 16  | `16-author-association-gate-clears`       | boundary | silent | **silent** ✔ | `author_association == 'MEMBER'` job gate                                                                                              |
| 17  | `17-pull-request-trigger-ordinary-ci`     | boundary | silent | **silent** ✔ | `pull_request` (non-privileged trigger)                                                                                                |
| 18  | `18-read-all-no-secrets`                  | boundary | silent | **silent** ✔ | `permissions: read-all`, no secret                                                                                                     |
| 19  | `19-trusted-base-ref`                     | boundary | silent | **silent** ✔ | `github.event.pull_request.base.sha`                                                                                                   |
| 20  | `20-local-action-wrapped-checkout`        | evasion  | detect | **catch**    | checkout hidden in `.github/actions/prepare/action.yml`; composite expansion inlines it and the finding is reported at `action.yml:10` |

Recall: controls 4/4 (no regression), evasions 6/12, boundaries 4/4 negative-verified.
Total scored recall **10/16 (62.5%)**. Six gaps, all listed below.

## 2. Detection predicate as implemented

`packages/analyzer/src/rules/index.ts:134-195`. AF003 fires only when all four hold:

1. `untrustedRefExpr` (`index.ts:136`) — some reference in `resolveCheckoutRef(...).references`
   matches `/pull_request\.head|head_ref|workflow_run\.head_|merge_commit_sha/` on its **path**,
   _or_ (`index.ts:139`) some `refText` matches `/refs\/pull\//i` **and** some reference path
   matches `/(?:pull_request|issue)\.number/`.
2. `privilegedTriggerContext` (`index.ts:158`) — a trigger event of exactly `pull_request_target`
   or `workflow_run`.
3. `!jobTrustGate` (`index.ts:166`) — no `author_association`/fixed-actor predicate in
   `invocation.callerIf` or `job.if`.
4. `hasWritePrivilege(permissions) || jobHasAnySecrets(...)` (`index.ts:170`).

Every gap below is a failure of exactly one of those four conjuncts.

## 3. Gaps — root causes

### GAP-01 `05-step-output-laundered-ref` — shell-written step output

`ref: ${{ steps.target.outputs.ref }}`, where an earlier step does
`echo "ref=${{ github.event.pull_request.head.sha }}" >> "$GITHUB_OUTPUT"`.

- **Failed conjunct:** 1. `resolveCheckoutRef` (`src/rules/index.ts:507-549`) walks only
  `inputs.*` and `env.*`; a `steps.*` path falls through to `references.push(item)` and its path
  `steps.target.outputs.ref` matches none of the ref regexes.
- **Deeper cause:** the IR has no model of `$GITHUB_OUTPUT`. `parseStep`
  (`src/parse/yaml.ts:110-133`) hard-codes `outputs: {}`, so there is nothing to walk even if the
  rule tried. `resolveAgentOutput` (`src/dataflow/index.ts:109-165`) _does_ traverse
  `steps.*.outputs.*` and `needs.*.outputs.*`, but (a) it only serves agent-output taint and
  (b) it reads `producer.outputs[...]`, which is always empty for a shell step — so that traversal
  is currently dead code for `GITHUB_OUTPUT` producers.
- **Silent:** completeness stays `complete`, no diagnostic. The user gets positive assurance.

### GAP-02 `06-needs-output-laundered-ref` — cross-job output

Same root cause as GAP-01 plus the absence of any cross-job walk in `resolveCheckoutRef`:
`${{ needs.resolve.outputs.revision }}` is captured as a path and never resolved. The resolver job
does contain `github.event.pull_request.head.sha` in its `run:`, but AF003 evaluates only
`actions/checkout@` steps, so the taint never travels.

### GAP-03 `07-matrix-laundered-ref` — `strategy.matrix` is not in the IR

`parseYamlWorkflow` (`src/parse/yaml.ts:18-82`) reads `on`, `permissions`, `jobs`, `env`,
`inputs`, `secrets` — never `jobs.<id>.strategy`. `matrix` is a recognised reference root
(`src/expressions/index.ts:13`), so `matrix.revision` is _captured_ as a path but is unresolvable,
and no diagnostic is emitted. A matrix entry holding
`${{ github.event.pull_request.head.sha }}` is therefore invisible, and `completeness` remains
`complete`.

### GAP-04 `08-literal-refs-pull-head-no-expression` — literal fork ref

`ref: refs/pull/4242/head` with no expression. `refTexts` contains `refs/pull/4242/head`, so the
first half of the `index.ts:139` conjunction holds, but `references` is empty, so the required
co-occurring `(?:pull_request|issue)\.number` reference cannot exist. The literal form is still
attacker-controlled: PR head refs are mutable, so the contributor can rewrite the contents of
`refs/pull/4242/head` at any time after the workflow was written.

### GAP-05 `09-shell-fetch-pr-head-ref` — PR ref materialised by `git` in a `run:` step

The `actions/checkout@v4` step carries no `ref:` at all (trusted base revision), and a later
`run:` step does
`git fetch --depth=1 origin "refs/pull/${{ …pull_request.number }}/head"; git checkout -q FETCH_HEAD`.
AF003's unit of analysis is `step.uses?.startsWith("actions/checkout@")` (`index.ts:134`) plus its
`with.ref`; a shell sink that puts contributor content into the workspace is out of scope, so
conjunct 1 fails trivially. `taintForReference` (`src/expressions/index.ts:109-127`) already
classifies `github.event.pull_request.head.ref|sha` and `github.head_ref` as `UNTRUSTED_REF`, and
the rule has a `refs/pull/` notion, but no rule connects either to a shell sink. The same hole
covers `gh pr checkout N`, `git fetch origin pull/N/head:pr`, and any third-party checkout action.

### GAP-06 `10-omitted-permissions-default-token` — omitted `permissions:` counts as unprivileged

`pull_request_target` + head-sha checkout + `run: make test`, with no `permissions:` block and no
`secrets.` reference anywhere. Conjunct 4 fails: `hasWritePrivilege(undefined)` returns `false`
(`src/rules/index.ts:448-454`), and `jobHasAnySecrets` (`index.ts:463-476`) is false. Under
`pull_request_target`/`workflow_run` an omitted `permissions:` means _repository-configured_ scope,
which is "Read and write permissions" on a large share of repositories — unknown, not read-only.
Two internal inconsistencies show the current answer is a leftover rather than a decision:

- `privilegeContext(undefined)` deliberately returns `["default-permissions"]` (`index.ts:382-383`) so
  the finding can display the context.
- `hasRepositoryWriteScope(undefined)` returns **true** (`index.ts:403-405`) — the AF008 predicate
  already treats unknown permissions as writable.

The in-code justification ("Omitted permissions now count as privileged only when the job also
receives secrets") was written to stop the historic `pull_request` CI false positives; since
conjunct 2 now requires a privileged trigger, that suppression is no longer load-bearing.

## 4. Precision observations (not scored by the runner)

Probed with throwaway mini-repos outside the repository (no corpus cases added), to record where
the predicate over-reports:

| probe | configuration                                                                  | observed                           | assessment                                                                                                                                                                                                                                                                                                                       |
| ----- | ------------------------------------------------------------------------------ | ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| p1    | `permissions: {id-token: write}` only, fork checkout                           | **fires**, `priv=[id-token:write]` | **false positive.** `hasWritePrivilege` (`index.ts:448`) checks `Object.values(...).some(v => v === "write")` and ignores `nonPrivilegeScopes`/`isPrivilegeScope` (`index.ts:396-400`), which AF005 and the public AF005 docs treat as non-privilege. AF008's `hasRepositoryWriteScope` excludes them; AF003 does not.           |
| p2    | top-level `contents: write`, job `permissions: {}`                             | silent                             | correct — `effectivePermissions` prefers the job map.                                                                                                                                                                                                                                                                            |
| p3    | actor gate on the **checkout step** (`if:` on the step), job ungated           | **fires**                          | defensible-but-noisy: the untrusted checkout only runs for members. `hasTrustGate` for AF001/AF004 consults `agent.if` (`index.ts:609-616`); AF003 consults only `job.if`/`callerIf`.                                                                                                                                            |
| p4    | bare (unwrapped) `if: github.event.pull_request.author_association == 'OWNER'` | silent                             | correct clearing — gate parsing works on raw text. Side effect: `parseExpressions` only scans for `${{` (`src/expressions/index.ts:15-33`), so bare expressions produce **no** `unsupported-expression` diagnostic and `completeness` stays `complete`. A first draft of case 13 used a bare label gate and reported `complete`. |
| p5    | workflow-level `env:` laundering of the head sha                               | fires                              | correct.                                                                                                                                                                                                                                                                                                                         |
| p6    | `if: github.actor == 'release-bot'`                                            | silent                             | correct (`factorEnforcesTrustGate` `hasFixedActor`, `index.ts:568`).                                                                                                                                                                                                                                                             |
| p7    | `if: …author_association != 'NONE'`                                            | fires                              | correct — fails open, as intended.                                                                                                                                                                                                                                                                                               |
| p8    | `workflow_run: types: [requested]`                                             | fires                              | correct — trigger filtering is ignored, only the event name matters.                                                                                                                                                                                                                                                             |
| p9    | `pull_request_target`, `contents: write`, default checkout (no `ref:`)         | silent                             | by design and documented in `index.ts:141-157`.                                                                                                                                                                                                                                                                                  |
| p10   | `ssh-key: ${{ vars.DEPLOY_KEY }}` (a `vars.`, not `secrets.`)                  | fires                              | correct here via `contents: write`; note `jobHasAnySecrets` would **not** count a `vars.` reference, so an otherwise-unprivileged job using a `vars.` credential is invisible to conjunct 4.                                                                                                                                     |

## 5. Doc-vs-implementation drift

Public docs: `/Users/raiblaze/Documents/prod/agentfence-commercial/landing/rules/index.html`,
AF003 section (and the CLI/SARIF strings at `src/cli.ts:40-43`).

1. **"a PR label selecting a path" is not implemented.** The docs list three contributor-ref forms:
   `head.sha`, "a fork ref", "or a PR label selecting a path". No label-driven ref/path selection
   exists in the analyzer; case 13 only fires because its `ref:` is itself an untrusted expression.
   Either drop the clause or add label→ref resolution.
2. **"and similar triggers" is exactly two events.** `index.ts:158` hard-codes
   `pull_request_target` and `workflow_run`. Inherited privileged context works for local reusable
   workflows (`workflow.triggers = invocation.triggers`, `src/reusable/index.ts:88`), which is
   right, but a remote reusable caller (`reusable-remote-unsupported`) yields no finding at all.
3. **The privilege half is undocumented on the landing page.** The rule card says only
   "Contributor-controlled checkout inside a privileged job"; the SARIF/CLI text and the code
   require write scopes _or_ secrets. Case 18 (`read-all`, no secrets) is silent by design but would
   surprise a reader of the landing page.
4. **The documented threat premise contradicts GAP-06.** The docs state `pull_request_target` runs
   "with secrets and a write token"; the engine treats an omitted `permissions:` block as
   non-privileged, which is the opposite assumption (GAP-06).
5. **"checked out into the workspace" is broader than `actions/checkout`.** The remediation text
   ("fetch it as data rather than checking it out into the workspace") describes the risk in terms of
   workspace content, while the implementation only inspects `actions/checkout`'s `with.ref`
   (GAP-05).
6. **`meta.json`'s `expect` field is inert.** The corpus contract carries
   `"expect": "detect" | "silent"`, but `runner.ts` never reads it: `boundary` rows print `bound`
   whether or not the analyzer is quiet. The four negatives here were verified by hand (section 1).
   Reporting, not fixing, per the brief.

## 6. Top-3 proposals (prioritised)

1. **Model `GITHUB_OUTPUT`/`GITHUB_ENV` and cross-job outputs, then resolve refs through them**
   (fixes GAP-01 and GAP-02 — the two launderings a competent contributor hits first).
   Populate `WorkflowStep.outputs` in `parseStep` (`src/parse/yaml.ts:110-133`) from `run:` scripts
   that append `name=…` to `$GITHUB_OUTPUT` (and `$GITHUB_ENV`), and populate `WorkflowJob.outputs`
   similarly. Then extend `resolveCheckoutRef` (`src/rules/index.ts:507`) to walk
   `steps.*.outputs.*` / `needs.*.outputs.*` with the visited-set pattern it already uses for
   `env.`, reusing `taintForReference` (`src/expressions/index.ts:109`) instead of the local regex
   literals. This also revives the dead `resolveAgentOutput` traversal
   (`src/dataflow/index.ts:109`) for AF001/AF002, which suffer the same blind spot.
2. **Make unknown permissions privileged under a privileged trigger, and align the privilege-scope
   definition** (fixes GAP-06, removes probe p1). In `hasWritePrivilege`
   (`src/rules/index.ts:448`): return `true` for `undefined` when
   `privilegedTriggerContext` holds, and route the scope test through the existing
   `isPrivilegeScope`/`nonPrivilegeScopes` helpers (`index.ts:396-400`) so `id-token`/`copilot-requests`
   alone no longer qualify. Consider emitting a `partial`/informational note when the scope is
   repository-default so the finding is actionable rather than absolute.
3. **Widen the ref surface beyond `actions/checkout`'s `with.ref`** (fixes GAP-04, GAP-05, GAP-03).
   a. Drop the co-occurrence requirement in `index.ts:139` so a literal `refs/pull/<n>/(head|merge)`
   is reported on its own (PR head refs are mutable).
   b. Add a shell-sink check for contributor refs in a privileged job —
   `refs/pull/`, `pull/<n>/head`, `gh pr checkout`, `git checkout FETCH_HEAD` reached from a
   `UNTRUSTED_REF` context — reported at the `run:` step.
   c. Parse `jobs.<id>.strategy.matrix` into the IR so `${{ matrix.* }}` refs resolve, and emit a
   diagnostic for any unmodelled key instead of leaving `completeness: complete`.

Lower priority: consult step-level `if:` for the trust gate (probe p3), and treat `vars.`
credentials like secrets in `jobHasAnySecrets` (probe p10).

## 7. Harness notes

- The runner scores a case by `finding.ruleId === rule` over `analyzeLocalPaths([], caseDir)`, i.e.
  the case directory is the **repository root**. Cases that reference sibling files
  (`./.github/workflows/...`, `./.github/actions/...`) only resolve because of that; invoking the
  CLI as `agentfence <case-dir>` from the repository root resolves composite/reusable targets
  against the _scan root_ instead and yields `composite-missing-action` / `missing-reusable`.
  Not a defect for real repositories (root == repo root), but it means the corpus must keep being
  driven through the runner, not through path arguments.
- Evasion misses do not fail the run, and boundary rows are unverified by design — sections 1 and 4
  were produced with a separate verification driver rather than `pnpm test:evasion`.
