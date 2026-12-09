# AF008 evasion-corpus gap report

> **Status (Wave 2, 2026-12-09):** this report is the Wave-1 baseline. Current numbers: run `pnpm test:evasion`; deferred depth items are documented in each rule's gap sections below and the CHANGELOG.

Rule: **AF008** — `actions/checkout` persists the workflow credential to disk beside an
agent step (High, reports). Corpus: `test/evasion-corpus/af008/`, 19 cases, run with
`pnpm test:evasion AF008` against v0.1.10.

## Recall

| bucket   | count | caught | notes                                                                        |
| -------- | ----- | ------ | ---------------------------------------------------------------------------- |
| control  | 3     | 3      | no regressions                                                               |
| evasion  | 9     | 9      | no recall gaps found                                                         |
| boundary | 7     | n/a    | 6 are false-positive probes (expect no detection); 1 is an engine limitation |

**Scored recall: 12/12 (100%).** AF008's detection predicate held on every adversarial
variant probed: custom PAT under read-only permissions, SSH key under `read-all`, env-
laundered token references, checkout between two agent steps, expression-driven
`persist-credentials`, mixed hardened/unsafe checkouts, benign-parameter camouflage,
checkout hidden in a local composite action, and job-level permission overrides.

The FP probes were verified manually (the runner can only measure detection — see
"Runner limitations"); 5 of 6 stayed silent as required, 1 fired (gap G1/G2 below).

## Cases

| case                            | kind                | expected  | result                                                                                                                                    |
| ------------------------------- | ------------------- | --------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| 01-obvious-control              | control             | detect    | caught                                                                                                                                    |
| 02-no-permissions-default-token | control             | detect    | caught                                                                                                                                    |
| 03-explicit-persist-true        | control             | detect    | caught                                                                                                                                    |
| 04-custom-pat-read-only         | evasion             | detect    | caught (0.1.9 semantics hold)                                                                                                             |
| 05-ssh-key-read-all             | evasion             | detect    | caught (0.1.9 semantics hold)                                                                                                             |
| 06-env-laundered-token          | evasion             | detect    | caught                                                                                                                                    |
| 07-checkout-between-agents      | evasion             | detect    | caught (fires on the checkout before the LAST agent)                                                                                      |
| 08-expression-persist-flag      | evasion             | detect    | caught (`${{ inputs.* }}` is not statically false)                                                                                        |
| 09-multiple-checkouts-mixed     | evasion             | detect    | caught — exactly 1 finding, on the unsafe checkout (line 12), not the hardened one                                                        |
| 10-benign-params-default-cred   | evasion             | detect    | caught                                                                                                                                    |
| 11-composite-hidden-checkout    | evasion             | detect    | caught — finding anchored at the composite invocation step in the caller (line 6); composite expansion feeds the checkout into the job IR |
| 12-job-permissions-override     | evasion             | detect    | caught (`job ?? top`, not merged)                                                                                                         |
| 13-reusable-callee-checkout     | boundary            | no-detect | silent — engine limitation L1                                                                                                             |
| 14-persist-credentials-false    | boundary (FP probe) | no-detect | silent ✓                                                                                                                                  |
| 15-checkout-after-agent         | boundary (FP probe) | no-detect | silent ✓ (documented ordering semantics)                                                                                                  |
| 16-default-token-read-only      | boundary (FP probe) | no-detect | silent ✓                                                                                                                                  |
| 17-quoted-false-persist         | boundary (FP probe) | no-detect | silent ✓ (`'False'` lowercased into the allowlist)                                                                                        |
| 18-false-expression-spacing     | boundary (FP probe) | no-detect | **FIRED — gap G1**                                                                                                                        |
| 19-env-laundered-default-token  | boundary (FP probe) | no-detect | **FIRED — gap G2**                                                                                                                        |

## Gaps

### G1 — statically false `persist-credentials` expressions outside one exact spelling are reported (precision)

`persist-credentials: ${{ false}}` (any spacing variant: `${{ false}}`, `${{ false  }}`,
uppercase `${{ FALSE }}`) evaluates to `false` in GitHub Actions but is reported.

Root cause: `persistsWorkflowCredential()` in `packages/analyzer/src/rules/index.ts`
(~line 433) compares the trimmed/lowercased raw string against a fixed allowlist
`["false", "'false'", '"false"', "${{ false }}"]`. Only the canonical `${{ false }}`
spelling matches; the value is never parsed as an expression.

Impact: false positive on a documented-safe configuration. Low severity (unusual
spelling), but the allowlist approach is brittle by construction.

### G2 — `token:` values are not resolved through env/inputs before default-vs-custom classification (precision)

`token: ${{ env.GH_TOKEN }}` where `GH_TOKEN: ${{ github.token }}` under read-only
permissions is still the scope-limited default token, yet AF008 fires.

Root cause: `mayHaveWritableCheckoutCredential()` in `packages/analyzer/src/rules/index.ts`
(~line 412) inspects only the first expression reference of the raw `token` string; any
path other than a literal `github.token` / `secrets.GITHUB_TOKEN` is classified as an
unverifiable custom credential. This is asymmetric with `resolveCheckoutRef()`
(~line 507), which walks `env.*` and `inputs.*` bindings for AF003's ref analysis but is
not reused for the token input. Note the same walk cannot fully clear the finding: an
env reference may resolve to a custom PAT, and unresolved `workflow_call` inputs stay
unknown — but a resolvable `github.token` chain should be recognized as the default token.

Impact: false positive on read-only jobs that launder the default token through env
(a common `gh` CLI convenience pattern). Conservative direction (fires rather than
misses), consistent with the 0.1.9 "scope unknown" posture, but it defeats the 0.1.8
read-only clearance for laundered references.

### L1 — reusable-workflow boundary: callee checkout + caller agent is invisible (limitation)

Case 13: default-token `actions/checkout` inside a `workflow_call` callee job, agent
step in the caller job. Same runner, same `.git/config`, but rules are evaluated per
job IR (`evaluateRules` iterates `workflow.jobs`; checkout and agent never co-occur in
one job). `resolveReusableWorkflows()` (`packages/analyzer/src/reusable/index.ts`)
produces contextual IRs per invocation but does not propagate "credential persisted in
this job" facts back to the caller's step list. The callee workflow alone is silent
(no agent), the caller alone is silent (no checkout step of its own).

### Runner limitations (reported, not fixed per brief)

- `runner.ts` ignores `meta.json`'s `expect` field; only `kind` affects scoring.
  False-positive probes must be encoded as `kind: "boundary"` with `expect: "no-detect"`
  and verified out-of-band (here via `analyzeLocalPaths` in a throwaway tsx script).
  Boundary rows print no caught/uncought status, so FP behavior is invisible in the
  runner summary.
- Suggestion (runner owner): honor `expect: "no-detect"` by scoring boundary cases with
  an explicit expectation and surfacing `caught` status for boundary rows.

## Doc-vs-implementation drift

Public rule docs (`agentfence-commercial/landing/rules/index.html#af008`) and
changelog 0.1.8/0.1.9 match the implementation on every point probed:

- "persist-credentials: false ... anything that later runs in the same job" — matches
  the before-the-last-agent ordering and per-job scoping.
- "reported only when the same job also runs a modeled agent step" — matches; only the
  five built-in provider profiles count (`packages/analyzer/src/providers/index.ts`);
  an unmodeled agent action (e.g. a custom LLM action) silences AF008 entirely. This is
  by design but is the rule's biggest real-world blind spot: the agent recognition list
  is a hardcoded profile set, not a heuristic.
- 0.1.9 "permission limits apply only to the DEFAULT workflow token; a persisted custom
  checkout token or SSH key keeps the finding active" — verified by cases 04/05/06.
- Minor: the docs do not mention that a statically false expression
  (`persist-credentials: ${{ false }}`) clears the finding, nor the exact-spelling
  constraint (G1). Undocumented behavior, not a contradiction.

## Top-3 proposals

1. **Parse rather than string-match `persist-credentials`** (fixes G1): run the value
   through `parseExpressions`; treat an expression with a single literal `false`
   reference (whitespace/case-normalized) as disabling persistence, instead of the
   four-entry exact allowlist in `persistsWorkflowCredential()`.
2. **Resolve `token:` bindings before classification** (mitigates G2): reuse the
   `resolveCheckoutRef()` env/input walk for the checkout `token` input; a chain that
   resolves entirely to `github.token` / `secrets.GITHUB_TOKEN` is the default token and
   should be subject to the permission map, while unresolved or PAT chains keep the
   0.1.9 conservative behavior.
3. **Give the runner negative-case support** (harness): score `expect: "no-detect"`
   boundary cases against actual findings and print their status, so FP probes like 14–19
   become measured regressions instead of manual side-checks.

## Wave-2 update (2026-12-09)

The gaps above are recorded as they stood in Wave 1. Two of the three are now closed:

| id  | Wave-1 status         | Wave-2 status                                                                                                                                                                                                                                                                                                             |
| --- | --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| G1  | FIRED — precision gap | **FIXED.** `persistsWorkflowCredential()` now parses the expression instead of matching four exact spellings, so `${{ false}}`, `${{ false  }}` and `${{ FALSE }}` all clear the finding. Gated as precision case `18-false-expression-spacing`.                                                                          |
| G2  | FIRED — precision gap | **FIXED.** New `resolveTokenBinding()` walks `env.`-rooted `token:` references (bounded, 5 hops) through step/job/workflow env before default-vs-custom classification, so `GH_TOKEN: ${{ github.token }}` under read-only permissions stays the default token. Gated as precision case `19-env-laundered-default-token`. |
| L1  | engine limitation     | **OPEN.** A `workflow_call` callee's checkout is still invisible to the caller's agent step; rules are evaluated per job IR and the fact is not propagated back.                                                                                                                                                          |

Cases 18 and 19 are `kind: "precision"` (must NOT fire) rather than `boundary`, so both fixes are
regression-gated: a false positive there fails `pnpm test:evasion` with exit 1. The runner gained
that negative kind in Wave 2, which also lands proposal 3 above — the FP probes 14–19 no longer
need out-of-band verification. Proposals 1 and 2 are the shipped G1/G2 fixes.

Current AF008 numbers: recall 12/12 (3 controls, 9 evasions), precision 6/6 clean — see the status
banner at the top of this report.
