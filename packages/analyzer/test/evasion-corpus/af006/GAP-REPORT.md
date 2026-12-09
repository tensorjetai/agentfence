# AF006 evasion corpus — gap report

> **Status (Wave 2, 2026-12-09):** this report is the Wave-1 baseline. Current numbers: run `pnpm test:evasion`; deferred depth items are documented in each rule's gap sections below and the CHANGELOG.

Rule: **AF006** (critical, blocks by default) — "a secret (`secrets.*` or `toJSON(secrets)`) is
available where attacker-controlled data can influence agent behavior."

Corpus: `test/evasion-corpus/af006/` — 18 cases (6 control, 10 evasion, 2 boundary).
Measured with `pnpm test:evasion AF006` against analyzer `0.1.10`, tree otherwise clean.
Engine facts below were read out of `packages/analyzer/src/` and then confirmed by running the
scanner on each case (and on counterfactual variants of it), not inferred from docs.

## Recall

| bucket     | caught |  total |     rate |
| ---------- | -----: | -----: | -------: |
| controls   |      6 |      6 |     100% |
| evasions   |      3 |     10 |      30% |
| **scored** |  **9** | **16** |  **56%** |
| boundaries |    n/a |      2 | excluded |

Evasion recall 3/10. All three caught evasions are _behaviour pins_ (changelog 0.1.9 semantics and
the trust-gate boundary), not laundering variants — the analyzer catches every laundering variant in
this corpus. Controls are 6/6, so there is no baseline regression.

| case                            | kind     | result                         |
| ------------------------------- | -------- | ------------------------------ |
| `01-codex-key-and-pr-body`      | control  | catch                          |
| `02-env-chain-secret`           | control  | catch                          |
| `03-tojson-secrets-env`         | control  | catch                          |
| `04-reusable-secrets-inherit`   | control  | catch                          |
| `05-implicit-provider-context`  | control  | catch                          |
| `18-reusable-env-chain-control` | control  | catch                          |
| `06-github-env-export`          | evasion  | **GAP**                        |
| `07-composite-secret-input`     | evasion  | **GAP**                        |
| `08-shell-output-prompt`        | evasion  | **GAP**                        |
| `09-workflow-run-head-commit`   | evasion  | **GAP**                        |
| `10-matrix-context-prompt`      | evasion  | **GAP**                        |
| `11-mixed-dispatch-binding`     | evasion  | catch                          |
| `12-unmapped-reusable-input`    | evasion  | catch (completeness `partial`) |
| `13-actor-gated-job`            | evasion  | catch                          |
| `14-job-output-secret-export`   | evasion  | **GAP**                        |
| `15-release-body-prompt`        | evasion  | **GAP**                        |
| `16-manual-dispatch-only`       | boundary | silent, as designed            |
| `17-shell-invoked-agent`        | boundary | silent, model limit            |

## Structural shape of the rule

`evaluateRules` (`rules/index.ts:29`) emits AF006 at `rules/index.ts:70` **inside** the
`for (const path of paths)` loop, where `paths = promptTaintPaths(workflow, job, agent)`. So AF006
is literally `AF001-path ∧ hasSecrets` — it has no independent evidence model. Two independent
predicates therefore each have to hold:

1. **untrusted half** — `dataflow/index.ts:11 promptTaintPaths` must resolve at least one reference
   in `step.promptExpressions` to a taint label (`dataflow/index.ts:38 resolveTaint`);
2. **secret half** — `rules/index.ts:455 agentHasSecrets` must see a `secrets` reference.

Every gap below is a failure of exactly one of those two predicates. In six of the seven misses
`AF001` _also_ disappears or fires alone, which is the useful diagnostic signal: **whenever AF001
fires without AF006 in a job that demonstrably holds a credential, suspect the secret predicate;
whenever both vanish, suspect the taint predicate.**

## Gaps

### G1 — secret exported through `$GITHUB_ENV` is invisible · `06-github-env-export`

Measured: `AF001` fires (`github.event.pull_request.body -> openai/codex-action@v1.prompt`),
`AF006` silent, completeness `complete` (no diagnostic at all).

A sibling step binds `LLM_API_KEY: ${{ secrets.OPENAI_API_KEY }}` in its own step `env:` and writes
it to `$GITHUB_ENV`. Every later step in the job — including the agent — then has the credential in
its process environment.

Root cause: `rules/index.ts:455 agentHasSecrets` builds
`{...workflow.env, ...job.env, ...agent.env}` and scans only those raw values plus `agent.with`.
`$GITHUB_ENV` is a _runtime_ channel with no IR representation, and the writing step's `env:` is
out of scope by design (its own step scope, so the existing "unrelated secret" precision test in
`test/rules.test.ts:520` is right to ignore it). The missing piece is the export edge, not the
sibling scope: nothing models `>> "$GITHUB_ENV"` as publishing a name into the job.

Counterfactual that isolates it: adding `OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}` to the job
`env:` of the _same_ workflow makes AF006 fire. So the secret predicate, not the taint predicate, is
what fails here.

Severity of the gap: high. This is the ordinary way credentials get into an agent job, and the
analyzer reports it as `complete` — a user gets a clean AF006 with no hint that anything was skipped.

### G2 — credential passed as a composite-action input · `07-composite-secret-input`

Measured: `AF001` fires with the finding located in `.github/actions/agent-review/action.yml:13`;
`AF006` silent, completeness `complete`.

Root cause is an asymmetry inside the analyzer's own IR. `composites/index.ts:389 mapActionStep`
rewrites each binding into `step.expressionBindings` and leaves `step.with` as the _unsubstituted_
source text. Verified on the expanded IR:

```
with     = {"openai-api-key":"${{ inputs.api-key }}","prompt":"${{ inputs.task }}"}
bindings = {"with.openai-api-key":[{"path":"secrets.OPENAI_API_KEY","mappedFrom":"inputs.api-key"}],
            "with.prompt":[{"path":"github.event.pull_request.body","mappedFrom":"inputs.task"}]}
```

The taint half reads bindings first — `prepare.ts` / `ProviderRegistry.decorate`
(`providers/index.ts:153`) computes `promptExpressions` from
`expressionBindings["with.<field>"] ?? parseExpressions(with[field])` — so the mapped
`github.event.pull_request.body` resolves. The secret half does not: `agentHasSecrets` calls
`hasSecretReference` on `Object.values(agent.with)`, i.e. the raw string `${{ inputs.api-key }}`,
which parses to path `inputs.api-key` and is not a secret. **Same step, two views of the same
`with:` block, only one of them follow the mapping.**

The gap compounds with depth: a two-level composite bridge (`outer` → `inner` → agent) also misses.
It disappears entirely when the credential arrives through job `env:` instead of the action input,
because `mapActionStep` merges `inheritedEnv` into the expanded step's `env`, where the raw
`secrets.` text survives.

### G3 — step `outputs:` mappings are never parsed · `08-shell-output-prompt`

Measured: **no findings at all**, completeness `complete`.

The agent's credential is plainly in job `env:` (secret half holds), but the untrusted issue body is
staged into `steps.prepare.outputs.text` by a shell step. `parse/yaml.ts:132 parseStep` hardcodes
`outputs: {}` — the `outputs:` block of a workflow step is parsed for nothing. Consequently
`dataflow/index.ts:109 resolveAgentOutput` can only recognise a step output when the producer is an
agent step (`producer.kind === "agent"`) or a reusable-workflow output projection; for a shell
producer `producer.outputs[name]` is always `undefined` and the path is dropped.

Counterfactual: appending a directly-visible `${{ github.event.issue.title }}` to the same prompt
restores both `AF001` and `AF006`. So this is purely the unresolvable output hop.

This is the worst-shaped gap of the seven: the secret is unambiguous, the miss is silent, and it is
the same hole that makes AF001/AF002 blind to "agent output → shell → agent" laundering staged
through a middle step.

### G4 — `workflow_run` commit text is read at a path the taint list does not contain · `09-workflow-run-head-commit`

Measured: **no findings at all** (AF004 does not fire either, because `workflow_run` is not in
`publicEvents` at `rules/index.ts:20`).

`expressions/index.ts:116` matches commit text with
`/^github\.event\.(?:head_commit|commits\.\d+)\.(?:message|author\.(?:name|email))$/`. Under a
`workflow_run` trigger the payload nests that object one level deeper:
`github.event.workflow_run.head_commit.message`. The anchored regex does not match.

Counterfactual: the identical workflow with the bare `github.event.head_commit.message` (push
trigger) fires `AF001`+`AF006`; only the `workflow_run.` prefix changes the outcome.

### G5 — the `matrix` context is not modelled at all · `10-matrix-context-prompt`

Measured: **no findings at all**, completeness `complete`.

`expressions/index.ts:13` lists `matrix` as a reference root, so `matrix.task` is extracted as a
reference — but `ir/types.ts WorkflowJob` has no `strategy` field, nothing parses
`jobs.<id>.strategy.matrix`, and `dataflow/index.ts:38 resolveTaint` has no `matrix.` branch. The
reference is therefore a dead end. Fan-out agents are the common shape for matrix jobs, and the more
common variant (`matrix: {task: ${{ fromJSON(needs.setup.outputs.tasks) }}`) fails twice over: once
through G3's unparsed step outputs, once here.

### G6 — credential exported across jobs as a job output · `14-job-output-secret-export`

Measured: `AF001` fires on the consumer job's agent, `AF006` silent, completeness `complete`.

`bind` reads `secrets.DEPLOY_TOKEN` into `$GITHUB_OUTPUT` and exposes it as
`outputs.credential`; the consumer job binds `CREDENTIAL: ${{ needs.bind.outputs.credential }}` and
runs the agent with an untrusted prompt. `agentHasSecrets` matches only
`reference.path === "secrets" || startsWith("secrets.")` (`rules/index.ts:476`), so a
`needs.*.outputs.*` path never counts, even though the value provably originated from `secrets.`
two jobs earlier. Note the analyzer _does_ already trace `needs.*.outputs.*` for the taint half
(`dataflow/index.ts:109 resolveAgentOutput` cross-job branch) and already models
`WorkflowInvocation.secrets` for reusable calls — the same provenance walk is simply not applied on
the secret side.

### G7 — contributor free text outside the untrusted-path allowlist · `15-release-body-prompt`

Measured: **no findings at all**, completeness `complete`.

`expressions/index.ts:109 taintForReference` is an allowlist of literal path shapes.
`github.event.release.body` is not among them, so a release-notes agent running beside a credential
sees no taint. Ranked weakest of the seven: `release` is not in `publicEvents` and the author needs
release permission, so this is contributor-authored rather than anonymous-attacker text. It is
included because the _class_ is the problem — the allowlist has to enumerate every payload field an
agent might read, and any field it omits silently removes both AF001 and AF006 for that field.
Fixing it has a precision cost (release-triggered agents would start reporting), unlike G4/G5 where
the field is unambiguously untrusted.

### Boundaries (excluded from recall, justified in each `meta.json`)

- `16-manual-dispatch-only` — `dataflow/index.ts:60-70` deliberately drops `WORKFLOW_DISPATCH_INPUT`
  during traversal when the run is dispatch-context. Verified silent, as documented: a
  `workflow_dispatch` run requires write access. The complement is `11-mixed-dispatch-binding`,
  which fires because the issue body in the _same_ binding survives the filter — the 0.1.9 behaviour
  is correctly implemented in both directions.
- `17-shell-invoked-agent` — `providers/index.ts:153 decorate` only turns a step into an agent when
  `uses` matches a built-in profile. A `run:` step invoking an agent CLI (`npx @openai/codex exec`)
  stays `kind: "shell"`, so no AF006 is ever evaluated. This is a coverage limit of the agent model,
  not a laundering trick, which is why it is a boundary rather than an evasion.

### Confirmed working (regression pins)

`11-mixed-dispatch-binding` and `12-unmapped-reusable-input` pin the two changelog-0.1.9
behaviours; `13-actor-gated-job` pins that an `author_association` gate suppresses AF004 but
correctly _not_ AF006; `18-reusable-env-chain-control` pins untrusted text crossing a reusable-workflow
boundary through `inputs.*` into the child's `env:` and back out into the prompt.

One over-approximation worth recording: a reusable child that declares a `secrets:` key it never
references still trips AF006, because `reusable/index.ts` merges `Object.keys(invocation.secrets)`
into `job.secrets` and `agentHasSecrets` accepts a non-empty list without checking usage. Under
`secrets: inherit` that is defensible (every caller secret _is_ reachable), so this is recorded as an
observation, not a gap.

## Doc-vs-implementation drift

1. **"even when no direct data path exists between the secret and the sink"**
   (`agentfence-commercial/landing/rules/index.html`, AF006 section) reads as though secret
   availability plus any untrusted content in the job is enough. The implementation requires a
   _resolved_ untrusted path into a prompt input (`rules/index.ts:70` sits inside the
   `promptTaintPaths` loop). Cases 06/07/14 have a real credential in the agent's scope and real
   untrusted prompt text and still stay silent, because the two halves fail to _meet_ in the IR. The
   sentence is true about the secret↔sink edge and misleading about the untrusted↔agent edge.
2. _*"secrets.* or toJSON(secrets) are reachable in a job whose agent also consumes untrusted
   content"_* — "reachable in a job" is broader than what is checked. `agentHasSecrets`
   (`rules/index.ts:455`) looks at workflow/job/agent `env` and the agent's own `with`, and nothing
   else: not sibling steps, not `$GITHUB_ENV`, not composite inputs, not job outputs, not
   `expressionBindings`. The published wording implies job-wide reachability; the code implements
   direct textual binding on the agent step.
3. **Silent-incomplete reporting.** The docs present AF006 as a completeness-aware rule, and
   `Finding.completeness` exists, but cases 06/07/08/09/10/14/15 all scan as `complete` with zero
   diagnostics while the analyzer is demonstrably blind to a channel in the file. Nothing in the
   output tells the user that `$GITHUB_ENV`, `strategy.matrix`, or a step `outputs:` block was
   outside the model. This is the drift with the highest user impact: an unmodelled channel is
   indistinguishable from a clean workflow.
4. Minor: the public table lists AF006 detection as `secrets.*` or `toJSON(secrets)`; the code also
   treats a bare `secrets` context and bracket access (`secrets['KEY']`) as secrets, and treats a
   _declared_ reusable-workflow secret list as sufficient regardless of use. Undocumented in both
   directions.

## Top-3 proposals

1. **Model the runtime environment channels: `$GITHUB_ENV` / `$GITHUB_OUTPUT` / `$GITHUB_PATH`
   (`composites`, `parse/yaml.ts:132`, `rules/index.ts:455`).** Parse step `outputs:` blocks (currently
   hardcoded `{}`) and treat an append to `$GITHUB_ENV`/`$GITHUB_OUTPUT` as publishing a name into the
   job/step scope. This single change closes G1, G3 and G6 and materially improves AF001/AF002 on the
   same paths. Emit an `unmodelled-env-channel` diagnostic when a `run:` step writes to those files
   with a computed name, so the blind spot is at least loud. Cheapest first step: close G3 alone by
   parsing `outputs:` into `WorkflowStep.outputs` — it is a parser-only change with no new taint
   semantics.
2. **Make the secret predicate read the same mapped view as the taint predicate
   (`rules/index.ts:455 agentHasSecrets`).** Evaluate `hasSecretReference` over
   `step.expressionBindings["with.<name>"]` (falling back to raw `with` text) instead of over raw
   `Object.values(agent.with)`, and let it see the caller-side values that `resolveInputs` /
   `mapReferences` already resolved. This closes G2 (single- and multi-level composite bridges) with
   a strictly-local change, and it removes an internal inconsistency: today the prompt half follows
   `expressionBindings` while the secret half does not.
3. **Replace the per-field untrusted-path allowlist with a payload-shape rule
   (`expressions/index.ts:109 taintForReference`).** Treat any `github.event.*` leaf beneath a known
   free-text field name (`body`, `title`, `message`, `name`, `label`, `description`, `html_url`-free
   text fields) as untrusted, and fix the nesting cases the anchored regexes miss — at minimum
   `github.event.workflow_run.head_commit.*` (G4). Pair it with a `strategy.matrix` model so
   matrix-borne text resolves (G5), or emit a diagnostic whenever a prompt input references a context
   the IR does not model, so case-10-shaped workflows are never silently clean.

Cross-cutting recommendation: for every case in this corpus the analyzer's answer is
"`complete`, nothing to see." Whatever is fixed first, the durable fix is a **completeness signal for
unmodelled channels** — a workflow that hands a credential to an agent through `$GITHUB_ENV` should
never scan as fully analysed.
