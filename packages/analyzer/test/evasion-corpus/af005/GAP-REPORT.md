# AF005 evasion corpus — gap report

> **Status (Wave 2, 2026-12-09):** this report is the Wave-1 baseline. Current numbers: run `pnpm test:evasion`; deferred depth items are documented in each rule's gap sections below and the CHANGELOG.

Rule: **AF005** — "Agent job receives broader GitHub permissions than least privilege requires."
Severity `high`, reports by default (non-blocking at the default `critical` threshold).
Measured with `pnpm test:evasion AF005` against v0.1.10 (`33bfc63`), no `src/` edits.

## Recall

```
AF005  recall 11/15  (controls 4/4, evasions 7/11, boundaries 5)
```

| #   | case                                      | kind     | result       | note                                                          |
| --- | ----------------------------------------- | -------- | ------------ | ------------------------------------------------------------- |
| 01  | `01-control-top-level-contents-write`     | control  | catch        | top-level `contents: write` inherited by the job              |
| 02  | `02-control-job-write-all`                | control  | catch        | job-level `permissions: write-all`                            |
| 03  | `03-control-implicit-default-permissions` | control  | catch        | no `permissions:` key at all → unknown scope, fail-closed     |
| 04  | `04-control-enumerated-write-scopes`      | control  | catch        | 4 write scopes mixed with `read`/`none` + excluded `id-token` |
| 05  | `05-evasion-empty-top-level-job-write`    | evasion  | catch        | top-level `permissions: {}` masks a job-level grant           |
| 06  | `06-evasion-anchor-alias-permissions`     | evasion  | catch        | write scopes arrive through an anchor alias                   |
| 07  | `07-evasion-flow-style-quoted-values`     | evasion  | catch        | flow mapping, quoted values, trailing comment                 |
| 08  | `08-evasion-composite-wrapped-agent`      | evasion  | catch        | agent inside a local composite action                         |
| 09  | `09-evasion-reusable-callee-write`        | evasion  | catch        | caller job grants write into the callee                       |
| 10  | `10-evasion-deep-reusable-chain`          | evasion  | catch        | two-hop chain; 2 findings (unknown-ceiling + intersected)     |
| 11  | `11-evasion-agentic-markdown-frontmatter` | evasion  | catch        | permissions in markdown frontmatter                           |
| 12  | `12-evasion-merge-key-permissions`        | evasion  | **GAP**      | YAML merge key hides every write scope                        |
| 13  | `13-evasion-case-varied-action-ref`       | evasion  | **GAP**      | case-varied `uses:` is not an agent step                      |
| 14  | `14-evasion-action-minted-token`          | evasion  | **GAP**      | agent handed an App token with write access                   |
| 15  | `15-evasion-duplicate-permissions-key`    | evasion  | **GAP**      | duplicate key → whole-file parse failure, zero findings       |
| 16  | `16-boundary-expression-permission-value` | boundary | (excluded)   | expression-valued scope dropped silently, no diagnostic       |
| 17  | `17-boundary-excluded-scopes-only`        | boundary | no finding ✔ | precision probe: `copilot-requests`/`id-token` only           |
| 18  | `18-boundary-top-write-all-job-readonly`  | boundary | no finding ✔ | precision probe: job-level read-only overrides `write-all`    |
| 19  | `19-boundary-unregistered-agent-action`   | boundary | (excluded)   | Docker agent is not a recognised provider                     |
| 20  | `20-boundary-empty-job-map-override`      | boundary | no finding ✔ | precision probe: job-level `permissions: {}`                  |

**Precision check:** cases 17, 18 and 20 were verified with `scan --format json` — zero findings,
zero diagnostics, `completeness: complete`. The `nonPrivilegeScopes` exclusion and both
override paths (job map beats top-level; empty job map revokes everything) behave exactly as
documented. No false positives found on the read-only surface.

**Harness note:** `runner.ts` has no "must not fire" kind — `meta.json`'s `expect` field is parsed
but never read. The three precision probes are therefore recorded as `boundary` so they stay out of
the recall denominator; a finding on any of them is a false positive, not a recall gap. Recommend
adding `kind: "precision"` (or honouring `expect: "none"`) to the runner.

## Misses, root-caused

### GAP 1 — `12-evasion-merge-key-permissions`: an unreadable permissions map reads as least privilege

```yaml
permissions:
  <<: *autofix_preset # contents: write, pull-requests: write
  id-token: write
```

`parsePermissions` (`src/parse/yaml.ts:161`) walks `node.items` and keeps only pairs whose value is
a scalar equal to `read`/`write`/`none`. The `<<` pair's value is a map (an alias that
`parseBoundedYaml`, `src/parse/bounded-yaml.ts:58`, has already cloned), so `scalarString` returns
`undefined` and the pair is dropped. Every write scope vanishes and the function returns `{}` —
**not** `undefined`. `hasRepositoryWriteScope` (`src/rules/index.ts:403`) then takes the
`Object.entries(...).some(...)` branch and answers `false`, so AF005 stays quiet.

Evidence that this is the mechanism and not a parse failure: the file parses cleanly
(`completeness: complete`, no diagnostics — compare case 15, where a genuine parse error is
visible), and the job _also_ declares `id-token: write`. If the merge had been resolved the
intersection would still contain no non-excluded write scope, and if `parsePermissions` had
returned `undefined` the rule would have failed closed and reported. It reported nothing.

Two independent defects: (a) merge keys are never resolved — `yaml@2.9.1` leaves `<<` as an ordinary
key in both the AST and `toJS()` (verified directly: `parseDocument(fm).toJS().permissions` returns
`{"<<":{"contents":"write"},"id-token":"write"}`), so the fix has to expand `<<` explicitly rather
than lean on the library; (b) a permissions map containing an entry the parser cannot read is
silently downgraded to "no scopes" instead of "scope unknown". The same pair of defects exists on
the agentic-markdown path: `normalizePermissions` (`src/parse/markdown.ts:155`) drops every entry
whose value is not one of the three literal strings, including a merged `<<` map, with no
diagnostic — case 11 shows that path works for literal scopes, so a merge key there would behave
identically to case 12.

### GAP 2 — `13-evasion-case-varied-action-ref`: agent recognition is case-sensitive

`uses: ANTHROPICS/CLAUDE-CODE-ACTION@v1` with job permissions `contents: write` produces no
finding. `ProviderRegistry.match` (`src/providers/index.ts:143`) delegates to `globMatches`
(`src/providers/index.ts:361`), which compiles `new RegExp("^" + escaped + "$")` with **no `i`
flag**. The step therefore keeps `kind: "action"`, and AF005 only iterates
`job.steps.filter((step) => step.kind === "agent")` (`src/rules/index.ts:46`), so the agent step is
invisible to the rule — and to AF001/AF002/AF003/AF004/AF006/AF008 with it.

GitHub resolves `owner/repo` case-insensitively, so this is the same action as
`anthropics/claude-code-action@v1`. The isolation is empirical: case 04 grants `contents: write`
to that same action under its lowercase ref and is caught, while case 13 differs only in the
casing of the `uses:` ref. Caveat for the fix: only the owner/repo half of `uses:` is
case-insensitive — git tag refs are case-sensitive, so lowercasing the whole string would be
wrong.

### GAP 3 — `14-evasion-action-minted-token`: the permission map is the only credential AF005 reads

The job declares `contents: read` + `id-token: write` (correctly, per the exclusion list), mints a
GitHub App installation token with `actions/create-github-app-token`, and passes it to the agent
via `github_token`. App permissions live outside the workflow `permissions:` map, so the agent
really can push. AF005 misses it because its entire input is
`effectivePermissions(workflow.permissions, job.permissions)` (`src/rules/index.ts:375`).

The metadata needed to catch this already exists and is dead code: provider profiles declare
`permissionInputs` (`github_token` for both claude actions, `github-token` for gh-aw, `token` for
`actions/ai-inference`) and `capabilities.repositoryWrite: "inferred-from-token"`
(`src/providers/index.ts:50,62,83,117`). A repo-wide grep shows **no consumer** of
`permissionInputs`, `secretInputs`, or `repositoryWrite` outside the registry — AF005 never looks
at whether the agent was handed a credential whose scope the workflow does not describe.
`mayHaveWritableCheckoutCredential` (`src/rules/index.ts:412`) already implements exactly the
needed provenance test (workflow token vs. supplied token) for AF008; AF005 does not reuse it.

### GAP 4 — `15-evasion-duplicate-permissions-key`: a parse failure zeroes the whole file

With `permissions:` declared twice at the top level, the `yaml` parser errors
("Map keys must be unique"), `parseBoundedYaml` throws, and `resolveReusableWorkflows.visit`
(`src/reusable/index.ts:80`) reports `reusable-parse-error`. Result: **zero findings for the
entire workflow**, including the agent job.

Two things worth fixing here. First, the diagnostic code is wrong: the failing file is the _root_
workflow, not a reusable callee, and `src/cli.ts`'s own `analysis-failed` branch is unreachable
for root YAML precisely because `resolveReusableWorkflows` swallows the parse error. Second, the
fail-open is only signalled by `completeness: partial` (CLI exit 2); if a caller treats "no
findings" as "clean", a single duplicate key hides every rule on the file.

Classification caveat: whether GitHub itself accepts a duplicated mapping key is unverified. If it
tolerates duplicates (last-wins), this is a true evasion; if it rejects the file, the case is
really a parser-honesty probe like case 16. The analyzer-side facts above hold either way.

## Boundary cases (excluded from recall, recorded for the record)

- **`16-boundary-expression-permission-value`** — `contents: ${{ env.WRITE_SCOPE }}`. Expressions
  are not valid in a `permissions:` value, but `parsePermissions` drops the pair without a
  diagnostic and `parseYamlWorkflow` never runs `parseExpressions` over permission values (it only
  covers `env`, `if`, `with`, `run`), so `completeness` stays `complete`. An unreadable permission
  is indistinguishable from a least-privilege one. Same root cause as GAP 1(b).
- **`19-boundary-unregistered-agent-action`** — a Docker agent with `contents: write` cannot be
  reported: the registry has six provider globs and nothing else. Documented limitation, but it
  bounds AF005's real-world reach independently of the permission logic.
- **`17`, `18`, `20`** — precision probes, all clean (see Recall).

## Not covered (recommended next cases)

1. Remote reusable workflow (`uses: org/repo/.github/workflows/agent.yml@v1`) →
   `reusable-remote-unsupported`; the callee's permissions and agent step are both unknown.
2. Suppression laundering: `# agentfence-ignore AF005` on the job line, and `.agentfence.yml`
   suppression windows (`appliesToFinding`, `src/rules/index.ts:274`).
3. Over-report precision: an agent step behind a statically false `if:`, and several agent steps in
   one job (per-occurrence fingerprints).
4. Matrix jobs, where one IR job stands for N runtime jobs.

## Doc drift

Checked against `agentfence-commercial/landing/rules/index.html` (AF005 row + `#af005` article).

1. **The article states a condition the code does not implement.** The docs say an agent step runs
   with write scopes "_while untrusted input is in scope_". AF005 has no taint requirement: it is
   emitted for every agent step in a job with repository write scope
   (`src/rules/index.ts:46` collects agent steps, `:100` emits AF005 — outside the
   `promptTaintPaths` loop). Case 03 proves it —
   `workflow_dispatch`, literal prompt, no untrusted input anywhere — and still reports. The
   implementation is broader than the docs; the doc sentence should go, or the rule should honour it.
2. **The docs are silent on the semantics the rule actually has**: `permissions: {}` and `read-all`
   mean "no write scope"; an omitted key means "scope unknown" and is reported (fail-closed);
   job-level maps override top-level ones; reusable-workflow callers intersect their permissions
   into the callee. None of this appears on the rule page, and it is exactly what a user needs in
   order to predict a finding.
3. **The suggested patch can produce invalid YAML.** `permissionPatch` (`src/remediation/index.ts:22`)
   unconditionally appends `+permissions: {}`. On case 01, which already has a top-level
   `permissions:` block, applying the patch creates a duplicate key — the exact construct that case
   15 shows the analyzer's own parser rejecting. The patch should replace the existing block or be
   omitted when one is present.

The summary-table row (High, not blocking, `copilot-requests` and `id-token` excluded,
"Default to `permissions: {}`") matches `nonPrivilegeScopes` (`src/rules/index.ts:396`),
`remediationFor` and the SARIF level. No drift there.

## Top 3 proposals

1. **Never read an unparseable permissions map as least privilege** (`src/parse/yaml.ts:161`).
   Resolve merge keys (the `yaml` AST keeps `<<`; `toJS()` resolves it) or, minimally, treat a
   permissions map containing a non-scalar value or a `<<` key as `undefined` plus a
   `partial-completeness` diagnostic. Closes GAP 1 and case 16 in one place; it is also the only
   gap where the failure mode is _silence with `completeness: complete`_.
2. **Case-normalise the owner/repo half of `uses:` before provider matching**
   (`src/providers/index.ts:361`). One-line change, closes GAP 2, and repairs agent recognition for
   AF001–AF008 at once — every rule keys off `kind: "agent"`.
3. **Make AF005 credential-aware** (`src/rules/index.ts:403` + the unused `permissionInputs`).
   Reuse the token-provenance test from `mayHaveWritableCheckoutCredential` for provider
   `permissionInputs` values: a value that is not `github.token`/`secrets.GITHUB_TOKEN` is a
   credential whose scope the workflow does not describe, and should be reported as such rather
   than waved through by a read-only permissions map. Closes GAP 3, the largest remaining
   real-world blind spot — but it is a semantics change, so it belongs after 1 and 2.

Also worth a small harness change: add a `precision` kind (or honour `meta.json`'s ignored
`expect` field) so must-not-fire probes stop occupying the `boundary` bucket, and print each
caught finding's `privilegeContext` in the runner table so a reviewer can see _which_ scopes
fired.
