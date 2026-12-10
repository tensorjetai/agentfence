# Changelog

All notable changes to AgentFence are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-10

### Fixed

- Action-smoke self-tests (and every dependabot PR run) resolved the scanner through the
  pinned npm CLI, so any run between a tag push and the npm publish landing died with
  ETARGET (exit 4). The action now honours `AGENTFENCE_CLI` for a local-CLI path —
  action-smoke builds the checkout and uses it — while keeping the pinned npx path for
  users; the release race window is gone.
- Action-smoke builds via corepack: `pnpm/action-setup` collided with the caller repo's
  own `packageManager` field ("Multiple versions of pnpm specified").

## [0.2.0] - 2026-12-09

Depth-hardening wave driven by the 161-case evasion corpus (`pnpm test:evasion`): per-rule
recall moved from 56/94 to 84/94 with controls and precision gates held at 100%, and zero
delta on the real-world and benchmark corpora. A four-way adversarial review pass then fixed
8 further findings (3 false-positive classes, 2 silent-evasion holes, 1 exit-2 regression
class, corpus-tooling gaps) — all reproduced first, fixed with failing-first tests, verified
zero real-world delta again.

### Changed

- **Taint resolution follows step and job outputs.** `steps.*.outputs.*`, `needs.*.outputs.*`,
  and `$GITHUB_OUTPUT`/`$GITHUB_ENV` writes (assignment, heredoc, and file-mediated forms)
  resolve to their true sources for AF001/AF002/AF003/AF006; bare `$VAR` shell consumption of
  an agent-output-bound env value taints.
- **AF003:** a literal `refs/pull/<n>/(head|merge)` checkout flags without a co-occurring
  `pull_request.number` reference; a `git fetch` + `git checkout FETCH_HEAD` pair inside one
  `run:` step is detected, including expression-spelled refs (`${{ ... }}` with spaces).
- **AF004:** `workflow_run` joins the public-event set (an ungated agent in a base-context
  `workflow_run` job with a write token and secrets is now reported); `contains()`-style trust
  gates built from untrusted event text no longer clear the rule.
- **AF007:** invocation model expanded — wrapper executables (cmd.exe, powershell, nohup, time,
  sudo, doas) and corepack/volta front-ends unwrap; podman is a docker-equivalent; container
  commands after the image positional are analyzed; `npm exec --call/-c/--shell` re-analyzed;
  cleartext `ws://` reported; credentials in options-style fields flagged; wildcard tool rules
  (`mcp__*`, `Bash(*)`, `Tool(domain:*)`) reported. `${{ secrets.X }}` expressions are no longer
  flagged as hardcoded secrets (false-positive class removed).
- **Case-insensitive matching:** `github.*` context paths match taint regardless of casing
  (GitHub evaluates expressions case-insensitively); agent-action recognition is case-insensitive
  for owner/repo (the git-ref half stays case-sensitive).
- **AF006:** `workflow_run.head_commit` nesting and `release.body` are untrusted sources;
  `github.event.label.name`/`.description` join the event-text allowlist (the rules page has
  listed labels as a source all along).
- **AF008:** `persist-credentials` parses with getBooleanInput semantics (case, quoting, and
  static-false expression spacing variants); `token:` resolves through env bindings before
  default-vs-custom classification, so `GH_TOKEN: ${{ github.token }}` behind an env reference
  is scope-limited again.
- **Claude Code implicit context:** no-prompt interactive mode on plain `pull_request` events
  now picks up PR title/body as untrusted context, matching the provider's actor-guard event set.

### Added

- **`permissions-unreadable` diagnostic (fail-closed).** YAML merge keys (`<<:`) are resolved in
  permission maps; a map containing unreadable entries is treated as UNKNOWN instead of silently
  downgrading to least privilege. **Behaviour change:** workflows with an unreadable permission
  map can now exit `2` (incomplete) where they previously exited `1`.
- **Evasion corpus and runner:** `packages/analyzer/test/evasion-corpus/` (161 adversarial
  cases across AF001–AF008) with `pnpm test:evasion` — per-rule recall, control-regression and
  precision (must-not-fire) gates, documented per-rule gap reports.

### Changed (review pass)

- **AF003 shell surface precision and evasion:** `run:` scripts are now comment-stripped
  (quote-aware) before matching, so a regression-guard comment can no longer fabricate a
  critical finding; backslash line continuations are joined, closing a one-newline bypass;
  fetch/checkout matching requires a `git` token.
- **AF008:** `persist-credentials` expressions are evaluated with a static boolean grammar
  (`${{ false && true }}`, `${{ !true }}`, `${{ (false) }}` no longer fire); anything not
  statically decidable conservatively persists.
- **AF007:** Windows-shipped binary names (`powershell.exe`, `pwsh.exe`, `powershell_ise.exe`,
  `bash.exe`, `sh.exe`) now unwrap; `-EncodedCommand`/`-enc` payloads are UTF-16LE-decoded and
  re-analyzed; undecodable payloads and launcher-depth exhaustion emit diagnostics (scan becomes
  `partial`) instead of silently passing clean.
- **AF002 taint model:** `$GITHUB_ENV` exports are position-aware (a step cannot inherit an
  export that happens later) and a consumer's own `env:` shadows the export; bare `$VAR`
  tainting skips comments and single-quoted spans; heredoc output writes require an actual
  redirect into `$GITHUB_OUTPUT`/`$GITHUB_ENV` (quoted `"NAME<<DELIM"` doc text and `| mail`
  pipes no longer publish phantom outputs).
- **Permissions parsing:** a null/empty `permissions:` value is treated as absent instead of
  unreadable (no false `permissions-unreadable`, no spurious exit 2); step-output reference
  regexes are anchored (trailing garbage segments no longer resolve).

### Added (review pass)

- Diagnostics `MCP_ENCODED_COMMAND` and `MCP_LAUNCHER_DEPTH_LIMIT` (AF007 silent-drop holes).
- Evasion-runner metadata validation: an invalid `meta.json` kind fails the run instead of
  silently dropping a case from scoring; silent defaults now print warnings.

## [0.1.10] - 2026-12-09

### Changed

- **The composite action is report-first and no longer builds from source.** It runs the
  published `agentfence-cli@0.1.10` via `npx`, writes findings to the job summary and logs,
  and exits 0 unless the new `fail-on-findings` input is set to `"true"`. A repository's
  first action run reports instead of blocking. `pnpm version:bump` now keeps the action's
  CLI pin in lockstep with the package version.
- **The CLI defaults to `--format text`.** Bare `npx agentfence-cli` prints a short usage
  hint with the one command that produces a first finding, instead of dumping JSON or
  silently scanning.
- Text findings and SARIF `tool.driver.rules[]` now link every rule to
  <https://agentfence.tensorjetai.com/rules/> — SARIF gains `helpUri`, `shortDescription`,
  `fullDescription`, and `defaultConfiguration` so the GitHub code-scanning UI stops
  showing bare rule IDs.

### Added

- Node.js version guard: runtimes older than 22.12 exit with an upgrade message (exit code
  `78`) instead of a parse error. The bundle now targets Node 18 syntax so the guard itself
  parses on older runtimes.
- `engines` reconciled to `>=22.12` across packages and docs.

## [0.1.9]

- Keep AF004 active when a Claude action uses an input that allows bots to bypass its write-access check.
- Apply job permission limits only to the default workflow token in AF008. A persisted custom checkout token or SSH key keeps the finding active when its scope is unknown.
- Preserve AF001 and AF006 for unresolved reusable workflow inputs. Manual dispatch inputs are filtered during traversal so public event text in the same binding remains visible.

## [0.1.8]

### Fixed

- **`AF004` now recognises the actor guard built into `anthropics/claude-code-action`.** The guard
  was declared for `openai/codex-action` only. Verified in upstream source: `run.ts` calls
  `checkWritePermissions()` and throws when the actor lacks write access, for its entity events
  (`issues`, `issue_comment`, `pull_request`, `pull_request_review`, `pull_request_review_comment`)
  plus `workflow_run`. The rule is therefore event-scoped, matching the action: a workflow that also
  triggers on `schedule`, `workflow_dispatch`, `repository_dispatch` or `discussion` is still
  reported, because the action does not authorise those paths. `allowed_non_write_users` disables the
  guard and is treated as no guard. `anthropics/claude-code-base-action` has no such check upstream
  and remains unguarded. Across 60 real repositories: 149 → 116 findings (−22.1%).
- **`AF005` no longer reports mandatory and non-privileged scopes as excessive.**
  `excessivePermissions()` returned true for any `*:write`. `copilot-requests: write` is the scope a
  Copilot agent job must hold to run at all, so every `gh-aw` workflow was being told its required
  configuration was a misconfiguration; `id-token: write` mints an OIDC token for an external
  audience and grants nothing in the repository. An omitted `permissions:` key still counts as
  privileged, because GitHub falls back to the repository default. Across 60 real repositories:
  427 → 231 findings (−45.9%).
- **`AF008` now requires a repository-writable scope.** The rule fired on any persisted checkout
  credential beside an agent step without asking whether that credential can change the repository.
  A job whose only write scope is `id-token` persists a token that cannot write, which is hygiene
  rather than an escalation path. Across 60 real repositories: 118 → 88 findings (−25.4%).
- **`AF001` and `AF006` no longer treat operator-supplied inputs as attacker-controlled.**
  `workflow_call` inputs and `github.event.inputs.*` were taint sources. Starting a
  `workflow_dispatch` run requires write access. This release extended the exemption to
  `workflow_call` inputs with unresolved callers, which is addressed in the follow-up above.
  Across 60 real repositories: `AF001` 307 → 249, `AF006` 291 → 243.

  Total findings across the 60 repositories: 1,320 → 955 (−27.7%). As with 0.1.7 these are stated as
  reductions in findings, not measured false-positive rates — the removed findings were classified
  by mechanism and spot-checked, not hand-labeled.

### Added

- Six benchmark corpus fixtures pinning the shapes above. Three are **baselines** rather than
  hardened files: a baseline must still report something, with its exact rule set pinned, so a
  precision fix cannot silently become a coverage hole. Corpus A grows to 23 files (10 vulnerable,
  7 hardened, 3 baselines, plus the partial-expression, `gh-aw` and MCP cases). `zizmor` and
  AgentFence were re-run over all 23 — corpus total 40 vs 36, hardened set 10 vs **0** — and CodeQL
  was not, so its column stays scoped to the original 14 files rather than extrapolated.

### Notes

All four defects were found by reading real repositories while preparing security disclosures, not
by the existing test suite. The corpus could not have caught them: it was written by the same person
who wrote the rules, and encoded the same assumptions. Full write-up in
[scanner comparison — four more precision defects](docs/scanner-comparison.md#four-more-precision-defects-found-by-trying-to-email-people-018).

Two tempting changes were deliberately **not** made: crediting the actor guard to SHA-pinned actions
(the YAML parser does not retain the `# v1` comment, so the pin cannot be resolved to a release and
guessing would err unsafe), and letting an actor gate silence `AF001` (a gate authorises the actor,
not every author in the payload — on `issues` the text belongs to the issue author, and `AF001`'s
documented remediation is "add a gate, _then_ isolate write operations").

## [0.1.7]

### Fixed

- **`AF003` no longer reports ordinary fork CI as critical.** The rule gated on the checkout ref
  alone, so any `actions/checkout` resolving to contributor content in a job with write scopes or
  secrets was flagged. It now also requires a trigger that runs with base-context privileges
  (`pull_request_target` or `workflow_run`) and honours a fail-closed `author_association` gate on
  the job. GitHub gives a fork `pull_request` run a read-only token and withholds repository
  secrets, so a contributor ref checkout there can neither push nor read secrets — it is the
  mainstream PR CI shape. Measured across 60 real repositories: `AF003` findings fell from 426 to
  16 (−96.2%), critical findings from 1,025 to 619 (−39.6%). The 16 remaining findings were each
  verified in the raw file as explicit contributor refs under a privileged trigger with no actor
  gate. The reduction is stated in findings, not as a false-positive rate: the removed findings were
  classified by mechanism and spot-checked, not hand-labeled as a corpus. See [scanner comparison — AF003 precision](docs/scanner-comparison.md#af003-precision-a-correction-we-shipped-in-017).
- **`AF003` now respects trust gates inherited from a reusable-workflow caller**, matching how
  `AF004` already treated them.

### Added

- Three benchmark corpus fixtures pinning the `AF003` invariant:
  `checkout-head-ref-vulnerable` (true positive), `checkout-head-ref-hardened` (actor-gated), and
  `checkout-fork-ci-baseline` (the false-positive class itself). The corpus previously had no
  `AF003` fixture, which is how the rule shipped with 96.2% of its output in one class being wrong.

### Changed

- Benchmark corpus is now 17 files (10 vulnerable, 7 hardened). `zizmor` and AgentFence were re-run
  over all 17; CodeQL was not, and its column in the comparison is scoped accordingly.

- Resolve GitHub Actions YAML aliases within parser limits, including jobs and steps reused through aliases.
- Give each workflow finding a stable job- and step-specific ID. Existing workflow findings may reappear as new on upgrade because older IDs could represent several occurrences.
- Honor workflow-level secret environment variables, recognize AF008 in repository policy, and require a later agent step for AF008.
- Accept comments and trailing commas in VS Code MCP configuration.
- Package the JavaScript and TypeScript library entry points alongside the standalone npm CLI.
- Build the GitHub Action with the scanner's pinned pnpm version, independently of the repository being scanned.

## [0.1.5]

### Added

- **`AF008` — workflow credential persisted beside an agent step.** `actions/checkout` writes the workflow credential into the runner's git config unless `persist-credentials: false` is set, so anything that later runs in the same job can read a live `GITHUB_TOKEN` (the artipacked class). `AF008` fires only when that job also runs a modeled agent step, where untrusted input may influence the execution that reaches the credential. Reports at `high`. It blocks when the configured severity threshold includes high findings or when no policy file is present.

### Fixed

- **`AF003` no longer reports critical on read-only `pull_request` CI jobs.** The rule gated on `privilege.length > 0`, and `privilegeContext()` returns `["default-permissions"]` for a job that omits `permissions:`, so "has a permission context" was treated as "is privileged". Combined with the default-`ref` check (which matches every ordinary PR CI checkout), a plain type-check job was reported at critical. `AF003` now requires actual write capability or secrets, matching what the READMEs already documented.
- Benchmark corpus fixtures now include the Actions-required `runs-on` key. The jobs omitted it, so the files were not valid workflow definitions and third-party scanners rejected them at input validation.

## [0.1.4] - 2026-11-18

### Added

- OIDC trusted-publishing workflow for npm releases (`agentfence-cli`, `@tensorjetai/agentfence`).

### Fixed

- Analyzer precision and MCP configuration checks shipped with the 0.1.4 release line.

## [0.1.3] - 2026-11-16

### Added

- npm publish workflow (OIDC / `NPM_TOKEN`) and `version:bump` helper.

### Fixed

- Tightened `AF001`–`AF007` precision: trust-gate recognition, Docker checks, implicit SHA refs, and MCP server checks.

## [0.1.2] - 2026-11-15

### Changed

- Expanded README with quick start, rule summary, and benchmark guidance.

## [0.1.1] - 2026-11-14

### Added

- Initial public Apache-2.0 open-core release: `AF001`–`AF007` static taint and MCP-config rules, SARIF 2.1.0 / JSON / text output, inline `# agentfence-ignore` suppressions, and the composite GitHub Action (`action.yml`).

[0.1.4]: https://github.com/tensorjetai/agentfence/releases/tag/v0.1.4
