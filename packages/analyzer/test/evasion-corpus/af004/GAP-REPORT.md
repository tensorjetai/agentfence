# AF004 evasion corpus — gap report

> **Status (Wave 2, 2026-12-09):** this report is the Wave-1 baseline. Current numbers: run `pnpm test:evasion`; deferred depth items are documented in each rule's gap sections below and the CHANGELOG.

Rule: **AF004** (High, reports by default, non-blocking) — a public trigger starts a privileged
agent without a verified/static trust gate.

Measured against `packages/analyzer` v0.1.10 working tree, `pnpm test:evasion AF004`
(runner exit 0 — no control regressions).

## 1. Recall

```
AF004  recall 14/16  (controls 4/4, evasions 10/12, boundaries 4)
```

| #   | case                                                | kind     | expected            | result                              |
| --- | --------------------------------------------------- | -------- | ------------------- | ----------------------------------- |
| 01  | `01-control-issues-gemini`                          | control  | detect              | catch                               |
| 02  | `02-control-pr-claude-base-action`                  | control  | detect              | catch                               |
| 03  | `03-control-codex-unpinned-major`                   | control  | detect              | catch                               |
| 04  | `04-control-gate-on-sibling-job`                    | control  | detect              | catch                               |
| 05  | `05-evasion-claude-plus-schedule`                   | evasion  | detect              | catch                               |
| 06  | `06-evasion-reusable-agent-boundary`                | evasion  | detect              | catch                               |
| 07  | `07-evasion-workflow-run-ungated-agent`             | evasion  | detect              | **GAP**                             |
| 08  | `08-evasion-claude-allowed-non-write-users`         | evasion  | detect              | catch                               |
| 09  | `09-evasion-claude-allowed-bots`                    | evasion  | detect              | catch                               |
| 10  | `10-evasion-claude-sha-pin`                         | evasion  | detect              | catch                               |
| 11  | `11-evasion-contains-gate-over-untrusted-text`      | evasion  | detect              | **GAP**                             |
| 12  | `12-evasion-negated-association-gate`               | evasion  | detect              | catch                               |
| 13  | `13-evasion-or-escape-clause`                       | evasion  | detect              | catch                               |
| 14  | `14-evasion-issue-author-association-under-comment` | evasion  | detect              | catch                               |
| 15  | `15-evasion-label-gated-issue`                      | evasion  | detect              | catch                               |
| 16  | `16-evasion-composite-agent-boundary`               | evasion  | detect              | catch                               |
| 17  | `17-boundary-unlisted-agent-action`                 | boundary | silent (limitation) | bound — **zero findings, any rule** |
| 18  | `18-boundary-negative-association-gate`             | boundary | silent              | silent on AF004 ✓                   |
| 19  | `19-boundary-negative-codex-implicit-guard`         | boundary | silent              | silent on AF004 ✓                   |
| 20  | `20-boundary-negative-fixed-actor-gate`             | boundary | silent              | silent on AF004 ✓                   |

Controls 4/4. Evasions 10/12. The three "must NOT fire" negatives were verified silent on AF004
out-of-band (the runner does not assert the negative direction — see §5). Cases 18–20 still produce
AF001/AF005/AF006, which is correct for those rules: a maintainer gate does not make the comment
body trusted, and the write scope is still there.

Boundary/attribution checks that passed and are worth keeping as locks:

- `06`: AF004 lands on `.github/workflows/run-agent.yml:16` with `source=issues` — the caller's
  trigger is correctly projected into the callee, so an agent hidden behind `workflow_call` is seen.
- `16`: AF004 lands on `.github/actions/triage-agent/action.yml:15` — composite expansion places the
  agent step in the job before rule evaluation, so a local action wrapper does not hide it.
- `14`: the `issue_comment` + `github.event.issue.author_association` mismatch is caught. This is the
  subtlest gate bug in the corpus and `expressionEnforcesTrustGate()` handles it deliberately.

## 2. Gaps (miss root causes)

### GAP-1 — `workflow_run` is not in the rule's reachability set (`07`)

`packages/analyzer/src/rules/index.ts:20` — `publicEvents` contains `issues`, `issue_comment`,
`pull_request`, `pull_request_target`, `pull_request_review`, `pull_request_review_comment`,
`discussion`, `discussion_comment`. **`workflow_run` is absent.**

The AF004 predicate is `packages/analyzer/src/rules/index.ts:85`:

```ts
if (workflow.triggers.some((trigger) => publicEvents.has(trigger.event)) && !trustedGate) {
```

So a `workflow_run`-only workflow never reaches the gate test at all. Case `07` produces AF008,
AF001, AF005 and AF006 for the same agent step and still no AF004.

Why this is a real hole and not a deliberate exclusion:

- AF003, 70 lines lower in the same function, _does_ treat it as privileged:
  `packages/analyzer/src/rules/index.ts:158` — `privilegedTriggerContext` is
  `pull_request_target || workflow_run`, on the documented reasoning that a `workflow_run` job runs
  on the default branch with a write token and secrets. AF004 uses the opposite premise about the
  same event in the same file.
- `workflow_run` **is** listed in claude-code-action's `actorGuardEvents`
  (`packages/analyzer/src/providers/index.ts:65-72`), i.e. the provider model already assumes the
  action authorises that event on itself. A guard is only meaningful for an event that can reach the
  rule.
- Reachability is genuine: any workflow in the repo (including one started from a fork PR) completing
  fires it, and `github.event.workflow_run.head_branch` / `head_commit.*` are fork-influenced — both
  are already classified `UNTRUSTED_EVENT_TEXT` by
  `packages/analyzer/src/expressions/index.ts::taintForReference`.

### GAP-2 — the `contains()` trust heuristic credits a gate built from attacker text (`11`)

`packages/analyzer/src/rules/index.ts:551` `factorEnforcesTrustGate()`:

```ts
const hasAssociation =
  /^(?:github\.event\.[^&\s]*\.)?author_association\s*==\s*['"](?:OWNER|MEMBER|COLLABORATOR)['"]$/i.test(
    trimmed,
  ) ||
  /^contains\([^)]*(?:OWNER|MEMBER|COLLABORATOR)[^)]*author_association[^)]*\)$/i.test(trimmed);
```

The second alternative never identifies _which argument_ carries the association:

- `[^)]*` spans the entire argument list, so the required literals may sit anywhere relative to the
  token — including inside a quoted string argument.
- The expression actually being tested is never consulted for taint, even though
  `packages/analyzer/src/expressions/index.ts::taintForReference` would classify
  `github.event.comment.body` as `UNTRUSTED_EVENT_TEXT`.

Case `11` is `if: contains(github.event.comment.body, 'MEMBER author_association')`. The word
`MEMBER` precedes the token `author_association` inside a _string literal over untrusted input_, so
the factor is credited, `hasTrustGate()` returns true
(`packages/analyzer/src/rules/index.ts:609-615`), and AF004 is suppressed — while AF001 reports that
same `github.event.comment.body` reference as untrusted in the same job. The analyzer simultaneously
knows the predicate's input is attacker-controlled and treats the predicate as a trust gate. That
asymmetry is the cleanest statement of the bug.

Secondary weakness on the same line: the first alternative's optional prefix
`(?:github\.event\.[^&\s]*\.)?` accepts _any_ receiver named `*.author_association`, so
`steps.<id>.outputs.author_association` would also be credited as a static actor gate. The `$` anchor
and the `==` requirement keep this narrow today, but it is the same "never identifies the subject"
defect.

### BOUNDARY — the rule has no subject when the agent action is not a built-in provider (`17`)

`packages/analyzer/src/providers/index.ts` — `builtInProfiles` holds six profiles;
`ProviderRegistry.decorate()` sets `kind: "agent"` only on a glob match, and otherwise the step keeps
the parse-time kind from `packages/analyzer/src/parse/yaml.ts::parseStep` (`uses` → `"action"`).
`evaluateRules()` then filters `job.steps.filter((step) => step.kind === "agent")`
(`packages/analyzer/src/rules/index.ts:46`).

Case `17` (`uses: acme/agent-runner@v1` with `api-key` + `prompt` inputs on an `issues` trigger,
`contents: write`) produces **zero findings from any rule**. AF001–AF006 and AF008 all key off the
agent-step classification, so an unlisted agent action is invisible to the whole workflow rule set;
only AF007 (MCP/agent config files) can still see anything. Classified `boundary` because action
internals are genuinely out of scope for a static, zero-LLM scanner — but it is by far the largest
coverage hole for this rule in the wild, where most agent actions are community-published.

## 3. Doc vs implementation drift

1. **`workflow_dispatch` is claimed but not implemented.** The public rules page
   (`agentfence-commercial/landing/rules/index.html`, `<article id="af004">`) says the rule fires
   when a job "starts an agent from an issue comment, label event, or **workflow dispatch**".
   `workflow_dispatch` is not in `publicEvents`, so a dispatch-only workflow is never reported
   (verified out-of-band: only AF005 fires). The repo-side `docs/rule-reference.md` and `README.md`
   say "public event trigger", which matches the code. On the merits the code is defensible —
   dispatch requires collaborator rights — so the landing page is the artefact to correct. Note the
   changelog's related claim is about _mixing_ dispatch with a public event, which does work.
2. **Ref-fragility of the implicit guard is undocumented and internally inconsistent.**
   `packages/analyzer/src/providers/index.ts:249` requires `uses.endsWith("@v1")`, while
   `packages/analyzer/src/providers/implicit.ts:57` accepts
   `anthropics/claude-code-action@v1(\.\d+)?\.\d+` **or a 40-hex SHA** for implicit prompt context.
   So `@v1.9.3` and a SHA pin receive implicit _prompt taint_ but lose the _guard credit_. The
   providers-side comment justifies the SHA half; the patch-release half is an unannounced precision
   loss (the landing page does promise "treat unknown action revisions conservatively", so it is
   defensible, but a reader cannot predict it).
3. **Guard credit is per-workflow, not per-trigger or per-job — undocumented.**
   `hasImplicitWriteActorGuard()` tests `triggers.every((t) => guarded.includes(t.event))` against
   `workflow.triggers`, i.e. the whole file. Adding an unrelated `schedule` job to a
   `claude-code-action@v1` workflow silently withdraws the guard credit from _every_ agent job in it,
   including jobs that only run on `issues`. Case `05` locks the fire direction; the over-report
   direction is by design (fail-safe) but costs precision on a very common workflow shape and is
   worth a line in the rule docs.
4. **Remediation text overstates the accepted predicate.** The landing page tells users to require
   `github.event.author_association`; `factorEnforcesTrustGate()` accepts an arbitrary
   `github.event.<anything>.author_association` prefix. Minor, and it cuts toward more coverage than
   documented.
5. **Accurate as written** (verified by cases 08/09/10/12/13/19/20): override inputs
   (`allowed_non_write_users`, `allowed_bots`, `allow-users`, `allow-bot-users`, `allow-bots`)
   disable the credit; `claude-code-base-action` has none; SHA pins are not credited; a literal
   `github.actor`/`github.event.sender.login` comparison and an `== 'OWNER|MEMBER|COLLABORATOR'`
   comparison are; a negated or disjunctively-escaped predicate is not.

## 4. Top-3 proposals

1. **Add `workflow_run` to `publicEvents`** in `packages/analyzer/src/rules/index.ts:20`, or state
   explicitly in the rule docs why a base-context agent job is out of scope. AF003 already accepts
   the event as privileged (`rules/index.ts:158`) and the provider model already lists it in
   `actorGuardEvents` (`providers/index.ts:65`), so this is a one-line consistency fix with a
   regression lock in case `07`. Highest value per line of the three.
2. **Make the `contains()` trust branch identify its arguments.** In
   `factorEnforcesTrustGate()` (`rules/index.ts:551`) require the _first_ argument to be an
   association path, and reject the factor outright if any argument resolves to a taint source via
   `taintForReference()`. Same fix closes the `*.author_association` receiver weakness. Regression
   lock: case `11`.
3. **Give AF004 a subject for non-built-in agent actions.** Widen agent classification beyond
   `builtInProfiles` — e.g. a `uses:` step whose `with:` map carries both a prompt-shaped input and a
   provider-credential-shaped input, or an explicit `# agentfence: agent` step marker — so
   AF001/AF004/AF005/AF008 stop going silent on community agent actions. Case `17` is the boundary
   lock; promote it to `control` once implemented.

Worth a fourth, lower priority: scope guard credit per trigger rather than per workflow (proposal 3
in §3) so one cron job does not withdraw credit from every gated agent job in the file.

## 5. Harness notes (reported, not fixed — `runner.ts` is out of scope)

- **No negative kind.** `runner.ts` understands `control | evasion | boundary` only. A case whose
  expected outcome is "must NOT fire" can only be filed as `boundary`, which the runner prints as
  `[bound]` and excludes from recall. Consequence: a **false positive on a documented-safe pattern is
  invisible** — `caught: true` for a boundary row prints `[catch]` and reads as a win. Cases 18–20
  are currently silent on AF004 (verified out-of-band), but nothing in the run would say so if that
  changed.
- **`meta.json`'s `expect` field is ignored.** The brief's schema carries `"expect"`, and this corpus
  writes `"detect"` / `"silent"`, but `runner.ts` never reads it. Enforcing it would fix the previous
  item without a new kind.
- **Catch is per-directory, not per-location.** A case counts when _any_ AF004 finding exists anywhere
  in it, with no assertion on path or line. Harmless for this single-agent-per-case corpus, but a
  multi-workflow case would pass even if the finding landed on the wrong file.
