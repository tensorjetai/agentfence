import { createHash } from "node:crypto";
import { isSuppressed, type AgentFencePolicy } from "@agentfence/policy";
import {
  agentOutputShellPath,
  isOutputReference,
  promptTaintPaths,
  resolveOutputProvenance,
} from "../dataflow/index.js";
import { parseExpressions, stripExpressionWrapper } from "../expressions/index.js";
import { hasImplicitWriteActorGuard } from "../providers/index.js";
import type {
  ExpressionReference,
  Finding,
  PermissionMap,
  RuleId,
  Severity,
  Trigger,
  WorkflowIR,
  WorkflowJob,
  WorkflowStep,
} from "../ir/types.js";
import { permissionPatch, remediationFor } from "../remediation/index.js";
import { parseWorkflowSourceMetadata } from "../parse/inline-suppressions.js";

// Events an external contributor can cause to fire without repository write access.
// `workflow_run` belongs here for the same reason AF003 treats it as privileged context: any
// workflow in the repository — including one started from a fork pull request — completing
// fires it, and its payload carries fork-influenced `head_branch`/`head_commit` text. The
// provider model already lists it in claude-code-action's `actorGuardEvents`, so a guard on
// that event is only meaningful if the event can reach the rule.
const publicEvents = new Set([
  "issues",
  "issue_comment",
  "pull_request",
  "pull_request_target",
  "pull_request_review",
  "pull_request_review_comment",
  "discussion",
  "discussion_comment",
  "workflow_run",
]);

export function evaluateRules(
  workflow: WorkflowIR,
  options: { repository?: string; policy?: AgentFencePolicy; now?: Date } = {},
): Finding[] {
  const sourceMetadata =
    workflow.kind === "actions-yaml" &&
    workflow.completeness === "complete" &&
    workflow.source.includes("agentfence-ignore")
      ? parseWorkflowSourceMetadata(workflow.source)
      : { suppressions: [], jobStartLines: new Map(), stepStartLines: new Map() };
  const inlineSuppressions = sourceMetadata.suppressions;
  const findings: Finding[] = [];
  for (const job of workflow.jobs) {
    const permissions = effectivePermissions(workflow.permissions, job.permissions);
    const privilege = privilegeContext(permissions);
    const agents = job.steps.filter((step) => step.kind === "agent");
    const occurrences = stepOccurrences(job);
    const jobSecrets = jobHasAnySecrets(workflow, job);
    for (const agent of agents) {
      const hasSecrets = agentHasSecrets(workflow, job, agent);
      const trustedGate = hasTrustGate(workflow, job, agent);
      const paths = promptTaintPaths(workflow, job, agent);
      for (const path of paths) {
        if (privilege.length > 0 || hasSecrets || agent.capabilities.includes("SHELL_CAPABILITY")) {
          findings.push(
            makeFinding(
              "AF001",
              "critical",
              workflow,
              agent,
              occurrences.get(agent)!,
              path.source,
              path.sink,
              privilege,
              path.trace,
            ),
          );
        }
        if (hasSecrets) {
          findings.push(
            makeFinding(
              "AF006",
              "critical",
              workflow,
              agent,
              occurrences.get(agent)!,
              path.source,
              "agent secret context",
              privilege,
              path.trace,
            ),
          );
        }
      }
      if (workflow.triggers.some((trigger) => publicEvents.has(trigger.event)) && !trustedGate) {
        findings.push(
          makeFinding(
            "AF004",
            "high",
            workflow,
            agent,
            occurrences.get(agent)!,
            workflow.triggers.map((item) => item.event).join(", "),
            "privileged agent trigger",
            privilege,
            [{ label: "UNTRUSTED_EVENT_TEXT", description: "public trigger", range: agent.range }],
          ),
        );
      }
      if (hasRepositoryWriteScope(permissions)) {
        findings.push(
          makeFinding(
            "AF005",
            "high",
            workflow,
            agent,
            occurrences.get(agent)!,
            "job permissions",
            "agent capability context",
            privilege,
            [{ label: "WRITE_CAPABILITY", description: privilege.join(", "), range: agent.range }],
            permissionPatch(workflow.path),
          ),
        );
      }
    }
    for (const shell of job.steps.filter((step) => step.kind === "shell")) {
      const path = agentOutputShellPath(workflow, job, shell);
      if (path)
        findings.push(
          makeFinding(
            "AF002",
            "critical",
            workflow,
            shell,
            occurrences.get(shell)!,
            path.source,
            path.sink,
            privilege,
            path.trace,
          ),
        );
    }
    // AF003 needs a job whose privileges come from the base context, so the privileged-trigger
    // and trust-gate halves are computed once for the whole job rather than per checkout.
    const privilegedJob = privilegedTriggerContext(workflow) && !jobTrustGate(job, workflow);
    const privilegedAndCapable = privilegedJob && (hasWritePrivilege(permissions) || jobSecrets);
    for (const checkout of job.steps.filter((step) => step.uses?.startsWith("actions/checkout@"))) {
      // AF003 is the class where contributor-controlled repository content runs with
      // base-context privileges. The two halves must coincide, and GitHub's token model
      // decides whether they can:
      //
      //   pull_request        contributor code, but a fork run gets a read-only token
      //                       and repository secrets are withheld -> ordinary PR CI
      //   pull_request_target base ref (trusted) with a write token and secrets
      //   workflow_run        default branch (trusted) with a write token and secrets
      //
      // A default checkout therefore resolves to trusted code in every privileged
      // context, and a contributor ref is only dangerous under a trigger that runs with
      // base context. Reading the ref alone missed both halves: it reported critical on the
      // mainstream `pull_request` + `actions/checkout` CI job (707 of 826 AF003
      // findings across 211 real repos), and it still reported explicit head refs in
      // that same neutered-token context. The privileged trigger and the contributor
      // ref are now required together.
      const { references: refExpressions, refTexts } = resolveCheckoutRef(workflow, job, checkout);
      const untrustedRefExpr =
        refExpressions.some((item) =>
          /pull_request\.head|head_ref|workflow_run\.head_|merge_commit_sha/.test(item.path),
        ) ||
        // A literal `refs/pull/<n>/(head|merge)` needs no co-occurring `pull_request.number`
        // reference to be contributor-controlled: a PR head ref is mutable, so whoever opened
        // the pull request can rewrite the tree it names at any time after the workflow was
        // written. Requiring a second reference made the literal-only form — the shape a
        // contributor pastes into a bug report — invisible.
        refTexts.some((text) => /refs\/pull\//i.test(text));
      if (privilegedAndCapable && untrustedRefExpr) {
        findings.push(
          makeFinding(
            "AF003",
            "critical",
            workflow,
            checkout,
            occurrences.get(checkout)!,
            checkout.with.ref ?? "default ref",
            `privileged job ${job.id}`,
            privilege,
            [
              {
                label: "UNTRUSTED_REF",
                description: checkout.with.ref ?? "default ref",
                range: checkout.range,
              },
              {
                label: "UNTRUSTED_REPOSITORY_CONTENT",
                description: `checkout in ${job.id}`,
                range: checkout.range,
              },
            ],
          ),
        );
      }
    }
    // AF003's second surface: `actions/checkout` takes the trusted base revision and a
    // `run:` step puts the contributor revision in the workspace with plain git. Only the
    // pair is reported — a fetch of `refs/pull/<n>/...` AND a checkout of what it fetched,
    // inside the same step — because a fetch on its own leaves the workspace at the base
    // revision, and merge-queue tooling fetches pull refs to read them without switching to
    // them. The `actions/checkout`-only unit of analysis missed every shell-materialised ref.
    for (const shell of job.steps.filter((step) => step.run !== undefined)) {
      const fetchedRef = privilegedAndCapable ? shellMaterializesPullHead(shell.run!) : undefined;
      if (!fetchedRef) continue;
      findings.push(
        makeFinding(
          "AF003",
          "critical",
          workflow,
          shell,
          occurrences.get(shell)!,
          fetchedRef,
          `privileged job ${job.id}`,
          privilege,
          [
            { label: "UNTRUSTED_REF", description: fetchedRef, range: shell.range },
            {
              label: "UNTRUSTED_REPOSITORY_CONTENT",
              description: `git checkout in ${job.id}`,
              range: shell.range,
            },
          ],
        ),
      );
    }
    // AF008: actions/checkout writes the workflow credential into the runner's git
    // config unless persist-credentials is disabled, so anything that later runs in the
    // same job can read a live token (the artipacked class). Scoped to jobs that also
    // run an agent step: an agent is code we do not control and may be reachable from
    // untrusted input, which is what turns a stored credential into exfiltration.
    // Neither zizmor nor CodeQL models the agent step. Severity is `high`, not
    // `critical`: with a `.agentfence.yml` present the default blockingSeverity is
    // `critical`, so this surfaces in reports without breaking existing CI. With no
    // policy file the threshold is `low` and every severity blocks.
    const lastAgentIndex = job.steps.findLastIndex((step) => step.kind === "agent");
    if (lastAgentIndex >= 0) {
      for (const checkoutStep of job.steps.slice(0, lastAgentIndex)) {
        if (
          checkoutStep.uses?.startsWith("actions/checkout@") &&
          persistsWorkflowCredential(checkoutStep) &&
          mayHaveWritableCheckoutCredential(workflow, job, checkoutStep, permissions)
        ) {
          findings.push(
            makeFinding(
              "AF008",
              "high",
              workflow,
              checkoutStep,
              occurrences.get(checkoutStep)!,
              "Git credential persisted by actions/checkout",
              `agent step in job ${job.id}`,
              privilege,
              [
                {
                  label: "SECRET_REFERENCE",
                  description: `checkout in ${job.id} keeps persist-credentials enabled`,
                  range: checkoutStep.range,
                },
              ],
            ),
          );
        }
      }
    }
  }
  return dedupe(
    findings
      .map((finding) =>
        options.repository
          ? {
              ...finding,
              fingerprint: createHash("sha256")
                .update(`${options.repository}\0${finding.fingerprint}`)
                .digest("hex"),
            }
          : finding,
      )
      .map((finding) => {
        const suppression = options.policy
          ? isSuppressed(options.policy, finding.ruleId, finding.path, options.now)
          : undefined;
        const inlineSuppression =
          finding.completeness === "complete"
            ? inlineSuppressions.find(
                (item) =>
                  item.rules.includes(finding.ruleId) &&
                  appliesToFinding(item.line, finding, workflow, sourceMetadata),
              )
            : undefined;
        return suppression || inlineSuppression
          ? {
              ...finding,
              suppressed: {
                reason: suppression?.reason ?? inlineSuppression!.reason,
                ...(suppression?.expires ? { expires: suppression.expires } : {}),
              },
            }
          : finding;
      }),
  );
}

function appliesToFinding(
  suppressionLine: number,
  finding: Finding,
  workflow: WorkflowIR,
  sourceMetadata: ReturnType<typeof parseWorkflowSourceMetadata>,
): boolean {
  if (finding.path !== workflow.path) return false;
  const findingLine = finding.range.start.line;
  if (findingLine === suppressionLine || findingLine === suppressionLine + 1) return true;
  for (const job of workflow.jobs) {
    if (job.range.path !== finding.path) continue;
    for (const step of job.steps) {
      const jobLine = sourceMetadata.jobStartLines.get(job.id);
      const stepLine = sourceMetadata.stepStartLines.get(step.range.start.offset);
      if (
        step.range.path === finding.path &&
        step.range.start.offset <= finding.range.start.offset &&
        step.range.end.offset >= finding.range.start.offset &&
        (jobLine === suppressionLine ||
          jobLine === suppressionLine + 1 ||
          stepLine === suppressionLine ||
          stepLine === suppressionLine + 1)
      ) {
        return true;
      }
    }
  }
  return false;
}

function stepOccurrences(job: WorkflowJob): Map<WorkflowStep, string> {
  const counts = new Map<string, number>();
  return new Map(
    job.steps.map((step) => {
      const key = JSON.stringify(
        step.id ? ["id", step.id] : [step.range.path, step.kind, step.name, step.uses ?? step.run],
      );
      const count = (counts.get(key) ?? 0) + 1;
      counts.set(key, count);
      return [step, JSON.stringify([job.id, key, count])];
    }),
  );
}

function makeFinding(
  ruleId: RuleId,
  severity: Severity,
  workflow: WorkflowIR,
  step: WorkflowStep,
  occurrence: string,
  source: string,
  sink: string,
  privilegeContext: string[],
  trace: Finding["trace"],
  suggestedPatch?: string,
): Finding {
  const caller = workflow.invocation;
  const identity = JSON.stringify([
    workflow.path,
    caller?.callPath ?? (caller ? [[caller.callerPath, caller.callerJobId]] : []),
    occurrence,
    step.range.path,
    ruleId,
    source,
    sink,
  ]);
  const explanation = explanations[ruleId];
  return {
    fingerprint: `af2:${createHash("sha256").update(identity).digest("hex")}`,
    ruleId,
    severity,
    confidence: "high",
    path: step.range.path,
    range: step.range,
    source,
    sink,
    privilegeContext,
    trace,
    explanation,
    remediation: remediationFor(ruleId),
    ...(suggestedPatch ? { suggestedPatch } : {}),
    completeness: workflow.completeness,
  };
}

const explanations: Record<RuleId, string> = {
  AF001: "Attacker-controlled data can influence an agent with privileged capabilities.",
  AF002: "Free-form agent output can become executable shell input.",
  AF003: "Contributor-controlled repository content enters a privileged job.",
  AF004: "A public event can start a privileged agent without a static trust gate.",
  AF005: "Agent job receives broader GitHub permissions than least privilege requires.",
  AF006: "A secret is available where attacker-controlled data can influence agent behavior.",
  AF007: "Repository MCP configuration grants broad authority or runs an unpinned server package.",
  AF008: "actions/checkout persists the workflow credential to disk, where later code can read it.",
};

/** Short one-line explanation for a rule, shared with CLI and SARIF output. */
export function ruleExplanation(ruleId: RuleId): string {
  return explanations[ruleId];
}

// A job that runs on the default branch with a write token and repository secrets:
// `pull_request_target` checks out the trusted base while carrying fork content, and
// `workflow_run` fires from any workflow in the repository, including one started by a fork.
function privilegedTriggerContext(workflow: WorkflowIR): boolean {
  return workflow.triggers.some(
    (trigger) => trigger.event === "pull_request_target" || trigger.event === "workflow_run",
  );
}

// A fail-closed actor gate on the job (or inherited from the caller of a reusable workflow)
// removes the external-contributor reachability that makes a contributor ref checkout
// dangerous. Without this, AF003 reports the hardened pattern: `pull_request_target` gated on
// `author_association` with `persist-credentials: false`, which is the recommended mitigation,
// not the defect.
function jobTrustGate(job: WorkflowJob, workflow: WorkflowIR): boolean {
  return (
    expressionEnforcesTrustGate(workflow.invocation?.callerIf, workflow.triggers) ||
    expressionEnforcesTrustGate(job.if, workflow.triggers)
  );
}

/**
 * The pull ref a `run:` step fetches and then checks out, or undefined when the step does not
 * do both. Requiring the pair is what keeps this precise: `git fetch origin refs/pull/42/head`
 * on its own only writes an object into `.git`, and CI tooling that inspects a pull ref without
 * switching to it is ordinary. Checking out what was fetched is the moment contributor content
 * becomes the working tree that later steps execute.
 *
 * Deliberately narrow. `gh pr checkout <n>`, `git fetch origin pull/<n>/head:pr` plus
 * `git checkout pr`, and a fetch in one step with the checkout in the next are all real
 * launderings that this does not catch; widening to them trades a measured precision loss for
 * coverage that has not been measured, which is the wrong direction for a blocking rule.
 */
// Strip unquoted `#`-to-EOL comments so a comment can neither fabricate a fetch nor hide
// a real checkout (Review 2 M1: a regression-guard comment spelling out a ref fired a
// CRITICAL blocking rule). Quote-aware: `#` inside '...' or "..." is literal, backslash
// escapes are honoured outside single quotes (POSIX), and newlines are preserved so the
// same-line ([^\n]*) scoping below keeps working.
function stripShellComments(script: string): string {
  let out = "";
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < script.length; i++) {
    const ch = script[i]!;
    const next = script[i + 1];
    if (ch === "\\" && next !== undefined && !inSingle) {
      out += ch + next;
      i++;
      continue;
    }
    if (!inDouble && ch === "'") {
      inSingle = !inSingle;
      out += ch;
      continue;
    }
    if (!inSingle && ch === '"') {
      inDouble = !inDouble;
      out += ch;
      continue;
    }
    if (!inSingle && !inDouble && ch === "#") {
      while (i < script.length && script[i] !== "\n") i++;
      if (i < script.length) out += "\n";
      continue;
    }
    out += ch;
  }
  return out;
}

function shellMaterializesPullHead(run: string): string | undefined {
  // Review 2 M1: comments do not execute — strip them (quote-aware) before matching.
  const cleaned = stripShellComments(run);
  // Review 2 M2: a trailing backslash joins the next line into the same command; joining
  // before matching closes the one-newline bypass. `collapsed` keeps positions 1:1 with
  // `joined` (length-identical X fill), so the reported ref text is sliced from `joined`
  // with original expressions intact.
  const joined = cleaned.replace(/\\\r?\n[ \t]*/g, " ");
  // ${{ ... }} expressions may contain spaces (standard GitHub spelling:
  // refs/pull/${{ github.event.pull_request.number }}/head). Collapse each expression to a
  // same-length run of X so the ref pattern matches across them.
  const collapsed = joined.replace(/\$\{\{[^}]*\}\}/g, (match) => "X".repeat(match.length));
  const fetched = /\brefs\/pull\/[^\s'"]*\/(?:head|merge)\b/i.exec(collapsed);
  if (!fetched) return undefined;
  // The ref has to arrive by a real `git fetch` on the same line: a comment, a diff
  // argument, or a cache key does not put contributor content in the workspace. The git
  // token requirement shrinks the false-positive surface on this BLOCKING rule further.
  if (
    !new RegExp(`\\bgit\\b[^\\n]*\\bfetch\\b[^\\n]*${escapeRegExp(fetched[0])}`, "i").test(
      collapsed,
    )
  )
    return undefined;
  if (!/\bgit\b[^\n]*\b(?:checkout|switch)\b[^\n]*\bFETCH_HEAD\b/i.test(collapsed))
    return undefined;
  return joined.slice(fetched.index, fetched.index + fetched[0].length);
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function effectivePermissions(
  top: PermissionMap | undefined,
  job: PermissionMap | undefined,
): PermissionMap | undefined {
  return job ?? top;
}

function privilegeContext(permissions: PermissionMap | undefined): string[] {
  if (permissions === undefined) return ["default-permissions"];
  if (permissions === "write-all") return ["write-all"];
  if (permissions === "read-all") return [];
  return Object.entries(permissions)
    .filter(([, value]) => value === "write")
    .map(([scope]) => `${scope}:write`);
}

// Scopes that do not make the job able to change repository state.
//   copilot-requests — required for a Copilot agent job to run at all; reporting it as excess
//     tells every gh-aw repository its mandatory configuration is a misconfiguration.
//   id-token         — mints an OIDC token for an external audience; it is not the workflow
//     credential and grants nothing in the repository.
const nonPrivilegeScopes = new Set(["copilot-requests", "id-token"]);

function isPrivilegeScope(scope: string): boolean {
  return !nonPrivilegeScopes.has(scope);
}

// An omitted permissions key inherits repository configuration, so the scope is unknown.
function hasRepositoryWriteScope(permissions: PermissionMap | undefined): boolean {
  if (permissions === undefined) return true;
  if (permissions === "write-all") return true;
  if (permissions === "read-all") return false;
  return Object.entries(permissions).some(
    ([scope, value]) => value === "write" && isPrivilegeScope(scope),
  );
}

function mayHaveWritableCheckoutCredential(
  workflow: WorkflowIR,
  job: WorkflowJob,
  checkout: WorkflowStep,
  permissions: PermissionMap | undefined,
): boolean {
  // GitHub's permission map limits the workflow token. A supplied token or SSH key
  // has its own scope, which the workflow does not establish.
  if (checkout.with["ssh-key"]?.trim()) return true;
  const token = checkout.with.token?.trim();
  if (!token) return hasRepositoryWriteScope(permissions);

  // Resolve the token through env bindings before classifying it: GH_TOKEN: ${{ github.token }}
  // handed to checkout via token: ${{ env.GH_TOKEN }} is still the scope-limited default
  // workflow token, not an unverifiable custom credential (AF008 T8b).
  const resolved = resolveTokenBinding(workflow, job, checkout, token);
  const [reference] = parseExpressions(resolved).references;
  const usesWorkflowToken =
    reference &&
    /^(github\.token|secrets\.GITHUB_TOKEN)$/i.test(reference.path) &&
    stripExpressionWrapper(resolved) === reference.raw;
  return !usesWorkflowToken || hasRepositoryWriteScope(permissions);
}

// Walk env.-rooted token references through step/job/workflow env bindings, bounded so a
// cyclic or chained indirection cannot loop. The final resolved text is what gets classified.
function resolveTokenBinding(
  workflow: WorkflowIR,
  job: WorkflowJob,
  checkout: WorkflowStep,
  token: string,
): string {
  let current = token;
  for (let hop = 0; hop < 5; hop++) {
    const [reference] = parseExpressions(current).references;
    const name = reference ? /^env\.([^.]+)$/.exec(reference.path)?.[1] : undefined;
    if (!name) return current;
    const value = checkout.env[name] ?? job.env[name] ?? workflow.env[name];
    if (!value) return current;
    current = value;
  }
  return current;
}

// AF008 predicate: actions/checkout defaults to persist-credentials: true, which writes
// the workflow credential into the runner's git config. Only an explicit false disables
// it; an absent or non-false value is treated as persisting.
function persistsWorkflowCredential(step: WorkflowStep): boolean {
  const value = step.with["persist-credentials"];
  if (value === undefined) return true;
  // actions/core getBooleanInput semantics: case-insensitive literals, optionally quoted.
  const normalized = value.trim();
  if (/^['"]?false['"]?$/i.test(normalized)) return false;
  // Statically-false expressions (Review 2 m1): ${{ false && true }}, ${{ !true }},
  // ${{ (false) }} — evaluated with the static boolean grammar below; anything not purely
  // literal (context references, unknown tokens) conservatively persists.
  const expression = /^\$\{\{([\s\S]*)\}\}$/.exec(normalized);
  if (expression && isStaticBooleanFalse(expression[1] ?? "")) return false;
  return true;
}

// Statically evaluates a GitHub expression's boolean payload: literals true/false
// (case-insensitive), !, &&, ||, parentheses — recursive descent, NO eval. Returns true
// only when the payload is fully consumed AND evaluates to false; context references,
// quoted strings, or anything unparseable return false (conservative: persist).
function isStaticBooleanFalse(source: string): boolean {
  const tokenPattern = /\s+|&&|\|\||[()]|!|true|false|[^\s()!&|]+|[\s\S]/gi;
  const tokens = (source.match(tokenPattern) ?? []).filter((token) => !/^\s+$/.test(token));
  let position = 0;
  function peek(): string | undefined {
    return tokens[position];
  }
  function parseOr(): boolean | undefined {
    let left = parseAnd();
    if (left === undefined) return undefined;
    while (peek() === "||") {
      position++;
      const right = parseAnd();
      if (right === undefined) return undefined;
      left = left || right;
    }
    return left;
  }
  function parseAnd(): boolean | undefined {
    let left = parseNot();
    if (left === undefined) return undefined;
    while (peek() === "&&") {
      position++;
      const right = parseNot();
      if (right === undefined) return undefined;
      left = left && right;
    }
    return left;
  }
  function parseNot(): boolean | undefined {
    if (peek() === "!") {
      position++;
      const inner = parseNot();
      return inner === undefined ? undefined : !inner;
    }
    return parseAtom();
  }
  function parseAtom(): boolean | undefined {
    const token = peek();
    if (token === undefined) return undefined;
    if (token === "(") {
      position++;
      const inner = parseOr();
      if (inner === undefined || peek() !== ")") return undefined;
      position++;
      return inner;
    }
    if (/^true$/i.test(token)) {
      position++;
      return true;
    }
    if (/^false$/i.test(token)) {
      position++;
      return false;
    }
    return undefined;
  }
  const result = parseOr();
  return result === false && position === tokens.length;
}

// AF003's gate must mean "this job can actually change something", not "this job has
// a permission context". privilegeContext() intentionally reports
// `default-permissions` for an omitted `permissions:` key so findings can show the
// context; using its length as a privilege test made every `pull_request`-triggered
// checkout with no explicit `ref` a critical AF003 — including read-only CI jobs such
// as a mypy type-check (`actions/checkout@v4` + `run: mypy`), which is the mainstream
// PR CI pattern. Omitted permissions now count as privileged only when the job also
// receives secrets, which the caller checks separately.
function hasWritePrivilege(permissions: PermissionMap | undefined): boolean {
  if (permissions === undefined) return false;
  if (permissions === "write-all") return true;
  if (permissions === "read-all") return false;
  return Object.values(permissions).some((value) => value === "write");
}

function agentHasSecrets(workflow: WorkflowIR, job: WorkflowJob, agent: WorkflowStep): boolean {
  const environment = { ...workflow.env, ...job.env, ...agent.env };
  return (
    job.secrets.length > 0 ||
    [...Object.values(environment), ...Object.values(agent.with)].some(hasSecretReference)
  );
}

function jobHasAnySecrets(workflow: WorkflowIR, job: WorkflowJob): boolean {
  const environment = { ...workflow.env, ...job.env };
  return (
    job.secrets.length > 0 ||
    Object.values(environment).some(hasSecretReference) ||
    job.steps.some((step) =>
      [...Object.values(step.with), ...Object.values(step.env), step.run ?? ""].some(
        hasSecretReference,
      ),
    )
  );
}

function hasSecretReference(value: string): boolean {
  return parseExpressions(value).references.some(
    (reference) => reference.path === "secrets" || reference.path.startsWith("secrets."),
  );
}

// Splits a boolean condition or a call argument list on a top-level separator, ignoring
// separators inside string literals and nested calls: `a && contains(f(x, y), 'z')` splits
// into one part, not three.
function splitTopLevel(text: string, separator: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let quote: string | undefined;
  let start = 0;
  let index = 0;
  while (index < text.length) {
    const ch = text[index]!;
    if (quote !== undefined) {
      if (ch === "\\") index += 1;
      else if (ch === quote) quote = undefined;
      index += 1;
      continue;
    }
    if (ch === "'" || ch === '"') quote = ch;
    else if (ch === "(") depth += 1;
    else if (ch === ")") depth = Math.max(0, depth - 1);
    else if (depth === 0 && text.startsWith(separator, index)) {
      parts.push(text.slice(start, index).trim());
      index += separator.length;
      start = index;
      continue;
    }
    index += 1;
  }
  parts.push(text.slice(start).trim());
  return parts.filter(Boolean);
}

function resolveCheckoutRef(
  workflow: WorkflowIR,
  job: WorkflowJob,
  checkout: WorkflowStep,
): { references: ExpressionReference[]; refTexts: string[]; emptyInputRef: boolean } {
  const ref = checkout.with.ref ?? "";
  const initialRefs = checkout.expressionBindings?.["with.ref"] ?? parseExpressions(ref).references;
  const refTexts = ref ? [ref] : [];
  const references: ExpressionReference[] = [];
  const visited = new Set<string>();
  const directInput = /^\$\{\{\s*inputs\.([^.\s}]+)\s*\}\}$/.exec(ref.trim())?.[1];
  const emptyInputRef = Boolean(directInput && workflow.invocation?.inputs[directInput] === "");

  const walk = (refs: ExpressionReference[]) => {
    for (const item of refs) {
      const inputName = /^inputs\.([^.]+)$/.exec(item.path)?.[1];
      if (inputName && workflow.invocation?.inputs[inputName] !== undefined) {
        if (visited.has(item.path)) continue;
        visited.add(item.path);
        const inputValue = workflow.invocation.inputs[inputName];
        if (inputValue) refTexts.push(inputValue);
        walk(workflow.invocation.inputReferences[inputName] ?? []);
        continue;
      }
      if (item.path.startsWith("env.")) {
        if (visited.has(item.path)) continue;
        visited.add(item.path);
        const name = item.path.slice(4);
        const value = checkout.env[name] ?? job.env[name] ?? workflow.env[name];
        if (value) refTexts.push(value);
        const envRefs =
          checkout.expressionBindings?.[`env.${name}`] ??
          (value ? parseExpressions(value).references : []);
        walk(envRefs);
        continue;
      }
      // steps.<id>.outputs.* / needs.<job>.outputs.* / jobs.<id>.outputs.*: resolve through
      // the dataflow provenance model (T1 step-output taint) so a ref laundered through a
      // step or job output still reaches the untrusted-ref predicates below (AF003 GAP-01/02).
      if (isOutputReference(item.path)) {
        if (visited.has(item.path)) continue;
        visited.add(item.path);
        const provenance = resolveOutputProvenance(workflow, job, checkout, item.path, new Set(), {
          includeStepEnv: true,
        });
        if (provenance) {
          refTexts.push(provenance.path);
          const provenanceRefs = parseExpressions(provenance.path).references;
          if (provenanceRefs.length > 0) {
            walk(provenanceRefs);
          } else {
            // Provenance can be a bare context path (github.event.pull_request.head.sha)
            // with no ${{ }} wrapper; parseExpressions then finds nothing and the ref
            // predicates below never see it. Synthesize a reference so the untrusted-ref
            // match runs on the provenance path itself.
            references.push({ path: provenance.path, raw: provenance.path, range: item.range });
          }
        }
        continue;
      }
      references.push(item);
    }
  };

  walk(initialRefs);
  return { references, refTexts, emptyInputRef };
}

function factorEnforcesTrustGate(factor: string, allowIssueAssociation: boolean): boolean {
  const trimmed = stripExpressionWrapper(factor);
  if (!trimmed || trimmed.startsWith("!")) return false;
  if (trimmed.startsWith("(") && trimmed.endsWith(")")) {
    return expressionEnforcesTrustGateInner(trimmed.slice(1, -1), allowIssueAssociation);
  }
  if (
    !allowIssueAssociation &&
    /\bgithub\.event\.(?:issue|pull_request)\.author_association\b/i.test(trimmed)
  ) {
    return false;
  }
  const hasAssociation =
    /^(?:github\.event\.[^&\s]*\.)?author_association\s*==\s*['"](?:OWNER|MEMBER|COLLABORATOR)['"]$/i.test(
      trimmed,
    ) || containsComparesTrustedActor(trimmed);
  const hasFixedActor =
    /^(?:github\.actor|github\.event\.sender\.login)\s*==\s*['"][A-Za-z0-9](?:[A-Za-z0-9-]{0,38})['"]$/i.test(
      trimmed,
    );
  return hasAssociation || hasFixedActor;
}

/**
 * `contains(subject, needle)` only enforces a trust gate when the value it inspects is the
 * actor. The subject decides what the predicate means: an association field or the actor
 * identity is trusted context, while event text (`github.event.comment.body`, titles, labels,
 * commit messages) is authored by whoever triggered the workflow. Matching the literals
 * anywhere in the argument list credited `contains(github.event.comment.body, 'MEMBER
 * author_association')` as a gate — a predicate written entirely out of the text the agent is
 * about be handed — so the arguments are identified instead of scanned.
 */
function containsComparesTrustedActor(call: string): boolean {
  const match = /^contains\s*\(([\s\S]*)\)$/i.exec(call);
  if (!match) return false;
  const args = splitTopLevel(match[1]!, ",");
  if (args.length !== 2) return false;
  return args.some((argument, index) => {
    if (!trustedActorContext(argument)) return false;
    // The other side must be a constant the contributor cannot influence. A reference on
    // either side makes this a comparison between two runtime values, not a gate.
    return isStaticLiteral(args[index === 0 ? 1 : 0]!);
  });
}

function trustedActorContext(value: string): boolean {
  const path = normalizeReferencePath(stripExpressionWrapper(value));
  if (!path || !/^[A-Za-z_][\w-]*(?:\.[\w-]+)*$/i.test(path)) return false;
  if (/^(?:github\.actor|github\.event\.sender\.login)$/i.test(path)) return true;
  return /^(?:github\.event\.)?[\w-]+(?:\.[\w-]+)*\.author_association$/i.test(path);
}

function isStaticLiteral(value: string): boolean {
  const text = stripExpressionWrapper(value);
  if (!text) return false;
  if (parseExpressions(text).references.length > 0) return false;
  return !/\b(?:github|inputs|env|steps|jobs|needs|secrets|matrix|vars|outputs|strategy|job|runner|action|result|environment|head_ref)\s*[.[]/i.test(
    text,
  );
}

// `github.event.pull_request['head']['sha']` and `github.event.pull_request.head.sha` are the
// same reference; gate parsing sees whichever spelling the author wrote.
function normalizeReferencePath(path: string): string {
  return path.replace(/\[\s*['"]([^'"\]]+)['"]\s*\]/g, ".$1");
}

function clauseExcludesIssueComment(factors: string[]): boolean {
  return factors.some((factor) => {
    const trimmed = stripExpressionWrapper(factor)
      .replace(/^\(+|\)+$/g, "")
      .trim();
    return /^github\.event_name\s*==\s*['"](?!issue_comment['"])[^'"]+['"]$/i.test(trimmed);
  });
}

function clauseEnforcesTrustGate(clause: string, allowIssueAssociation: boolean): boolean {
  const factors = splitTopLevel(clause, "&&");
  if (factors.length === 0) return false;
  const allowIssueInClause = allowIssueAssociation || clauseExcludesIssueComment(factors);
  return factors.some((factor) => factorEnforcesTrustGate(factor, allowIssueInClause));
}

function expressionEnforcesTrustGateInner(
  condition: string | undefined,
  allowIssueAssociation: boolean,
): boolean {
  const trimmed = stripExpressionWrapper(condition ?? "");
  if (!trimmed) return false;
  const clauses = splitTopLevel(trimmed, "||");
  return (
    clauses.length > 0 &&
    clauses.every((clause) => clauseEnforcesTrustGate(clause, allowIssueAssociation))
  );
}

function expressionEnforcesTrustGate(condition: string | undefined, triggers: Trigger[]): boolean {
  const allowIssueAssociation = !triggers.some((trigger) => trigger.event === "issue_comment");
  return expressionEnforcesTrustGateInner(condition, allowIssueAssociation);
}

function hasTrustGate(workflow: WorkflowIR, job: WorkflowJob, agent: WorkflowStep): boolean {
  return (
    expressionEnforcesTrustGate(workflow.invocation?.callerIf, workflow.triggers) ||
    expressionEnforcesTrustGate(job.if, workflow.triggers) ||
    expressionEnforcesTrustGate(agent.if, workflow.triggers) ||
    hasImplicitWriteActorGuard(agent, workflow.triggers)
  );
}

function dedupe(findings: Finding[]): Finding[] {
  const unique = new Map<string, Finding>();
  for (const finding of findings) {
    const existing = unique.get(finding.fingerprint);
    const suppressionStatusMatches = Boolean(existing?.suppressed) === Boolean(finding.suppressed);
    if (!existing || (existing.suppressed && !finding.suppressed) || suppressionStatusMatches) {
      unique.set(finding.fingerprint, finding);
    }
  }
  return [...unique.values()];
}
