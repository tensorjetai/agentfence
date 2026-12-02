import { createHash } from "node:crypto";
import { isSuppressed, type AgentFencePolicy } from "@agentfence/policy";
import { agentOutputShellPath, promptTaintPaths } from "../dataflow/index.js";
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

const publicEvents = new Set([
  "issues",
  "issue_comment",
  "pull_request",
  "pull_request_target",
  "pull_request_review",
  "pull_request_review_comment",
  "discussion",
  "discussion_comment",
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
        // Dispatch and `workflow_call` inputs are supplied by an actor who already holds permission
        // to start this run: `workflow_dispatch` needs write access and `workflow_call` needs a
        // caller in the same repository or organisation. That actor can already choose what the job
        // executes, so the input is not an attacker-controlled boundary and does not belong in the
        // taint rules. The label is kept so it still shows in a trace alongside a real source.
        if (path.label === "WORKFLOW_DISPATCH_INPUT") continue;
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
      if (excessivePermissions(permissions)) {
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
    for (const checkout of job.steps.filter((step) => step.uses?.startsWith("actions/checkout@"))) {
      const { references: refExpressions, refTexts } = resolveCheckoutRef(workflow, job, checkout);
      const untrustedRefExpr = refExpressions.some(
        (item) =>
          /pull_request\.head|head_ref|workflow_run\.head_|merge_commit_sha/.test(item.path) ||
          (refTexts.some((text) => /refs\/pull\//i.test(text)) &&
            /(?:pull_request|issue)\.number/.test(item.path)),
      );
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
      const privilegedTriggerContext = workflow.triggers.some(
        (trigger) => trigger.event === "pull_request_target" || trigger.event === "workflow_run",
      );
      // A fail-closed actor gate on the job (or inherited from the caller of a reusable
      // workflow) removes the external-contributor reachability that makes a
      // contributor ref checkout dangerous. Without this, AF003 reports the hardened
      // pattern: `pull_request_target` gated on `author_association` with
      // `persist-credentials: false`, which is the recommended mitigation, not the defect.
      const jobTrustGate =
        expressionEnforcesTrustGate(workflow.invocation?.callerIf, workflow.triggers) ||
        expressionEnforcesTrustGate(job.if, workflow.triggers);
      const untrusted = privilegedTriggerContext && !jobTrustGate && untrustedRefExpr;
      if (untrusted && (hasWritePrivilege(permissions) || jobSecrets)) {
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
    if (lastAgentIndex >= 0 && persistsWritableCredential(permissions)) {
      for (const checkoutStep of job.steps.slice(0, lastAgentIndex)) {
        if (
          checkoutStep.uses?.startsWith("actions/checkout@") &&
          persistsWorkflowCredential(checkoutStep)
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

// An omitted `permissions:` key is not a restriction: GitHub falls back to the repository
// default, which for most repositories is read/write on the workflow credential. Treating
// "unspecified" as "unprivileged" would silence AF005 and AF008 on exactly the repositories that
// have declared nothing and therefore hold the broadest token.
function excessivePermissions(permissions: PermissionMap | undefined): boolean {
  if (permissions === undefined) return true;
  if (permissions === "write-all") return true;
  if (permissions === "read-all") return false;
  return Object.entries(permissions).some(
    ([scope, value]) => value === "write" && isPrivilegeScope(scope),
  );
}

// AF008 is about the credential actions/checkout writes to the runner's git config. A token whose
// only write scope is id-token/copilot-requests cannot modify the repository, so persisting it is
// hygiene, not an escalation path.
function persistsWritableCredential(permissions: PermissionMap | undefined): boolean {
  if (permissions === undefined) return true;
  if (permissions === "write-all") return true;
  if (permissions === "read-all") return false;
  return Object.entries(permissions).some(
    ([scope, value]) => value === "write" && isPrivilegeScope(scope),
  );
}

// AF008 predicate: actions/checkout defaults to persist-credentials: true, which writes
// the workflow credential into the runner's git config. Only an explicit false disables
// it; an absent or non-false value is treated as persisting.
function persistsWorkflowCredential(step: WorkflowStep): boolean {
  const value = step.with["persist-credentials"];
  if (value === undefined) return true;
  const normalized = value.trim().toLowerCase();
  return !["false", "'false'", '"false"', "\${{ false }}"].includes(normalized);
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

function splitTopLevelBoolean(condition: string, operator: "||" | "&&"): string[] {
  const parts: string[] = [];
  let depth = 0;
  let quote: string | undefined;
  let start = 0;
  for (let i = 0; i < condition.length; i += 1) {
    const ch = condition[i]!;
    if (quote !== undefined) {
      if (ch === "\\") i += 1;
      else if (ch === quote) quote = undefined;
      continue;
    }
    if (ch === "'" || ch === '"') quote = ch;
    else if (ch === "(") depth += 1;
    else if (ch === ")") depth = Math.max(0, depth - 1);
    else if (depth === 0 && ch === operator[0] && condition[i + 1] === operator[1]) {
      parts.push(condition.slice(start, i).trim());
      i += 1;
      start = i + 1;
    }
  }
  parts.push(condition.slice(start).trim());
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
    ) ||
    /^contains\([^)]*(?:OWNER|MEMBER|COLLABORATOR)[^)]*author_association[^)]*\)$/i.test(trimmed);
  const hasFixedActor =
    /^(?:github\.actor|github\.event\.sender\.login)\s*==\s*['"][A-Za-z0-9](?:[A-Za-z0-9-]{0,38})['"]$/i.test(
      trimmed,
    );
  return hasAssociation || hasFixedActor;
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
  const factors = splitTopLevelBoolean(clause, "&&");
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
  const clauses = splitTopLevelBoolean(trimmed, "||");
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
