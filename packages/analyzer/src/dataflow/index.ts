import { parseExpressions, taintForReference } from "../expressions/index.js";
import { collectGithubFileWrites } from "../parse/yaml.js";
import type {
  ExpressionReference,
  TaintLabel,
  TracePoint,
  WorkflowIR,
  WorkflowJob,
  WorkflowStep,
} from "../ir/types.js";

export interface TaintPath {
  label: TaintLabel;
  source: string;
  sink: string;
  trace: TracePoint[];
}

export function promptTaintPaths(
  workflow: WorkflowIR,
  job: WorkflowJob,
  step: WorkflowStep,
): TaintPath[] {
  return step.promptExpressions.flatMap((reference) => {
    const resolved = resolveTaint(workflow, job, step, reference.path, new Set());
    if (!resolved) return [];
    return [
      {
        label: resolved.label,
        source: resolved.source,
        sink: `${step.id ?? step.name ?? step.uses ?? "agent"}.prompt`,
        trace: [
          { label: resolved.label, description: resolved.source, range: step.range },
          { label: resolved.label, description: reference.path, range: step.range },
          {
            label: resolved.label,
            description: `step.${step.id ?? "agent"}.with.prompt`,
            range: step.range,
          },
        ],
      },
    ];
  });
}

function resolveTaint(
  workflow: WorkflowIR,
  job: WorkflowJob,
  step: WorkflowStep,
  path: string,
  visited: Set<string>,
): { label: TaintLabel; source: string } | undefined {
  // A mapped workflow_call input is the caller's expression, so follow the mapping before
  // the path's own root is classified: `inputs.prompt` is only operator input when the
  // caller never supplied it.
  const invocationInput = /^inputs\.([^.]+)$/.exec(path)?.[1];
  if (invocationInput && workflow.invocation?.inputs[invocationInput] !== undefined) {
    if (!visited.has(path)) {
      visited.add(path);
      for (const reference of workflow.invocation.inputReferences[invocationInput] ?? []) {
        const result = resolveTaint(workflow, job, step, reference.path, visited);
        if (result) return result;
      }
    }
    return undefined;
  }
  const direct = taintForReference(path);
  if (direct) {
    // Only a verified dispatch context makes these operator inputs. Ignore them
    // during traversal so a separate public source in the same binding still reaches the sink.
    if (
      direct === "WORKFLOW_DISPATCH_INPUT" &&
      workflow.triggers.some(({ event }) => event === "workflow_dispatch") &&
      (path.startsWith("github.event.inputs.") ||
        !workflow.triggers.some(({ event }) => event === "workflow_call"))
    ) {
      return undefined;
    }
    return { label: direct, source: path };
  }
  if (isOutputReference(path)) {
    const provenance = resolveOutputProvenance(workflow, job, step, path, new Set(), {
      includeStepEnv: true,
    });
    if (provenance) return { label: provenance.label, source: provenance.path };
    return undefined;
  }
  if (!path.startsWith("env.") || visited.has(path)) return undefined;
  visited.add(path);
  const name = path.slice(4);
  const value = step.env[name] ?? job.env[name] ?? workflow.env[name];
  if (value) {
    for (const reference of expressionReferences(step, `env.${name}`, value)) {
      const result = resolveTaint(workflow, job, step, reference.path, visited);
      if (result) return result;
    }
  }
  for (const reference of githubEnvExports(workflow, job, step).get(name) ?? []) {
    const result = resolveTaint(workflow, job, step, reference.path, visited);
    if (result) return result;
  }
  return undefined;
}

export function agentOutputShellPath(
  workflow: WorkflowIR,
  job: WorkflowJob,
  shell: WorkflowStep,
): TaintPath | undefined {
  const candidates = [
    ...expressionReferences(shell, "run", shell.run ?? "").map((item) => item.path),
    // A script reads an environment binding through the process environment (`$PLAN`,
    // `bash -c "$PLAN"`), which produces no `${{ }}` reference at all.
    ...shellVariablePaths(workflow, job, shell),
  ];
  for (const path of candidates) {
    // AF002 is specifically about *agent* output reaching a shell. Untrusted event text
    // interpolated into `run:` is AF001-shaped, not AF002-shaped, so a non-agent label
    // must not be reported here.
    const provenance = resolveOutputProvenance(workflow, job, shell, path, new Set(), {
      includeStepEnv: true,
    });
    const reference = provenance?.label === "AGENT_OUTPUT" ? provenance.path : undefined;
    if (reference)
      return {
        label: "AGENT_OUTPUT",
        source: reference,
        sink: `run at line ${shell.range.start.line}`,
        trace: [
          { label: "AGENT_OUTPUT", description: reference },
          { label: "AGENT_OUTPUT", description: "shell.run", range: shell.range },
        ],
      };
  }
  return undefined;
}

export interface OutputProvenance {
  path: string;
  label: TaintLabel;
}

export interface ProvenanceOptions {
  includeStepEnv: boolean;
}

/** `steps.x.outputs`, `steps.x.outputs.field`, `steps.x.outputs.field.0`, `needs.x.outputs.f`. */
export function isOutputReference(path: string): boolean {
  return /^(?:steps|jobs|needs)\.[^.]+\.outputs(?:\.[^.]+)*$/.test(path);
}

export function resolveOutputProvenance(
  workflow: WorkflowIR,
  job: WorkflowJob,
  step: WorkflowStep,
  path: string,
  visited: Set<string>,
  options: ProvenanceOptions,
): OutputProvenance | undefined {
  if (visited.has(path)) return undefined;
  visited.add(path);
  // Follow a mapped workflow_call input before classifying the path's own root: the
  // caller's expression is the real source, and `inputs.x` on its own is operator input.
  const invocationInput = /^inputs\.([^.]+)$/.exec(path)?.[1];
  if (invocationInput) {
    for (const reference of workflow.invocation?.inputReferences[invocationInput] ?? []) {
      const resolved = resolveOutputProvenance(
        workflow,
        job,
        step,
        reference.path,
        visited,
        options,
      );
      if (resolved) return resolved;
    }
  }
  const direct = taintForReference(path);
  if (direct) return { path, label: direct };
  // Anchored: output names carry no dots, so a trailing garbage segment
  // (`steps.x.outputs.plan.evil`) must not resolve as the field before it. An
  // index-qualified read (`...field.0`) stays accepted per isOutputReference.
  const stepMatch = /^steps\.([^.]+)\.outputs(?:\.([^.]+))?(?:\.\d+)?$/.exec(path);
  if (stepMatch) {
    const producer = job.steps.find((candidate) => candidate.id === stepMatch[1]);
    // A recognised agent step publishes agent output; what the agent consumed is not
    // part of this question. See notes: provenance-gating this is an AF001 precision
    // decision, not a dataflow fact, and rules.test.ts pins the current semantics.
    if (producer?.kind === "agent") return { path, label: "AGENT_OUTPUT" };
    if (producer) {
      const field = stepMatch[2];
      // `toJSON(steps.ai.outputs)` and whole-map reads carry every output at once.
      if (field === undefined) return undefined;
      const output = producer.outputs[field];
      const references = expressionReferences(producer, `outputs.${field}`, output ?? "");
      for (const reference of references) {
        const resolved = resolveOutputProvenance(
          workflow,
          job,
          producer,
          reference.path,
          visited,
          options,
        );
        if (resolved) return resolved;
      }
    }
  }
  const crossJob = /^(?:needs|jobs)\.([^.]+)\.outputs(?:\.([^.]+))?$/.exec(path);
  if (crossJob) {
    const producer = workflow.jobs.find((candidate) => candidate.id === crossJob[1]);
    const field = crossJob[2];
    if (field !== undefined && (producer?.reusableOutputSources?.[field]?.length ?? 0) > 0)
      return { path, label: "AGENT_OUTPUT" };
    const output = producer && field !== undefined ? producer.outputs[field] : undefined;
    for (const reference of parseExpressions(output ?? "").references) {
      const resolved = resolveOutputProvenance(
        workflow,
        producer ?? job,
        step,
        reference.path,
        visited,
        { ...options, includeStepEnv: false },
      );
      if (resolved) return resolved;
    }
  }
  if (path.startsWith("env.")) {
    const name = path.slice(4);
    const value =
      (options.includeStepEnv ? step.env[name] : undefined) ?? job.env[name] ?? workflow.env[name];
    const references = [
      ...(value ? expressionReferences(step, `env.${name}`, value) : []),
      ...(options.includeStepEnv ? (githubEnvExports(workflow, job, step).get(name) ?? []) : []),
    ];
    for (const reference of references) {
      const resolved = resolveOutputProvenance(
        workflow,
        job,
        step,
        reference.path,
        visited,
        options,
      );
      if (resolved) return resolved;
    }
  }
  return undefined;
}

/** `$NAME` \/ `${NAME}` bindings a script consumes from the process environment. */
function shellVariablePaths(workflow: WorkflowIR, job: WorkflowJob, shell: WorkflowStep): string[] {
  const script = stripNonInterpolatingSpans(shell.run ?? "");
  const names = new Set(
    [...script.matchAll(/(?<!\\)\$(?:\{)?([A-Za-z_][\w-]*)/g)].map((match) => match[1]!),
  );
  const exports = new Set(githubEnvExports(workflow, job, shell).keys());
  return [...names]
    .filter(
      (name) =>
        shell.env[name] !== undefined ||
        job.env[name] !== undefined ||
        workflow.env[name] !== undefined ||
        exports.has(name),
    )
    .map((name) => `env.${name}`);
}

/**
 * Reduce a script body to the positions where `$NAME` would actually interpolate:
 * single-quoted spans are literal (nothing expands inside them), `\$` is an escaped
 * dollar, and an unquoted `#` starts a comment that runs to end of line. `$NAME` inside
 * double quotes and bare `$NAME` survive — those are genuine interpolation positions,
 * and the over-approximation stays there. A `#` inside quotes is literal, so quote
 * state is tracked before the comment test.
 */
function stripNonInterpolatingSpans(script: string): string {
  let out = "";
  let single = false;
  let double = false;
  for (let i = 0; i < script.length; i += 1) {
    const ch = script[i]!;
    if (single) {
      // Inside single quotes every character is literal, backslash included.
      if (ch === "'") single = false;
      continue;
    }
    if (ch === "'") {
      single = true;
      continue;
    }
    if (ch === "\\" && script[i + 1] === "$") {
      out += "\\$"; // keep the escape so the name scan skips `\$NAME`
      i += 1;
      continue;
    }
    if (double) {
      if (ch === '"') double = false;
      out += ch;
      continue;
    }
    if (ch === '"') {
      double = true;
      out += ch;
      continue;
    }
    if (ch === "#" && (out.length === 0 || /\s/.test(out[out.length - 1]!))) {
      // Comment start: a `#` only begins one at the start of a word, and quote state
      // above guarantees we are not inside quotes here.
      while (i < script.length && script[i] !== "\n") i += 1;
      i -= 1;
      continue;
    }
    out += ch;
  }
  return out;
}

/**
 * `name=value` a step exported into `$GITHUB_ENV` **before** the consuming step ran.
 * GitHub publishes those into the environment of every later step in the job, so they
 * resolve exactly like a declared `env:` binding even though no `env:` key names them.
 * Two position facts keep this honest: an export only reaches steps after its producer,
 * and a step that declares the same name in its own `env:` shadows the export (the step
 * binding wins at runtime), so the export must not taint it.
 */
function githubEnvExports(
  workflow: WorkflowIR,
  job: WorkflowJob,
  consumer?: WorkflowStep,
): Map<string, ExpressionReference[]> {
  const exports = new Map<string, ExpressionReference[]>();
  const outer = [job.env, workflow.env];
  const limit = consumer === undefined ? job.steps.length : stepPosition(job, consumer);
  for (const step of job.steps.slice(0, limit)) {
    for (const write of collectGithubFileWrites(step.run, step.env, outer, "GITHUB_ENV")) {
      if (consumer?.env[write.name] !== undefined) continue; // shadowed by the consumer's env
      exports.set(write.name, (exports.get(write.name) ?? []).concat(write.references));
    }
    outer.unshift(step.env);
  }
  return exports;
}

/**
 * Index of `step` within `job.steps`. Identity first; a decorated copy of the step (the
 * provider registry rewraps agent steps) falls back to source range. When neither
 * matches — a step from another job, say — every export counts, which is the old
 * position-blind behaviour and fails closed.
 */
function stepPosition(job: WorkflowJob, step: WorkflowStep): number {
  const exact = job.steps.indexOf(step);
  if (exact >= 0) return exact;
  const byRange = job.steps.findIndex(
    (candidate) =>
      candidate.range.path === step.range.path &&
      candidate.range.start.line === step.range.start.line &&
      candidate.range.end.line === step.range.end.line,
  );
  return byRange >= 0 ? byRange : job.steps.length;
}

function expressionReferences(
  step: WorkflowStep,
  key: string,
  value: string,
): ReturnType<typeof parseExpressions>["references"] {
  return step.expressionBindings?.[key] ?? parseExpressions(value).references;
}
