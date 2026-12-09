import { isMap, isNode, isScalar, isSeq, type Node, type Pair, type YAMLMap } from "yaml";
import { parseBoundedYaml } from "./bounded-yaml.js";
import { WorkflowParseError, type ParserLimits } from "./limits.js";
import { parseExpressions } from "../expressions/index.js";
import type {
  Diagnostic,
  ExpressionReference,
  PermissionMap,
  Trigger,
  WorkflowIR,
  WorkflowJob,
  WorkflowStep,
  WorkflowCallInput,
} from "../ir/types.js";
import { rangeFromOffsets } from "./locations.js";

export { WorkflowParseError, type ParserLimits } from "./limits.js";

export function parseYamlWorkflow(
  path: string,
  source: string,
  limits: Partial<ParserLimits> = {},
): WorkflowIR {
  const document = parseBoundedYaml(source, limits);
  if (!isMap(document.contents))
    throw new WorkflowParseError("Workflow root must be a map", "invalid-root");

  const root = document.contents;
  const diagnostics: Diagnostic[] = document.warnings.map((warning) => ({
    code: "yaml-warning",
    message: warning.message,
  }));
  const triggers = parseTriggers(path, source, getPair(root, "on"));
  const permissionsResult = parsePermissions(
    path,
    source,
    nodeValue(root, "permissions"),
    "workflow",
  );
  if (permissionsResult.diagnostic) diagnostics.push(permissionsResult.diagnostic);
  const rootEnv = stringMap(nodeValue(root, "env"));
  const jobsNode = nodeValue(root, "jobs");
  const jobs: WorkflowJob[] = [];
  if (isMap(jobsNode)) {
    for (const pair of jobsNode.items) {
      const id = scalarString(pair.key);
      if (!id || !isMap(pair.value)) continue;
      jobs.push(parseJob(path, source, id, pair.value, rootEnv, diagnostics));
    }
  }
  const expressionValues = [
    ...Object.values(rootEnv),
    ...jobs.flatMap((job) => [
      ...Object.values(job.env),
      job.if ?? "",
      ...job.steps.flatMap((step) =>
        Object.values({ ...step.with, ...step.env, run: step.run ?? "", if: step.if ?? "" }),
      ),
    ]),
  ];
  const unsupportedExpressions = expressionValues.flatMap(
    (value) => parseExpressions(value).unsupported,
  );
  diagnostics.push(
    ...unsupportedExpressions.map((expression) => ({
      code: "unsupported-expression",
      message: `Unsupported GitHub expression: ${expression}`,
    })),
  );

  return {
    path,
    kind: "actions-yaml",
    triggers,
    permissions: permissionsResult.value,
    environment: scalarString(nodeValue(root, "environment")),
    env: rootEnv,
    inputs: workflowCallNames(root, "inputs"),
    workflowCallInputs: workflowCallInputs(root),
    workflowCallOutputs: workflowCallOutputs(root),
    secrets: workflowCallNames(root, "secrets"),
    jobs,
    completeness: diagnostics.some(
      (item) => item.code === "unsupported-expression" || item.code === "permissions-unreadable",
    )
      ? "partial"
      : "complete",
    diagnostics,
    source,
  };
}

function parseJob(
  path: string,
  source: string,
  id: string,
  map: YAMLMap,
  rootEnv: Record<string, string>,
  diagnostics: Diagnostic[],
): WorkflowJob {
  const jobEnv = stringMap(nodeValue(map, "env"));
  const steps: WorkflowStep[] = [];
  const stepsNode = nodeValue(map, "steps");
  if (isSeq(stepsNode)) {
    for (const node of stepsNode.items) {
      if (!isMap(node)) continue;
      steps.push(parseStep(path, source, node, [jobEnv, rootEnv]));
    }
  }
  const uses = scalarString(nodeValue(map, "uses"));
  const jobPermissions = parsePermissions(path, source, nodeValue(map, "permissions"), `job ${id}`);
  if (jobPermissions.diagnostic) diagnostics.push(jobPermissions.diagnostic);
  return {
    id,
    if: scalarString(nodeValue(map, "if")),
    permissions: jobPermissions.value,
    environment: environmentName(nodeValue(map, "environment")),
    env: stringMap(nodeValue(map, "env")),
    outputs: stringMap(nodeValue(map, "outputs")),
    secrets: secretNames(nodeValue(map, "secrets")),
    secretValues: stringMap(nodeValue(map, "secrets")),
    with: stringMap(nodeValue(map, "with")),
    steps,
    uses,
    range: nodeRange(path, source, map),
  };
}

function parseStep(
  path: string,
  source: string,
  map: YAMLMap,
  outerEnv: Record<string, string>[] = [],
): WorkflowStep {
  const uses = scalarString(nodeValue(map, "uses"));
  const run = scalarString(nodeValue(map, "run"));
  const withValues = stringMap(nodeValue(map, "with"));
  const env = stringMap(nodeValue(map, "env"));
  const expressionValues = [...Object.values(withValues), ...Object.values(env), run ?? ""];
  const expressions = expressionValues.flatMap((value) => parseExpressions(value).references);
  const declaredOutputs = stringMap(nodeValue(map, "outputs"));
  const outputs: Record<string, string> = { ...declaredOutputs };
  const expressionBindings: Record<string, ExpressionReference[]> = {};
  for (const [name, value] of Object.entries(declaredOutputs)) {
    const references = parseExpressions(value).references;
    if (references.length > 0) expressionBindings[`outputs.${name}`] = references;
  }
  // A step that writes `name=value` into $GITHUB_OUTPUT publishes an output whether or not
  // the `outputs:` block declares it, so the write itself carries the provenance.
  for (const write of collectGithubFileWrites(run, env, outerEnv)) {
    if (outputs[write.name] === undefined) outputs[write.name] = write.value;
    expressionBindings[`outputs.${write.name}`] = [
      ...(expressionBindings[`outputs.${write.name}`] ?? []),
      ...write.references,
    ];
  }
  return {
    id: scalarString(nodeValue(map, "id")),
    name: scalarString(nodeValue(map, "name")),
    kind: uses?.startsWith("./.github/workflows/")
      ? "reusable-workflow"
      : run
        ? "shell"
        : uses
          ? "action"
          : "unknown",
    uses,
    run,
    if: scalarString(nodeValue(map, "if")),
    with: withValues,
    env,
    outputs,
    expressionBindings: Object.keys(expressionBindings).length > 0 ? expressionBindings : undefined,
    expressions,
    promptExpressions: [],
    capabilities: run ? ["SHELL_CAPABILITY"] : [],
    range: nodeRange(path, source, map),
  };
}

/**
 * One `name=value` record a shell step published through a GitHub runtime file.
 * `references` are the untrusted (or agent-produced) expressions the published value
 * derives from, resolved through the step's own `env:` and the enclosing `env:` scopes.
 */
export interface GithubFileWrite {
  name: string;
  value: string;
  references: ExpressionReference[];
  file: "GITHUB_OUTPUT" | "GITHUB_ENV";
}

const GITHUB_FILE_TARGET = /(?:>>|>|tee\s+(?:-a\s+)?)+\s*["']?(?:\$\{|\$)?GITHUB_(OUTPUT|ENV)/;
const QUOTED_NAME = /["']\s*([A-Za-z_][\w-]*)\s*(?:=|<<)/g;
const HEREDOC_START = /["'(]\s*([A-Za-z_][\w-]*)<<([A-Za-z_][\w-]*)/;
const SHELL_VARIABLE = /\$(?:\{)?([A-Za-z_][\w-]*)/g;
const FILE_REDIRECT = /^(.*)\s*(?:\d?>>|>)\s*["']?([\w./+-]+)["']?\s*$/;

/**
 * Model the `$GITHUB_OUTPUT` / `$GITHUB_ENV` detour. Two spellings are recognised: the
 * assignment form (`echo "ref=$SHA" >> "$GITHUB_OUTPUT"`, `printf 'k=%s\n' "$V"`) and the
 * heredoc form (`echo "k<<EOF"` … `echo EOF`), including the `{ … } >> "$GITHUB_OUTPUT"`
 * group wrapper. A heredoc only counts when it is actually redirected into the runtime
 * file — a quoted `"NAME<<DELIM"` marker that merely co-occurs with a GITHUB_OUTPUT
 * mention (documentation text, `… | mail`) publishes nothing. A value may also arrive
 * through a file the script wrote first (`printf '%s' "$V" > plan.txt` then
 * `cat plan.txt >> "$GITHUB_OUTPUT"`).
 */
export function collectGithubFileWrites(
  run: string | undefined,
  stepEnv: Record<string, string> = {},
  outerEnv: Record<string, string>[] = [],
  file: "GITHUB_OUTPUT" | "GITHUB_ENV" = "GITHUB_OUTPUT",
): GithubFileWrite[] {
  if (!run) return [];
  const lines = run.split("\n");
  const chain = [stepEnv, ...outerEnv];
  const resolve = (text: string): ExpressionReference[] => {
    const references: ExpressionReference[] = [...parseExpressions(text).references];
    for (const match of text.matchAll(SHELL_VARIABLE)) {
      const name = match[1]!;
      const value = chain.map((scope) => scope[name]).find((item) => item !== undefined);
      if (value === undefined) continue;
      references.push(...parseExpressions(value).references);
    }
    return references;
  };
  // Files this script wrote earlier in the same run: `printf '%s' "$V" > plan.txt`.
  const fileReferences = new Map<string, ExpressionReference[]>();
  for (const line of lines) {
    const redirect = FILE_REDIRECT.exec(line);
    if (!redirect) continue;
    const target = redirect[2]!.split("/").pop()!;
    if (/^GITHUB_(OUTPUT|ENV)$/.test(target)) continue;
    if (!/\.\w+$/.test(target)) continue;
    fileReferences.set(
      target,
      (fileReferences.get(target) ?? []).concat(resolve(redirect[1] ?? "")),
    );
  }
  const withFiles = (text: string): ExpressionReference[] => {
    const references = resolve(text);
    for (const [name, extras] of fileReferences) {
      if (!new RegExp(`(^|[^\\w.-])${escapeRegExp(name)}([^\\w.-]|$)`).test(text)) continue;
      references.push(...extras);
    }
    return references;
  };

  const writes: GithubFileWrite[] = [];
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index] ?? "";
    const heredoc = HEREDOC_START.exec(line);
    if (heredoc) {
      const delimiter = heredoc[2]!;
      const body: string[] = [];
      let cursor = index + 1;
      let closed = false;
      while (cursor < lines.length) {
        if (isHeredocEnd(lines[cursor] ?? "", delimiter)) {
          cursor += 1;
          closed = true;
          break;
        }
        body.push(lines[cursor] ?? "");
        cursor += 1;
      }
      if (!closed) {
        // An unterminated heredoc swallows the rest of the script; nothing is published.
        index = lines.length - 1;
        continue;
      }
      if (heredocFeedsGithubFile(lines, index, cursor - 1, file)) {
        index = cursor - 1;
        const text = body.join("\n");
        const references = withFiles(text);
        if (references.length > 0)
          writes.push({ name: heredoc[1]!, value: text, references, file });
        continue;
      }
      // The marker is not redirected into the runtime file: `echo "NAME<<DELIM"` is an
      // ordinary command that prints the marker (documentation text, a pipe to `mail`,
      // …). Fall through and let the following lines be scanned as ordinary script
      // instead of swallowing them as a heredoc body.
    }
    const target = GITHUB_FILE_TARGET.exec(line);
    if (!target || `GITHUB_${target[1]!.toUpperCase()}` !== file) continue;
    const command = line.slice(0, target.index);
    const references = withFiles(command);
    if (references.length === 0) continue;
    for (const name of new Set([...command.matchAll(QUOTED_NAME)].map((match) => match[1]!)))
      writes.push({ name, value: command.trim(), references, file });
  }
  return writes;
}

function parseTriggers(path: string, source: string, pair: Pair | undefined): Trigger[] {
  if (!pair) return [];
  const value = pair.value as Node | null;
  if (isScalar(value))
    return [{ event: String(value.value), range: nodeRange(path, source, value) }];
  if (isSeq(value)) {
    return value.items.flatMap((item) =>
      isScalar(item) ? [{ event: String(item.value), range: nodeRange(path, source, item) }] : [],
    );
  }
  if (isMap(value)) {
    return value.items.flatMap((item) => {
      const event = scalarString(item.key);
      const range = isNode(item.key) ? nodeRange(path, source, item.key) : undefined;
      const configuration = isNode(item.value) ? item.value.toJSON() : item.value;
      return event ? [{ event, configuration, range }] : [];
    });
  }
  return [];
}

/**
 * A permissions map the parser cannot read completely is UNKNOWN, not empty. Returning
 * `{}` here reads as "least privilege", which would let every write scope hidden behind a
 * YAML merge key, an alias or an expression value slip past AF005 and the AF003/AF008
 * privilege predicates. Unreadable therefore fails closed and says so.
 */
interface ParsedPermissions {
  value: PermissionMap | undefined;
  diagnostic?: Diagnostic | undefined;
}

const PERMISSION_LEVELS = new Set(["read", "write", "none"]);
const MERGE_KEY = "<<";
const MAX_MERGE_DEPTH = 10;

type ExpandedPermissions = { ok: true; value: PermissionMap } | { ok: false; reason: string };

function parsePermissions(
  path: string,
  source: string,
  node: Node | null | undefined,
  scope: string,
): ParsedPermissions {
  if (node === undefined || node === null) return { value: undefined };
  if (isScalar(node)) {
    // `permissions:` with no value parses as a null (or empty) scalar. GitHub treats
    // that shape as absent, so it must not become a permissions-unreadable
    // diagnostic — that flips a zero-finding scan to exit 2 on upgrade.
    const value = scalarString(node);
    if (value === undefined || value.trim() === "") return { value: undefined };
    const trimmed = value.trim();
    if (trimmed === "read-all" || trimmed === "write-all") return { value: trimmed };
    return unreadablePermissions(
      path,
      source,
      node,
      scope,
      `value "${trimmed}" is not read-all or write-all`,
    );
  }
  if (!isMap(node))
    return unreadablePermissions(path, source, node, scope, "permissions is not a mapping");
  const expanded = expandPermissionMap(node, new Set(), 0);
  if (!expanded.ok) return unreadablePermissions(path, source, node, scope, expanded.reason);
  return { value: expanded.value };
}

function expandPermissionMap(
  node: YAMLMap,
  seen: Set<unknown>,
  depth: number,
): ExpandedPermissions {
  if (depth > MAX_MERGE_DEPTH)
    return { ok: false, reason: `merge key nesting exceeds ${MAX_MERGE_DEPTH} levels` };
  if (seen.has(node)) return { ok: false, reason: "merge key is recursive" };
  seen.add(node);
  const merged: Record<string, "read" | "write" | "none"> = {};
  const explicit: Record<string, "read" | "write" | "none"> = {};
  for (const pair of node.items) {
    // yaml@2.x leaves `<<` an ordinary key in both the AST and toJS(), so merge
    // keys have to be expanded here rather than trusted to the library.
    if (scalarString(pair.key) === MERGE_KEY) {
      for (const item of mergeKeySources(pair.value)) {
        if (!isMap(item))
          return { ok: false, reason: "merge key does not resolve to permission mappings" };
        const nested = expandPermissionMap(item, seen, depth + 1);
        if (!nested.ok) return nested;
        if (typeof nested.value === "string")
          return { ok: false, reason: "merged permission preset is not a scope mapping" };
        for (const [key, value] of Object.entries(nested.value))
          if (!(key in merged)) merged[key] = value;
      }
      continue;
    }
    const key = scalarString(pair.key);
    if (!key) return { ok: false, reason: "permission key is not a scalar" };
    const value = scalarString(pair.value);
    if (value === undefined)
      return { ok: false, reason: `permission "${key}" does not have a scalar value` };
    if (!PERMISSION_LEVELS.has(value))
      return {
        ok: false,
        reason: `permission "${key}" has value "${value}" which is not read, write or none`,
      };
    // An explicit key always overrides a merged preset.
    explicit[key] = value as "read" | "write" | "none";
  }
  return { ok: true, value: { ...merged, ...explicit } };
}

/** Both `<<: *preset` and `<<: [*a, *b]` resolve to one or more mapping nodes. */
function mergeKeySources(value: unknown): unknown[] {
  return isSeq(value) ? value.items : [value];
}

function unreadablePermissions(
  path: string,
  source: string,
  node: Node,
  scope: string,
  reason: string,
): ParsedPermissions {
  return {
    value: undefined,
    diagnostic: {
      code: "permissions-unreadable",
      message: `Permission map for ${scope} cannot be read (${reason}); scopes are treated as unknown, not as least privilege`,
      range: nodeRange(path, source, node),
    },
  };
}

/** A heredoc terminator may itself be echoed (`echo EOF`, `echo "EOF" >> "$GITHUB_OUTPUT"`). */
function isHeredocEnd(line: string, delimiter: string): boolean {
  const withoutRedirect = line.replace(/\s*(?:\d?>>|>)\s*\S+\s*$/, "").trim();
  const withoutEcho = withoutRedirect.replace(/^echo\s+/, "").trim();
  const unquoted = withoutEcho.replace(/^["']|["']$/g, "");
  return withoutRedirect === delimiter || unquoted === delimiter;
}

/**
 * A `NAME<<DELIM` heredoc publishes into `$GITHUB_OUTPUT`/`$GITHUB_ENV` only when the
 * heredoc is actually redirected there: either on its own line (`echo "k<<EOF" >>
 * "$GITHUB_OUTPUT"`) or as a `{ … }` group whose closing brace carries the redirect.
 * A quoted marker that merely co-occurs with a GITHUB_OUTPUT mention publishes nothing.
 */
function heredocFeedsGithubFile(
  lines: string[],
  startIndex: number,
  endIndex: number,
  file: "GITHUB_OUTPUT" | "GITHUB_ENV",
): boolean {
  const feeds = (line: string): boolean => {
    const match = GITHUB_FILE_TARGET.exec(line);
    return match !== null && `GITHUB_${match[1]!.toUpperCase()}` === file;
  };
  if (feeds(lines[startIndex] ?? "")) return true;
  const closing = lines[endIndex + 1] ?? "";
  if (!closing.includes("}") || !feeds(closing)) return false;
  // The group close only counts when the group actually opens: the marker line itself
  // (`{ echo 'k<<EOF'`) or the nearest non-blank line before it must carry the `{`.
  if ((lines[startIndex] ?? "").includes("{")) return true;
  for (let i = startIndex - 1; i >= 0; i -= 1) {
    const candidate = (lines[i] ?? "").trim();
    if (candidate.length === 0) continue;
    return candidate.includes("{");
  }
  return false;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function getPair(map: YAMLMap, key: string): Pair | undefined {
  return map.items.find((pair) => scalarString(pair.key) === key);
}

function nodeValue(map: YAMLMap, key: string): Node | null | undefined {
  return getPair(map, key)?.value as Node | null | undefined;
}

function scalarString(node: unknown): string | undefined {
  if (!isScalar(node)) return undefined;
  if (node.value === null || node.value === undefined) return undefined;
  return String(node.value);
}

function stringMap(node: Node | null | undefined): Record<string, string> {
  if (!isMap(node)) return {};
  return Object.fromEntries(
    node.items.flatMap((pair) => {
      const key = scalarString(pair.key);
      const value = scalarString(pair.value);
      return key && value !== undefined ? [[key, value]] : [];
    }),
  );
}

function secretNames(node: Node | null | undefined): string[] {
  if (isScalar(node) && node.value === "inherit") return ["*"];
  return Object.keys(stringMap(node));
}

function environmentName(node: Node | null | undefined): string | undefined {
  if (isScalar(node)) return scalarString(node);
  if (isMap(node)) return scalarString(nodeValue(node, "name"));
  return undefined;
}

function workflowCallNames(root: YAMLMap, key: "inputs" | "secrets"): string[] {
  const on = nodeValue(root, "on");
  if (!isMap(on)) return [];
  const call = nodeValue(on, "workflow_call");
  if (!isMap(call)) return [];
  const values = nodeValue(call, key);
  if (!isMap(values)) return [];
  return values.items.flatMap((pair) => (scalarString(pair.key) ? [scalarString(pair.key)!] : []));
}

function workflowCallInputs(root: YAMLMap): Record<string, WorkflowCallInput> {
  const on = nodeValue(root, "on");
  if (!isMap(on)) return {};
  const call = nodeValue(on, "workflow_call");
  if (!isMap(call)) return {};
  const inputs = nodeValue(call, "inputs");
  if (!isMap(inputs)) return {};
  return Object.fromEntries(
    inputs.items.flatMap((pair) => {
      const name = scalarString(pair.key);
      if (!name || !isMap(pair.value)) return [];
      const defaultValue = scalarString(nodeValue(pair.value, "default"));
      return [[name, defaultValue === undefined ? {} : { default: defaultValue }]];
    }),
  );
}

function workflowCallOutputs(root: YAMLMap): Record<string, string> {
  const on = nodeValue(root, "on");
  if (!isMap(on)) return {};
  const call = nodeValue(on, "workflow_call");
  if (!isMap(call)) return {};
  const outputs = nodeValue(call, "outputs");
  if (!isMap(outputs)) return {};
  return Object.fromEntries(
    outputs.items.flatMap((pair) => {
      const name = scalarString(pair.key);
      if (!name || !isMap(pair.value)) return [];
      const value = scalarString(nodeValue(pair.value, "value"));
      return value === undefined ? [] : [[name, value]];
    }),
  );
}

function nodeRange(path: string, source: string, node: Node): ReturnType<typeof rangeFromOffsets> {
  const range = node.range;
  return rangeFromOffsets(path, source, range?.[0] ?? 0, range?.[1] ?? range?.[0] ?? 0);
}
