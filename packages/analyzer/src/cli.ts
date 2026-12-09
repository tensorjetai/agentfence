import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { lstat, open, readdir, realpath } from "node:fs/promises";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { parsePolicy } from "@agentfence/policy";
import { resolveReusableWorkflows } from "./reusable/index.js";
import { ruleExplanation } from "./rules/index.js";
import { scanPreparedWorkflow, scanWorkflow } from "./scan.js";
import type { Finding, Severity, WorkflowIR } from "./ir/types.js";
import { prepareWorkflowDependencies } from "./prepare.js";

const MAX_DISCOVERY_DEPTH = 24;
const MAX_DISCOVERED_FILES = 2_000;
const MAX_INPUT_BYTES = 1_000_000;
const MAX_REPOSITORY_BYTES = 10_000_000;
const MAX_PREPARED_WORKFLOWS = 2_000;
const POLICY_PATH = ".agentfence.yml";
const SCANNER_VERSION = "0.1.10";
const RULES_PAGE_URL = "https://agentfence.tensorjetai.com/rules/";

/** Printed by the binary when invoked with no arguments, instead of scanning. */
export const USAGE_HINT = `AgentFence — guardrails for AI agents running in GitHub Actions.

Scan this repository for prompt-injection and prompt-to-script paths:
  npx agentfence-cli --format text .

Rule reference (AF001–AF008): ${RULES_PAGE_URL}
`;

/** SARIF rule metadata: level + full description per rule, linked to the rules page. */
const RULE_SARIF_DOCS: Record<string, { level: "error" | "warning"; full: string }> = {
  AF001: {
    level: "error",
    full: "Untrusted event or repository data (issue, pull-request, or comment bodies) reaches a privileged agent prompt, including paths laundered through env: bindings or step outputs. Add a trust gate and split read and write jobs.",
  },
  AF002: {
    level: "error",
    full: "Free-form agent output is interpolated into shell execution (run: steps), turning model text into executable commands. Validate structured output and map allowlisted commands.",
  },
  AF003: {
    level: "error",
    full: "A contributor-controlled checkout ref runs in a privileged job (pull_request_target or workflow_run) without an actor gate, with write scopes or secrets available. Analyze the base revision in an unprivileged job.",
  },
  AF004: {
    level: "error",
    full: "A public event trigger can start a privileged agent without a static trust gate. Provider overrides that allow non-writers or bots keep the finding active. Add a fail-closed trust predicate.",
  },
  AF005: {
    level: "error",
    full: "An agent job receives broader repository write permissions than least privilege requires. Grant only the permissions the job needs.",
  },
  AF006: {
    level: "error",
    full: "Secrets are available where attacker-controlled data can influence agent behavior. Move credential use to a separate approved stage.",
  },
  AF007: {
    level: "warning",
    full: "MCP or agent configuration runs unpinned server packages or images, cleartext endpoints, embedded credentials, or grants broad tool approvals. Pin reviewed packages, use HTTPS, and narrow approvals.",
  },
  AF008: {
    level: "error",
    full: "actions/checkout persists the workflow credential to disk where later code can read it. Set persist-credentials: false and pass only the scoped credential each step needs.",
  },
};

function sarifRuleMetadata(): Array<Record<string, unknown>> {
  return Object.entries(RULE_SARIF_DOCS).map(([id, doc]) => ({
    id,
    shortDescription: { text: ruleExplanation(id as Parameters<typeof ruleExplanation>[0]) },
    fullDescription: { text: doc.full },
    helpUri: `${RULES_PAGE_URL}#${id.toLowerCase()}`,
    defaultConfiguration: { level: doc.level },
  }));
}

const severityRank: Record<Severity, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

export type LocalScanDiagnostic = { path: string; code: string; message: string };

export interface LocalScanInputDigest {
  path: string;
  sha256: string;
  bytes: number;
}

export interface LocalScanReport {
  findings: Finding[];
  diagnostics: LocalScanDiagnostic[];
  instructionPaths: string[];
  completeness: "complete" | "partial";
  blockingSeverity: Severity;
  inputs: {
    targetPaths: string[];
    policy: { path: string; present: boolean; sha256: string | null };
    scannedFiles: LocalScanInputDigest[];
  };
}

type Diagnostic = LocalScanDiagnostic;
type ScanInputs = Map<string, { digest: LocalScanInputDigest; source: string }>;

/** Local, read-only analysis. Exit 1 means findings; exit 2 means incomplete usage/analysis. */
export async function runCli(
  args: string[],
  cwd = process.cwd(),
): Promise<{ exitCode: number; output: string }> {
  if (args.includes("--version")) return { exitCode: 0, output: `${SCANNER_VERSION}\n` };
  if (args.includes("--help")) {
    return {
      exitCode: 0,
      output:
        "Usage: agentfence [--format text|sarif|json] [path ...]\n" +
        "Scans GitHub Actions workflows, agent configs, and MCP files for\n" +
        "prompt-injection paths (AF001–AF008). Default format: text.\n" +
        "Without paths, discovers workflows under .github/workflows.\n" +
        `Docs: ${RULES_PAGE_URL}\n`,
    };
  }
  let format = "text";
  const paths: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--format") format = args[++i] ?? "";
    else if (arg.startsWith("-")) return { exitCode: 2, output: `Unknown option: ${arg}\n` };
    else paths.push(arg);
  }
  if (!["json", "sarif", "text"].includes(format)) {
    return { exitCode: 2, output: "Specify --format json, sarif, or text.\n" };
  }

  const report = await analyzeLocalPaths(paths, cwd);
  return {
    exitCode: scanExitCode(report),
    output:
      format === "text"
        ? renderTextReport(report.findings, report.diagnostics)
        : format === "sarif"
          ? formatScanSarif(report)
          : `${JSON.stringify(
              {
                findings: report.findings,
                diagnostics: report.diagnostics,
                instructionPaths: report.instructionPaths,
                completeness: report.completeness,
              },
              null,
              2,
            )}\n`,
  };
}

export async function analyzeLocalPaths(
  paths: readonly string[],
  cwd = process.cwd(),
): Promise<LocalScanReport> {
  const root = await realpath(resolve(cwd)).catch(() => resolve(cwd));
  const rootReal = root;
  const diagnostics: Diagnostic[] = [];
  let policy;
  let policyDigest: LocalScanInputDigest | undefined;
  try {
    const policyFile = resolve(root, POLICY_PATH);
    const policyStat = await lstat(policyFile);
    if (policyStat.isSymbolicLink() || !policyStat.isFile()) {
      diagnostics.push({
        path: POLICY_PATH,
        code: "unreadable-policy",
        message: "Policy must be a regular file inside the repository.",
      });
    } else if (policyStat.size > 65_536) {
      diagnostics.push({
        path: POLICY_PATH,
        code: "invalid-policy",
        message: "Policy exceeds 65536 bytes.",
      });
    } else {
      const bytes = await readExactFile(policyFile, policyStat.size);
      policyDigest = inputDigest(POLICY_PATH, bytes);
      const parsed = parsePolicy(bytes.toString("utf8"));
      policy = parsed.policy;
      diagnostics.push(
        ...parsed.warnings.map((warning) => ({
          path: POLICY_PATH,
          code: warning.code,
          message: warning.message,
        })),
      );
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
      diagnostics.push({
        path: POLICY_PATH,
        code: "invalid-policy",
        message: "Unable to read or parse repository policy.",
      });
    }
  }

  const requested = paths.length ? [...new Set(paths)] : ["."];
  const workflowPaths = new Set<string>();
  for (const input of requested) {
    const absolute = resolve(root, input);
    if (!isWithin(rootReal, absolute)) {
      diagnostics.push({
        path: displayPath(root, absolute),
        code: "outside-repository",
        message: "Input path must be inside the repository.",
      });
      continue;
    }
    let info;
    try {
      info = await lstat(absolute);
    } catch {
      diagnostics.push({
        path: displayPath(root, absolute),
        code: "unreadable-file",
        message: "Unable to read input path.",
      });
      continue;
    }
    if (info.isSymbolicLink()) {
      diagnostics.push({
        path: displayPath(root, absolute),
        code: "symlink-skipped",
        message: "Symbolic links are not followed.",
      });
    } else if (info.isDirectory()) {
      await discoverDirectory(root, absolute, workflowPaths, diagnostics);
    } else {
      workflowPaths.add(displayPath(root, absolute));
    }
  }

  const findings: Finding[] = [];
  const instructionPaths: string[] = [];
  const preparedWorkflows: Array<{ workflow: WorkflowIR; rootPath: string }> = [];
  const invokedPaths = new Set<string>();
  const loadedFileSizes = new Map<string, number>();
  const readInputs: ScanInputs = new Map();
  let loadedBytes = 0;
  let contextLimitReported = false;
  for (const path of [...workflowPaths].sort()) {
    if (!/\.(?:ya?ml|md|json)$/i.test(path) || path === POLICY_PATH) {
      diagnostics.push({
        path,
        code: "unsupported-file",
        message: "Expected a workflow YAML or Markdown file.",
      });
      continue;
    }
    const absolute = resolve(root, path);
    try {
      const stat = await lstat(absolute);
      if (stat.isSymbolicLink() || !stat.isFile()) {
        diagnostics.push({
          path,
          code: "symlink-skipped",
          message: "Only regular files inside the repository are scanned.",
        });
        continue;
      }
      if (stat.size > MAX_INPUT_BYTES) {
        diagnostics.push({
          path,
          code: "file-too-large",
          message: `Input exceeds ${MAX_INPUT_BYTES} bytes.`,
        });
        continue;
      }
      const real = await realpath(absolute);
      if (!isWithin(rootReal, real)) {
        diagnostics.push({
          path,
          code: "outside-repository",
          message: "Input resolves outside the repository.",
        });
        continue;
      }
      const sizeAvailable = reserveInputBudget(absolute, stat.size, loadedFileSizes, loadedBytes);
      if (!sizeAvailable.allowed) {
        diagnostics.push({
          path,
          code: "repository-size-limit",
          message: `Workflow inputs exceed the ${MAX_REPOSITORY_BYTES}-byte repository budget.`,
        });
        break;
      }
      loadedBytes = sizeAvailable.loadedBytes;
      const source = await readScanInput(path, real, stat.size, readInputs);
      if (/\.ya?ml$/i.test(path) && !/(?:^|\/)action\.ya?ml$/i.test(path)) {
        const resolution = await resolveReusableWorkflows(
          path,
          source,
          async (target) => {
            const safeRead = await readContainedWorkflow(
              root,
              rootReal,
              target,
              loadedFileSizes,
              loadedBytes,
              readInputs,
            );
            loadedBytes = safeRead.loadedBytes;
            if (safeRead.exceeded && !contextLimitReported) {
              contextLimitReported = true;
              diagnostics.push({
                path: target,
                code: "repository-size-limit",
                message: `Workflow inputs exceed the ${MAX_REPOSITORY_BYTES}-byte repository budget.`,
              });
            }
            return safeRead.source;
          },
          policy?.limits.reusableWorkflowDepth,
          policy ? { enabledProviders: policy.providers.enabled } : undefined,
        );
        diagnostics.push(
          ...resolution.diagnostics
            .filter((item) => item.code !== "reusable-local-action-unsupported")
            .map((diagnostic) => ({ ...diagnostic, path })),
        );
        for (const workflow of resolution.workflows) {
          if (preparedWorkflows.length >= MAX_PREPARED_WORKFLOWS) {
            if (!contextLimitReported) {
              contextLimitReported = true;
              diagnostics.push({
                path,
                code: "reusable-context-limit",
                message: `Resolved workflows exceed the ${MAX_PREPARED_WORKFLOWS}-context CLI limit.`,
              });
            }
            break;
          }
          if (workflow.invocation) invokedPaths.add(workflow.path);
          preparedWorkflows.push({ workflow, rootPath: path });
          if (preparedWorkflows.length >= MAX_PREPARED_WORKFLOWS) {
            contextLimitReported = true;
            diagnostics.push({
              path,
              code: "reusable-context-limit",
              message: `Resolved workflows reached the ${MAX_PREPARED_WORKFLOWS}-context CLI limit.`,
            });
            break;
          }
        }
        if (preparedWorkflows.length >= MAX_PREPARED_WORKFLOWS) break;
      } else {
        const result = scanWorkflow({ path, source, ...(policy ? { policy } : {}) });
        if (result.workflow.kind === "instruction-markdown") instructionPaths.push(path);
        findings.push(...result.findings.filter((finding) => !finding.suppressed));
        diagnostics.push(...result.diagnostics.map((diagnostic) => ({ ...diagnostic, path })));
      }
    } catch {
      diagnostics.push({
        path,
        code: "analysis-failed",
        message: "Unable to read or parse workflow.",
      });
    }
  }

  const seenFingerprints = new Set<string>(findings.map((finding) => finding.fingerprint));
  for (const { workflow } of preparedWorkflows) {
    if (
      !workflow.invocation &&
      invokedPaths.has(workflow.path) &&
      workflow.triggers.every((trigger) => trigger.event === "workflow_call")
    )
      continue;
    const prepared = await prepareWorkflowDependencies(workflow, async (target) => {
      const safeRead = await readContainedWorkflow(
        root,
        rootReal,
        target,
        loadedFileSizes,
        loadedBytes,
        readInputs,
      );
      loadedBytes = safeRead.loadedBytes;
      return safeRead.source;
    });
    const result = scanPreparedWorkflow(prepared, policy ? { policy } : {});
    for (const finding of result.findings) {
      if (!finding.suppressed && !seenFingerprints.has(finding.fingerprint)) {
        seenFingerprints.add(finding.fingerprint);
        findings.push(finding);
      }
    }
    diagnostics.push(
      ...result.diagnostics.map((diagnostic) => ({ ...diagnostic, path: workflow.path })),
    );
  }

  findings.sort(
    (a, b) =>
      a.path.localeCompare(b.path) ||
      a.range.start.line - b.range.start.line ||
      a.ruleId.localeCompare(b.ruleId) ||
      a.fingerprint.localeCompare(b.fingerprint),
  );
  diagnostics.sort(
    (a, b) =>
      a.path.localeCompare(b.path) ||
      a.code.localeCompare(b.code) ||
      a.message.localeCompare(b.message),
  );
  instructionPaths.sort();
  return {
    findings,
    diagnostics,
    instructionPaths,
    completeness: diagnostics.length ? "partial" : "complete",
    blockingSeverity: policy?.blockingSeverity ?? "low",
    inputs: {
      targetPaths: requested,
      policy: {
        path: POLICY_PATH,
        present: policyDigest !== undefined,
        sha256: policyDigest?.sha256 ?? null,
      },
      scannedFiles: [...readInputs.values()]
        .map(({ digest }) => digest)
        .sort((a, b) => a.path.localeCompare(b.path)),
    },
  };
}

export function isBlockingFinding(severity: Severity, threshold: Severity): boolean {
  return severityRank[severity] >= severityRank[threshold];
}

export function scanExitCode(
  report: Pick<LocalScanReport, "findings" | "completeness" | "blockingSeverity">,
): number {
  if (report.completeness === "partial") return 2;
  return report.findings.some((finding) =>
    isBlockingFinding(finding.severity, report.blockingSeverity),
  )
    ? 1
    : 0;
}

export function formatScanSarif(
  report: Pick<LocalScanReport, "findings" | "diagnostics" | "instructionPaths" | "completeness">,
): string {
  return `${JSON.stringify(
    {
      version: "2.1.0",
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      runs: [
        {
          tool: {
            driver: {
              name: "AgentFence",
              version: SCANNER_VERSION,
              informationUri: "https://agentfence.tensorjetai.com/",
              rules: sarifRuleMetadata(),
            },
          },
          results: report.findings.map((finding) => ({
            ruleId: finding.ruleId,
            level: ["critical", "high"].includes(finding.severity) ? "error" : "warning",
            message: { text: finding.explanation },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: {
                    uri: finding.path.split("/").map(encodeURIComponent).join("/"),
                  },
                  region: {
                    startLine: finding.range.start.line,
                    startColumn: finding.range.start.column,
                  },
                },
              },
            ],
            partialFingerprints: {
              [finding.fingerprint.startsWith("af2:") ? "agentfence/v2" : "agentfence/v1"]:
                finding.fingerprint,
            },
          })),
          invocations: [
            {
              executionSuccessful: report.completeness === "complete",
              toolExecutionNotifications: report.diagnostics.map((diagnostic) => ({
                level: "error",
                descriptor: { id: diagnostic.code },
                message: { text: `${diagnostic.path}: ${diagnostic.message}` },
              })),
            },
          ],
          properties: { instructionPaths: report.instructionPaths },
        },
      ],
    },
    null,
    2,
  )}\n`;
}

function renderTextReport(findings: Finding[], diagnostics: Diagnostic[]): string {
  const severities = ["critical", "high", "medium", "low"] as const;
  const completeness =
    diagnostics.length || findings.some((finding) => finding.completeness === "partial")
      ? "partial"
      : "complete";
  const counts = severities.map(
    (severity) =>
      `${severity}: ${findings.filter((finding) => finding.severity === severity).length}`,
  );
  const lines = [
    `AgentFence analysis: ${completeness}`,
    `Findings: ${findings.length} (${counts.join(", ")}); diagnostics: ${diagnostics.length}`,
  ];
  for (const finding of findings) {
    lines.push(
      "",
      `[${finding.severity.toUpperCase()}] ${finding.ruleId} ${terminalSafe(finding.path)}:${finding.range.start.line}:${finding.range.start.column} — ${terminalSafe(finding.explanation)}`,
      `Source: ${terminalSafe(finding.source)} -> Sink: ${terminalSafe(finding.sink)}`,
      `Remediation: ${terminalSafe(finding.remediation)}`,
      `Docs: ${RULES_PAGE_URL}#${finding.ruleId.toLowerCase()}`,
    );
  }
  for (const diagnostic of diagnostics) {
    lines.push(
      "",
      `[DIAGNOSTIC] ${terminalSafe(diagnostic.code)} ${terminalSafe(diagnostic.path)} — ${terminalSafe(diagnostic.message)}`,
    );
  }
  return `${lines.join("\n")}\n`;
}

function terminalSafe(value: string): string {
  return value.replace(
    /[\u0000-\u001f\u007f-\u009f]/g,
    (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}

async function discoverDirectory(
  root: string,
  directory: string,
  output: Set<string>,
  diagnostics: Diagnostic[],
): Promise<void> {
  const relativeDirectory = relative(root, directory).split(sep).join("/");
  const workflowDirectory =
    relativeDirectory === ".github/workflows" || relativeDirectory.endsWith("/.github/workflows");
  const instructionFile = relativeDirectory === "";
  const agentsDirectory =
    relativeDirectory === ".github/agents" || relativeDirectory.endsWith("/.github/agents");
  let capped = false;
  const visit = async (
    current: string,
    depth: number,
    mode: "workflows" | "root-instructions" | "agent-instructions",
  ): Promise<void> => {
    if (capped) return;
    if (depth > MAX_DISCOVERY_DEPTH) {
      diagnostics.push({
        path: displayPath(root, current),
        code: "discovery-depth-exceeded",
        message: `Directory depth exceeds ${MAX_DISCOVERY_DEPTH}.`,
      });
      return;
    }
    try {
      const actual = await realpath(current);
      if (!isWithin(root, actual)) {
        diagnostics.push({
          path: displayPath(root, current),
          code: "outside-repository",
          message: "Directory resolves outside the repository; discovery stopped.",
        });
        return;
      }
    } catch {
      diagnostics.push({
        path: displayPath(root, current),
        code: "unreadable-directory",
        message: "Unable to resolve directory inside the repository.",
      });
      return;
    }
    let entries;
    try {
      entries = await readdir(current, { withFileTypes: true });
    } catch {
      diagnostics.push({
        path: displayPath(root, current),
        code: "unreadable-directory",
        message: "Unable to read directory.",
      });
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const child = resolve(current, entry.name);
      const path = displayPath(root, child);
      if (entry.isSymbolicLink()) {
        if (mode === "workflows") {
          diagnostics.push({
            path,
            code: "symlink-skipped",
            message: "Symbolic-link directories are not followed during workflow discovery.",
          });
        }
        continue;
      }
      if (entry.isDirectory()) {
        if (mode === "workflows") await visit(child, depth + 1, "workflows");
        continue;
      }
      const accepted =
        mode === "workflows"
          ? /\.(?:ya?ml|md)$/i.test(entry.name)
          : mode === "root-instructions"
            ? ["AGENTS.md", "CLAUDE.md", "GEMINI.md", ".mcp.json"].includes(entry.name)
            : entry.name.endsWith(".md");
      if (!entry.isFile() || !accepted) continue;
      output.add(path);
      if (output.size > MAX_DISCOVERED_FILES) {
        output.delete(path);
        capped = true;
        diagnostics.push({
          path,
          code: "discovery-limit-exceeded",
          message: `Discovery exceeds ${MAX_DISCOVERED_FILES} files.`,
        });
        return;
      }
    }
  };
  if (workflowDirectory) await visit(directory, 0, "workflows");
  else if (agentsDirectory) await visit(directory, 0, "agent-instructions");
  else {
    if (instructionFile) await visit(directory, 0, "root-instructions");
    for (const configPath of [
      ".claude/settings.json",
      ".gemini/settings.json",
      ".cursor/mcp.json",
      ".vscode/mcp.json",
    ]) {
      const candidate = resolve(directory, configPath);
      try {
        const info = await lstat(candidate);
        if (info.isFile() || info.isSymbolicLink()) output.add(displayPath(root, candidate));
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT")
          diagnostics.push({
            path: displayPath(root, candidate),
            code: "unreadable-configuration",
            message: "Unable to inspect agent configuration.",
          });
      }
    }
    const workflows = resolve(directory, ".github/workflows");
    try {
      const info = await lstat(workflows);
      if (info.isDirectory()) await visit(workflows, 0, "workflows");
      else if (info.isSymbolicLink())
        diagnostics.push({
          path: displayPath(root, workflows),
          code: "symlink-skipped",
          message: "Symbolic links are not followed during workflow directory discovery.",
        });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT")
        diagnostics.push({
          path: displayPath(root, workflows),
          code: "unreadable-directory",
          message: "Unable to read workflow directory.",
        });
    }
    const agents = resolve(directory, ".github/agents");
    try {
      const info = await lstat(agents);
      if (info.isDirectory()) await visit(agents, 0, "agent-instructions");
      else if (info.isSymbolicLink())
        diagnostics.push({
          path: displayPath(root, agents),
          code: "symlink-skipped",
          message: "Symbolic links are not followed during agent instructions directory discovery.",
        });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT")
        diagnostics.push({
          path: displayPath(root, agents),
          code: "unreadable-directory",
          message: "Unable to read agent instructions directory.",
        });
    }
  }
}

function displayPath(root: string, absolute: string): string {
  return relative(root, absolute).split(sep).join("/") || ".";
}

function isWithin(root: string, candidate: string): boolean {
  const path = relative(root, candidate);
  return path === "" || (!path.startsWith(`..${sep}`) && path !== ".." && !isAbsolute(path));
}

async function readContainedWorkflow(
  root: string,
  rootReal: string,
  path: string,
  loadedFileSizes: Map<string, number>,
  loadedBytes: number,
  readInputs: ScanInputs,
): Promise<{ source?: string; loadedBytes: number; exceeded: boolean }> {
  const absolute = resolve(root, path);
  if (!isWithin(rootReal, absolute)) return { loadedBytes, exceeded: false };
  try {
    const stat = await lstat(absolute);
    if (stat.isSymbolicLink() || !stat.isFile() || stat.size > MAX_INPUT_BYTES)
      return { loadedBytes, exceeded: false };
    const real = await realpath(absolute);
    if (!isWithin(rootReal, real)) return { loadedBytes, exceeded: false };
    const budget = reserveInputBudget(absolute, stat.size, loadedFileSizes, loadedBytes);
    if (!budget.allowed) return { loadedBytes, exceeded: true };
    return {
      source: await readScanInput(displayPath(root, absolute), real, stat.size, readInputs),
      loadedBytes: budget.loadedBytes,
      exceeded: false,
    };
  } catch {
    return { loadedBytes, exceeded: false };
  }
}

function inputDigest(path: string, bytes: Buffer): LocalScanInputDigest {
  return { path, bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") };
}

async function readScanInput(
  path: string,
  absolute: string,
  size: number,
  readInputs: ScanInputs,
): Promise<string> {
  const cached = readInputs.get(path);
  if (cached) return cached.source;
  const bytes = await readExactFile(absolute, size);
  const source = bytes.toString("utf8");
  readInputs.set(path, { digest: inputDigest(path, bytes), source });
  return source;
}

async function readExactFile(path: string, expectedSize: number): Promise<Buffer> {
  const file = await open(
    path,
    constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
  );
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.size !== expectedSize)
      throw new Error("Scan input changed before read");
    const buffer = Buffer.alloc(expectedSize + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await file.read(buffer, offset, buffer.length - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    if (offset !== expectedSize) throw new Error("Scan input changed during read");
    return buffer.subarray(0, offset);
  } finally {
    await file.close();
  }
}

function reserveInputBudget(
  absolute: string,
  size: number,
  loadedFileSizes: Map<string, number>,
  loadedBytes: number,
): { allowed: boolean; loadedBytes: number } {
  if (loadedFileSizes.has(absolute)) return { allowed: true, loadedBytes };
  if (loadedBytes + size > MAX_REPOSITORY_BYTES) return { allowed: false, loadedBytes };
  loadedFileSizes.set(absolute, size);
  return { allowed: true, loadedBytes: loadedBytes + size };
}
