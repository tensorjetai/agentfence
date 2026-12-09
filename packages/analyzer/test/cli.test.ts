import { describe, expect, it } from "vitest";
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { analyzeLocalPaths, runCli, USAGE_HINT } from "../src/cli.js";

const fixture = "packages/analyzer/test/fixtures/providers/";
const vulnerableWorkflow = `on: pull_request
permissions:
  contents: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: openai/codex-action@v1
        with:
          openai-api-key: \${{ secrets.OPENAI_API_KEY }}
          prompt: \${{ github.event.pull_request.body }}
`;

describe("local CLI", () => {
  it("records exact bytes from a clean local composite outside the requested directory", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentfence-inputs-"));
    try {
      const workflow = ".github/workflows/ci.yml";
      const action = "tools/demo/action.yml";
      await mkdir(join(root, ".github/workflows"), { recursive: true });
      await mkdir(join(root, "tools/demo"), { recursive: true });
      await writeFile(
        join(root, workflow),
        `on: workflow_dispatch
permissions: {}
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: ./tools/demo
`,
      );
      await writeFile(
        join(root, action),
        `runs:
  using: composite
  steps:
    - shell: bash
      run: echo ready
`,
      );
      const first = await analyzeLocalPaths([workflow], root);
      expect(first.diagnostics).toEqual([]);
      expect(first.inputs.scannedFiles.map(({ path }) => path)).toEqual([workflow, action]);
      const originalDigest = first.inputs.scannedFiles[1]?.sha256;
      await writeFile(
        join(root, action),
        `runs:
  using: composite
  steps:
    - shell: bash
      run: echo changed
`,
      );
      const second = await analyzeLocalPaths([workflow], root);
      expect(second.inputs.scannedFiles[1]?.sha256).not.toBe(originalDigest);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("reports findings and a failing exit code as SARIF", async () => {
    const result = await runCli(["--format", "sarif", `${fixture}codex-vulnerable.yml`]);
    const report = JSON.parse(result.output);
    expect(result.exitCode).toBe(1);
    expect(report.version).toBe("2.1.0");
    expect(report.runs[0].results.some((item: { ruleId: string }) => item.ruleId === "AF001")).toBe(
      true,
    );
    expect(report.runs[0].invocations[0].executionSuccessful).toBe(true);
  });

  it("makes unreadable files incomplete rather than clean", async () => {
    const result = await runCli(["--format", "sarif", "missing.yml"]);
    expect(result.exitCode).toBe(2);
    expect(JSON.parse(result.output).runs[0].invocations[0].executionSuccessful).toBe(false);
  });

  it("rejects invalid format and unknown options", async () => {
    expect((await runCli(["--format", "xml", "workflow.yml"])).exitCode).toBe(2);
    expect((await runCli(["--upload", "workflow.yml"])).exitCode).toBe(2);
  });

  it("renders concise text reports with docs links and makes text the default format", async () => {
    const text = await runCli(["--format", "text", `${fixture}codex-vulnerable.yml`]);
    expect(text.exitCode).toBe(1);
    expect(text.output).toContain("AgentFence analysis: complete");
    expect(text.output).toContain("Findings:");
    expect(text.output).toContain("[CRITICAL] AF001");
    expect(text.output).toContain("Source:");
    expect(text.output).toContain("Remediation:");
    expect(text.output).toContain("Docs: https://agentfence.tensorjetai.com/rules/#af001");
    const defaultOutput = await runCli([`${fixture}codex-vulnerable.yml`]);
    expect(defaultOutput.output).toContain("AgentFence analysis:");
    expect(defaultOutput.output).toContain("[CRITICAL] AF001");
    expect(defaultOutput.exitCode).toBe(1);
  });

  it("embeds rule metadata with helpUri in SARIF output", async () => {
    const result = await runCli(["--format", "sarif", `${fixture}codex-vulnerable.yml`]);
    const report = JSON.parse(result.output);
    const rules: Array<{
      id: string;
      shortDescription: { text: string };
      helpUri: string;
      defaultConfiguration: { level: string };
    }> = report.runs[0].tool.driver.rules;
    expect(rules).toHaveLength(8);
    const af001 = rules.find((rule) => rule.id === "AF001");
    expect(af001?.helpUri).toBe("https://agentfence.tensorjetai.com/rules/#af001");
    expect(af001?.shortDescription.text).toBeTruthy();
    expect(af001?.defaultConfiguration.level).toBe("error");
    const af007 = rules.find((rule) => rule.id === "AF007");
    expect(af007?.defaultConfiguration.level).toBe("warning");
  });

  it("exports a usage hint for bare binary invocation", () => {
    expect(USAGE_HINT).toContain("npx agentfence-cli --format text .");
    expect(USAGE_HINT).toContain("https://agentfence.tensorjetai.com/rules/");
  });

  it("prints the package version and exits successfully", async () => {
    // Read from package.json rather than a literal: SCANNER_VERSION is a literal in the CLI, so a
    // bump that misses it should fail here instead of in CI after the packages are built.
    const pkg = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8")) as {
      version: string;
    };
    expect(await runCli(["--version"])).toEqual({ exitCode: 0, output: `${pkg.version}\n` });
  });

  it("escapes terminal control characters in text output", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentfence-terminal-"));
    const filename = "workflow\u001b[2J.yml";
    try {
      await writeFile(join(root, filename), vulnerableWorkflow);
      const result = await runCli(["--format", "text", filename], root);
      expect(result.output).toContain("workflow\\u001b[2J.yml");
      expect(result.output).not.toContain("\u001b");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("discovers workflows from a directory and sorts output deterministically", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentfence-cli-"));
    try {
      await mkdir(join(root, ".github/workflows"), { recursive: true });
      await mkdir(join(root, ".github/agents"), { recursive: true });
      await writeFile(join(root, ".github/workflows/z.yml"), vulnerableWorkflow);
      await writeFile(join(root, ".github/workflows/a.yml"), vulnerableWorkflow);
      await writeFile(join(root, "AGENTS.md"), "# Repository guidance\n");
      await writeFile(join(root, "CLAUDE.md"), "# Claude guidance\n");
      await writeFile(join(root, "GEMINI.md"), "# Gemini guidance\n");
      await writeFile(join(root, ".github/agents/reviewer.md"), "# Reviewer guidance\n");
      const result = await runCli(["--format", "json"], root);
      const report = JSON.parse(result.output);
      expect(result.exitCode, result.output).toBe(1);
      expect(report.findings.length).toBeGreaterThan(0);
      expect(new Set(report.findings.map((finding: { path: string }) => finding.path))).toEqual(
        new Set([".github/workflows/a.yml", ".github/workflows/z.yml"]),
      );
      expect(report.instructionPaths).toEqual([
        ".github/agents/reviewer.md",
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
      ]);
      expect(result.output).toBe((await runCli(["--format", "json"], root)).output);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("loads repository policy and treats invalid policy as incomplete", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentfence-policy-"));
    try {
      await mkdir(join(root, ".github/workflows"), { recursive: true });
      await writeFile(join(root, ".github/workflows/run.yml"), vulnerableWorkflow);
      await writeFile(join(root, ".agentfence.yml"), "version: 1\nblockingSeverity: high\n");
      const valid = await runCli(["--format", "json"], root);
      expect(valid.exitCode).toBe(1);
      expect(JSON.parse(valid.output).findings.length).toBeGreaterThan(0);

      await writeFile(join(root, ".agentfence.yml"), "version: 99\n");
      const invalid = await runCli(["--format", "json"], root);
      expect(invalid.exitCode).toBe(2);
      expect(JSON.parse(invalid.output).diagnostics[0].code).toBe("invalid-policy");

      await writeFile(join(root, ".agentfence.yml"), `version: 1\n#${"x".repeat(65_536)}`);
      const oversized = await runCli(["--format", "json"], root);
      expect(oversized.exitCode).toBe(2);
      expect(JSON.parse(oversized.output).diagnostics[0].code).toBe("invalid-policy");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("does not follow symlinked directories outside the repository", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentfence-root-"));
    const outside = await mkdtemp(join(tmpdir(), "agentfence-outside-"));
    try {
      await mkdir(join(root, ".github/workflows"), { recursive: true });
      await writeFile(join(outside, "secret.yml"), "permissions: write-all\njobs: {}\n");
      await symlink(outside, join(root, ".github/workflows/external"), "dir");
      const result = await runCli(["--format", "json"], root);
      expect(result.exitCode).toBe(2);
      expect(JSON.parse(result.output).findings).toEqual([]);
      expect(JSON.parse(result.output).diagnostics[0].code).toBe("symlink-skipped");
    } finally {
      await rm(root, { recursive: true, force: true });
      await rm(outside, { recursive: true, force: true });
    }
  });

  it("diagnoses oversized workflow input without reading it into the analyzer", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentfence-limit-"));
    try {
      await mkdir(join(root, ".github/workflows"), { recursive: true });
      await writeFile(join(root, ".github/workflows/large.yml"), `#${"x".repeat(1_000_000)}`);
      const result = await runCli(["--format", "json"], root);
      expect(result.exitCode).toBe(2);
      expect(JSON.parse(result.output).diagnostics[0].code).toBe("file-too-large");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("finds untrusted caller input in a local reusable workflow", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentfence-reusable-cli-"));
    try {
      await mkdir(join(root, ".github/workflows"), { recursive: true });
      await writeFile(
        join(root, ".github/workflows/root.yml"),
        `on: pull_request\npermissions: write-all\njobs:\n  child:\n    uses: ./.github/workflows/child.yml\n    with:\n      prompt: \${{ github.event.pull_request.body }}\n`,
      );
      await writeFile(
        join(root, ".github/workflows/child.yml"),
        `on:\n  workflow_call:\n    inputs:\n      prompt: {}\njobs:\n  run:\n    steps:\n      - uses: openai/codex-action@v1\n        with:\n          openai-api-key: \${{ secrets.OPENAI_API_KEY }}\n          prompt: \${{ inputs.prompt }}\n`,
      );

      const result = await runCli(["--format", "json"], root);
      const report = JSON.parse(result.output);
      expect(result.exitCode, result.output).toBe(1);
      expect(
        report.findings.some(
          (finding: { severity: string; path: string }) =>
            finding.severity === "critical" && finding.path === ".github/workflows/child.yml",
        ),
      ).toBe(true);
      await writeFile(
        join(root, ".github/workflows/root.yml"),
        "on: pull_request\npermissions: write-all\njobs:\n  child:\n    uses: ./.github/workflows/child.yml\n    with:\n      prompt: trusted text\n",
      );
      const literal = JSON.parse((await runCli(["--format", "json"], root)).output);
      expect(
        literal.findings.some(
          (finding: { severity: string; path: string }) =>
            finding.severity === "critical" && finding.path === ".github/workflows/child.yml",
        ),
      ).toBe(false);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("rejects workflow discovery through a symlinked repository directory", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentfence-symlink-root-"));
    const outside = await mkdtemp(join(tmpdir(), "agentfence-symlink-outside-"));
    try {
      await mkdir(join(outside, "workflows"), { recursive: true });
      await writeFile(join(outside, "workflows/secret.yml"), vulnerableWorkflow);
      await symlink(outside, join(root, ".github"), "dir");
      const result = await runCli(["--format", "json"], root);
      const report = JSON.parse(result.output);
      expect(result.exitCode).toBe(2);
      expect(report.findings).toEqual([]);
      expect(
        report.diagnostics.some(
          (diagnostic: { code: string }) => diagnostic.code === "outside-repository",
        ),
      ).toBe(true);
    } finally {
      await rm(root, { recursive: true, force: true });
      await rm(outside, { recursive: true, force: true });
    }
  });

  it("enforces a global workflow input byte budget", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentfence-total-limit-"));
    try {
      await mkdir(join(root, ".github/workflows"), { recursive: true });
      for (let index = 0; index < 11; index++) {
        await writeFile(join(root, `.github/workflows/${index}.yml`), `#${"x".repeat(999_999)}`);
      }
      const result = await runCli(["--format", "json"], root);
      expect(result.exitCode).toBe(2);
      expect(
        JSON.parse(result.output).diagnostics.some(
          (diagnostic: { code: string }) => diagnostic.code === "repository-size-limit",
        ),
      ).toBe(true);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("enforces blockingSeverity from .agentfence.yml for CLI exit codes", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentfence-blocking-"));
    try {
      await mkdir(join(root, ".github/workflows"), { recursive: true });
      // AF004 (high) and AF007 (medium) only — no critical findings
      await writeFile(
        join(root, ".github/workflows/triage.yml"),
        "on: issues\npermissions: {}\njobs:\n  triage:\n    steps:\n      - uses: google-github-actions/run-gemini-cli@v0\n        with:\n          prompt: summarize\n",
      );
      // No policy file at all: the threshold falls back to `low`, so a high-only
      // finding still blocks. This is the case the README's "Blocks by default"
      // column does NOT describe, and the reason that column carries a footnote.
      const noPolicy = await runCli(["--format", "json"], root);
      expect(noPolicy.exitCode).toBe(1);
      expect(JSON.parse(noPolicy.output).findings.length).toBeGreaterThan(0);

      await writeFile(join(root, ".agentfence.yml"), "version: 1\nblockingSeverity: critical\n");
      const belowCritical = await runCli(["--format", "json"], root);
      expect(belowCritical.exitCode).toBe(0);
      expect(JSON.parse(belowCritical.output).findings.length).toBeGreaterThan(0);

      await writeFile(join(root, ".agentfence.yml"), "version: 1\nblockingSeverity: high\n");
      const atHigh = await runCli(["--format", "json"], root);
      expect(atHigh.exitCode).toBe(1);

      await writeFile(
        join(root, ".github/workflows/triage.yml"),
        "on: workflow_dispatch\npermissions: {}\njobs:\n  ok:\n    steps:\n      - run: echo ok\n",
      );
      await writeFile(
        join(root, ".mcp.json"),
        JSON.stringify({ mcpServers: { db: { command: "npx", args: ["db-server"] } } }),
      );
      const mediumUnderHigh = await runCli(["--format", "json"], root);
      expect(mediumUnderHigh.exitCode).toBe(0);
      expect(JSON.parse(mediumUnderHigh.output).findings[0]?.ruleId).toBe("AF007");

      await writeFile(join(root, ".agentfence.yml"), "version: 1\nblockingSeverity: medium\n");
      const mediumUnderMedium = await runCli(["--format", "json"], root);
      expect(mediumUnderMedium.exitCode).toBe(1);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("propagates caller job if trust gates and detects AF003 checkout inputs across reusable and composite boundaries", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentfence-reusable-gates-"));
    try {
      await mkdir(join(root, ".github/workflows"), { recursive: true });
      await mkdir(join(root, ".github/actions/checkout-wrap"), { recursive: true });
      const child =
        "on:\n  workflow_call:\n    inputs:\n      ref: {}\njobs:\n  run:\n    steps:\n      - uses: actions/checkout@v5\n        with:\n          ref: ${{ inputs.ref }}\n      - uses: google-github-actions/run-gemini-cli@v0\n        with:\n          prompt: ${{ github.event.comment.body }}\n";
      await writeFile(
        join(root, ".github/actions/checkout-wrap/action.yml"),
        "name: Checkout\ninputs:\n  ref: {}\nruns:\n  using: composite\n  steps:\n    - uses: actions/checkout@v5\n      with:\n        ref: ${{ inputs.ref }}\n",
      );
      // Gated caller: the actor-association check removes external-contributor
      // reachability, so the contributor ref is no longer an AF003.
      await writeFile(join(root, ".github/workflows/child-gated.yml"), child);
      // Ungated caller: same child, so AF003 must propagate across the boundary.
      await writeFile(join(root, ".github/workflows/child-open.yml"), child);
      await writeFile(
        join(root, ".github/workflows/caller.yml"),
        "on: pull_request_target\npermissions:\n  contents: write\njobs:\n  gated:\n    if: ${{ github.event.pull_request.author_association == 'OWNER' }}\n    uses: ./.github/workflows/child-gated.yml\n    with:\n      ref: ${{ github.event.pull_request.head.sha }}\n  open:\n    uses: ./.github/workflows/child-open.yml\n    with:\n      ref: ${{ github.event.pull_request.head.sha }}\n  composite_check:\n    steps:\n      - uses: ./.github/actions/checkout-wrap\n        with:\n          ref: ${{ github.event.pull_request.head.ref }}\n",
      );
      const result = await runCli(["--format", "json"], root);
      const report = JSON.parse(result.output);
      expect(report.completeness).toBe("complete");
      const has = (rule: string, path: string) =>
        report.findings.some(
          (f: { ruleId: string; path: string }) => f.ruleId === rule && f.path === path,
        );
      // The caller's actor gate suppresses both AF004 and AF003 in the gated child.
      expect(has("AF004", ".github/workflows/child-gated.yml")).toBe(false);
      expect(has("AF003", ".github/workflows/child-gated.yml")).toBe(false);
      // Without the gate, both propagate across the reusable-workflow boundary.
      expect(has("AF004", ".github/workflows/child-open.yml")).toBe(true);
      expect(has("AF003", ".github/workflows/child-open.yml")).toBe(true);
      // And through the composite action boundary.
      expect(has("AF003", ".github/actions/checkout-wrap/action.yml")).toBe(true);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
