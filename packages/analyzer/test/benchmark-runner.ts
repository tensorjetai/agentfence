import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { scanWorkflow } from "../src/scan.js";
import { evaluateCorpus, type EvaluationCase, type EvaluationReport } from "../src/evaluation.js";

const corpusDirectory = join(dirname(fileURLToPath(import.meta.url)), "benchmark-corpus");
const fixture = (
  id: string,
  filename: string,
  expectedRuleIds: EvaluationCase["expectedRuleIds"],
  expectedCompleteness: EvaluationCase["expectedCompleteness"] = "complete",
): EvaluationCase => ({
  id,
  path: `.github/workflows/${filename}`,
  source: readFileSync(join(corpusDirectory, filename), "utf8"),
  expectedRuleIds,
  expectedCompleteness,
  provenance: "synthetic",
  designation: "development",
});

export function loadBenchmarkCases(): EvaluationCase[] {
  return [
    fixture("codex-prompt-vulnerable", "codex-prompt-vulnerable.yml", [
      "AF001",
      "AF004",
      "AF005",
      "AF006",
    ]),
    fixture("codex-prompt-hardened", "codex-prompt-hardened.yml", []),
    fixture("agent-shell-vulnerable", "agent-shell-vulnerable.yml", ["AF002"]),
    fixture("agent-shell-hardened", "agent-shell-hardened.yml", []),
    fixture("claude-env-intermediary-vulnerable", "claude-env-intermediary-vulnerable.yml", [
      "AF001",
      "AF004",
      "AF005",
    ]),
    fixture("claude-env-intermediary-hardened", "claude-env-intermediary-hardened.yml", []),
    fixture("claude-base-action-vulnerable", "claude-base-action-vulnerable.yml", [
      "AF001",
      "AF004",
      "AF005",
      "AF006",
    ]),
    fixture("gemini-p2s-vulnerable", "gemini-p2s-vulnerable.yml", ["AF002", "AF004", "AF005"]),
    fixture("checkout-credentials-vulnerable", "checkout-credentials-vulnerable.yml", [
      "AF001",
      "AF004",
      "AF005",
      "AF008",
    ]),
    fixture("checkout-credentials-hardened", "checkout-credentials-hardened.yml", []),
    fixture("checkout-head-ref-vulnerable", "checkout-head-ref-vulnerable.yml", ["AF003"]),
    fixture("checkout-head-ref-hardened", "checkout-head-ref-hardened.yml", []),
    fixture("checkout-fork-ci-baseline", "checkout-fork-ci-baseline.yml", []),
    fixture("partial-expression", "partial-expression.yml", ["AF001", "AF004", "AF005"], "partial"),
    fixture("ghaw-read-tool-only", "ghaw-read-only.md", ["AF004"]),
    // Precision baselines added in 0.1.8 after reading real CI. Each pins a rule that used to
    // fire on a shape it should not: an action's own actor guard, a mandatory agent permission
    // scope, a credential that cannot write, and an operator-supplied dispatch input.
    fixture("actor-guard-builtin-baseline", "actor-guard-builtin-baseline.yml", ["AF001", "AF005"]),
    fixture(
      "actor-guard-unguarded-event-vulnerable",
      "actor-guard-unguarded-event-vulnerable.yml",
      ["AF001", "AF004", "AF005"],
    ),
    fixture(
      "permissions-copilot-requests-hardened",
      "permissions-copilot-requests-hardened.yml",
      [],
    ),
    fixture("checkout-idtoken-only-baseline", "checkout-idtoken-only-baseline.yml", [
      "AF001",
      "AF004",
    ]),
    fixture("checkout-writable-scope-vulnerable", "checkout-writable-scope-vulnerable.yml", [
      "AF001",
      "AF004",
      "AF005",
      "AF008",
    ]),
    fixture("dispatch-input-not-taint-hardened", "dispatch-input-not-taint-hardened.yml", []),
    { ...fixture("mcp-unpinned", "mcp-unpinned.json", ["AF007"]), path: ".mcp.json" },
    { ...fixture("mcp-pinned", "mcp-pinned.json", []), path: ".mcp.json" },
  ];
}

export function createBenchmarkReport(): EvaluationReport {
  return evaluateCorpus(loadBenchmarkCases(), scanWorkflow);
}

export function benchmarkReportJson(): string {
  return JSON.stringify(createBenchmarkReport(), null, 2);
}
