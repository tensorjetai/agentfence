import { describe, expect, it } from "vitest";
import { scanWorkflow } from "../src/index.js";

const scan = (lines: string[]) =>
  scanWorkflow({ path: ".github/workflows/review.yml", source: lines.join("\n") });

describe("0.1.8 precision boundaries", () => {
  it("keeps AF004 when Claude is explicitly configured to allow bots", () => {
    const result = scan([
      "on: issue_comment",
      "permissions: {}",
      "jobs:",
      "  review:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: anthropics/claude-code-action@v1",
      "        with:",
      "          allowed_bots: review-bot[bot]",
      "          prompt: Summarize the issue",
    ]);
    expect(result.findings.some(({ ruleId }) => ruleId === "AF004")).toBe(true);
  });

  it("keeps AF008 for a custom checkout credential regardless of default token scope", () => {
    const check = (input: string) =>
      scan([
        "on: workflow_dispatch",
        "permissions:",
        "  contents: read",
        "jobs:",
        "  review:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: actions/checkout@v6",
        "        with:",
        input,
        "      - uses: openai/codex-action@v1",
        "        with:",
        "          prompt: Summarize the changelog",
      ]).findings.some(({ ruleId }) => ruleId === "AF008");
    expect(check("          token: ${{ github.token }}")).toBe(false);
    expect(check("          token: ${{ secrets.CHECKOUT_CREDENTIAL }}")).toBe(true);
    expect(check("          ssh-key: ${{ secrets.CHECKOUT_SSH_KEY }}")).toBe(true);
  });

  it("keeps unresolved reusable inputs in the analysis", () => {
    const report = scan([
      "on:",
      "  workflow_call:",
      "    inputs:",
      "      summary:",
      "        type: string",
      "permissions:",
      "  contents: write",
      "env:",
      "  SERVICE_TOKEN: ${{ secrets.DEMO_SERVICE_TOKEN }}",
      "jobs:",
      "  review:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: openai/codex-action@v1",
      "        with:",
      "          prompt: ${{ inputs.summary }}",
    ]);
    expect(report.findings.map(({ ruleId }) => ruleId)).toEqual(
      expect.arrayContaining(["AF001", "AF006"]),
    );
  });

  it("follows public event text alongside a dispatch input in the same binding", () => {
    const report = scan([
      "on:",
      "  workflow_dispatch:",
      "    inputs:",
      "      operatorNote:",
      "        type: string",
      "  issues:",
      "permissions:",
      "  contents: write",
      "env:",
      "  SERVICE_TOKEN: ${{ secrets.DEMO_SERVICE_TOKEN }}",
      "  SUMMARY: ${{ format('{0} {1}', inputs.operatorNote, github.event.issue.title) }}",
      "jobs:",
      "  review:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: openai/codex-action@v1",
      "        with:",
      "          prompt: ${{ env.SUMMARY }}",
    ]);
    for (const ruleId of ["AF001", "AF006"]) {
      expect(report.findings.find((finding) => finding.ruleId === ruleId)?.source).toBe(
        "github.event.issue.title",
      );
    }
  });
});
