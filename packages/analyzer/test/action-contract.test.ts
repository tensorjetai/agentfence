import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { describe, expect, it } from "vitest";

describe("local Action contract", () => {
  it("passes target input as an environment value, never as shell code", () => {
    const action = parse(readFileSync("action.yml", "utf8"));
    const scan = action.runs.steps.find((step: { id?: string }) => step.id === "scan");
    expect(scan.env.AGENTFENCE_INPUT_PATH).toBe("${{ inputs.path }}");
    expect(scan.run).not.toContain("${{ inputs.");
    expect(scan.run).toContain('"$AGENTFENCE_INPUT_PATH"');
    expect(scan.run).toContain('exit "$status"');
    expect(action.runs.steps.some((step: { uses?: string }) => step.uses?.includes("upload"))).toBe(
      false,
    );
  });

  it("runs the pinned published CLI instead of building from source", () => {
    const action = parse(readFileSync("action.yml", "utf8"));
    expect(action.runs.steps.some((step: { name?: string }) => step.name === "Build scanner")).toBe(
      false,
    );
    const scan = action.runs.steps.find((step: { id?: string }) => step.id === "scan");
    expect(scan.run).toContain("npx --yes");
    const pkg = JSON.parse(readFileSync("package.json", "utf8")) as { version: string };
    expect(scan.run).toContain(`agentfence-cli@${pkg.version}`);
    expect(scan.run).not.toContain("pnpm install");
    expect(scan.run).toContain("GITHUB_STEP_SUMMARY");
    expect(action.inputs["fail-on-findings"].default).toBe("false");
    expect(
      action.runs.steps.some((step: { uses?: string }) =>
        step.uses?.startsWith("pnpm/action-setup"),
      ),
    ).toBe(false);
  });
});
