import { describe, expect, it } from "vitest";
import { createBenchmarkReport, loadBenchmarkCases } from "./benchmark-runner.js";

describe("synthetic analyzer quality benchmark", () => {
  it("reports fixture-level rule and completeness results without real-world accuracy claims", () => {
    const report = createBenchmarkReport();

    expect(report.provenance).toContain("not incident replay");
    expect(report.fixtureCount).toBe(23);
    expect(report.fixtureCoverage).toBe(1);
    expect(report.completenessMatches).toBe(23);
    expect(report.perRule.AF001).toMatchObject({
      truePositive: 9,
      falsePositive: 0,
      falseNegative: 0,
      precision: 1,
    });
    expect(report.perRule.AF002).toMatchObject({
      truePositive: 2,
      falsePositive: 0,
      falseNegative: 0,
      precision: 1,
    });
    expect(report.perRule.AF004).toMatchObject({
      truePositive: 10,
      falsePositive: 0,
      falseNegative: 0,
      precision: 1,
    });
    // AF003 was unpinned until 0.1.7, which is how it came to report ordinary fork CI as
    // critical across most of the ecosystem. One true positive, one gated hardening, and
    // one fork-CI baseline now hold both halves of the invariant.
    expect(report.perRule.AF003).toMatchObject({
      truePositive: 1,
      falsePositive: 0,
      falseNegative: 0,
      precision: 1,
    });
    expect(report.perRule.AF008).toMatchObject({
      truePositive: 2,
      falsePositive: 0,
      falseNegative: 0,
      precision: 1,
    });
    expect(report.perRule.AF005).toMatchObject({
      truePositive: 9,
      falsePositive: 0,
      falseNegative: 0,
      precision: 1,
    });
    expect(report.perRule.AF006).toMatchObject({
      truePositive: 2,
      falsePositive: 0,
      falseNegative: 0,
      precision: 1,
    });
    // The 0.1.8 baselines pin four shapes that used to report and must not again: an action's
    // own actor guard, a mandatory copilot-requests scope, an id-token-only credential, and an
    // operator-supplied dispatch input. Two are baselines rather than empty hardenings because
    // other rules legitimately still fire on them, and the exact set is what is pinned.
    expect(report.perRule.AF007).toMatchObject({
      truePositive: 1,
      falsePositive: 0,
      falseNegative: 0,
    });
    expect(
      report.fixtures.find((item) => item.id === "ghaw-read-tool-only")?.actualRuleIds,
    ).toEqual(["AF004"]);
  });

  it("keeps paired examples labeled synthetic and does not claim independent held-out validation", () => {
    const cases = loadBenchmarkCases();
    expect(cases.every((item) => item.provenance === "synthetic")).toBe(true);
    expect(cases.every((item) => item.designation === "development")).toBe(true);
  });
});
