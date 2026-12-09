import { describe, expect, it } from "vitest";
import { parseExpressions, taintForReference } from "../src/expressions/index.js";

describe("expression parser lexical handling", () => {
  it("ignores braces and context-like text inside quoted string literals", () => {
    const result = parseExpressions(
      "${{ format('prefix {0} github.event.issue.body', inputs.text) }}",
    );

    expect(result.references.map((reference) => reference.path)).toEqual(["inputs.text"]);
    expect(result.unsupported).toEqual([]);
  });

  it("keeps bracket property references while skipping unrelated literals", () => {
    const result = parseExpressions(
      "${{ secrets['TOKEN'] }} ${{ needs['build'].outputs['artifact'] }}",
    );

    expect(result.references.map((reference) => reference.path)).toEqual([
      "secrets.TOKEN",
      "needs.build.outputs.artifact",
    ]);
  });

  it("marks wildcards outside literals unsupported but not inside them", () => {
    expect(parseExpressions("${{ format('* {x}', inputs.name) }}").unsupported).toEqual([]);
    expect(parseExpressions("${{ github.event.issue.* }}").unsupported).toEqual([
      "${{ github.event.issue.* }}",
    ]);
  });

  it("reports unterminated expressions and quoted literals", () => {
    expect(parseExpressions("${{ inputs.name").unsupported).toContain("malformed-expression");
    expect(parseExpressions("${{ format('unfinished, inputs.name) }}").unsupported).toContain(
      "malformed-expression",
    );
  });

  it("extracts numeric bracket indices such as commits[0].message", () => {
    const result = parseExpressions("${{ github.event.commits[0].message }}");
    expect(result.references.map((reference) => reference.path)).toEqual([
      "github.event.commits.0.message",
    ]);
    expect(result.unsupported).toEqual([]);
  });

  it("normalizes casing-variant github references while preserving the raw text", () => {
    const varied = parseExpressions("${{ github.Event.ISSUE.bOdy }}");
    expect(varied.references.map((reference) => reference.path)).toEqual([
      "github.event.issue.body",
    ]);
    expect(varied.references[0]?.raw).toBe("github.Event.ISSUE.bOdy");

    const capitalizedRoot = parseExpressions("${{ Github.event.issue.body }}");
    expect(capitalizedRoot.references.map((reference) => reference.path)).toEqual([
      "github.event.issue.body",
    ]);
    expect(capitalizedRoot.references[0]?.raw).toBe("Github.event.issue.body");
  });

  it("keeps case-sensitive identifiers after env, secrets, and steps roots", () => {
    const result = parseExpressions(
      "${{ env.MY_TOKEN }} ${{ secrets.WEBHOOK_SECRET }} ${{ steps.MyStep.outputs.RESULT }}",
    );
    expect(result.references.map((reference) => reference.path)).toEqual([
      "env.MY_TOKEN",
      "secrets.WEBHOOK_SECRET",
      "steps.MyStep.outputs.RESULT",
    ]);
  });

  it("matches taint case-insensitively and across workflow_run head_commit nesting", () => {
    expect(taintForReference("github.Event.ISSUE.bOdy")).toBe("UNTRUSTED_EVENT_TEXT");
    expect(taintForReference("Github.event.issue.body")).toBe("UNTRUSTED_EVENT_TEXT");
    // workflow_run payloads nest the commit object one level deeper than push events.
    expect(taintForReference("github.event.workflow_run.head_commit.message")).toBe(
      "UNTRUSTED_EVENT_TEXT",
    );
    expect(taintForReference("github.event.workflow_run.head_commit.author.name")).toBe(
      "UNTRUSTED_EVENT_TEXT",
    );
    expect(taintForReference("github.event.head_commit.message")).toBe("UNTRUSTED_EVENT_TEXT");
    expect(taintForReference("github.event.release.body")).toBe("UNTRUSTED_EVENT_TEXT");
    expect(taintForReference("secrets.WEBHOOK_SECRET")).toBe("SECRET_REFERENCE");
    expect(taintForReference("github.event.issue.labels.0.name")).toBeUndefined();
  });
});
