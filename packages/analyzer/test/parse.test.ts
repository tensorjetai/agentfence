import { describe, expect, it } from "vitest";
import {
  collectGithubFileWrites,
  parseExpressions,
  parseMarkdownWorkflow,
  parseYamlWorkflow,
} from "../src/index.js";

describe("workflow parsers", () => {
  it("keeps YAML step locations and treats on as a string key", () => {
    const workflow = parseYamlWorkflow(
      "x.yml",
      "on: issues\njobs:\n  x:\n    steps:\n      - run: echo hi\n",
    );
    expect(workflow.triggers[0]?.event).toBe("issues");
    expect(workflow.jobs[0]?.steps[0]?.range.start.line).toBe(5);
  });

  it("expands workflow aliases while keeping the alias location", () => {
    const workflow = parseYamlWorkflow(
      "x.yml",
      `on: workflow_dispatch
jobs:
  source: &job
    runs-on: ubuntu-latest
    env: &settings
      LANGUAGE: en
    steps:
      - run: echo ready
  repeated: *job
  other:
    runs-on: ubuntu-latest
    env: *settings
    steps:
      - run: echo ready
`,
    );
    expect(workflow.completeness).toBe("complete");
    expect(workflow.jobs.map(({ id }) => id)).toEqual(["source", "repeated", "other"]);
    expect(workflow.jobs[1]?.steps[0]?.range.start.line).toBe(9);
    expect(workflow.jobs[2]?.env).toEqual({ LANGUAGE: "en" });
  });

  it("rejects missing, recursive, and oversized alias expansions", () => {
    expect(() => parseYamlWorkflow("x.yml", "jobs: *missing")).toThrow(/unresolved/);
    expect(() => parseYamlWorkflow("x.yml", "jobs: &jobs {self: *jobs}")).toThrow(/recursive/);
    expect(() =>
      parseYamlWorkflow("x.yml", "base: &base [a, b, c]\na: *base\nb: *base", {
        maxNodes: 13,
      }),
    ).toThrow(/node limit/);
  });

  it("normalizes agentic Markdown frontmatter and instruction body", () => {
    const workflow = parseMarkdownWorkflow(
      "triage.md",
      "---\non: issues\nengine: codex\npermissions:\n  issues: write\n---\nTriage ${{ github.event.issue.body }}\n",
    );
    expect(workflow.kind).toBe("agentic-markdown");
    expect(workflow.jobs[0]?.steps[0]?.kind).toBe("agent");
    expect(workflow.jobs[0]?.steps[0]?.range.start.line).toBe(7);
  });

  it("extracts bracket-syntax secrets from agentic Markdown frontmatter", () => {
    const workflow = parseMarkdownWorkflow(
      "triage.md",
      "---\non: issues\ntools:\n  reviewer:\n    token: ${{ secrets['REVIEW_TOKEN'] }}\n---\nReview issue\n",
    );

    expect(workflow.jobs[0]?.secrets).toContain("REVIEW_TOKEN");
  });

  it("extracts nested and bracket expression references", () => {
    const result = parseExpressions(
      "x ${{ github.event.pull_request.body }} ${{ steps['agent'].outputs.result }}",
    );
    expect(result.references.map((ref) => ref.path)).toEqual([
      "github.event.pull_request.body",
      "steps.agent.outputs.result",
    ]);
  });

  it("rejects excessive aliases in Markdown frontmatter", () => {
    const aliases = Array.from({ length: 51 }, (_, index) => `  x${index}: *shared`).join("\n");
    expect(() =>
      parseMarkdownWorkflow(
        "agent.md",
        `---\nshared: &shared value\ntools:\n${aliases}\n---\ninspect\n`,
      ),
    ).toThrow(/aliases/);
  });

  it("rejects excessive Markdown frontmatter depth", () => {
    const nested = [
      ...Array.from({ length: 42 }, (_, index) => `${"  ".repeat(index)}x${index}:`),
      `${"  ".repeat(42)}value`,
    ].join("\n");
    expect(() => parseMarkdownWorkflow("agent.md", `---\n${nested}\n---\ninspect\n`)).toThrow(
      /depth/,
    );
  });

  it("parses declared step outputs with their expression provenance", () => {
    const workflow = parseYamlWorkflow(
      "x.yml",
      `on: workflow_dispatch
jobs:
  x:
    steps:
      - id: collect
        run: echo ok
        outputs:
          text: \${{ github.event.issue.body }}
          plain: v1
`,
    );
    const step = workflow.jobs[0]?.steps[0];
    expect(step?.outputs).toEqual({ text: "\${{ github.event.issue.body }}", plain: "v1" });
    expect(step?.expressionBindings?.["outputs.text"]?.map((item) => item.path)).toEqual([
      "github.event.issue.body",
    ]);
    expect(step?.expressionBindings?.["outputs.plain"]).toBeUndefined();
  });

  it("models $GITHUB_OUTPUT writes as step outputs with real provenance", () => {
    const assignment = parseYamlWorkflow(
      "x.yml",
      `on: pull_request
jobs:
  x:
    steps:
      - id: target
        env:
          TITLE: \${{ github.event.pull_request.title }}
        run: printf 'text=%s\\n' "$TITLE" >> "$GITHUB_OUTPUT"
`,
    );
    expect(
      assignment.jobs[0]?.steps[0]?.expressionBindings?.["outputs.text"]?.map((item) => item.path),
    ).toEqual(["github.event.pull_request.title"]);

    const heredoc = parseYamlWorkflow(
      "x.yml",
      `on: issue_comment
jobs:
  x:
    steps:
      - id: context
        env:
          COMMENT: \${{ github.event.comment.body }}
        run: |
          {
            echo 'body<<EOF'
            echo "$COMMENT"
            echo EOF
          } >> "$GITHUB_OUTPUT"
`,
    );
    expect(heredoc.jobs[0]?.steps[0]?.outputs.body).toContain('echo "$COMMENT"');
    expect(
      heredoc.jobs[0]?.steps[0]?.expressionBindings?.["outputs.body"]?.map((item) => item.path),
    ).toEqual(["github.event.comment.body"]);

    const throughFile = parseYamlWorkflow(
      "x.yml",
      `on: issues
jobs:
  x:
    steps:
      - id: prepare
        env:
          ISSUE_BODY: \${{ github.event.issue.body }}
        run: |
          printf '%s' "$ISSUE_BODY" > prompt.txt
          echo "text<<EOF" >> "$GITHUB_OUTPUT"
          cat prompt.txt >> "$GITHUB_OUTPUT"
          echo "EOF" >> "$GITHUB_OUTPUT"
`,
    );
    expect(
      throughFile.jobs[0]?.steps[0]?.expressionBindings?.["outputs.text"]?.map((item) => item.path),
    ).toEqual(["github.event.issue.body"]);
  });

  it("keeps a benign $GITHUB_OUTPUT write free of provenance", () => {
    const workflow = parseYamlWorkflow(
      "x.yml",
      `on: workflow_dispatch
jobs:
  x:
    steps:
      - id: meta
        run: echo "tag=v1.0.0" >> "$GITHUB_OUTPUT"
`,
    );
    expect(workflow.jobs[0]?.steps[0]?.outputs).toEqual({});
    expect(workflow.jobs[0]?.steps[0]?.expressionBindings).toBeUndefined();
  });

  it("does not attribute a heredoc marker to $GITHUB_OUTPUT unless it is redirected there", () => {
    // A quoted "NAME<<DELIM" marker in documentation text: at runtime `echo` just
    // prints the marker, nothing is written under NAME.
    const noise = collectGithubFileWrites(
      [
        `echo "PLAN<<EOF"`,
        `hello world \${{ steps.ai.outputs.plan }}`,
        `EOF`,
        `echo "status=ok" >> "$GITHUB_OUTPUT"`,
      ].join("\n"),
    );
    expect(noise).toEqual([]);

    // A pipe heredoc feeding `mail`: the redirect target is a pipe, not $GITHUB_OUTPUT.
    const piped = collectGithubFileWrites(
      [
        `git config user.name "bot"`,
        `echo "NOTES<<DELIM" | mail -s notes someone@example.com`,
        `Untrusted content: \${{ github.event.issue.body }}`,
        `DELIM`,
        `echo "ok=1" >> "$GITHUB_OUTPUT"`,
      ].join("\n"),
    );
    expect(piped).toEqual([]);
  });

  it("still attributes a heredoc that is redirected into $GITHUB_OUTPUT", () => {
    // Group wrapper: `{ … } >> "$GITHUB_OUTPUT"`.
    const group = collectGithubFileWrites(
      [`{`, `echo 'body<<EOF'`, `echo "$COMMENT"`, `echo EOF`, `} >> "$GITHUB_OUTPUT"`].join("\n"),
      { COMMENT: "\${{ github.event.comment.body }}" },
    );
    expect(group.map((write) => write.name)).toEqual(["body"]);
    expect(group[0]?.references.map((item) => item.path)).toEqual(["github.event.comment.body"]);

    // Per-line redirect: the heredoc start line itself carries `>> "$GITHUB_OUTPUT"`.
    const perLine = collectGithubFileWrites(
      [
        `printf '%s' "$ISSUE_BODY" > prompt.txt`,
        `echo "text<<EOF" >> "$GITHUB_OUTPUT"`,
        `cat prompt.txt >> "$GITHUB_OUTPUT"`,
        `echo "EOF" >> "$GITHUB_OUTPUT"`,
      ].join("\n"),
      { ISSUE_BODY: "\${{ github.event.issue.body }}" },
    );
    expect(perLine.map((write) => write.name)).toEqual(["text"]);
    expect(perLine[0]?.references.map((item) => item.path)).toEqual(["github.event.issue.body"]);
  });

  it("treats a null or empty permissions value as absent, not unreadable", () => {
    const workflow = parseYamlWorkflow(
      "x.yml",
      `on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
    steps:
      - run: echo hi
`,
    );
    expect(workflow.jobs[0]?.permissions).toBeUndefined();
    expect(workflow.diagnostics).toEqual([]);
    expect(workflow.completeness).toBe("complete");

    const quotedEmpty = parseYamlWorkflow(
      "x.yml",
      `on: pull_request
permissions:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
`,
    );
    expect(quotedEmpty.permissions).toBeUndefined();
    expect(quotedEmpty.diagnostics).toEqual([]);
    expect(quotedEmpty.completeness).toBe("complete");
  });

  it("expands YAML merge keys in permissions instead of reading them as least privilege", () => {
    const workflow = parseYamlWorkflow(
      "x.yml",
      `on: workflow_dispatch
x-presets:
  autofix: &preset
    contents: write
    pull-requests: write
jobs:
  autofix:
    runs-on: ubuntu-latest
    permissions:
      <<: *preset
      id-token: write
`,
    );
    expect(workflow.jobs[0]?.permissions).toEqual({
      contents: "write",
      "pull-requests": "write",
      "id-token": "write",
    });
    expect(workflow.diagnostics).toEqual([]);
    expect(workflow.completeness).toBe("complete");
  });

  it("lets an explicit permission key win over a merged preset", () => {
    const workflow = parseYamlWorkflow(
      "x.yml",
      `on: workflow_dispatch
x-presets: &preset
  contents: write
jobs:
  x:
    permissions:
      contents: read
      <<: *preset
`,
    );
    expect(workflow.jobs[0]?.permissions).toEqual({ contents: "read" });
  });

  it("treats an unreadable permissions map as unknown, not as empty", () => {
    for (const [label, source] of [
      [
        "expression value",
        `on: workflow_dispatch
env:
  WRITE_SCOPE: write
permissions:
  contents: \${{ env.WRITE_SCOPE }}
jobs:
  x:
    steps:
      - run: echo ok
`,
      ],
      [
        "unresolved merge target",
        `on: workflow_dispatch
permissions:
  <<: contents
  id-token: write
jobs:
  x:
    steps:
      - run: echo ok
`,
      ],
      [
        "nested mapping value",
        `on: workflow_dispatch
permissions:
  contents:
    enabled: true
jobs:
  x:
    steps:
      - run: echo ok
`,
      ],
    ] as const) {
      const workflow = parseYamlWorkflow("x.yml", source);
      expect(workflow.permissions, label).toBeUndefined();
      expect(workflow.diagnostics.map((item) => item.code)).toContain("permissions-unreadable");
      expect(workflow.completeness).toBe("partial");
    }
  });

  it("expands merge keys and fails closed on unreadable agentic Markdown permissions", () => {
    const merged = parseMarkdownWorkflow(
      ".github/workflows/x.md",
      `---
on: issues
env:
  PRESET: &preset
    contents: write
permissions:
  <<: *preset
  issues: write
---

Fix the issue.
`,
    );
    expect(merged.permissions).toEqual({ contents: "write", issues: "write" });
    expect(merged.completeness).toBe("complete");

    const unreadable = parseMarkdownWorkflow(
      ".github/workflows/x.md",
      `---
on: issues
permissions:
  contents: \${{ env.SCOPE }}
---

Fix the issue.
`,
    );
    expect(unreadable.permissions).toBeUndefined();
    expect(unreadable.diagnostics.map((item) => item.code)).toContain("permissions-unreadable");
    expect(unreadable.completeness).toBe("partial");
  });
});
