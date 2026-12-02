import { parsePolicy } from "@agentfence/policy";
import { describe, expect, it } from "vitest";
import { scanWorkflow } from "../src/index.js";

const scan = (source: string, policy?: ReturnType<typeof parsePolicy>["policy"]) =>
  scanWorkflow({ path: ".github/workflows/test.yml", source, ...(policy ? { policy } : {}) });

describe("AF001 through AF006", () => {
  it("AF001 reports untrusted input reaching a write-capable agent", () => {
    expectRules(
      `on: issues
permissions:
  issues: write
jobs:
  x:
    steps:
      - uses: openai/codex-action@v1
        with:
          prompt: \${{ github.event.issue.body }}
`,
      ["AF001"],
    );
  });

  it("limits prompt taint to provider-declared prompt inputs", () => {
    const staticPrompt = scan(`on: workflow_dispatch
jobs:
  x:
    steps:
      - uses: openai/codex-action@v1
        with:
          openai-api-key: \${{ secrets.OPENAI_API_KEY }}
          prompt: inspect
`);
    expect(staticPrompt.findings.some((item) => item.ruleId === "AF001")).toBe(false);
    expect(staticPrompt.findings.some((item) => item.ruleId === "AF006")).toBe(false);

    const unrelatedInput = scan(`on: issues
jobs:
  x:
    steps:
      - uses: openai/codex-action@v1
        with:
          openai-api-key: \${{ github.event.issue.body }}
          prompt: inspect
`);
    expect(unrelatedInput.findings.some((item) => item.ruleId === "AF001")).toBe(false);
  });

  it("AF002 reports only outputs from a recognized agent reaching shell", () => {
    expectRules(
      `on: workflow_dispatch
jobs:
  x:
    steps:
      - id: ai
        uses: openai/codex-action@v1
        with:
          prompt: inspect
      - run: \${{ steps.ai.outputs.final-message }}
`,
      ["AF002"],
    );
    expect(
      scan(`on: workflow_dispatch
jobs:
  x:
    steps:
      - id: data
        uses: actions/cache@v4
      - run: \${{ steps.data.outputs.cache-hit }}
`).findings.some((item) => item.ruleId === "AF002"),
    ).toBe(false);
    expectRules(
      `on: workflow_dispatch
jobs:
  x:
    steps:
      - id: ai
        uses: openai/codex-action@v1
        with:
          prompt: inspect
      - env:
          COMMAND: \${{ steps.ai.outputs.final-message }}
        run: \${{ env.COMMAND }}
`,
      ["AF002"],
    );
    expectRules(
      `on: workflow_dispatch
jobs:
  generate:
    outputs:
      command: \${{ steps.ai.outputs.final-message }}
    steps:
      - id: ai
        uses: openai/codex-action@v1
        with:
          prompt: inspect
  execute:
    needs: generate
    steps:
      - run: \${{ needs.generate.outputs.command }}
`,
      ["AF002"],
    );
    expect(
      scan(`on: workflow_dispatch
jobs:
  x:
    steps:
      - id: ai
        uses: openai/codex-action@v1
        with:
          prompt: inspect
      - env:
          UNUSED: \${{ steps.ai.outputs.final-message }}
        run: echo safe
`).findings.some((item) => item.ruleId === "AF002"),
    ).toBe(false);
  });

  it("detects Claude Code Base Action risks across prompt, output, trigger, permissions, and secrets", () => {
    expectRules(
      `on: issues
permissions:
  contents: write
  issues: write
jobs:
  x:
    steps:
      - id: agent
        uses: anthropics/claude-code-base-action@v1
        with:
          prompt: \${{ github.event.issue.body }}
          anthropic_api_key: \${{ secrets.ANTHROPIC_API_KEY }}
      - run: gh issue edit --body "\${{ steps.agent.outputs.execution_file }}"
`,
      ["AF001", "AF002", "AF004", "AF005", "AF006"],
    );
  });

  it("AF003 reports contributor checkout in privileged job", () => {
    expectRules(
      `on: pull_request_target
permissions:
  contents: write
jobs:
  x:
    steps:
      - uses: actions/checkout@v5
        with:
          ref: \${{ github.event.pull_request.head.sha }}
`,
      ["AF003"],
    );
    expectRules(
      `on: workflow_run
permissions:
  contents: write
jobs:
  x:
    steps:
      - uses: actions/checkout@v5
        with:
          ref: \${{ github.event.workflow_run.head_sha }}
`,
      ["AF003"],
    );
    expectRules(
      `on: pull_request_target
permissions:
  contents: write
jobs:
  x:
    steps:
      - uses: actions/checkout@v5
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - env:
          TOKEN: \${{ secrets.DEPLOY_TOKEN }}
        run: ./deploy.sh
`,
      ["AF003"],
    );

    expectRules(
      `on: pull_request_target
permissions:
  contents: write
jobs:
  x:
    steps:
      - uses: actions/checkout@v5
        with:
          ref: refs/pull/\${{ github.event.pull_request.number }}/merge
`,
      ["AF003"],
    );
    // A default checkout under `pull_request_target` resolves to the base ref, which is
    // trusted maintainer code. The `pull_request_target` risk is untrusted content
    // reaching a privileged context (AF001/AF004), not the checkout itself.
    expectNoRules(
      `on: pull_request_target
permissions:
  contents: write
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - run: ./build.sh
`,
    );
  });

  it("AF003 requires a privileged trigger, not just a contributor ref", () => {
    // Regression, measured on 211 real repos: AF003 fired critical on 707 of 826
    // findings for ordinary PR CI. A `pull_request` run gets a read-only token for
    // forks and has repository secrets withheld, so neither a default checkout nor an
    // explicit head-ref checkout can write or exfiltrate there. Contributor code and
    // base-context privileges only coincide under `pull_request_target`/`workflow_run`.
    const headRef = (event: string) =>
      `on: ${event}
permissions:
  contents: write
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: npm ci && npm test
`;
    // Neutered-token context: silent even with an explicit head ref and a write scope.
    expectNoRules(headRef("pull_request"));
    // Privileged context: same checkout is now the real defect.
    expectRules(headRef("pull_request_target"), ["AF003"]);
    // Default checkout under `pull_request` is the single most common CI shape.
    expectNoRules(
      `on: pull_request
permissions:
  contents: write
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - run: npm ci && npm test
`,
    );
    // A secret referenced in a fork PR run is still withheld.
    expectNoRules(
      `on: pull_request
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - env:
          TOKEN: \${{ secrets.DEPLOY_TOKEN }}
        run: ./deploy.sh
`,
    );
  });

  it("AF004 accepts a static actor-association gate", () => {
    const open = `on: issue_comment
jobs:
  x:
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: \${{ github.event.comment.body }}
`;
    expectRules(open, ["AF004"]);
    expect(
      scan(
        open.replace(
          "steps:",
          "if: github.event.comment.author_association == 'MEMBER'\n    steps:",
        ),
      ).findings.some((item) => item.ruleId === "AF004"),
    ).toBe(false);
  });

  it("recognizes the built-in human write-actor guard without trusting PR content", () => {
    // Verified against upstream, not assumed: claude-code-action guards its entity events plus
    // workflow_run (src/entrypoints/run.ts throws when the actor lacks write access) and
    // codex-action guards unconditionally (an unguarded composite step in its action.yml).
    // claude-code-base-action has no such check, so it stays the unguarded control here.
    const baseAction = scan(`on: issue_comment
jobs:
  x:
    steps:
      - uses: anthropics/claude-code-base-action@v1
        with:
          prompt: \${{ github.event.comment.body }}
`);
    expect(baseAction.findings.some((item) => item.ruleId === "AF004")).toBe(true);
    const claude = scan(`on: issue_comment
jobs:
  x:
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          prompt: \${{ github.event.comment.body }}
`);
    expect(claude.findings.some((item) => item.ruleId === "AF004")).toBe(false);
    const codex = scan(`on: issue_comment
jobs:
  x:
    steps:
      - uses: openai/codex-action@v1
        with:
          prompt: \${{ github.event.comment.body }}
`);
    expect(codex.findings.some((item) => item.ruleId === "AF004")).toBe(false);

    const pr = scan(`on: pull_request_target
permissions:
  contents: write
jobs:
  x:
    steps:
      - uses: openai/codex-action@v1
        with:
          prompt: \${{ github.event.pull_request.body }}
`);
    expect(pr.findings.some((item) => item.ruleId === "AF001")).toBe(true);
    expect(pr.findings.some((item) => item.ruleId === "AF004")).toBe(false);
  });

  it("does not infer a default actor guard when provider configuration permits non-writers", () => {
    expect(
      scan(`on: issue_comment
jobs:
  x:
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          allowed_non_write_users: '*'
          prompt: \${{ github.event.comment.body }}
`).findings.some((item) => item.ruleId === "AF004"),
    ).toBe(true);
    expect(
      scan(`on: issues
jobs:
  x:
    steps:
      - uses: openai/codex-action@v1
        with:
          allow-users: '*'
          prompt: \${{ github.event.issue.body }}
`).findings.some((item) => item.ruleId === "AF004"),
    ).toBe(true);
    expect(
      scan(`on: issue_comment
jobs:
  x:
    steps:
      - uses: openai/codex-action@v2
        with:
          prompt: \${{ github.event.comment.body }}
`).findings.some((item) => item.ruleId === "AF004"),
    ).toBe(true);
    expect(
      scan(`on: issue_comment
jobs:
  x:
    steps:
      - uses: openai/codex-action@0123456789abcdef0123456789abcdef01234567
        with:
          prompt: \${{ github.event.comment.body }}
`).findings.some((item) => item.ruleId === "AF004"),
    ).toBe(true);
    expect(
      scan(`on: issue_comment
jobs:
  x:
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          allowed_non_write_users: \${{ vars.ALLOWED_USERS }}
          prompt: \${{ github.event.comment.body }}
`).findings.some((item) => item.ruleId === "AF004"),
    ).toBe(true);
    expect(
      scan(`on: issue_comment
jobs:
  x:
    steps:
      - uses: openai/codex-action@v1
        with:
          allow-bots: \${{ vars.ALLOW_BOTS }}
          prompt: \${{ github.event.comment.body }}
`).findings.some((item) => item.ruleId === "AF004"),
    ).toBe(true);
  });

  it("tracks untrusted text and outputs from GitHub AI Inference", () => {
    const result = scan(`on: issues
permissions:
  issues: write
jobs:
  x:
    steps:
      - id: inference
        uses: actions/ai-inference@v1
        with:
          prompt: \${{ github.event.issue.body }}
      - run: echo \${{ steps.inference.outputs.response }}
`);
    expect(result.findings.some((item) => item.ruleId === "AF001")).toBe(true);
    expect(result.findings.some((item) => item.ruleId === "AF002")).toBe(true);

    const plainInference = scan(`on: issues
permissions: {}
jobs:
  x:
    steps:
      - uses: actions/ai-inference@v1
        with:
          prompt: \${{ github.event.issue.body }}
`);
    expect(plainInference.findings.some((item) => item.ruleId === "AF001")).toBe(false);

    const omittedPermissionsInference = scan(`on: issues
jobs:
  x:
    steps:
      - uses: actions/ai-inference@v1
        with:
          prompt: \${{ github.event.issue.body }}
`);
    const omittedAf001 = omittedPermissionsInference.findings.find(
      (item) => item.ruleId === "AF001",
    );
    expect(omittedAf001?.privilegeContext).toEqual(["default-permissions"]);

    const shellEnabled = scan(`on: issues
jobs:
  x:
    steps:
      - uses: actions/ai-inference@v1
        with:
          copilot-allow-tools: shell(git:*)
          prompt: \${{ github.event.issue.body }}
`);
    expect(shellEnabled.findings.some((item) => item.ruleId === "AF001")).toBe(true);
  });

  it("AF005 reports broad write permissions", () => {
    expectRules(
      `on: workflow_dispatch
permissions: write-all
jobs:
  x:
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: inspect
`,
      ["AF005"],
    );
    expectRules(
      `on: workflow_dispatch
jobs:
  x:
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: inspect
`,
      ["AF005"],
    );
    expect(
      scan(`on: workflow_dispatch
permissions: {}
jobs:
  x:
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: inspect
`).findings.some((item) => item.ruleId === "AF005"),
    ).toBe(false);
  });

  it("AF006 reports secret availability with attacker-controlled prompt", () => {
    expectRules(
      `on: pull_request
jobs:
  x:
    steps:
      - uses: openai/codex-action@v1
        with:
          openai-api-key: \${{ secrets.OPENAI_API_KEY }}
          prompt: \${{ github.event.pull_request.body }}
`,
      ["AF006"],
    );
    expectRules(
      `on: pull_request
jobs:
  x:
    steps:
      - uses: openai/codex-action@v1
        env:
          OPENAI_API_KEY: \${{ secrets['OPENAI_API_KEY'] }}
        with:
          prompt: \${{ github.event.pull_request.body }}
`,
      ["AF006"],
    );

    const unrelatedSecret = scan(`on: pull_request
jobs:
  x:
    steps:
      - uses: openai/codex-action@v1
        with:
          prompt: \${{ github.event.pull_request.body }}
      - env:
          DEPLOY_TOKEN: \${{ secrets.DEPLOY_TOKEN }}
        run: echo deploy
`);
    expect(unrelatedSecret.findings.some((item) => item.ruleId === "AF006")).toBe(false);
  });

  it("tracks untrusted input through workflow and job environment variables", () => {
    expectRules(
      `on: issues
env:
  REQUEST: \${{ github.event.issue.body }}
permissions:
  issues: write
jobs:
  x:
    env:
      PROMPT: \${{ env.REQUEST }}
    steps:
      - uses: openai/codex-action@v1
        with:
          prompt: \${{ env.PROMPT }}
`,
      ["AF001"],
    );
  });

  it("does not accept a mere actor reference as a trust gate", () => {
    expectRules(
      `on: issue_comment
jobs:
  x:
    if: github.actor != ''
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: \${{ github.event.comment.body }}
`,
      ["AF004"],
    );
    expectRules(
      `on: issue_comment
jobs:
  x:
    steps:
      - if: github.event.comment.author_association == 'MEMBER'
        run: echo trusted
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: \${{ github.event.comment.body }}
`,
      ["AF004"],
    );
  });

  it("infers Gemini event context only when prompt is empty or omitted", () => {
    const implicit = scan(`on: pull_request_target
permissions:
  contents: write
jobs:
  x:
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
`);
    expect(implicit.findings.some((item) => item.ruleId === "AF001")).toBe(true);
    const explicit = scan(`on: pull_request_target
permissions:
  contents: write
jobs:
  x:
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: summarize the repository
`);
    expect(explicit.findings.some((item) => item.ruleId === "AF001")).toBe(false);
    expect(explicit.findings.some((item) => item.ruleId === "AF004")).toBe(true);
  });

  it("does not taint non-text issue metadata as prompt injection", () => {
    const result = scan(`on: issues
permissions:
  issues: write
jobs:
  x:
    steps:
      - uses: openai/codex-action@v1
        with:
          prompt: \${{ github.event.issue.number }}
`);
    expect(result.findings.some((item) => item.ruleId === "AF001")).toBe(false);
  });

  it("applies reasoned suppressions but never hides incomplete analysis", () => {
    const policy = parsePolicy(`version: 1
suppressions:
  - rule: AF004
    path: .github/workflows/test.yml
    reason: private repository actor policy
`).policy;
    const result = scan(
      `on: issues
jobs:
  x:
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: \${{ github.event.issue.body.* }}
`,
      policy,
    );
    expect(result.findings.find((item) => item.ruleId === "AF004")?.suppressed?.reason).toContain(
      "private",
    );
    expect(result.completeness).toBe("partial");
  });

  it("applies line-scoped inline suppressions only when they include a reason", () => {
    const source = `on: issues
permissions:
  contents: write
jobs:
  x:
    steps:
          # Security review
      # agentfence-ignore: AF001 -- reviewed prompt is constrained by repository policy
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: \${{ github.event.issue.body }}
`;
    const result = scan(source);
    expect(result.findings.find((item) => item.ruleId === "AF001")?.suppressed?.reason).toBe(
      "reviewed prompt is constrained by repository policy",
    );
    expect(result.findings.find((item) => item.ruleId === "AF004")?.suppressed).toBeUndefined();

    const missingReason = scan(
      source.replace("AF001 -- reviewed prompt is constrained by repository policy", "AF001"),
    );
    expect(
      missingReason.findings.find((item) => item.ruleId === "AF001")?.suppressed,
    ).toBeUndefined();

    const partial = scan(
      source
        .replace(
          "AF001 -- reviewed prompt is constrained by repository policy",
          "AF001 -- documented risk acceptance",
        )
        .replace("github.event.issue.body }}", "github.event.issue.body.* }}"),
    );
    expect(partial.completeness).toBe("partial");
    expect(partial.findings.find((item) => item.ruleId === "AF001")?.suppressed).toBeUndefined();
  });

  it("allows an inline suppression immediately before a job and keeps comments local", () => {
    const scoped = scan(`on: issues
permissions:
  contents: write
jobs:
  # agentfence-ignore: AF004 -- this job is restricted to maintainers
  triage:
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: \${{ github.event.issue.body }}
`);
    expect(scoped.findings.find((item) => item.ruleId === "AF004")?.suppressed?.reason).toBe(
      "this job is restricted to maintainers",
    );
    const outOfScope = scan(`on: issues
# agentfence-ignore: AF004 -- unrelated comment
permissions:
  contents: write
jobs:
  triage:
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
`);
    expect(outOfScope.findings.find((item) => item.ruleId === "AF004")?.suppressed).toBeUndefined();
  });

  it("does not let a step suppression bleed into another job", () => {
    const result = scan(`on: issues
permissions:
  contents: write
jobs:
  first:
    steps:
      # agentfence-ignore: AF001 -- this only covers the first action
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: \${{ github.event.issue.body }}
  second:
    steps:
      - uses: anthropics/claude-code-base-action@v1
        with:
          prompt: \${{ github.event.issue.body }}
`);
    const promptFindings = result.findings.filter((item) => item.ruleId === "AF001");
    expect(promptFindings).toHaveLength(2);
    expect(promptFindings.filter((item) => item.suppressed)).toHaveLength(1);
  });

  it("ignores suppression-looking text inside a block scalar", () => {
    const result = scan(`on: issues
permissions:
  contents: write
jobs:
  agent:
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: \${{ github.event.issue.body }}
  script:
    steps:
      - run: |
          # agentfence-ignore: AF004 -- this is script text
          - fake-step
`);
    expect(result.findings.find((item) => item.ruleId === "AF004")?.suppressed).toBeUndefined();
  });

  it("accepts a real inline YAML comment on a scalar header", () => {
    const result = scan(`on: workflow_dispatch
jobs:
  x:
    steps:
      - id: agent
        uses: anthropics/claude-code-base-action@v1
        with:
          prompt: summarize the repository
      - run: echo \${{ steps.agent.outputs.execution_file }} # agentfence-ignore: AF002 -- output is validated before use
`);
    expect(result.findings.find((item) => item.ruleId === "AF002")?.suppressed?.reason).toBe(
      "output is validated before use",
    );
  });

  it("does not treat an environment key as the start of a job", () => {
    const result = scan(`on: issues
jobs:
  one:
    env:
      # agentfence-ignore: AF004 -- this is only an environment entry
      one: unrelated
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
`);
    expect(result.findings.find((item) => item.ruleId === "AF004")?.suppressed).toBeUndefined();
  });

  it("uses parsed sequence positions for step scoping, including split list items", () => {
    const matrixComment = scan(`on: issues
jobs:
  first:
    strategy:
      matrix:
        option:
          # agentfence-ignore: AF004 -- this belongs to the matrix
          - one
    steps:
      - run: echo matrix
  second:
    steps:
      -
        uses: google-github-actions/run-gemini-cli@v0
`);
    expect(
      matrixComment.findings.find((item) => item.ruleId === "AF004")?.suppressed,
    ).toBeUndefined();

    const stepComment = scan(`on: issues
jobs:
  x:
    steps:
      # agentfence-ignore: AF004 -- reviewed step exception
      -
        uses: google-github-actions/run-gemini-cli@v0
`);
    expect(stepComment.findings.find((item) => item.ruleId === "AF004")?.suppressed?.reason).toBe(
      "reviewed step exception",
    );
  });

  it("parses YAML comments after apostrophes in plain scalar text", () => {
    const result = scan(`on: issues
jobs:
  x:
    steps:
      - name: Don't expose context # agentfence-ignore: AF004 -- reviewed prompt gating
        uses: google-github-actions/run-gemini-cli@v0
`);
    expect(result.findings.find((item) => item.ruleId === "AF004")?.suppressed?.reason).toBe(
      "reviewed prompt gating",
    );
  });

  it("recognizes a suppression comment before the first YAML document token", () => {
    const result = scan(`# agentfence-ignore: AF004 -- first-line review
{on: issues, permissions: write-all, jobs: {one: {steps: [{uses: google-github-actions/run-gemini-cli@v0}]}}}`);
    expect(result.findings.find((item) => item.ruleId === "AF004")?.suppressed?.reason).toBe(
      "first-line review",
    );

    const explicitDocument = scan(`# agentfence-ignore: AF004 -- explicit document review
--- {on: issues, permissions: write-all, jobs: {one: {steps: [{uses: google-github-actions/run-gemini-cli@v0}]}}}`);
    expect(
      explicitDocument.findings.find((item) => item.ruleId === "AF004")?.suppressed?.reason,
    ).toBe("explicit document review");

    const firstBlockKey = scan(`# agentfence-ignore: AF004 -- first block key review
jobs: {one: {steps: [{uses: google-github-actions/run-gemini-cli@v0}]}}
on: issues
`);
    expect(firstBlockKey.findings.find((item) => item.ruleId === "AF004")?.suppressed?.reason).toBe(
      "first block key review",
    );
  });

  it("suppresses only the selected occurrence of a repeated finding", () => {
    const source = `on: issues
jobs:
  first:
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
  second:
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
`;
    const unsuppressed = scan(source).findings.filter((item) => item.ruleId === "AF004");
    expect(unsuppressed.map((item) => item.range.start.line)).toEqual([5, 8]);

    const result = scan(
      source.replace(
        "  second:\n    steps:",
        "    # agentfence-ignore: AF004 -- only this job has an accepted exception\n  second:\n    steps:",
      ),
    );
    const findings = result.findings.filter((item) => item.ruleId === "AF004");
    expect(findings).toHaveLength(2);
    expect(findings[0]?.suppressed).toBeUndefined();
    expect(findings[0]?.range.start.line).toBe(5);
    expect(findings[1]?.suppressed?.reason).toBe("only this job has an accepted exception");
  });

  it("avoids false-positive AF001 when Claude or Codex explicitly restricts shell/write tools", () => {
    const readOnlyClaude = scan(`on: issue_comment
permissions:
  contents: read
jobs:
  review:
    if: github.event.comment.author_association == 'OWNER'
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          allowed_tools: Read,Grep,Glob
          prompt: \${{ github.event.comment.body }}
`);
    expect(readOnlyClaude.findings.some((item) => item.ruleId === "AF001")).toBe(false);

    const bashClaude = scan(`on: issue_comment
permissions:
  contents: read
jobs:
  review:
    if: github.event.comment.author_association == 'OWNER'
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          allowed_tools: Read,Bash(git:*)
          prompt: \${{ github.event.comment.body }}
`);
    expect(bashClaude.findings.some((item) => item.ruleId === "AF001")).toBe(true);

    const readOnlyCodex = scan(`on: pull_request
permissions:
  contents: read
jobs:
  review:
    steps:
      - uses: openai/codex-action@v1
        with:
          sandbox: read-only
          prompt: \${{ github.event.pull_request.body }}
`);
    expect(readOnlyCodex.findings.some((item) => item.ruleId === "AF001")).toBe(false);
  });

  it("rejects negated or OR-bypassed AF004 trust gates and detects pull_request_target PR merge refs", () => {
    // run-gemini-cli carries no built-in actor guard, so these cases exercise gate parsing
    // alone. On a provider that guards its own actor, AF004 is suppressed by that guard however
    // badly the `if:` is written, which would hide a gate-parsing regression.
    const bypassedGate = scan(`on: issue_comment
permissions: {}
jobs:
  review:
    if: github.event.comment.author_association == 'OWNER' || true
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: hello
`);
    expect(bypassedGate.findings.some((item) => item.ruleId === "AF004")).toBe(true);

    const negatedGate = scan(`on: issue_comment
permissions: {}
jobs:
  review:
    if: !(github.event.comment.author_association == 'OWNER')
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: hello
`);
    expect(negatedGate.findings.some((item) => item.ruleId === "AF004")).toBe(true);

    const compoundedSafe = scan(`on: issue_comment
permissions: {}
jobs:
  review:
    if: (github.event.comment.author_association == 'OWNER' || github.event.comment.author_association == 'MEMBER') && !github.event.comment.user.bot
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: hello
`);
    expect(compoundedSafe.findings.some((item) => item.ruleId === "AF004")).toBe(false);

    expectRules(
      `on: pull_request_target
permissions:
  contents: write
jobs:
  review:
    steps:
      - uses: actions/checkout@v5
        with:
          ref: refs/pull/\${{ github.event.pull_request.number }}/merge
`,
      ["AF003"],
    );
  });

  it("tracks toJSON(secrets), commit messages, and direct_prompt taint paths", () => {
    expectRules(
      `on: push
permissions:
  contents: read
jobs:
  triage:
    env:
      LEAK: \${{ toJSON(secrets) }}
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          direct_prompt: \${{ github.event.head_commit.message }}
`,
      ["AF001", "AF006"],
    );
  });

  it("does not emit AF001 or AF006 for benign non-agent step or job outputs", () => {
    const benign = scan(`on: workflow_dispatch
permissions:
  contents: write
jobs:
  prepare:
    outputs:
      tag: \${{ steps.meta.outputs.tag }}
    steps:
      - id: meta
        run: echo "tag=v1.0.0" >> "$GITHUB_OUTPUT"
  review:
    needs: prepare
    env:
      FROM_JOB: \${{ needs.prepare.outputs.tag }}
    steps:
      - id: cache
        uses: actions/cache@v4
      - uses: openai/codex-action@v1
        with:
          openai-api-key: \${{ secrets.OPENAI_API_KEY }}
          prompt: "Check \${{ steps.cache.outputs.cache-hit }} \${{ env.FROM_JOB }} \${{ jobs.prepare.outputs.tag }}"
`);
    expect(benign.findings.some((item) => item.ruleId === "AF001")).toBe(false);
    expect(benign.findings.some((item) => item.ruleId === "AF006")).toBe(false);

    const agentChained = scan(`on: workflow_dispatch
permissions:
  contents: write
jobs:
  generate:
    outputs:
      plan: \${{ steps.planner.outputs.final-message }}
    steps:
      - id: planner
        uses: openai/codex-action@v1
        with:
          prompt: plan
  execute:
    needs: generate
    steps:
      - uses: openai/codex-action@v1
        with:
          openai-api-key: \${{ secrets.OPENAI_API_KEY }}
          prompt: \${{ needs.generate.outputs.plan }}
`);
    expect(agentChained.findings.some((item) => item.ruleId === "AF001")).toBe(true);
    expect(agentChained.findings.some((item) => item.ruleId === "AF006")).toBe(true);
  });

  it("AF003 resolves env indirection and omitted permissions privilege", () => {
    expectRules(
      `on: pull_request_target
permissions:
  contents: write
jobs:
  x:
    env:
      PR_REF: \${{ github.event.pull_request.head.sha }}
    steps:
      - uses: actions/checkout@v5
        with:
          ref: \${{ env.PR_REF }}
`,
      ["AF003"],
    );
    expectRules(
      `on: pull_request_target
permissions:
  contents: write
jobs:
  x:
    steps:
      - uses: actions/checkout@v5
        env:
          PR_REF: refs/pull/\${{ github.event.pull_request.number }}/merge
        with:
          ref: \${{ env.PR_REF }}
`,
      ["AF003"],
    );
    expectRules(
      `on: pull_request_target
jobs:
  x:
    steps:
      - uses: actions/checkout@v5
        with:
          ref: \${{ github.event.pull_request.head.sha }}
        env:
          TOKEN: \${{ secrets.DEPLOY_TOKEN }}
`,
      ["AF003"],
    );
  });

  it("AF003 does not fire on read-only pull_request CI jobs", () => {
    // Regression: a plain PR type-check job (no `permissions:` key, no explicit
    // `ref`, no secrets, no agent) was reported as a critical AF003 because the
    // rule treated an omitted `permissions:` map as privileged. Observed on real
    // upstream CI (googleapis/python-genai `mypy.yml`).
    expectNoRules(
      `on:
  pull_request:
    branches:
      - main
jobs:
  mypy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run mypy
        run: mypy google/genai/
`,
    );
    // Explicit read-only scopes stay clean.
    expectNoRules(
      `on: pull_request
permissions:
  contents: read
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm ci && npm run lint
`,
    );
    // A default checkout under `pull_request` is ordinary CI even when the job
    // references a secret: GitHub withholds secrets from fork PR runs.
    expectNoRules(
      `on: pull_request
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: ./publish.sh
        env:
          PUBLISH_TOKEN: \${{ secrets.PUBLISH_TOKEN }}
`,
    );
    // The same checkout under a privileged trigger is the defect: the token now has
    // base-context write scope and secrets are available.
    expectRules(
      `on: pull_request_target
permissions:
  contents: read
  packages: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: ./publish.sh
        env:
          PUBLISH_TOKEN: \${{ secrets.PUBLISH_TOKEN }}
`,
      ["AF003"],
    );
  });

  it("AF008 flags persisted checkout credentials only beside an agent step", () => {
    // Agent job that leaves GITHUB_TOKEN on disk (artipacked class, agentic blast radius).
    expectRules(
      `on: pull_request_target
permissions:
  contents: write
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: anthropics/claude-code-action@v1
        with:
          prompt: \${{ github.event.pull_request.body }}
`,
      ["AF008"],
    );
    // persist-credentials: false removes the finding.
    expectNoRules(
      `on: workflow_dispatch
permissions: {}
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: openai/codex-action@v1
        with:
          prompt: "Summarize the release notes"
`,
    );
    // No agent step in the job: out of scope for AF008.
    expectNoRules(
      `on: pull_request
permissions:
  contents: read
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm test
`,
    );
  });

  it("keeps finding IDs distinct across jobs and stable across unrelated steps", () => {
    const job = `
    runs-on: ubuntu-latest
    steps:
      - id: agent
        uses: openai/codex-action@v1
`;
    const first = `on: workflow_dispatch
permissions:
  issues: write
jobs:
  first:${job}`;
    const original = scan(first).findings.find((finding) => finding.ruleId === "AF005")!;
    const repeated = scan(`# note\n${first}  second:${job}`).findings.filter(
      (finding) => finding.ruleId === "AF005",
    );
    expect(repeated).toHaveLength(2);
    expect(new Set(repeated.map((finding) => finding.fingerprint)).size).toBe(2);
    expect(repeated.map((finding) => finding.fingerprint)).toContain(original.fingerprint);
  });

  it("finds inherited workflow secrets and respects an agent step override", () => {
    const workflow = `on: issues
permissions: {}
env:
  REVIEW_TOKEN: \${{ secrets.REVIEW_TOKEN }}
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: openai/codex-action@v1
        with:
          sandbox: read-only
          prompt: \${{ github.event.issue.body }}
`;
    expect(scan(workflow).findings.some(({ ruleId }) => ruleId === "AF006")).toBe(true);
    const overridden = workflow.replace(
      "        with:",
      "        env:\n          REVIEW_TOKEN: disabled\n        with:",
    );
    expect(scan(overridden).findings.some(({ ruleId }) => ruleId === "AF006")).toBe(false);
  });

  it("accepts AF008 in policy and ignores checkout after the final agent", () => {
    // contents: write is what makes the persisted credential worth reporting; with an empty
    // permission map the token cannot change the repository and AF008 stays silent by design.
    const workflow = `on: workflow_dispatch
permissions:
  contents: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: openai/codex-action@v1
      - uses: actions/checkout@v4
`;
    expect(scan(workflow).findings.some(({ ruleId }) => ruleId === "AF008")).toBe(false);
    const checkoutFirst = workflow.replace(
      "      - uses: openai/codex-action@v1\n      - uses: actions/checkout@v4",
      "      - uses: actions/checkout@v4\n      - uses: openai/codex-action@v1",
    );
    const { policy } = parsePolicy(
      "version: 1\nsuppressions:\n  - rule: AF008\n    reason: Review complete\n",
    );
    expect(
      scan(checkoutFirst, policy).findings.find(({ ruleId }) => ruleId === "AF008")?.suppressed,
    ).toEqual({ reason: "Review complete" });
  });

  it("AF004 rejects issue.author_association on issue_comment and strips expression wrappers", () => {
    const issueAssocBypass = scan(`on: issue_comment
permissions: {}
jobs:
  x:
    if: github.event.issue.author_association == 'OWNER'
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: \${{ github.event.comment.body }}
`);
    expect(issueAssocBypass.findings.some((item) => item.ruleId === "AF004")).toBe(true);

    const wrappedCommentGate = scan(`on: issue_comment
permissions: {}
jobs:
  x:
    if: \${{ github.event.comment.author_association == 'OWNER' }}
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: \${{ github.event.comment.body }}
`);
    expect(wrappedCommentGate.findings.some((item) => item.ruleId === "AF004")).toBe(false);

    const senderGate = scan(`on: issue_comment
permissions: {}
jobs:
  x:
    if: \${{ github.event.sender.login == 'octocat' }}
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: \${{ github.event.comment.body }}
`);
    expect(senderGate.findings.some((item) => item.ruleId === "AF004")).toBe(false);

    const mixedEventGate = scan(`on: [issues, issue_comment]
permissions: {}
jobs:
  x:
    if: (github.event_name == 'issues' && github.event.issue.author_association == 'OWNER') || (github.event_name == 'issue_comment' && github.event.comment.author_association == 'OWNER')
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          prompt: hello
`);
    expect(mixedEventGate.findings.some((item) => item.ruleId === "AF004")).toBe(false);
  });

  it("supports inline agentfence-ignore on the same line as job_id:", () => {
    const single = scan(`on: issues
permissions: {}
jobs:
  triage: # agentfence-ignore: AF004 -- maintainer gated environment
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
`);
    expect(single.findings.find((item) => item.ruleId === "AF004")?.suppressed?.reason).toBe(
      "maintainer gated environment",
    );

    const scoped = scan(`on: issues
permissions: {}
jobs:
  first:
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
  second: # agentfence-ignore: AF004 -- only second job is gated
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
`);
    const active = scoped.findings.find((item) => item.ruleId === "AF004");
    expect(active?.suppressed).toBeUndefined();
    expect(active?.range.start.line).toBe(6);
  });

  it("handles claude_args --allowedTools and --disallowedTools accurately", () => {
    const readOnly = scan(`on: issue_comment
permissions: {}
jobs:
  review:
    if: github.event.comment.author_association == 'OWNER'
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          claude_args: '--allowedTools "Read,Grep,Glob"'
          prompt: \${{ github.event.comment.body }}
`);
    expect(readOnly.findings.some((item) => item.ruleId === "AF001")).toBe(false);

    const commaSeparatedBash = scan(`on: issue_comment
permissions: {}
jobs:
  review:
    if: github.event.comment.author_association == 'OWNER'
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          claude_args: '--allowedTools "Read,Bash(git:*)"'
          prompt: \${{ github.event.comment.body }}
`);
    expect(commaSeparatedBash.findings.some((item) => item.ruleId === "AF001")).toBe(true);

    const editAllowed = scan(`on: issue_comment
permissions: {}
jobs:
  review:
    if: github.event.comment.author_association == 'OWNER'
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          claude_args: '--allowedTools=Read,Edit'
          prompt: \${{ github.event.comment.body }}
`);
    expect(editAllowed.findings.some((item) => item.ruleId === "AF001")).toBe(true);

    const disallowedBash = scan(`on: issue_comment
permissions: {}
jobs:
  review:
    if: github.event.comment.author_association == 'OWNER'
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          claude_args: '--disallowedTools Bash'
          prompt: \${{ github.event.comment.body }}
`);
    expect(disallowedBash.findings.some((item) => item.ruleId === "AF001")).toBe(false);

    const partialDisallowedBash = scan(`on: issue_comment
permissions: {}
jobs:
  review:
    if: github.event.comment.author_association == 'OWNER'
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          claude_args: '--disallowedTools "Bash(rm:*)"'
          prompt: \${{ github.event.comment.body }}
`);
    expect(partialDisallowedBash.findings.some((item) => item.ruleId === "AF001")).toBe(true);
  });

  it("handles gh-aw case-insensitive tools like Bash and Edit", () => {
    const result = scanWorkflow({
      path: ".github/workflows/review.md",
      source: "---\non: issues\npermissions: {}\ntools:\n  Bash: true\n---\nReview.\n",
    });
    expect(result.workflow.jobs[0]?.steps[0]?.capabilities).toContain("SHELL_CAPABILITY");
  });
});

function expectRules(source: string, expected: string[]): void {
  const rules = scan(source).findings.map((item) => item.ruleId);
  for (const rule of expected)
    expect(rules, `Expected ${rule}, received ${rules.join(", ")}`).toContain(rule);
}

function expectNoRules(source: string): void {
  const rules = scan(source).findings.map((item) => item.ruleId);
  expect(rules, `Expected no findings, received ${rules.join(", ")}`).toEqual([]);
}
