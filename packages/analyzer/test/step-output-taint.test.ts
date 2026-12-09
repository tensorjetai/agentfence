import { describe, expect, it } from "vitest";
import {
  agentOutputShellPath,
  promptTaintPaths,
  resolveOutputProvenance,
} from "../src/dataflow/index.js";
import { parseYamlWorkflow } from "../src/parse/yaml.js";
import { ProviderRegistry } from "../src/providers/index.js";

const scan = (source: string) => {
  const workflow = parseYamlWorkflow("x.yml", source);
  const registry = new ProviderRegistry();
  workflow.jobs = workflow.jobs.map((job) => ({
    ...job,
    steps: job.steps.map((step) => registry.decorate(step)),
  }));
  return workflow;
};

describe("step output taint carriers", () => {
  it("resolves agent output consumed as a bare shell variable", () => {
    const workflow = scan(`on: workflow_dispatch
permissions:
  contents: read
jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - id: ai
        uses: openai/codex-action@v1
        with:
          prompt: Produce the migration command.
      - name: Run the plan
        env:
          PLAN: \${{ steps.ai.outputs.final-message }}
        run: |
          set -euo pipefail
          bash -c "$PLAN"
`);
    const job = workflow.jobs[0]!;
    expect(agentOutputShellPath(workflow, job, job.steps[1]!)).toMatchObject({
      label: "AGENT_OUTPUT",
      source: "steps.ai.outputs.final-message",
    });
  });

  it("does not read an untrusted event text shell variable as agent output", () => {
    const workflow = scan(`on: issues
jobs:
  x:
    steps:
      - name: Prepare context
        env:
          TITLE: \${{ github.event.issue.title }}
        run: jq --arg title "$TITLE" . <<< '{}'
`);
    const job = workflow.jobs[0]!;
    expect(agentOutputShellPath(workflow, job, job.steps[0]!)).toBeUndefined();
  });

  it("does not taint a bare $VAR that only appears in a shell comment or single quotes", () => {
    const workflow = scan(`on: pull_request
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - id: ai
        uses: anthropics/claude-code-action@v1
        with:
          prompt: summarize the repo
      - id: use
        run: |
          # $PLAN was reviewed; this is only a comment
          echo 'literal $PLAN stays literal, single-quoted'
          echo finished
        env:
          PLAN: \${{ steps.ai.outputs.plan }}
`);
    const job = workflow.jobs[0]!;
    expect(agentOutputShellPath(workflow, job, job.steps[1]!)).toBeUndefined();
  });

  it("still taints a bare $VAR interpolated in a genuine double-quoted position", () => {
    const workflow = scan(`on: pull_request
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - id: ai
        uses: anthropics/claude-code-action@v1
        with:
          prompt: summarize the repo
      - id: use
        run: |
          # $PLAN was reviewed; this is only a comment
          echo 'literal $PLAN stays literal, single-quoted'
          bash -c "$PLAN"
        env:
          PLAN: \${{ steps.ai.outputs.plan }}
`);
    const job = workflow.jobs[0]!;
    expect(agentOutputShellPath(workflow, job, job.steps[1]!)).toMatchObject({
      label: "AGENT_OUTPUT",
      source: "steps.ai.outputs.plan",
    });
  });

  it("does not taint a step that uses an exported variable before the exporting step", () => {
    const workflow = scan(`on: pull_request
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - id: early
        run: |
          # PLAN does not exist yet; the export happens in a later step
          echo "check $PLAN"
      - id: ai
        uses: anthropics/claude-code-action@v1
        with:
          prompt: plan
      - id: export
        run: echo "PLAN=\${{ steps.ai.outputs.plan }}" >> "$GITHUB_ENV"
`);
    const job = workflow.jobs[0]!;
    expect(agentOutputShellPath(workflow, job, job.steps[0]!)).toBeUndefined();
  });

  it("lets a step's own env shadow a later $GITHUB_ENV export of the same name", () => {
    const workflow = scan(`on: pull_request
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - id: early
        run: echo "$PLAN"
        env:
          PLAN: literal-safe-value
      - id: ai
        uses: anthropics/claude-code-action@v1
        with:
          prompt: plan
      - id: export
        run: echo "PLAN=\${{ steps.ai.outputs.plan }}" >> "$GITHUB_ENV"
`);
    const job = workflow.jobs[0]!;
    expect(agentOutputShellPath(workflow, job, job.steps[0]!)).toBeUndefined();
  });

  it("lets a step's own env shadow an EARLIER $GITHUB_ENV export of the same name", () => {
    const workflow = scan(`on: pull_request
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - id: ai
        uses: anthropics/claude-code-action@v1
        with:
          prompt: plan
      - id: export
        run: echo "PLAN=\${{ steps.ai.outputs.plan }}" >> "$GITHUB_ENV"
      - id: safe
        run: echo "$PLAN"
        env:
          PLAN: literal-safe-value
`);
    const job = workflow.jobs[0]!;
    expect(agentOutputShellPath(workflow, job, job.steps[2]!)).toBeUndefined();
  });

  it("resolves an agent output exported into $GITHUB_ENV in an earlier step", () => {
    const workflow = scan(`on: workflow_dispatch
jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - id: ai
        uses: openai/codex-action@v1
        with:
          prompt: Produce the migration command.
      - name: Export
        env:
          PLAN: \${{ steps.ai.outputs.final-message }}
        run: echo "PLAN=$PLAN" >> "$GITHUB_ENV"
      - name: Apply
        run: eval "$PLAN"
`);
    const job = workflow.jobs[0]!;
    expect(agentOutputShellPath(workflow, job, job.steps[2]!)).toMatchObject({
      label: "AGENT_OUTPUT",
      source: "steps.ai.outputs.final-message",
    });
  });

  it("treats a whole-output-map read as the agent output it summarizes", () => {
    const workflow = scan(`on: workflow_dispatch
jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - id: ai
        uses: openai/codex-action@v1
        with:
          prompt: Produce the migration command.
      - name: Archive
        run: echo '\${{ toJSON(steps.ai.outputs) }}' > outputs.json
`);
    const job = workflow.jobs[0]!;
    expect(agentOutputShellPath(workflow, job, job.steps[1]!)).toMatchObject({
      label: "AGENT_OUTPUT",
      source: "steps.ai.outputs",
    });
  });

  it("resolves a job output declared straight from event text as untrusted", () => {
    const workflow = scan(`on: pull_request
permissions:
  contents: write
jobs:
  prepare:
    runs-on: ubuntu-latest
    outputs:
      instruction: \${{ github.event.pull_request.body }}
    steps:
      - run: echo collected
  review:
    needs: prepare
    runs-on: ubuntu-latest
    steps:
      - uses: openai/codex-action@v1
        with:
          openai-api-key: \${{ secrets.OPENAI_API_KEY }}
          prompt: \${{ needs.prepare.outputs.instruction }}
`);
    const job = workflow.jobs[1]!;
    expect(promptTaintPaths(workflow, job, job.steps[0]!)).toMatchObject([
      { label: "UNTRUSTED_EVENT_TEXT", source: "github.event.pull_request.body" },
    ]);
  });

  it("resolves a shell-written step output into a downstream agent prompt", () => {
    const workflow = scan(`on: issue_comment
permissions:
  contents: write
jobs:
  triage:
    runs-on: ubuntu-latest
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
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: \${{ secrets.ANTHROPIC_API_KEY }}
          prompt: \${{ steps.context.outputs.body }}
`);
    const job = workflow.jobs[0]!;
    expect(promptTaintPaths(workflow, job, job.steps[1]!)).toMatchObject([
      { label: "UNTRUSTED_EVENT_TEXT", source: "github.event.comment.body" },
    ]);
  });

  it("rejects trailing garbage segments on step-output paths", () => {
    const workflow = scan(`on: pull_request
jobs:
  j:
    steps:
      - id: collect
        env:
          TITLE: \${{ github.event.pull_request.title }}
        run: printf 'text=%s\\n' "$TITLE" >> "$GITHUB_OUTPUT"
      - id: read
        run: echo ok
`);
    const job = workflow.jobs[0]!;
    const options = { includeStepEnv: true };
    // The real path resolves to the untrusted source it was written from.
    expect(
      resolveOutputProvenance(
        workflow,
        job,
        job.steps[1]!,
        "steps.collect.outputs.text",
        new Set(),
        options,
      ),
    ).toMatchObject({ label: "UNTRUSTED_EVENT_TEXT" });
    // An index-qualified read stays accepted (isOutputReference documents it).
    expect(
      resolveOutputProvenance(
        workflow,
        job,
        job.steps[1]!,
        "steps.collect.outputs.text.0",
        new Set(),
        options,
      ),
    ).toMatchObject({ label: "UNTRUSTED_EVENT_TEXT" });
    // A trailing garbage segment is not a real path shape: no provenance.
    expect(
      resolveOutputProvenance(
        workflow,
        job,
        job.steps[1]!,
        "steps.collect.outputs.text.evil",
        new Set(),
        options,
      ),
    ).toBeUndefined();
    expect(
      resolveOutputProvenance(
        workflow,
        job,
        job.steps[1]!,
        "needs.j.outputs.text.evil",
        new Set(),
        options,
      ),
    ).toBeUndefined();
  });
});
