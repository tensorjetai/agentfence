# AgentFence

> Deterministic static security analyzer for AI coding agents, MCP configs, and GitHub Actions workflows by **TensorJetAI**.

AgentFence parses GitHub Actions workflows (`.github/workflows/*.yml`), GitHub Agentic Workflow Markdown (`gh-aw`), and committed agent/MCP configurations (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/settings.json`, `.gemini/settings.json`), traces untrusted input flows across `env:` and step outputs, and emits actionable SARIF 2.1.0, JSON, or terminal findings (`AF001`–`AF008`).

[![npm version](https://img.shields.io/npm/v/agentfence-cli.svg)](https://www.npmjs.com/package/agentfence-cli)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

> **Official npm packages:** **`agentfence-cli`** ([npm](https://www.npmjs.com/package/agentfence-cli)) and **`@tensorjetai/agentfence`** ([npm](https://www.npmjs.com/package/@tensorjetai/agentfence)). Unscoped `agentfence` on npm belongs to an unrelated third-party project.

---

## Quick Start (CLI)

Requirements: Node.js 22.12+ (Node.js 24 LTS recommended). Zero source code leaves your terminal or CI runner.

```bash
# Run human-readable static analysis across the repository
npx agentfence-cli --format text .

# Or use the scoped TensorJetAI package
npx @tensorjetai/agentfence --format text .

# Generate SARIF 2.1.0 for GitHub Code Scanning
npx agentfence-cli --format sarif .github/workflows/review.yml > agentfence.sarif

# Emit structured JSON
npx agentfence-cli --format json .
```

Exit codes: `0` for completed analysis with no unsuppressed findings, `1` for unsuppressed findings of any severity, and `2` for invalid arguments or incomplete analysis. See [local scanner and Action usage](docs/local-scanner.md) and the [rule reference](docs/rule-reference.md).

---

## GitHub Action (CI)

Add AgentFence to any workflow — it reports findings in the job summary and fails the job only when you opt in:

```yaml
permissions:
  contents: read

jobs:
  agent-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          persist-credentials: false
      - name: AgentFence scan
        uses: tensorjetai/agentfence@v0.1.10
        # Reports by default. Add `fail-on-findings: "true"` to gate the job.
```

The action runs the published `agentfence-cli` on the runner; your source code is never uploaded. Pin to a release tag (`@v0.1.10`) or a commit SHA for supply-chain-sensitive repositories. See [local scanner and Action usage](docs/local-scanner.md).

---

## Why Naive Workflow Scans Miss Agent Risks

- **`env:` & Step-Output Indirection (`AF001`, `AF002`):** Untrusted event fields (`issue.body`, `pull_request.body`, comments) pass through intermediate `env:` bindings or `steps.<id>.outputs.*` before hitting an agent prompt or shell `run:` step.
- **Untrusted Checkouts in Privileged Jobs (`AF003`):** Checking out a contributor ref (`github.event.pull_request.head.*`, `github.head_ref`, or `refs/pull/.../head|merge`) under a trigger that runs with base-context privileges (`pull_request_target` or `workflow_run`) inside a job with write `permissions` or repository secrets exposes privileged execution to PR-controlled files. A `pull_request` checkout is not reported: GitHub gives fork runs a read-only token and withholds repository secrets, so that is ordinary CI. A fail-closed `author_association` gate on the job also clears it.
- **Implicit Event Context (`AF001`):** No-prompt interactive modes on `anthropics/claude-code-action` (`@v1` or pinned commit SHA) and triage flows on `google-github-actions/run-gemini-cli` ingest issue/PR text even without an explicit `prompt:` expression, while explicit read-only tool configs (`allowed_tools`, Codex `sandbox: read-only`) avoid false positives.
- **Risky Committed MCP Server Configs (`AF007`):** `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/settings.json`, and `.gemini/settings.json` can invoke unpinned runners (`npx`, `npm exec`, `bunx`, `pnpm dlx`, `uvx`, `pipx`, `docker run`), expose cleartext `http://` URLs or static secrets, or grant `trust: true` / `mcp__*` / `Bash(*)` approvals without running any workflow.
- **Credential persistence before an agent (`AF008`):** A checkout before an agent persists a credential that can write, or a supplied token or SSH key whose scope cannot be verified. GitHub's job permission map applies to the default workflow token. Custom checkout credentials have their own scopes.

---

## Rule Catalog (`AF001`–`AF008`)

| Rule    | Severity          | Blocks by default¹ | Condition                                                                                                                                                                                                                                                                                                              | Primary Remediation                                                                          |
| :------ | :---------------- | :----------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------- |
| `AF001` | **Critical**      | Yes                | Untrusted event or repository data reaches a privileged agent prompt.                                                                                                                                                                                                                                                  | Add a fail-closed trust gate or split read/write jobs.                                       |
| `AF002` | **Critical**      | Yes                | Recognized AI agent output flows into shell execution (`run:`).                                                                                                                                                                                                                                                        | Validate strict structured outputs and map to allowlisted commands.                          |
| `AF003` | **Critical**      | Yes                | Contributor-controlled `actions/checkout` ref (`pull_request.head.*`, `head_ref`, or `refs/pull/...`) under a privileged trigger (`pull_request_target`, `workflow_run`) with no actor gate, in a job with write permissions or secrets.                                                                               | Analyze untrusted PR revisions in a separate unprivileged job.                               |
| `AF004` | **High**          | No                 | Public event trigger starts an agent without a fail-closed `author_association`, `github.actor`, or verified provider write-actor gate. A provider that authorises the actor itself (`claude-code-action@v1` on its entity events, `codex-action@v1` on every event) counts as gated unless the override input is set. | Enforce a fail-closed trust condition on job/step execution.                                 |
| `AF005` | **High**          | No                 | Agent job holds broad write `permissions` (emits suggested YAML diff). `copilot-requests: write` and `id-token: write` are excluded: the first is required for a Copilot agent job to run at all, the second mints an OIDC token for an external audience and grants nothing in the repository.                        | Default to `permissions: {}` and grant minimal job scopes.                                   |
| `AF006` | **Critical**      | Yes                | Repository secret (`secrets.*` or `toJSON(secrets)`) is exposed in an agent context influenced by untrusted input.                                                                                                                                                                                                     | Move credential access to a separate maintainer-approved stage.                              |
| `AF007` | **Medium / High** | No                 | `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, or `.{claude,gemini}/settings.json` uses unpinned runners (`npx`/`uvx`/`bunx`/`pnpm dlx`/`docker`), cleartext `http://`, embedded credentials, `trust: true`, or `mcp__*`/`Bash(*)` wildcards.                                                                    | Pin exact reviewed packages/images, use HTTPS + env placeholders, and narrow tool approvals. |
| `AF008` | **High**          | No                 | A checkout before an agent persists a credential that can write, or a supplied token or SSH key whose scope cannot be verified.                                                                                                                                                                                        | Set `persist-credentials: false` and pass only the scoped credential each step needs.        |

¹ "Blocks by default" assumes a `.agentfence.yml` is present, where `blockingSeverity` defaults to `critical`. **With no policy file the threshold is `low`, so every severity blocks.** Add a policy file to get the behavior in this column. See [local scanner usage](docs/local-scanner.md#cli).

---

## Configuration (`.agentfence.yml`) & Inline Suppressions

Configure blocking thresholds, active providers, reusable workflow depth (`1`–`5`), and time-bounded suppressions in `.agentfence.yml`:

```yaml
version: 1
blockingSeverity: critical
providers:
  enabled:
    - github-agentic-workflows
    - claude
    - codex
    - gemini
    - actions-ai-inference
limits:
  reusableWorkflowDepth: 5
suppressions:
  - rule: AF004
    path: .github/workflows/triage.yml
    reason: Approved maintainer-only triage workflow
    expires: "2026-12-31"
```

Or suppress reviewed exceptions inline (requires complete analysis and a non-empty reason):

```yaml
# agentfence-ignore: AF004 -- Gated via repository environment approval
```

---

## Local Development

```bash
pnpm install --frozen-lockfile
pnpm build
pnpm test
pnpm typecheck
```

Run the CLI directly from source:

```bash
pnpm --silent scan --format text .
pnpm --silent scan --format sarif .github/workflows/review.yml > agentfence.sarif
```

Verify synthetic benchmarks and pinned public-source observations:

```bash
pnpm --silent benchmark:accuracy
pnpm --silent evaluate:real-world
```

---

## Coverage and Limits

AgentFence models supported GitHub expression flows and provider profiles (`anthropics/claude-code-action`, `anthropics/claude-code-base-action`, `openai/codex-action`, `google-github-actions/run-gemini-cli`, `actions/ai-inference`, and `github/gh-aw`); it does not execute workflows, LLMs, or MCP servers or prove runtime safety. `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, and `.github/agents/*.md` are recognized as instruction context, not executable workflows, and their prose is not currently analyzed.

Local scans preserve supported caller input/default/environment references, secret availability, permissions, trigger context, and output bridges across local reusable workflows and composite actions. `AF007` audits `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/settings.json`, and `.gemini/settings.json` statically without executing MCP servers. Unsupported expression syntax and unresolved external references remain explicit `partial` diagnostics rather than being silently ignored. See [local scanner and Action usage](docs/local-scanner.md), [rule reference](docs/rule-reference.md), [evaluation review protocol](docs/evaluation-review.md), and [how AgentFence compares to zizmor and CodeQL](docs/scanner-comparison.md) — including the classes they cover better.

---

## License

Apache License 2.0 (`Apache-2.0`). See [LICENSE](LICENSE).
