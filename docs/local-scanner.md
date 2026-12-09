# Local scanner and Action usage

AgentFence scans workflows and MCP configurations locally with zero network egress during analysis. The standalone Apache-2.0 CLI (`agentfence-cli` and `@tensorjetai/agentfence` v0.1.10) is published on npm, and this repository provides the composite GitHub Action (`action.yml`).

## CLI

Run directly from npm in any repository (Node.js 22.12+, zero install required):

```bash
npx agentfence-cli --format text .
npx agentfence-cli --format sarif . > agentfence.sarif
npx agentfence-cli --version
# Or via the TensorJetAI scoped package:
npx @tensorjetai/agentfence --format text .
```

Or install dependencies and run from source inside this repository:

```bash
pnpm install --frozen-lockfile
pnpm build
pnpm --silent scan
pnpm --silent scan --format text
pnpm --silent scan --format sarif . > agentfence.sarif
node packages/analyzer/dist/src/cli-entry.js --version
```

Run the CLI from the repository you want to analyze. With no path, it discovers supported workflow files under `.github/workflows` and recognizes instruction documents as context. You can also pass a workflow file or workflow directory explicitly. It loads `.agentfence.yml` from the working directory. An invalid policy produces an incomplete report rather than silently applying defaults.

Exit codes are `0` for a complete scan with no blocking findings, `1` when a finding meets the blocking severity, and `2` for incomplete analysis or invalid usage. Without a policy file, findings of any severity block. A valid policy file defaults to `blockingSeverity: critical` and can set a different threshold. The scanner reads local files, does not upload source or reports, and does not execute workflows, prompts, or MCP servers.

## Local GitHub Action

The root `action.yml` runs the published `agentfence-cli` (pinned to a release) on the runner, writes SARIF to a local file, and prints human-readable findings to the job summary. It does not upload the report or request repository write permissions. The default is report-first: the job stays green and findings are shown; set `fail-on-findings: "true"` to gate.

```yaml
permissions:
  contents: read

steps:
  - uses: actions/checkout@v5
    with:
      persist-credentials: false
  - name: AgentFence scan
    uses: tensorjetai/agentfence@v0.1.10
    # with:
    #   path: .
    #   fail-on-findings: "true"   # opt in to blocking
```

The action fetches the pinned CLI from npm at run time; source analysis itself is local. Supply-chain-sensitive repositories can pin the action to a reviewed commit SHA (`uses: tensorjetai/agentfence@<sha>`) or vendor a reviewed checkout and reference it with `uses: ./.agentfence-tool` — the vendored form keeps the CLI off the network entirely but requires you to review and update the checkout yourself.

Use `continue-on-error: true` when a later step should process the report despite a failing exit code. Uploading SARIF is a separate choice (for example `github/codeql-action/upload-sarif`) and may require GitHub Code Security access for private repositories and additional workflow permissions.

## Analysis boundaries

Local reusable workflow analysis retains each invocation's context for supported input expressions, defaults, environment references, permissions, secret availability, and declared output bridges. Repeated calls are analyzed separately and findings are deduplicated. Local composite actions are expanded with scoped step references and output bridges. The parser expands supported YAML aliases within fixed limits and retains the alias location in reports. The parser does not rewrite workflow source to substitute caller text. Unsupported mappings and resolution failures produce diagnostics.

This is not complete interprocedural or runtime analysis. Remote workflows and local JavaScript/Docker action internals are not resolved. Unsupported expression syntax, unknown permission ceilings, and unresolved output paths remain partial. A standalone `action.yml` needs a calling workflow to establish its authority and input context; include the caller in the scan. Reusable outputs implemented through composite actions can remain partial because those boundaries are resolved in separate stages.

The documented no-prompt Claude interactive mode (`@v1`, `@v1.x.y`, or 40-char SHA) and no-prompt Gemini CLI triage on issue and pull-request events contribute implicit event context to prompt analysis. Explicit non-empty Gemini prompts do not receive that implicit context, and explicit read-only tool configs (`allowed_tools`, Codex `sandbox: read-only`) suppress false-positive `SHELL_CAPABILITY` taint. Provider modes and moving tags remain explicit coverage boundaries.

The scanner discovers `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/settings.json`, and `.gemini/settings.json`. AF007 reports unpinned server packages/images (`npx`, `npm exec`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `pipx`, `docker run`), non-loopback cleartext `http://` endpoints, embedded static tokens, `trust: true`, wildcard enablement, and blanket tool approvals (`mcp__*`, `Bash(*)`, `bypassPermissions`). VS Code MCP files can include comments and trailing commas. Invalid or oversized configuration is incomplete. Commands are never executed; exact version pinning does not prove that a server is safe. Instruction prose, remote MCP responses, and arbitrary executable configuration are not analyzed. A parsed instruction document does not establish that its instructions are safe.

Provider authorization is separate from content trust. A provider may restrict who starts a run while still reading attacker-controlled PR or issue content. Unknown action revisions do not inherit verified guard assumptions merely because the action name matches.

## Reproducible development benchmark

```bash
pnpm --silent benchmark:accuracy
```

The benchmark reports expected-versus-observed rule presence, per-rule counts, and completeness matches on paired synthetic development fixtures. It is not an incident replay, independently labeled corpus, or real-world precision/recall estimate. The command fails when fixture expectations or completeness checks differ. A passing report validates these fixtures only.

`pnpm --silent evaluate:real-world` produces an observational report over pinned public-source cases, including full agentic workflow files and clearly marked conventional-workflow excerpts. It computes no accuracy metrics without independent labels. See [review protocol and provenance](evaluation-review.md).
