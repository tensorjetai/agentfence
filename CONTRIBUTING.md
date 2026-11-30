# Contributing to AgentFence

Thanks for taking a look. AgentFence is a deterministic static analyzer for AI coding agents, MCP configs, and GitHub Actions workflows — "deterministic" is the property to protect: same input and version, same findings, zero LLM calls, zero network.

## Before you start

- Requirements: Node.js 22.12+ (24 LTS recommended) and pnpm 10+.
- Install: `pnpm install --frozen-lockfile`
- Check the rule reference first: [`docs/rule-reference.md`](docs/rule-reference.md).

## Local loop

```bash
pnpm build          # build all packages
pnpm test           # vitest suite
pnpm typecheck      # tsc across packages
pnpm lint           # prettier --check
pnpm scan --format text .   # run the analyzer from source on this repo
```

Run a single suite with `pnpm test:analyzer` or a specific file, e.g. `pnpm vitest run packages/analyzer/test/fixture-corpus.test.ts`.

## Adding or changing a rule

1. Add fixture pairs to the benchmark corpus: one vulnerable, one hardened. Rules without a hardened counter-example tend to become false-positive machines.
2. Implement the rule in `packages/analyzer`.
3. Run `pnpm benchmark:accuracy` and confirm you did not regress existing cases.
4. Update `docs/rule-reference.md` in the same PR.

False-positive reports are the most useful issues you can file. Include the offending workflow file (or a minimal reduction) and the expected outcome.

## Scope

This repository is the Apache-2.0 open-core analyzer. Requests for hosted dashboards, team/org management UIs, or runtime monitoring are out of scope by design — the product stays runner-local. Baseline gating, attestation bundles, and Markdown PR summaries live in the commercial Docker distribution and are not accepted here.

## Pull requests

- One rule or one fix per PR; describe the data flow it models.
- `pnpm lint`, `pnpm typecheck`, and `pnpm test` must pass.
- Keep `action.yml` runnable without network beyond npm install.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Do not open a public issue for unpatched vulnerabilities.
