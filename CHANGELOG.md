# Changelog

All notable changes to AgentFence are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **`AF008` — workflow credential persisted beside an agent step.** `actions/checkout` writes the workflow credential into the runner's git config unless `persist-credentials: false` is set, so anything that later runs in the same job can read a live `GITHUB_TOKEN` (the artipacked class). `AF008` fires only when that job also runs a modeled agent step, where untrusted input may influence the execution that reaches the credential. Reports at `high` and does not block by default, so existing CI is unaffected.

### Fixed

- **`AF003` no longer reports critical on read-only `pull_request` CI jobs.** The rule gated on `privilege.length > 0`, and `privilegeContext()` returns `["default-permissions"]` for a job that omits `permissions:`, so "has a permission context" was treated as "is privileged". Combined with the default-`ref` check \/ which matches every ordinary PR CI checkout \/ a plain type-check job was reported at critical. `AF003` now requires actual write capability or secrets, matching what the READMEs already documented.
- Benchmark corpus fixtures now include the Actions-required `runs-on` key. The jobs omitted it, so the files were not valid workflow definitions and third-party scanners rejected them at input validation.

## [0.1.4] - 2026-11-18

### Added

- OIDC trusted-publishing workflow for npm releases (`agentfence-cli`, `@tensorjetai/agentfence`).

### Fixed

- Analyzer precision and MCP configuration checks shipped with the 0.1.4 release line.

## [0.1.3] - 2026-11-16

### Added

- npm publish workflow (OIDC / `NPM_TOKEN`) and `version:bump` helper.

### Fixed

- Tightened `AF001`–`AF007` precision: trust-gate recognition, Docker checks, implicit SHA refs, and MCP server checks.

## [0.1.2] - 2026-11-15

### Changed

- Expanded README with quick start, rule summary, and benchmark guidance.

## [0.1.1] - 2026-11-14

### Added

- Initial public Apache-2.0 open-core release: `AF001`–`AF007` static taint and MCP-config rules, SARIF 2.1.0 / JSON / text output, inline `# agentfence-ignore` suppressions, and the composite GitHub Action (`action.yml`).

[0.1.4]: https://github.com/tensorjetai/agentfence/releases/tag/v0.1.4
