# Changelog

All notable changes to AgentFence are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
