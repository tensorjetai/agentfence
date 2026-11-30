# Security Policy

AgentFence is a deterministic static analyzer that runs entirely on your machine or CI runner. It reads local workflow and config files and never uploads source code.

## Reporting a Vulnerability

If you find a security vulnerability in AgentFence itself (the CLI, the GitHub Action, or this repository's tooling), report it privately:

- **Email:** support@tensorjetai.com — include "AgentFence security" in the subject.
- Or open a **private security advisory**: https://github.com/tensorjetai/agentfence/security/advisories/new

Please do not open a public issue for unpatched vulnerabilities. We aim to acknowledge within 3 business days and ship a fix or guidance within 30 days for confirmed issues.

## What this tool does — and does not — guarantee

AgentFence performs **static analysis only**:

- It traces untrusted GitHub event data (`github.event.*`) across `env:` bindings, step outputs, and local reusable/composite workflows into AI agent action inputs (`AF001`–`AF007`).
- It **does not** stop prompt injection at runtime and does not make an LLM immune to adversarial input. A clean scan is not a security proof.
- It complements `zizmor`, `actionlint`, CodeQL, and runtime sandboxing; it does not replace them.
- Findings are deterministic for a given input and version, but coverage of every agentic-workflow pattern is not claimed. Treat "no findings" as "no known pattern matched", not "safe".

Use your judgment on remediation advice; the analyzer flags data flows, and the correct fix depends on your trust boundaries.

## Scanning third-party repositories responsibly

Running `npx agentfence-cli` against a **public** repository's committed workflow files is local, read-only analysis of public content. If you plan to contact a project about findings:

1. Re-verify the finding locally against the current default branch.
2. Follow that project's own `SECURITY.md` disclosure process where one exists.
3. Give maintainers reasonable time (we suggest 90 days) before any public disclosure.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | ✅        |

Security fixes ship in the next release; older versions are not back-patched while the project is pre-1.0.
