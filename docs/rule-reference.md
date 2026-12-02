# Rule reference

| Rule  | Severity    | Blocks by default¹ | Condition                                                                                                                                           | Primary remediation                                                                   |
| ----- | ----------- | -----------------: | --------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| AF001 | Critical    |                Yes | Untrusted event/repository data reaches privileged agent prompt                                                                                     | Add trust gate; split read/write jobs                                                 |
| AF002 | Critical    |                Yes | Recognized agent output reaches shell execution                                                                                                     | Validate strict structured output; map allowlisted commands                           |
| AF003 | Critical    |                Yes | Contributor-controlled checkout ref under `pull_request_target`/`workflow_run`, no actor gate, with write scopes or secrets                         | Analyze base revision in unprivileged job                                             |
| AF004 | High        |                 No | A public trigger starts an agent without a verified actor gate. Provider overrides that allow non-writers or bots leave the finding active.         | Add a fail-closed trust predicate.                                                    |
| AF005 | High        |                 No | Agent job receives broad repository write permissions. `copilot-requests` and `id-token` are excluded from this check.                              | Grant only the permissions the job needs.                                             |
| AF006 | Critical    |                Yes | Secret (`secrets.*` or `toJSON(secrets)`) is available where untrusted data influences agent behavior                                               | Move credential use to separate approved stage                                        |
| AF007 | Medium/High |                 No | MCP/agent config runs unpinned runners (`npx`/`uvx`/`bunx`/`pnpm dlx`/`docker`), cleartext `http://`, embedded credentials, or broad tool approvals | Pin reviewed packages/images, use HTTPS + env vars, narrow approvals                  |
| AF008 | High        |                 No | A checkout before an agent persists a credential that can write, or a supplied token or SSH key whose scope cannot be verified.                     | Set `persist-credentials: false` and pass only the scoped credential each step needs. |

Every finding includes stable fingerprint, severity, confidence, source, sink, privilege context, trace, source range, completeness, explanation, and remediation. Suggested diffs are emitted only for unambiguous permission reduction.

¹ Assumes a `.agentfence.yml` is present, where `blockingSeverity` defaults to `critical`. With no policy file the threshold is `low`, so every severity blocks.

Suppressions require rule, non-empty reason, optional path, and optional expiry. Expired suppressions warn. Parser failures and partial analysis cannot be suppressed.
