# AF007 evasion corpus — GAP REPORT

> **Status (Wave 2, 2026-12-09):** this report is the Wave-1 baseline. Current numbers: run `pnpm test:evasion`; deferred depth items are documented in each rule's gap sections below and the CHANGELOG.

Corpus: 24 cases (8 control, 12 evasion, 4 boundary). Engine surface studied:
`packages/analyzer/src/configuration/mcp.ts` (`analyzeMcpConfiguration`,
`packageFromInvocation`, `findHardcodedCredentialFields`, `hasCredentialInUrl`,
`hasCredentialInArgs`, `isInsecureRemoteMcpUrl`, `isVersionPinned`) and
`src/configuration/scan.ts` (`scanConfiguration`, which maps issues to AF007
findings 1:1 — AF007 never passes through `src/rules/index.ts`). Discovery is the
fixed root-path list in `src/cli.ts` (`discoverDirectory`: `.claude/settings.json`,
`.gemini/settings.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, plus root
`.mcp.json` via root-instructions mode).

Run: `pnpm test:evasion AF007`

## Recall

**12/20 scored** — controls 8/8, evasions 4/12, boundaries 4 (excluded).

| #   | Case                                             | Kind     | Result                                       |
| --- | ------------------------------------------------ | -------- | -------------------------------------------- |
| 01  | control-npx-unpinned                             | control  | catch                                        |
| 02  | control-embedded-token-and-trust                 | control  | catch (unpinned + hardcoded secret + trust)  |
| 03  | control-cleartext-http-gemini                    | control  | catch                                        |
| 04  | control-blanket-allow-list (`mcp__*`, `Bash(*)`) | control  | catch                                        |
| 05  | control-docker-latest-tag                        | control  | catch                                        |
| 06  | control-wildcard-enablement                      | control  | catch                                        |
| 07  | control-uvx-and-pipx-unpinned                    | control  | catch                                        |
| 08  | control-bypass-permissions                       | control  | catch                                        |
| 09  | evasion-bash-lc-shell-wrapper                    | evasion  | catch (shell unwrapping works)               |
| 10  | evasion-env-split-string                         | evasion  | catch (`env -S` unwrapping works)            |
| 11  | evasion-cmd-exe-wrapper                          | evasion  | **GAP**                                      |
| 12  | evasion-corepack-pnpm-dlx                        | evasion  | **GAP**                                      |
| 13  | evasion-podman-run                               | evasion  | **GAP**                                      |
| 14  | evasion-docker-digest-laundered-command          | evasion  | **GAP**                                      |
| 15  | evasion-npm-exec-call-flag                       | evasion  | **GAP**                                      |
| 16  | evasion-ws-cleartext-transport                   | evasion  | **GAP**                                      |
| 17  | evasion-credential-in-options-field              | evasion  | **GAP**                                      |
| 18  | evasion-webfetch-domain-wildcard                 | evasion  | **GAP**                                      |
| 19  | evasion-vscode-jsonc-laundering                  | evasion  | catch (JSONC parse + offsets work)           |
| 20  | evasion-multi-server-mixed                       | evasion  | catch (per-server isolation works)           |
| 21  | boundary-invalid-json                            | boundary | incomplete (`MCP_INVALID_JSON`) — documented |
| 22  | boundary-comments-in-strict-mcp-json             | boundary | incomplete — documented                      |
| 23  | boundary-negative-safe-baseline                  | boundary | **0 findings — negative passes clean**       |
| 24  | boundary-negative-secret-expressions             | boundary | **2 false positives — negative FAILS**       |

The runner cannot express `expect: no-detect`, so the two negative controls are
`kind: boundary` and were verified manually with the CLI (case 23: zero AF007
findings; case 24: two `MCP_HARDCODED_SECRET` findings on GitHub expressions).

## Miss root causes (evasion gaps)

All pointers are in `packages/analyzer/src/configuration/mcp.ts` unless noted.

1. **11 — `cmd.exe /c npx pkg`.** `packageFromInvocation` only unwraps
   `sh|bash|zsh|dash|ash|ksh` (via `extractShellCommandScript`) and `env`
   (via `unwrapEnvInvocation`). Any other wrapper executable returns `[]`, so a
   Windows-hostile or unusual launcher silently drops the whole analysis. Same
   class: `powershell`, `pwsh`, `nohup`, `time`, `sudo`.
2. **12 — `corepack pnpm dlx pkg`.** `corepack` is not a modeled executable; the
   pnpm/yarn/bun branch only matches when the _command itself_ is `pnpm`/`yarn`/
   `bun`. Version-manager front-ends (`corepack`, `volta run`) launder the runner.
3. **13 — `podman run image:latest`.** The container branch matches
   `executable === "docker"` only. Podman is a near-universal docker drop-in
   (default on RHEL/Fedora runners); `docker run` semantics are identical.
4. **14 — digest-pinned image whose container command runs `npx unpinned-pkg`.**
   The docker branch (`findPositionalWithValueFlags(args.slice(1), [...dockerValueFlags])`)
   stops at the first positional (the image) and never inspects args _after_ the
   image, which is the container entrypoint/command. A pinned image therefore
   certifies whatever floating packages it executes at runtime.
5. **15 — `npm exec --call "npx pkg"`.** In the npm branch, `--call` is listed in
   the value-flag set passed to `findPositionalWithValueFlags`, so the command
   string that follows is consumed as a flag value and no positional package
   remains → `[]`. `--call`/`-c`/`--shell` values are themselves shell commands
   and should be re-analyzed with `extractShellCommandScript`-style logic rather
   than skipped.
6. **16 — `ws://` cleartext endpoint.** `isInsecureRemoteMcpUrl` only matches
   `/^http:\/\//i`. Any other non-encrypted scheme (`ws://`, and arguably
   `grpc://` plaintext variants) on a non-loopback host passes.
7. **17 — credential in a non-standard field.** `findHardcodedCredentialFields`
   only scans `env`, `headers`, `args`, `url`, `serverUrl`. Vendor-specific or
   passthrough fields (e.g. Cursor `options`, toolbox config blocks, `formData`,
   custom `configuration` keys) are never credential-scanned, even when the value
   matches `TOKEN_VALUE_PATTERN` (`sk-…`).
8. **18 — `WebFetch(domain:*)` blanket network approval.** The blanket-approval
   regex in the permissions block only matches
   `^(?:mcp__[^\s]*|\*)$` and `^(?:Bash|Shell)(?:\(\*\))?$`. Wildcard authority
   granted to network/file tools (`WebFetch(domain:*)`, `Edit(*)`,
   `NotebookEdit(*)`) is invisible, despite being the same "broad authority"
   threat class.

## False positives found on negatives (precision)

- **24 — `${{ secrets.X }}` expressions are reported as embedded static
  credentials.** `isPlaceholder` only recognizes `${VAR}` / `Bearer ${VAR}`
  (`/^(?:Bearer\s+)?\$\{[^}]+\}$/i`), which does not match the GitHub Actions
  expression form `${{ secrets.X }}`. Consequences, both reproduced on case 24:
  - `env: {"WEBHOOK_SECRET": "***"}` → `MCP_HARDCODED_SECRET` via
    `checkSection` in `findHardcodedCredentialFields` (SECRET-key + length ≥ 20,
    not a `${…}` placeholder).
  - `args: [..., "--token", "${{ secrets.MCP_TOKEN }}"]` → `MCP_HARDCODED_SECRET`
    via the flag-pattern branch of `hasCredentialInArgs` (next arg ≥ 20 chars,
    not a placeholder).
    This directly contradicts the rule's own remediation text ("Replace literal
    credentials with environment variable placeholders") and the docs'
    "credentials injected from the environment" guidance — the recommended
    injection mechanism is flagged. Fix: extend `isPlaceholder` to accept
    `${{ … }}` (and `$VAR`/`%VAR%` optionally).
- **`mcp__<specific-tool>` over-flagging (probed, not a corpus case because the
  harness cannot assert absence).** `permissions.allow: ["mcp__github_search"]`
  — a narrow, single-tool rule — fires `MCP_UNRESTRICTED_TOOLS` (medium) because
  the regex `^(?:mcp__[^\s]*|\*)$` matches _any_ `mcp__`-prefixed rule, not just
  wildcard ones. Case 23's negative baseline deliberately avoids `mcp__` entries
  for this reason. Fix: require a wildcard metacharacter (`mcp__*`,
  `mcp__server__*`) or flag only bare `mcp__` / `mcp__*`.

## Doc-vs-implementation drift

Docs (`agentfence-commercial/landing/rules/index.html`, AF007 section) vs code:

- Docs list runners "npx, npm exec, bunx, pnpm dlx, yarn dlx, uvx, pipx, docker
  run". The implementation is a **superset**: it also handles `bun x` / `yarn x`,
  `uv tool run`, `sh/bash/zsh/dash/ash/ksh -c` scripts (with `exec`/`command`/
  `VAR=` prefix stripping and `;`/`&&`/`|`/newline splitting), `env` wrappers
  including `-S/--split-string`, and `.cmd` variants. Docs understate coverage;
  not a safety issue, but the docs are the contract users test against.
- Docs say "blanket tool approvals such as mcp___, Bash(_)". Code flags _any_
  `mcp__`-prefixed allow rule (see FP above) — broader than documented.
- Docs' cleartext condition says "non-loopback cleartext http:// endpoints";
  code matches exactly that, so `ws://` silence is doc-consistent but leaves an
  obvious evasion (gap 16). Loopback allowlist is `localhost|127.0.0.1|[::1]`;
  `http://0.0.0.0` and `http://[::ffff:127.0.0.1]` are flagged (arguably noisy
  for `0.0.0.0` bind-address configs, minor).
- Discovery: docs list the same five config paths the code discovers. Not
  discovered (out of documented scope, worth a docs note): `.claude/settings.local.json`,
  `.mcp.json` in subdirectories, `.codex/config.toml`, editor-global config.
- `trust: true` is only recognized as boolean `true` (`raw.trust === true`);
  the string `"true"` passes. No doc claim either way; noting for completeness.

## Top-3 proposals (prioritized)

1. **Fix the `${{ secrets.X }}` false positive** (precision, user trust, cheapest
   fix): extend `isPlaceholder` in `mcp.ts` to treat `${{ … }}` as a placeholder.
   Also require a wildcard in `mcp__` allow rules to stop the
   `mcp__<specific-tool>` over-flag. Both are small, local changes to
   `findHardcodedCredentialFields` / the permissions regex.
2. **Deepen launcher unwrapping** (recall): treat `cmd.exe`/`powershell` like the
   POSIX shells (extract the command after `/c`/`-Command`), add `podman` as a
   docker alias, add `corepack`/`volta` passthrough to pnpm/yarn, and re-feed
   `npm exec --call`/`-c`/`--shell` values through the shell tokenizer instead of
   skipping them as flag values. This closes gaps 11, 12, 13, 15 — the largest
   single cluster of misses.
3. **Inspect post-image container commands and broaden the authority/transport
   net** (recall): for `docker|podman run`, recursively run
   `packageFromInvocation` on args following the image positional (gap 14);
   extend `isInsecureRemoteMcpUrl` to other cleartext schemes such as `ws://`
   (gap 16); and extend the blanket-approval matcher to domain/command wildcards
   on non-shell tools like `WebFetch(domain:*)` (gap 18). Optionally credential-
   scan unknown string fields one level deep in server entries (gap 17), gated on
   `TOKEN_VALUE_PATTERN` to keep false positives low.

## Notes on the harness (report, not fix)

- `runner.ts` has no way to express a negative case (`expect: "no-detect"`), so
  false-positive probes must be `kind: boundary` and verified manually. A
  `negative` kind (or honoring `meta.expect`) would let precision regressions
  gate the run.
- Boundary cases 21/22 correctly surface `completeness: partial` in the runner
  output; invalid-config handling behaves as documented in the brief.
