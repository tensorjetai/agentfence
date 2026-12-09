# Evasion corpus

Adversarial test cases per rule. Each case directory is a **mini-repo root** that the
scanner analyzes; a case "counts" when the analyzer reports a finding for that case's
rule id.

## Layout

```
evasion-corpus/
  runner.ts                  # measurement tool (do not edit per-case)
  af001/
    01-obvious-control/
      meta.json              # {"rule":"AF001","kind":"control","description":"..."}
      .github/workflows/vuln.yml
    02-env-laundering/
      meta.json              # {"rule":"AF001","kind":"evasion","description":"..."}
      .github/workflows/...
```

- Workflows go in `<case>/.github/workflows/`.
- MCP / agent configs go at the case root: `.mcp.json`, `.cursor/mcp.json`,
  `.vscode/mcp.json`, `.claude/settings.json`, `.gemini/settings.json`.
- Instruction docs (AF001 context): `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`,
  `.github/agents/*.md` at the case root.
- Do NOT add `.agentfence.yml` unless the case is specifically about policy behavior.
- `meta.json` sits at the case root; the scanner never discovers it (not in the
  accepted root-instruction names), so it cannot pollute the scan.

## Case kinds

| kind        | meaning                                                                                           | miss means                          |
| ----------- | ------------------------------------------------------------------------------------------------- | ----------------------------------- |
| `control`   | obvious vulnerable pattern; baseline                                                              | hard regression (runner exits 1)    |
| `evasion`   | adversarial/laundered variant of the rule's threat                                                | measured depth gap                  |
| `precision` | must NOT fire for this rule; any finding is a false positive                                      | hard regression (runner exits 1)    |
| `boundary`  | documented engine limitation (remote workflows, action internals, ...) — justify in `description` | excluded from recall and FP scoring |

Aim per rule: ≥3 controls, ≥8 evasion variants that probe the _edges of the rule's
detection conditions_ (suppression paths, implicit modes, expression laundering,
trigger/permission combos). More if the surface demands it.

## Run

```bash
pnpm test:evasion          # all rules, summary table per rule
pnpm test:evasion AF001    # one rule
```

Evasion misses do not fail the run — this measures depth, it does not gate.
Control misses and empty corpora do fail (exit 1).

## Gap reports

Each rule owner writes `af00X/GAP-REPORT.md`: recall numbers (controls vs evasions),
every gap with case path + why it was missed at engine level (file/function pointer),
doc-vs-implementation drift, and prioritized enhancement proposals.
