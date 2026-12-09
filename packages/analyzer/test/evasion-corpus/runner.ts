/**
 * Evasion corpus runner — measures per-rule recall against adversarial cases.
 *
 *   pnpm test:evasion            # all rules
 *   pnpm test:evasion AF001      # one rule
 *
 * Corpus layout: test/evasion-corpus/<RULE>/<case-dir>/  (case-dir = mini-repo root)
 * Workflows live in <case-dir>/.github/workflows/; MCP/agent configs at the case root
 * (.mcp.json, .claude/settings.json, ...). Optional meta.json at the case root:
 *
 *   {"rule": "AF001", "kind": "control" | "evasion" | "precision" | "boundary",
 *    "description": "...", "expect": "detect"}
 *
 * kinds:                       (a kind outside this set is a corpus error: it is reported and
 *                               fails the run, because an unvalidated kind would silently drop
 *                               the case out of every scoring bucket)
 *   control   — obvious vulnerable pattern; a miss is a hard regression (exit 1).
 *   evasion   — adversarial/laundered variant; a miss is a measured depth gap.
 *   precision — must NOT fire for this rule; any finding is a false positive (exit 1).
 *   boundary  — documented engine limitation (justify in description); excluded
 *               from recall and FP scoring.
 *
 * A case dir without a readable meta.json is treated as a control (the fail-loud default) and
 * prints a WARNING so the silent default stays visible.
 *
 * This is a measurement tool: evasion misses do not fail the run, but control misses,
 * precision false positives, and invalid case metadata do.
 */
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { analyzeLocalPaths } from "../../src/cli.js";

const CORPUS_DIR = fileURLToPath(new URL(".", import.meta.url));
const CASE_KINDS = ["control", "evasion", "precision", "boundary"] as const;

type CaseKind = (typeof CASE_KINDS)[number];

type CaseMeta = {
  rule?: string;
  kind?: string;
  description?: string;
  expect?: string;
};

type CaseResult = {
  rule: string;
  caseDir: string;
  kind: CaseKind;
  description: string;
  caught: boolean;
  completeness: string;
};

async function listDirs(path: string): Promise<string[]> {
  const entries = await readdir(path, { withFileTypes: true });
  return entries
    .filter((entry) => entry.isDirectory() && !entry.name.startsWith("."))
    .map((entry) => join(path, entry.name));
}

async function readTextFile(path: string): Promise<string | undefined> {
  try {
    return await readFile(path, "utf8");
  } catch {
    return undefined;
  }
}

type MetaRead = { meta: CaseMeta; problem?: string };

// A missing or unreadable meta.json keeps the documented "control" default, but the fallback
// is reported so a silent default is never mistaken for an authored one.
async function readMeta(caseDir: string): Promise<MetaRead> {
  const raw = await readTextFile(join(caseDir, "meta.json"));
  if (raw === undefined) return { meta: {}, problem: "meta.json is missing or unreadable" };
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { meta: {}, problem: "meta.json is not a JSON object" };
    }
    return { meta: parsed as CaseMeta };
  } catch {
    return { meta: {}, problem: "meta.json is not valid JSON" };
  }
}

function isCaseKind(kind: unknown): kind is CaseKind {
  return typeof kind === "string" && (CASE_KINDS as readonly string[]).includes(kind);
}

// Case dirs are mini-repos: fixtures live in dot-directories (.github/workflows) and are
// dot-files (.mcp.json), so a case with no non-meta file analyzes nothing at all.
async function countFixtureFiles(dir: string, depth = 0): Promise<number> {
  if (depth > 8) return 0;
  let count = 0;
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      count += await countFixtureFiles(join(dir, entry.name), depth + 1);
    } else if (entry.name !== "meta.json") {
      count += 1;
    }
  }
  return count;
}

async function main(): Promise<void> {
  const filter = process.argv[2]?.toUpperCase();
  const ruleDirs = (await listDirs(CORPUS_DIR)).filter((dir) => {
    const rule = dir.slice(dir.lastIndexOf("/") + 1).toUpperCase();
    return /^AF00[1-8]$/.test(rule) && (!filter || rule === filter);
  });

  const results: CaseResult[] = [];
  let invalidMetadata = 0;
  for (const ruleDir of ruleDirs.sort()) {
    const rule = ruleDir.slice(ruleDir.lastIndexOf("/") + 1).toUpperCase();
    for (const caseDir of (await listDirs(ruleDir)).sort()) {
      const caseName = `${rule}/${caseDir.slice(caseDir.lastIndexOf("/") + 1)}`;
      const { meta, problem } = await readMeta(caseDir);
      if (problem !== undefined) {
        console.warn(`WARNING ${caseName}: ${problem}; defaulting to kind "control".`);
      } else if (meta.kind === undefined) {
        console.warn(`WARNING ${caseName}: meta.json sets no "kind"; defaulting to "control".`);
      }
      // An unvalidated kind would drop the case out of every scoring bucket (it could then
      // never fail the run), so an unknown kind is a corpus error, not a silent default.
      if (meta.kind !== undefined && !isCaseKind(meta.kind)) {
        invalidMetadata += 1;
        console.error(
          `ERROR ${caseName}: meta.json kind ${JSON.stringify(meta.kind)} is not one of ` +
            `${CASE_KINDS.join(", ")}; the case is excluded from all scoring.`,
        );
        continue;
      }
      if ((await countFixtureFiles(caseDir)) === 0) {
        console.warn(`WARNING ${caseName}: no fixture files found; the case analyzes nothing.`);
      }
      const kind: CaseKind = meta.kind ?? "control";
      const report = await analyzeLocalPaths([], caseDir);
      const ruleFindings = report.findings.filter((finding) => finding.ruleId === rule);
      results.push({
        rule,
        caseDir: caseDir.slice(CORPUS_DIR.length),
        kind,
        description: meta.description ?? "",
        caught: ruleFindings.length > 0,
        completeness: report.completeness,
      });
    }
  }

  const rules = [...new Set(results.map((result) => result.rule))].sort();
  let regression = false;
  for (const rule of rules) {
    const rows = results.filter((result) => result.rule === rule);
    const controls = rows.filter((row) => row.kind === "control");
    const evasions = rows.filter((row) => row.kind === "evasion");
    const precision = rows.filter((row) => row.kind === "precision");
    const boundaries = rows.filter((row) => row.kind === "boundary");
    const scored = [...controls, ...evasions];
    const caughtControls = controls.filter((row) => row.caught).length;
    const caughtEvasions = evasions.filter((row) => row.caught).length;
    const precisionFps = precision.filter((row) => row.caught);
    console.log(
      `\n${rule}  recall ${scored.filter((row) => row.caught).length}/${scored.length}` +
        `  (controls ${caughtControls}/${controls.length}, evasions ${caughtEvasions}/${evasions.length},` +
        ` precision ${precision.length - precisionFps.length}/${precision.length} clean, boundaries ${boundaries.length})`,
    );
    for (const row of rows) {
      const mark =
        row.kind === "precision"
          ? row.caught
            ? "FALSE-POSITIVE"
            : "prec-ok"
          : row.kind === "boundary"
            ? "bound"
            : row.caught
              ? "catch"
              : row.kind === "control"
                ? "REGRESSION"
                : "GAP";
      const note =
        (row.description ? ` — ${row.description}` : "") +
        (row.completeness !== "complete" ? ` (completeness: ${row.completeness})` : "");
      console.log(`  [${mark}] ${row.caseDir}${note}`);
    }
    if (controls.some((row) => !row.caught)) regression = true;
    if (precisionFps.length > 0) regression = true;
  }

  const summary =
    `cases: ${results.length + invalidMetadata} across ${rules.length} rule(s)` +
    (invalidMetadata > 0 ? ` — ${invalidMetadata} excluded for invalid metadata` : "");
  console.log(`\n${summary}`);
  if (rules.length === 0) {
    console.log(filter ? `no corpus cases found for ${filter}` : "no corpus cases found");
    regression = true;
  }
  if (invalidMetadata > 0) regression = true;
  process.exitCode = regression ? 1 : 0;
}

await main();
