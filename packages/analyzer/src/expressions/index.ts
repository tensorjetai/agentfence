import type { ParsedExpressions } from "../ir/types.js";

export function stripExpressionWrapper(value: string): string {
  let current = value.trim();
  while (current.startsWith("${{") && current.endsWith("}}")) {
    const scanned = scanExpression(current, 3);
    if (scanned.end !== current.length - 2 || scanned.quote !== undefined) break;
    current = current.slice(3, -2).trim();
  }
  return current;
}

// GitHub evaluates expression context names case-insensitively, so the root match must be too;
// a capitalized root (Github.) otherwise extracts zero references and the step looks inert.
const referenceRootPattern = /^(github|inputs|env|steps|jobs|needs|secrets|matrix)\b/i;

export function parseExpressions(value: string): ParsedExpressions {
  const references: ParsedExpressions["references"] = [];
  const unsupported: string[] = [];
  let cursor = 0;
  while (cursor < value.length) {
    const expressionStart = value.indexOf("${{", cursor);
    if (expressionStart < 0) break;
    const scanned = scanExpression(value, expressionStart + 3);
    if (scanned.end === undefined || scanned.quote !== undefined) {
      unsupported.push("malformed-expression");
      break;
    }
    const whole = value.slice(expressionStart, scanned.end + 2);
    const body = value.slice(expressionStart + 3, scanned.end);
    if (body.trim() === "" || hasUnsupportedSyntax(body)) unsupported.push(whole);
    references.push(...extractReferences(body, expressionStart + 3));
    cursor = scanned.end + 2;
  }
  return { references, unsupported };
}

function scanExpression(value: string, start: number): { end?: number; quote?: string } {
  let quote: string | undefined;
  for (let index = start; index < value.length; index += 1) {
    const char = value[index]!;
    if (quote !== undefined) {
      if (char === "\\") index += 1;
      else if (char === quote) quote = undefined;
    } else if (char === "'" || char === '"') quote = char;
    else if (char === "}" && value[index + 1] === "}") return { end: index };
  }
  return quote === undefined ? {} : { quote };
}

function hasUnsupportedSyntax(body: string): boolean {
  let quote: string | undefined;
  for (let index = 0; index < body.length; index += 1) {
    const char = body[index]!;
    if (quote !== undefined) {
      if (char === "\\") index += 1;
      else if (char === quote) quote = undefined;
    } else if (char === "'" || char === '"') quote = char;
    else if ("*?{};".includes(char) || (char === "=" && body[index + 1] === ">")) return true;
  }
  return false;
}

function extractReferences(body: string, offset: number): ParsedExpressions["references"] {
  const found: ParsedExpressions["references"] = [];
  let quote: string | undefined;
  for (let index = 0; index < body.length; index += 1) {
    const char = body[index]!;
    if (quote !== undefined) {
      if (char === "\\") index += 1;
      else if (char === quote) quote = undefined;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      continue;
    }
    const match = referenceRootPattern.exec(body.slice(index));
    if (!match || (index > 0 && /[\w.-]/.test(body[index - 1]!))) continue;

    const start = index;
    let end = index + match[0].length;
    const segments: string[] = [match[1]!];
    while (end < body.length) {
      const rest = body.slice(end);
      const property = /^\.(?:([A-Za-z_][\w-]*)|(\d+))/.exec(rest);
      if (property) {
        segments.push((property[1] ?? property[2])!);
        end += property[0].length;
        continue;
      }
      const bracket = /^\[\s*(?:['"]([^'"\]]+)['"]|(\d+))\s*\]/.exec(rest);
      if (bracket) {
        segments.push((bracket[1] ?? bracket[2])!);
        end += bracket[0].length;
        continue;
      }
      break;
    }
    const raw = body.slice(start, end);
    // GitHub evaluates context and payload property names case-insensitively, so a casing
    // variant of a tainted reference (github.Event.ISSUE.bOdy) is the same taint. Normalize
    // the root and the whole github.* path to lowercase for matching. Identifiers after the
    // env/secrets/inputs/steps/jobs/needs/matrix roots are case-sensitive map lookups in the
    // dataflow resolver, so they keep their original spelling. `raw` preserves the source
    // text for reporting.
    const root = segments[0]!.toLowerCase();
    const path =
      root === "github"
        ? segments.map((segment) => segment.toLowerCase()).join(".")
        : [root, ...segments.slice(1)].join(".");
    found.push({
      path,
      raw,
      range: { start: offset + start, end: offset + end },
    });
    index = end - 1;
  }
  return found;
}

export function taintForReference(rawPath: string) {
  // Matching is case-insensitive by design (GitHub evaluates context names that way); the
  // caller's original spelling is preserved on the reference for reporting.
  const path = rawPath.toLowerCase();
  if (
    path === "github.event" ||
    /^(?:github\.event\.(?:issue|pull_request|discussion)\.(?:body|title|head\.label|head\.ref|user\.login)|github\.event\.release\.body)$/.test(
      path,
    ) ||
    /^github\.event\.(?:comment|review|review_comment)\.(?:body|user\.login)$/.test(path) ||
    // Label events: github.event.label.name/description carries attacker-influenced text
    // (label names are settable by anyone with triage access); the public rules page lists
    // labels as an untrusted source (AF001 G7).
    /^github\.event\.label\.(?:name|description)$/.test(path) ||
    // workflow_run payloads nest the commit object one level deeper than push events:
    // github.event.workflow_run.head_commit.message (AF006 gap 09).
    /^github\.event\.(?:workflow_run\.)?(?:head_commit|commits\.\d+)\.(?:message|author\.(?:name|email))$/.test(
      path,
    ) ||
    /^github\.event\.workflow_run\.(?:head_branch|display_title)$/.test(path)
  ) {
    return "UNTRUSTED_EVENT_TEXT" as const;
  }
  if (/^github\.(?:head_ref|ref_name|ref)|\.head\.(?:ref|sha)/.test(path)) {
    return "UNTRUSTED_REF" as const;
  }
  if (/^(?:inputs|github\.event\.inputs)\./.test(path)) return "WORKFLOW_DISPATCH_INPUT" as const;
  if (path === "secrets" || path.startsWith("secrets.")) return "SECRET_REFERENCE" as const;
  return undefined;
}
