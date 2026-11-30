export const severityValues = ["critical", "high", "medium", "low"] as const;
export const ruleValues = [
  "AF001",
  "AF002",
  "AF003",
  "AF004",
  "AF005",
  "AF006",
  "AF007",
  "AF008",
] as const;
export const providerValues = [
  "github-agentic-workflows",
  "claude",
  "codex",
  "gemini",
  "actions-ai-inference",
] as const;

export interface Suppression {
  rule: (typeof ruleValues)[number];
  reason: string;
  path?: string | undefined;
  expires?: string | undefined;
}

export interface AgentFencePolicy {
  version: 1;
  blockingSeverity: (typeof severityValues)[number];
  providers: { enabled: Array<(typeof providerValues)[number]> };
  limits: { reusableWorkflowDepth: number };
  suppressions: Suppression[];
}
