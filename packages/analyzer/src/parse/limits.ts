export interface ParserLimits {
  maxBytes: number;
  maxAliases: number;
  maxDepth: number;
  maxNodes: number;
}

export class WorkflowParseError extends Error {
  constructor(
    message: string,
    readonly code: string,
  ) {
    super(message);
  }
}
