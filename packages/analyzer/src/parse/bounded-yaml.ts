import { isAlias, isNode, parseDocument, visit, type Alias, type Node } from "yaml";

export interface ParserLimits {
  maxBytes: number;
  maxAliases: number;
  maxDepth: number;
  maxNodes: number;
}

const defaultLimits: ParserLimits = {
  maxBytes: 1_000_000,
  maxAliases: 50,
  maxDepth: 40,
  maxNodes: 20_000,
};

export class WorkflowParseError extends Error {
  constructor(
    message: string,
    readonly code: string,
  ) {
    super(message);
  }
}

export function parseBoundedYaml(source: string, limits: Partial<ParserLimits> = {}) {
  const applied = { ...defaultLimits, ...limits };
  if (Buffer.byteLength(source) > applied.maxBytes) {
    throw new WorkflowParseError(`YAML exceeds ${applied.maxBytes} bytes`, "file-too-large");
  }
  const document = parseDocument(source, { prettyErrors: false });
  if (document.errors.length > 0) {
    throw new WorkflowParseError(
      document.errors.map((error) => error.message).join("; "),
      "invalid-yaml",
    );
  }

  const anchors = new Map<string, Node>();
  const aliases = new Map<Alias, Node>();
  let count = 0;
  function checkSize(depth: number): void {
    if (++count > applied.maxNodes)
      throw new WorkflowParseError("YAML node limit exceeded", "too-many-nodes");
    if (depth > applied.maxDepth)
      throw new WorkflowParseError("YAML depth limit exceeded", "too-deep");
  }

  visit(document, {
    Node: (_key, node, path) => {
      checkSize(path.filter(isNode).length);
      if (!isAlias(node)) {
        if (node.anchor) anchors.set(node.anchor, node);
        return;
      }
      if (aliases.size >= applied.maxAliases)
        throw new WorkflowParseError("YAML alias limit exceeded", "too-many-aliases");
      const target = anchors.get(node.source);
      if (!target || path.includes(target))
        throw new WorkflowParseError("YAML alias is unresolved or recursive", "invalid-alias");
      aliases.set(node, target);
    },
  });
  if (aliases.size === 0) return document;

  count = 0;
  visit(document, {
    Node: (_key, node, path) => {
      checkSize(path.filter(isNode).length);
      if (!isAlias(node)) return;
      // The anchor occurs earlier in the document, so its subtree is already resolved.
      const replacement = aliases.get(node)!.clone() as Node;
      const aliasRange = node.range;
      if (aliasRange) {
        visit(replacement, {
          Node: (_key, child) => {
            child.range = aliasRange;
          },
        });
      }
      return replacement;
    },
  });
  return document;
}
