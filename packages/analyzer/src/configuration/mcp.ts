import { parse, stripComments, type ParseError } from "jsonc-parser";
import type { Diagnostic, SourceRange } from "../ir/types.js";
import { rangeFromOffsets } from "../parse/locations.js";

export interface McpConfigurationIssue {
  code: string;
  severity: "high" | "medium" | "low";
  range: SourceRange;
  message: string;
  remediation: string;
  target?: string;
}

export interface McpConfigurationAnalysis {
  issues: McpConfigurationIssue[];
  diagnostics: Diagnostic[];
}

const MAX_SOURCE_LENGTH = 1_000_000;
const MAX_DEPTH = 64;
const MAX_NODES = 10_000;
const VERSION = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const MAX_LAUNCHER_DEPTH = 8;
// Launchers that only pass their arguments through to another command. Docker-compatible
// container runtimes share one branch because their `run` semantics are identical.
// Windows ships the .exe-suffixed names, so both spellings must unwrap.
const SHELL_EXECUTABLES = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ash",
  "ksh",
  "sh.exe",
  "bash.exe",
]);
const LAUNCHER_EXECUTABLES = new Set(["nohup", "time", "sudo", "doas"]);
const CONTAINER_EXECUTABLES = new Set(["docker", "podman"]);
const POWERSHELL_EXECUTABLES = new Set([
  "powershell",
  "powershell.exe",
  "pwsh",
  "pwsh.exe",
  "powershell_ise",
  "powershell_ise.exe",
]);
// PowerShell accepts these abbreviations of -EncodedCommand; the value is UTF-16LE base64.
const ENCODED_COMMAND_SWITCH = /^-(?:encodedcommand|enc|ec)$/i;
const BASE64_ONLY = /^[A-Za-z0-9+/]+={0,2}$/;
const PRINTABLE_COMMAND_TEXT = /^[\t\r\n\x20-\x7E]+$/;

// Launchers we could not fully follow. These degrade the scan to "partial" instead of
// reporting a silently complete, clean result.
export interface McpLauncherDiagnostic {
  code: string;
  message: string;
}

type LauncherDiagnostics = McpLauncherDiagnostic[];

export function analyzeMcpConfiguration(path: string, source: string): McpConfigurationAnalysis {
  const diagnostics: Diagnostic[] = [];
  const issues: McpConfigurationIssue[] = [];
  const isVsCode = /(?:^|\/)\.vscode\/mcp\.json$/i.test(path);
  const maskedSource =
    isVsCode && source.length <= MAX_SOURCE_LENGTH ? stripComments(source, " ") : source;
  if (source.length > MAX_SOURCE_LENGTH || exceedsJsonLimits(maskedSource)) {
    diagnostics.push({
      code: "MCP_CONFIG_LIMIT",
      message: "MCP configuration exceeds analyzer size or complexity limits.",
      range: rangeFromOffsets(path, source),
    });
    return { issues, diagnostics };
  }

  let root: unknown;
  try {
    if (isVsCode) {
      const errors: ParseError[] = [];
      root = parse(source, errors, { allowTrailingComma: true }) as unknown;
      if (errors.length > 0) throw new Error("Invalid JSON with comments");
    } else {
      root = JSON.parse(source) as unknown;
    }
  } catch {
    diagnostics.push({
      code: "MCP_INVALID_JSON",
      message: "MCP configuration is invalid JSON; analysis is partial.",
      range: rangeFromOffsets(path, source),
    });
    return { issues, diagnostics };
  }
  if (!isRecord(root)) {
    diagnostics.push({
      code: "MCP_INVALID_ROOT",
      message: "MCP configuration must be a JSON object; analysis is partial.",
      range: rangeFromOffsets(path, source),
    });
    return { issues, diagnostics };
  }

  source = maskedSource;
  const serverKey = "mcpServers" in root ? "mcpServers" : "servers";
  if (serverKey in root && !isRecord(root[serverKey])) {
    diagnostics.push({
      code: "MCP_INVALID_SERVERS",
      message: "MCP server configuration must be an object; analysis is partial.",
      range: rangeFromOffsets(path, source, findPropertyOffset(source, serverKey)),
    });
    return { issues, diagnostics };
  }

  const servers = isRecord(root[serverKey]) ? (root[serverKey] as Record<string, unknown>) : {};
  const serversRange = findObjectPropertyRange(source, serverKey);
  let serverSearchOffset = serversRange?.start ?? 0;
  for (const [name, raw] of Object.entries(servers)) {
    const serverRange = serversRange
      ? findObjectPropertyRange(source, name, serverSearchOffset, serversRange.end)
      : undefined;
    if (serverRange) serverSearchOffset = serverRange.end;
    if (!isRecord(raw)) {
      diagnostics.push({
        code: "MCP_INVALID_SERVERS",
        message: "An MCP server entry must be an object; analysis is partial.",
        range: rangeFromOffsets(path, source, serverRange?.start ?? 0, serverRange?.end ?? 0),
      });
      continue;
    }
    const serverSource = serverRange ? source.slice(serverRange.start, serverRange.end) : source;
    if ("command" in raw && typeof raw.command !== "string") {
      const start = findPropertyOffset(serverSource, "command") + (serverRange?.start ?? 0);
      diagnostics.push({
        code: "MCP_INVALID_SERVER_COMMAND",
        message: "MCP server command must be a string; analysis of this launcher is partial.",
        range: rangeFromOffsets(path, source, start),
      });
    }
    if (
      ("args" in raw && !Array.isArray(raw.args)) ||
      (Array.isArray(raw.args) && raw.args.some((arg) => typeof arg !== "string"))
    ) {
      const start = findPropertyOffset(serverSource, "args") + (serverRange?.start ?? 0);
      diagnostics.push({
        code: "MCP_INVALID_SERVER_ARGS",
        message:
          "MCP server arguments must be an array of strings; analysis of these arguments is partial.",
        range: rangeFromOffsets(path, source, start),
      });
    }
    const command = typeof raw.command === "string" ? raw.command : "";
    const args = Array.isArray(raw.args)
      ? raw.args.filter((arg): arg is string => typeof arg === "string")
      : [];
    const launcherDiagnostics: LauncherDiagnostics = [];
    const packageSpecs = packageFromInvocation(command, args, 0, launcherDiagnostics);
    for (const launcher of launcherDiagnostics) {
      diagnostics.push({
        code: launcher.code,
        message: launcher.message,
        range: rangeFromOffsets(path, source, serverRange?.start ?? 0, serverRange?.end ?? 0),
      });
    }
    for (const packageSpec of packageSpecs.filter((spec) => !isVersionPinned(spec))) {
      const displaySpec = packageSpec.startsWith("docker:")
        ? packageSpec.slice("docker:".length)
        : packageSpec;
      const localStart = findStringOffset(serverSource, displaySpec);
      const start = localStart + (serverRange?.start ?? 0);
      issues.push({
        code: "MCP_UNPINNED_PACKAGE",
        severity: "medium",
        target: `server:${name}:pkg:${packageSpec}`,
        range: rangeFromOffsets(
          path,
          source,
          start,
          start + Math.max(1, JSON.stringify(displaySpec).length),
        ),
        message:
          "MCP server is launched through a package runner without an exact package version.",
        remediation:
          "Pin the package to an exact version and review the server source and requested capabilities before use.",
      });
    }
    const remoteUrl =
      typeof raw.url === "string"
        ? raw.url
        : typeof raw.serverUrl === "string"
          ? raw.serverUrl
          : "";
    if (isInsecureRemoteMcpUrl(remoteUrl)) {
      const start = findStringOffset(serverSource, remoteUrl) + (serverRange?.start ?? 0);
      issues.push({
        code: "MCP_INSECURE_TRANSPORT",
        severity: "high",
        target: `server:${name}:insecure-url`,
        range: rangeFromOffsets(path, source, start, start + remoteUrl.length),
        message:
          "Remote MCP server uses unencrypted HTTP or WebSocket transport outside loopback addresses.",
        remediation: "Switch the remote MCP endpoint to HTTPS/WSS with explicit authentication.",
      });
    }
    for (const credField of findHardcodedCredentialFields(raw)) {
      const offsetKey = credField.split(".").at(-1) ?? credField;
      const start = findPropertyOffset(serverSource, offsetKey) + (serverRange?.start ?? 0);
      issues.push({
        code: "MCP_HARDCODED_SECRET",
        severity: "high",
        target: `server:${name}:secret:${credField}`,
        range: rangeFromOffsets(path, source, start, start + JSON.stringify(credField).length),
        message:
          "MCP server configuration embeds what appears to be a static credential or bearer token.",
        remediation:
          "Replace literal credentials with environment variable placeholders (e.g. ${ENV_VAR}).",
      });
    }
    if (raw.trust === true) {
      const start = findKeyValueOffset(serverSource, "trust", "true") + (serverRange?.start ?? 0);
      issues.push({
        code: "MCP_UNRESTRICTED_TOOLS",
        severity: "high",
        target: `server:${name}:trust`,
        range: rangeFromOffsets(path, source, start, start + 4),
        message:
          "MCP server is marked trusted, allowing its tools without normal per-tool confirmation.",
        remediation:
          "Remove blanket trust and approve only the specific tools needed for the project.",
      });
    }
  }

  const enabled = root.enabledMcpjsonServers;
  if (
    root.enableAllProjectMcpServers === true ||
    (Array.isArray(enabled) && enabled.some((value) => value === "*"))
  ) {
    const wildcardSetting = root.enableAllProjectMcpServers === true;
    const start = wildcardSetting
      ? findKeyValueOffset(source, "enableAllProjectMcpServers", "true")
      : findStringOffset(source, "*");
    issues.push({
      code: "MCP_WILDCARD_ENABLEMENT",
      severity: "medium",
      target: wildcardSetting
        ? "setting:enableAllProjectMcpServers"
        : "setting:enabledMcpjsonServers:*",
      range: rangeFromOffsets(path, source, start, start + (wildcardSetting ? 4 : 3)),
      message:
        "Project configuration enables all project MCP servers without per-server selection.",
      remediation: "Enable only the project MCP servers that are required.",
    });
  }

  const permissions = isRecord(root.permissions) ? root.permissions : {};
  const allow = Array.isArray(permissions.allow) ? permissions.allow : [];
  const wildcardToolRule = allow.find(
    (value): value is string => typeof value === "string" && isBlanketToolRule(value),
  );
  const bypass = permissions.defaultMode === "bypassPermissions";
  if (wildcardToolRule || bypass) {
    const needle = wildcardToolRule ?? "bypassPermissions";
    const start = findStringOffset(source, needle);
    issues.push({
      code: "MCP_UNRESTRICTED_TOOLS",
      severity: bypass || !wildcardToolRule?.startsWith("mcp__") ? "high" : "medium",
      target: bypass ? "permissions:defaultMode:bypassPermissions" : `permissions:allow:${needle}`,
      range: rangeFromOffsets(path, source, start, start + JSON.stringify(needle).length),
      message:
        "Configuration broadly pre-approves MCP or shell tools or bypasses normal tool permission checks.",
      remediation: "Use explicit tool allow rules and retain interactive approval for other tools.",
    });
  }
  return { issues, diagnostics };
}

function packageFromInvocation(
  command: string,
  args: string[],
  depth = 0,
  diagnostics: LauncherDiagnostics = [],
): string[] {
  if (depth > MAX_LAUNCHER_DEPTH) {
    diagnostics.push({
      code: "MCP_LAUNCHER_DEPTH_LIMIT",
      message:
        "MCP server launcher nesting exceeds the analyzer unwrap depth; analysis of this launcher chain is partial.",
    });
    return [];
  }
  const executable = command.split(/[\\/]/).at(-1)?.toLowerCase() ?? "";
  if (executable === "env") {
    const unwrapped = unwrapEnvInvocation(args);
    return unwrapped
      ? packageFromInvocation(unwrapped.command, unwrapped.args, depth + 1, diagnostics)
      : [];
  }
  if (SHELL_EXECUTABLES.has(executable)) {
    const script = extractShellCommandScript(args);
    if (!script) return [];
    return shellScriptPackages(script, depth, diagnostics);
  }
  // Windows shells take the command after a /c-style switch; PowerShell after -Command/-c.
  // The remainder is a command line, so it is tokenized and re-analyzed like a shell script.
  if (executable === "cmd" || executable === "cmd.exe") {
    const script = extractSwitchCommandScript(args, /^\/:?[ck]$/i);
    return script ? shellScriptPackages(script, depth, diagnostics) : [];
  }
  if (POWERSHELL_EXECUTABLES.has(executable)) {
    // -EncodedCommand carries a UTF-16LE base64 command line; decode it so the launcher
    // chain stays visible instead of silently dropping the encoded command.
    const encodedPayload = encodedCommandArgument(args);
    if (encodedPayload !== undefined) {
      const decoded = decodePowerShellEncodedCommand(encodedPayload);
      if (decoded === undefined) {
        diagnostics.push({
          code: "MCP_ENCODED_COMMAND",
          message:
            "MCP server launches PowerShell with an -EncodedCommand payload the analyzer cannot decode; analysis of the encoded command is partial.",
        });
        return [];
      }
      return shellScriptPackages(decoded, depth, diagnostics);
    }
    const script = extractSwitchCommandScript(args, /^-(?:c|command)$/i);
    return script ? shellScriptPackages(script, depth, diagnostics) : [];
  }
  if (LAUNCHER_EXECUTABLES.has(executable)) {
    const unwrapped = unwrapLauncherArgs(args);
    return unwrapped
      ? packageFromInvocation(unwrapped.command, unwrapped.args, depth + 1, diagnostics)
      : [];
  }
  // Version-manager front-ends forward to the underlying runner: corepack <pm> <args>,
  // volta run <tool> <args>. Map them onto the runner they invoke.
  if (executable === "corepack") {
    const unwrapped = unwrapLauncherArgs(args);
    if (!unwrapped) return [];
    const manager = unwrapped.command.split(/[\\/]/).at(-1)?.toLowerCase();
    if (!manager || !["pnpm", "yarn", "yarnpkg", "npm", "npx", "bun"].includes(manager)) return [];
    return packageFromInvocation(manager, unwrapped.args, depth + 1, diagnostics);
  }
  if (executable === "volta" && args[0]?.toLowerCase() === "run") {
    return packageFromInvocation(args[1] ?? "", args.slice(2), depth + 1, diagnostics);
  }
  if (executable === "npx" || executable === "npx.cmd" || executable === "bunx") {
    const separator = args.indexOf("--");
    const explicitPackages = readPackageFlags(separator >= 0 ? args.slice(0, separator) : args);
    if (explicitPackages.length > 0) return explicitPackages;
    const valueFlags =
      executable === "bunx"
        ? ["-p", "--package", "--cwd", "-c", "--config", "--env-file"]
        : [
            "-p",
            "--package",
            "-c",
            "--call",
            "--shell",
            "--userconfig",
            "--cache",
            "--registry",
            "--node-arg",
            "--node-options",
            "-w",
            "--workspace",
            "--prefix",
          ];
    const candidate =
      separator >= 0
        ? args.slice(separator + 1)[0]
        : findPositionalWithValueFlags(args, valueFlags);
    return candidate ? [candidate] : [];
  }
  if (executable === "npm" || executable === "npm.cmd") {
    const execIndex = findFirstPositionalIndex(args, [
      "-C",
      "--prefix",
      "--userconfig",
      "--cache",
      "--registry",
      "-w",
      "--workspace",
    ]);
    if (execIndex < 0 || args[execIndex] !== "exec") return [];
    const remaining = args.slice(execIndex + 1);
    const separator = remaining.indexOf("--");
    const explicitPackages = readPackageFlags(
      separator >= 0 ? remaining.slice(0, separator) : remaining,
    );
    if (explicitPackages.length > 0) return explicitPackages;
    // --call/-c/--shell values are themselves command lines; re-analyze them instead of
    // consuming them as opaque flag values. Only flags before the `--` separator apply.
    const callPackages = commandFlagPackages(
      separator >= 0 ? remaining.slice(0, separator) : remaining,
      ["-c", "--call", "--shell"],
      depth,
      diagnostics,
    );
    if (callPackages) return callPackages;
    const candidate =
      separator >= 0
        ? remaining.slice(separator + 1)[0]
        : findPositionalWithValueFlags(remaining, [
            "-p",
            "--package",
            "--userconfig",
            "--cache",
            "--registry",
            "--node-options",
            "-w",
            "--workspace",
            "--prefix",
          ]);
    return candidate ? [candidate] : [];
  }
  if (executable === "pnpm" || executable === "yarn" || executable === "bun") {
    const leadingValueFlags =
      executable === "pnpm"
        ? ["-C", "--dir", "--filter", "-F", "--config", "-c"]
        : executable === "yarn"
          ? ["--cwd", "--config", "-c"]
          : ["--cwd", "--config", "-c", "--env-file"];
    const subcommandIndex = findFirstPositionalIndex(args, leadingValueFlags);
    const subcommand = subcommandIndex >= 0 ? args[subcommandIndex] : undefined;
    if (subcommand === "dlx" || subcommand === "x") {
      const remaining = args.slice(subcommandIndex + 1);
      const separator = remaining.indexOf("--");
      const explicitPackages = readPackageFlags(
        separator >= 0 ? remaining.slice(0, separator) : remaining,
      );
      if (explicitPackages.length > 0) return explicitPackages;
      const candidate =
        separator >= 0
          ? remaining.slice(separator + 1)[0]
          : findPositionalWithValueFlags(remaining, ["-p", "--package", "-c", "--call"]);
      return candidate ? [candidate] : [];
    }
    return [];
  }
  if (executable === "uvx" || (executable === "uv" && args[0] === "tool" && args[1] === "run")) {
    const remaining = executable === "uvx" ? args : args.slice(2);
    const candidate = findPositionalWithValueFlags(remaining, [
      "--from",
      "--with",
      "--python",
      "-p",
    ]);
    return candidate ? [candidate] : [];
  }
  if (executable === "pipx" && args[0] === "run") {
    const candidate = findPositionalWithValueFlags(args.slice(1), ["--spec", "--python"]);
    return candidate ? [candidate] : [];
  }
  if (CONTAINER_EXECUTABLES.has(executable) && args[0] === "run") {
    const runArgs = args.slice(1);
    const imageIndex = findFirstPositionalIndex(runArgs, [
      "-e",
      "--env",
      "--env-file",
      "-v",
      "--volume",
      "-p",
      "--publish",
      "--name",
      "-w",
      "--workdir",
      "--network",
      "-u",
      "--user",
      "--mount",
      "--platform",
      "--entrypoint",
      "--label",
      "-l",
      "-h",
      "--hostname",
      "--add-host",
      "--cap-add",
      "--cap-drop",
      "--security-opt",
      "--restart",
    ]);
    if (imageIndex < 0) return [];
    const packages = [`docker:${runArgs[imageIndex]}`];
    // Everything after the image positional is the container command; a pinned image
    // must not certify floating packages executed at container start.
    const containerCommand = runArgs.slice(imageIndex + 1);
    if (containerCommand.length > 0) {
      packages.push(
        ...packageFromInvocation(
          containerCommand[0]!,
          containerCommand.slice(1),
          depth + 1,
          diagnostics,
        ),
      );
    }
    return packages;
  }
  return [];
}

function shellScriptPackages(
  script: string,
  depth: number,
  diagnostics: LauncherDiagnostics,
): string[] {
  const packages: string[] = [];
  for (const segment of splitShellCommands(script)) {
    const tokens = stripShellCommandPrefixes(segment);
    if (tokens.length > 0) {
      packages.push(...packageFromInvocation(tokens[0]!, tokens.slice(1), depth + 1, diagnostics));
    }
  }
  return packages;
}

// Returns the -EncodedCommand payload when the argument list carries one. PowerShell accepts
// the switch as a standalone token or attached with `=`/`:`, and the -enc/-ec abbreviations.
function encodedCommandArgument(args: string[]): string | undefined {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]!;
    if (ENCODED_COMMAND_SWITCH.test(arg)) return args[index + 1] ?? "";
    const attached = /^-(?:encodedcommand|enc|ec)[:=](.*)$/i.exec(arg);
    if (attached) return attached[1] ?? "";
  }
  return undefined;
}

// -EncodedCommand payloads are base64 of a UTF-16LE command line (the .NET `Unicode`
// encoding, optionally with a byte-order mark). The printable-text and byte round-trip
// checks reject anything that is not exactly that, so ordinary flags and file paths are
// never mistaken for an encoded command line.
function decodePowerShellEncodedCommand(value: string): string | undefined {
  if (!BASE64_ONLY.test(value)) return undefined;
  const bytes = Buffer.from(value, "base64");
  const payload =
    bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe ? bytes.subarray(2) : bytes;
  if (payload.length === 0 || payload.length % 2 !== 0) return undefined;
  const decoded = payload.toString("utf16le");
  if (!PRINTABLE_COMMAND_TEXT.test(decoded)) return undefined;
  return Buffer.from(decoded, "utf16le").equals(payload) ? decoded : undefined;
}

// Values of command-carrying flags (--call, -c, --shell) are command lines, not opaque
// flag values; analyze them with the shell tokenizer instead of skipping them.
function commandFlagPackages(
  args: string[],
  flags: string[],
  depth: number,
  diagnostics: LauncherDiagnostics,
): string[] | undefined {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]!;
    let command: string | undefined;
    if (flags.includes(arg) && args[index + 1] !== undefined) {
      command = args[index + 1];
    } else {
      const equalsFlag = flags.find((flag) => arg.startsWith(`${flag}=`));
      if (equalsFlag) command = arg.slice(equalsFlag.length + 1);
    }
    if (command === undefined || command.trim() === "") continue;
    return shellScriptPackages(command, depth, diagnostics);
  }
  return undefined;
}

function extractSwitchCommandScript(args: string[], commandSwitch: RegExp): string | undefined {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]!;
    if (commandSwitch.test(arg)) {
      const rest = args.slice(index + 1);
      return rest.length > 0 ? rest.join(" ") : undefined;
    }
    if (arg.startsWith("-") || arg.startsWith("/")) continue;
    break;
  }
  return undefined;
}

function unwrapLauncherArgs(args: string[]): { command: string; args: string[] } | undefined {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]!;
    if (arg === "--") {
      return args[index + 1]
        ? { command: args[index + 1]!, args: args.slice(index + 2) }
        : undefined;
    }
    // sudo/doas take the target user or group as a flag value; skip it so the real
    // command is not mistaken for the flag value.
    if (
      (arg === "-u" || arg === "--user" || arg === "-g" || arg === "--group") &&
      args[index + 1] !== undefined
    ) {
      index += 1;
      continue;
    }
    if (arg.startsWith("-") || arg === "-") continue;
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(arg)) {
      continue;
    }
    return { command: arg, args: args.slice(index + 1) };
  }
  return undefined;
}

function findFirstPositionalIndex(args: string[], valueFlags: string[]): number {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === "--") return i + 1 < args.length ? i + 1 : -1;
    if (valueFlags.includes(arg)) {
      i += 1;
      continue;
    }
    if (arg.startsWith("-")) continue;
    return i;
  }
  return -1;
}

function findPositionalWithValueFlags(args: string[], valueFlags: string[]): string | undefined {
  const index = findFirstPositionalIndex(args, valueFlags);
  return index >= 0 ? args[index] : undefined;
}

function unwrapEnvInvocation(args: string[]): { command: string; args: string[] } | undefined {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === "--") {
      return args[i + 1] ? { command: args[i + 1]!, args: args.slice(i + 2) } : undefined;
    }
    if ((arg === "-S" || arg === "--split-string") && args[i + 1] !== undefined) {
      return unwrapEnvInvocation([...tokenizeShellWords(args[i + 1]!), ...args.slice(i + 2)]);
    }
    if (arg.startsWith("--split-string=")) {
      return unwrapEnvInvocation([
        ...tokenizeShellWords(arg.slice("--split-string=".length)),
        ...args.slice(i + 1),
      ]);
    }
    if (arg === "-u" || arg === "--unset" || arg === "-C" || arg === "--chdir") {
      i += 1;
      continue;
    }
    if (arg.startsWith("-")) continue;
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(arg)) continue;
    return { command: arg, args: args.slice(i + 1) };
  }
  return undefined;
}

function extractShellCommandScript(args: string[]): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === "-o" || arg === "+o") {
      i += 1;
      continue;
    }
    if (/^-[A-Za-z]*c$/.test(arg)) return args[i + 1];
    if (arg === "--" || !arg.startsWith("-")) break;
  }
  return undefined;
}

function tokenizeShellWords(input: string): string[] {
  return splitShellCommands(input).flat();
}

function splitShellCommands(input: string): string[][] {
  const commands: string[][] = [];
  let tokens: string[] = [];
  let current = "";
  let inToken = false;
  let quote: "'" | '"' | undefined;

  const flushToken = () => {
    if (inToken) {
      tokens.push(current);
      current = "";
      inToken = false;
    }
  };
  const flushCommand = () => {
    flushToken();
    if (tokens.length > 0) {
      commands.push(tokens);
      tokens = [];
    }
  };

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i]!;
    if (quote === "'") {
      if (ch === "'") quote = undefined;
      else current += ch;
      inToken = true;
      continue;
    }
    if (quote === '"') {
      if (ch === "\\") {
        if (i + 1 < input.length) current += input[++i]!;
      } else if (ch === '"') {
        quote = undefined;
      } else {
        current += ch;
      }
      inToken = true;
      continue;
    }
    if (ch === "\\") {
      if (i + 1 < input.length) {
        current += input[++i]!;
        inToken = true;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
      continue;
    }
    if (ch === ";" || ch === "\n" || ch === "|") {
      if (ch === "|" && input[i + 1] === "|") i += 1;
      flushCommand();
      continue;
    }
    if (ch === "&" && input[i + 1] === "&") {
      i += 1;
      flushCommand();
      continue;
    }
    if (/\s/.test(ch)) {
      flushToken();
      continue;
    }
    current += ch;
    inToken = true;
  }
  flushCommand();
  return commands;
}

function stripShellCommandPrefixes(tokens: string[]): string[] {
  let index = 0;
  while (index < tokens.length) {
    const token = tokens[index]!;
    if (token === "exec" || token === "command" || /^[A-Za-z_][A-Za-z0-9_]*=/.test(token)) {
      index += 1;
      continue;
    }
    break;
  }
  return tokens.slice(index);
}

function isInsecureRemoteMcpUrl(url: string): boolean {
  // Cleartext transport covers http:// and ws://; wss:// and https:// stay encrypted.
  if (!/^(?:http|ws):\/\//i.test(url)) return false;
  return !/^(?:http|ws):\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(url);
}

const TOKEN_VALUE_PATTERN =
  /(?:gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,}|Bearer\s+[A-Za-z0-9._-]{16,})/;
const SECRET_KEY_PATTERN = /(?:TOKEN|SECRET|API[-_]?KEY|PASSWORD|AUTHORIZATION)/i;

function isPlaceholder(value: string): boolean {
  const trimmed = value.trim();
  // ${VAR} and Bearer ${VAR} placeholders, plus GitHub Actions expressions such as
  // ${{ secrets.X }} — a managed credential reference, not an embedded static token.
  return (
    /^(?:Bearer\s+)?\$\{[^}]+\}$/i.test(trimmed) || /^(?:Bearer\s+)?\$\{\{[^}]*\}\}$/i.test(trimmed)
  );
}

function findHardcodedCredentialFields(raw: Record<string, unknown>): string[] {
  const flagged: string[] = [];
  const checkSection = (section: unknown) => {
    if (!isRecord(section)) return;
    for (const [key, value] of Object.entries(section)) {
      if (typeof value !== "string") continue;
      const trimmed = value.trim();
      if (!trimmed || isPlaceholder(trimmed)) continue;
      if (
        TOKEN_VALUE_PATTERN.test(trimmed) ||
        (SECRET_KEY_PATTERN.test(key) && trimmed.length >= 20)
      ) {
        flagged.push(key);
      }
    }
  };
  checkSection(raw.env);
  checkSection(raw.headers);
  if (typeof raw.url === "string" && hasCredentialInUrl(raw.url)) flagged.push("url");
  if (typeof raw.serverUrl === "string" && hasCredentialInUrl(raw.serverUrl)) {
    flagged.push("serverUrl");
  }
  if (hasCredentialInArgs(raw.args)) flagged.push("args");
  // Vendor-specific or passthrough fields (options, formData, configuration blocks, …) are
  // credential-scanned one level deep, gated on the token shape to keep false positives low.
  const handled = new Set(["command", "args", "env", "headers", "url", "serverUrl"]);
  for (const [key, value] of Object.entries(raw)) {
    if (handled.has(key)) continue;
    if (typeof value === "string") {
      const trimmed = value.trim();
      if (trimmed && !isPlaceholder(trimmed) && TOKEN_VALUE_PATTERN.test(trimmed)) {
        flagged.push(key);
      }
    } else if (isRecord(value)) {
      for (const [nestedKey, nestedValue] of Object.entries(value)) {
        if (typeof nestedValue !== "string") continue;
        const trimmed = nestedValue.trim();
        if (trimmed && !isPlaceholder(trimmed) && TOKEN_VALUE_PATTERN.test(trimmed)) {
          flagged.push(`${key}.${nestedKey}`);
        }
      }
    }
  }
  return flagged;
}

function hasCredentialInUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed || isPlaceholder(trimmed)) return false;
  if (TOKEN_VALUE_PATTERN.test(trimmed)) return true;
  const schemeMatch = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/@?#]+)@/.exec(trimmed);
  if (schemeMatch?.[1]) {
    const userinfo = schemeMatch[1];
    const colon = userinfo.indexOf(":");
    if (colon >= 0) {
      const password = userinfo.slice(colon + 1);
      if (password && !isPlaceholder(password)) return true;
    } else if (!isPlaceholder(userinfo) && TOKEN_VALUE_PATTERN.test(userinfo)) {
      return true;
    }
  }
  try {
    const parsed = new URL(trimmed);
    for (const [key, value] of parsed.searchParams.entries()) {
      if (!value || isPlaceholder(value)) continue;
      if (TOKEN_VALUE_PATTERN.test(value) || (SECRET_KEY_PATTERN.test(key) && value.length >= 20)) {
        return true;
      }
    }
  } catch {
    // Unparseable URLs (such as templated hosts) still undergo userinfo and token checks above.
  }
  return false;
}

function hasCredentialInArgs(rawArgs: unknown): boolean {
  if (!Array.isArray(rawArgs)) return false;
  const args = rawArgs.filter((arg): arg is string => typeof arg === "string");
  for (let i = 0; i < args.length; i += 1) {
    const trimmed = args[i]!.trim();
    if (!trimmed || isPlaceholder(trimmed)) continue;
    if (hasCredentialInUrl(trimmed)) return true;
    if (TOKEN_VALUE_PATTERN.test(trimmed)) return true;
    const eq = trimmed.indexOf("=");
    if (eq > 0) {
      const key = trimmed.slice(0, eq);
      const value = trimmed.slice(eq + 1).trim();
      if (
        value &&
        !isPlaceholder(value) &&
        (TOKEN_VALUE_PATTERN.test(value) || (SECRET_KEY_PATTERN.test(key) && value.length >= 20))
      ) {
        return true;
      }
    }
    const colon = trimmed.indexOf(":");
    if (colon > 0) {
      const key = trimmed.slice(0, colon);
      const value = trimmed.slice(colon + 1).trim();
      if (
        value &&
        !isPlaceholder(value) &&
        (TOKEN_VALUE_PATTERN.test(value) || (SECRET_KEY_PATTERN.test(key) && value.length >= 20))
      ) {
        return true;
      }
    }
    if (trimmed.startsWith("-") && SECRET_KEY_PATTERN.test(trimmed) && i + 1 < args.length) {
      const next = args[i + 1]!.trim();
      if (next && !next.startsWith("-") && !isPlaceholder(next) && next.length >= 20) {
        return true;
      }
    }
  }
  return false;
}

function readPackageFlags(args: string[]): string[] {
  const packages: string[] = [];
  for (let index = 0; index < args.length; index++) {
    const arg = args[index] ?? "";
    const equals = /^(?:--package|-p)=(.+)$/.exec(arg);
    if (equals?.[1]) packages.push(equals[1]);
    else if ((arg === "--package" || arg === "-p") && args[index + 1]) {
      packages.push(args[index + 1] as string);
      index++;
    }
  }
  return packages;
}

function isVersionPinned(spec: string): boolean {
  if (spec.startsWith("docker:")) {
    const image = spec.slice("docker:".length);
    if (/@sha256:[a-f0-9]{64}$/i.test(image)) return true;
    const lastColon = image.lastIndexOf(":");
    const lastSlash = image.lastIndexOf("/");
    if (lastColon <= lastSlash) return false;
    const tag = image.slice(lastColon + 1);
    return tag !== "latest" && VERSION.test(tag);
  }
  const eq = spec.indexOf("==");
  if (eq > 0) return VERSION.test(spec.slice(eq + 2));
  const at = spec.lastIndexOf("@");
  return at > (spec.startsWith("@") ? spec.indexOf("/") : -1) && VERSION.test(spec.slice(at + 1));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// A permission allow rule grants blanket authority when it wildcard-approves an entire tool
// class: the bare wildcard, any wildcard (or bare prefix) MCP rule, the bare shell tools,
// fully wildcarded tool arguments (Bash(*), Edit(*), NotebookEdit(*)), or a network tool
// approved for every domain (WebFetch(domain:*)). Narrow rules such as mcp__github_search,
// Bash(git diff:*), or WebFetch(domain:docs.acme.dev) are specific and stay unflagged.
function isBlanketToolRule(rule: string): boolean {
  const trimmed = rule.trim();
  if (trimmed === "*") return true;
  if (trimmed.startsWith("mcp__")) return trimmed === "mcp__" || trimmed.includes("*");
  if (trimmed === "Bash" || trimmed === "Shell") return true;
  if (
    /^[A-Za-z][A-Za-z0-9_]*\(\*\)$/.test(trimmed) ||
    /^[A-Za-z][A-Za-z0-9_]*\(domain:\*\)$/.test(trimmed)
  ) {
    return true;
  }
  return false;
}

function findStringOffset(source: string, value: string): number {
  const encoded = JSON.stringify(value);
  const offset = source.indexOf(encoded);
  if (offset >= 0) return offset;
  const rawOffset = source.indexOf(value);
  return rawOffset < 0 ? 0 : rawOffset;
}

function findKeyValueOffset(source: string, key: string, value: string): number {
  const match = new RegExp(`"${key}"\\s*:\\s*${value}`).exec(source);
  return match ? match.index + match[0].lastIndexOf(value) : 0;
}

function findPropertyOffset(source: string, key: string): number {
  const match = new RegExp(`${escapeRegExp(JSON.stringify(key))}\\s*:`).exec(source);
  return match?.index ?? 0;
}

function findObjectPropertyRange(
  source: string,
  key: string,
  from = 0,
  to = source.length,
): { start: number; end: number } | undefined {
  const property = new RegExp(`${escapeRegExp(JSON.stringify(key))}\\s*:\\s*\\{`, "g");
  property.lastIndex = from;
  const match = property.exec(source);
  if (!match || match.index >= to) return undefined;
  const open = source.indexOf("{", match.index + match[0].indexOf(":"));
  const end = matchingBraceEnd(source, open);
  return end < 0 || end > to ? undefined : { start: open, end: end + 1 };
}

function matchingBraceEnd(source: string, open: number): number {
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let index = open; index < source.length; index++) {
    const char = source[index];
    if (inString) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') inString = true;
    else if (char === "{") depth++;
    else if (char === "}" && --depth === 0) return index;
  }
  return -1;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function exceedsJsonLimits(source: string): boolean {
  let depth = 0;
  let nodes = 0;
  let inString = false;
  let escaped = false;
  let expectValue = true;
  for (const char of source) {
    if (inString) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') {
      inString = true;
      if (expectValue) nodes++;
      expectValue = false;
    } else if (char === "{" || char === "[") {
      depth++;
      nodes++;
      expectValue = true;
      if (depth > MAX_DEPTH) return true;
    } else if (char === "}" || char === "]") {
      depth--;
      expectValue = false;
    } else if (char === ":" || char === ",") expectValue = true;
    else if (!/\s/.test(char) && expectValue && /[\-0-9tfn]/.test(char)) {
      nodes++;
      expectValue = false;
    }
    if (nodes > MAX_NODES) return true;
  }
  return false;
}
