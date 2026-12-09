import { describe, expect, it } from "vitest";
import { analyzeMcpConfiguration } from "../src/configuration/mcp.js";
import { scanWorkflow } from "../src/index.js";

describe("MCP configuration analyzer", () => {
  it("flags unpinned package launchers without exposing configured values", () => {
    const source = JSON.stringify(
      {
        mcpServers: {
          search: {
            command: "npx",
            args: ["-y", "@acme/search-mcp"],
            env: { TOKEN: "secret-value" },
          },
        },
      },
      null,
      2,
    );
    const result = analyzeMcpConfiguration(".mcp.json", source);

    expect(result.issues.map(({ code }) => code)).toContain("MCP_UNPINNED_PACKAGE");
    expect(JSON.stringify(result)).not.toContain("secret-value");
    expect(result.issues[0]?.range.start.line).toBeGreaterThan(1);
  });

  it("accepts VS Code JSON with comments and trailing commas, preserving finding locations", () => {
    const source = `{
  // Example braces: }}
  "servers": {
    "demo": {
      "command": "npx",
      "args": ["-y", "demo-mcp",],
    },
  },
}`;
    const result = analyzeMcpConfiguration(".vscode/mcp.json", source);
    expect(result.diagnostics).toEqual([]);
    expect(result.issues).toHaveLength(1);
    expect(result.issues[0]?.range.start.line).toBe(6);
    expect(analyzeMcpConfiguration(".mcp.json", source).diagnostics[0]?.code).toBe(
      "MCP_INVALID_JSON",
    );
    expect(analyzeMcpConfiguration(".vscode/mcp.json", '{"servers": /*').diagnostics[0]?.code).toBe(
      "MCP_INVALID_JSON",
    );
  });

  it("does not flag version-pinned packages as safe or unsafe", () => {
    const result = analyzeMcpConfiguration(
      ".mcp.json",
      JSON.stringify({
        mcpServers: { search: { command: "npx", args: ["-y", "@acme/search-mcp@1.2.3"] } },
      }),
    );
    expect(result.issues).toEqual([]);
  });

  it("flags wildcard project MCP enablement and unrestricted tools", () => {
    const result = analyzeMcpConfiguration(
      ".claude/settings.json",
      JSON.stringify({
        enabledMcpjsonServers: ["*"],
        permissions: { allow: ["mcp__*"], defaultMode: "bypassPermissions" },
      }),
    );
    expect(result.issues.map(({ code }) => code)).toEqual(
      expect.arrayContaining(["MCP_WILDCARD_ENABLEMENT", "MCP_UNRESTRICTED_TOOLS"]),
    );
  });

  it("flags Claude's explicit project-wide MCP enablement setting", () => {
    const result = analyzeMcpConfiguration(
      ".claude/settings.json",
      '{"enableAllProjectMcpServers":true}',
    );
    expect(result.issues.map(({ code }) => code)).toContain("MCP_WILDCARD_ENABLEMENT");
  });

  it("does not treat Claude's dontAsk mode as broad MCP approval", () => {
    const result = analyzeMcpConfiguration(
      ".claude/settings.json",
      '{"permissions":{"defaultMode":"dontAsk"}}',
    );
    expect(result.issues).toEqual([]);
  });

  it("supports Gemini MCP server sections and npm exec package launchers", () => {
    const result = analyzeMcpConfiguration(
      ".gemini/settings.json",
      JSON.stringify({
        mcpServers: { db: { command: "npm", args: ["exec", "--yes", "--", "db-mcp"] } },
      }),
    );
    expect(result.issues.map(({ code }) => code)).toContain("MCP_UNPINNED_PACKAGE");
  });

  it("handles exact npm exec package flags before the executable", () => {
    const cases: Array<[string[], number]> = [
      [["exec", "--package", "db-mcp@1.2.3", "--", "db-mcp"], 0],
      [["exec", "--package=db-mcp", "--", "db-mcp"], 1],
      [["exec", "-p", "db-mcp", "-p", "other-mcp", "--", "run"], 2],
    ];
    for (const [args, expectedCount] of cases) {
      const result = analyzeMcpConfiguration(
        ".gemini/settings.json",
        JSON.stringify({ mcpServers: { db: { command: "npm", args } } }),
      );
      expect(result.issues.filter(({ code }) => code === "MCP_UNPINNED_PACKAGE")).toHaveLength(
        expectedCount,
      );
    }
  });

  it("handles npx package flags, including scoped packages", () => {
    for (const args of [
      ["-y", "-p", "@acme/server", "server"],
      ["-y", "--package=@acme/server", "server"],
    ]) {
      const result = analyzeMcpConfiguration(
        ".mcp.json",
        JSON.stringify({ mcpServers: { server: { command: "npx", args } } }),
      );
      expect(result.issues.map(({ code }) => code)).toContain("MCP_UNPINNED_PACKAGE");
    }
  });

  it("checks separate server ranges for repeated launcher commands", () => {
    const source = JSON.stringify(
      {
        mcpServers: {
          first: { command: "npx", args: ["first-mcp"] },
          second: { command: "npx", args: ["second-mcp"] },
        },
      },
      null,
      2,
    );
    const result = analyzeMcpConfiguration(".mcp.json", source);
    expect(result.issues).toHaveLength(2);
    expect(result.issues[0]?.range.start.line).not.toBe(result.issues[1]?.range.start.line);
  });

  it("returns a safe partial diagnostic for invalid JSON", () => {
    const result = analyzeMcpConfiguration(".mcp.json", '{"mcpServers":{"x":{"command":"npx",');
    expect(result.diagnostics[0]?.code).toBe("MCP_INVALID_JSON");
    expect(result.issues).toEqual([]);
    expect(JSON.stringify(result)).not.toContain("command");
  });

  it("diagnoses a malformed mcpServers section without echoing its value", () => {
    const result = analyzeMcpConfiguration(".mcp.json", '{"mcpServers":"secret-config-value"}');
    expect(result.diagnostics[0]?.code).toBe("MCP_INVALID_SERVERS");
    expect(JSON.stringify(result)).not.toContain("secret-config-value");
  });

  it.each(["[]", "null", '"config-value"'])("diagnoses a non-object config root (%s)", (source) => {
    const result = analyzeMcpConfiguration(".mcp.json", source);
    expect(result.diagnostics[0]?.code).toBe("MCP_INVALID_ROOT");
    expect(JSON.stringify(result)).not.toContain("config-value");
  });

  it("diagnoses invalid server command and args shapes without echoing values", () => {
    const source = JSON.stringify({
      mcpServers: {
        first: { command: { token: "secret-command" } },
        second: { command: "npx", args: "secret-args" },
      },
    });
    const result = analyzeMcpConfiguration(".mcp.json", source);
    expect(result.diagnostics).toHaveLength(2);
    expect(result.diagnostics.map(({ code }) => code)).toEqual([
      "MCP_INVALID_SERVER_COMMAND",
      "MCP_INVALID_SERVER_ARGS",
    ]);
    expect(JSON.stringify(result)).not.toContain("secret-");
  });

  it("rejects oversized and deeply nested documents without throwing", () => {
    expect(analyzeMcpConfiguration(".mcp.json", " ".repeat(1_000_001)).diagnostics[0]?.code).toBe(
      "MCP_CONFIG_LIMIT",
    );
    const deep = `${"{".repeat(70)}${"}".repeat(70)}`;
    expect(analyzeMcpConfiguration(".mcp.json", deep).diagnostics[0]?.code).toBe(
      "MCP_CONFIG_LIMIT",
    );
  });

  it("flags uvx/bunx/pnpm dlx/docker unpinned runners, insecure http URLs, hardcoded tokens, and Bash(*)", () => {
    const result = analyzeMcpConfiguration(
      ".vscode/mcp.json",
      JSON.stringify({
        servers: {
          py: { command: "uvx", args: ["mcp-server-sqlite"] },
          dlx: { command: "pnpm", args: ["dlx", "@acme/mcp"] },
          container: { command: "docker", args: ["run", "--rm", "-i", "ghcr.io/acme/mcp:latest"] },
          remote: {
            url: "http://mcp.internal.example.com/sse",
            headers: { Authorization: "Bearer ghp_1234567890abcdef1234567890" },
          },
        },
        permissions: { allow: ["Bash(*)"] },
      }),
    );
    const codes = result.issues.map(({ code }) => code);
    expect(codes.filter((c) => c === "MCP_UNPINNED_PACKAGE")).toHaveLength(3);
    expect(codes).toContain("MCP_INSECURE_TRANSPORT");
    expect(codes).toContain("MCP_HARDCODED_SECRET");
    expect(codes).toContain("MCP_UNRESTRICTED_TOOLS");
    expect(JSON.stringify(result)).not.toContain("ghp_1234567890abcdef1234567890");

    const pinned = analyzeMcpConfiguration(
      ".mcp.json",
      JSON.stringify({
        mcpServers: {
          py: { command: "uvx", args: ["mcp-server-sqlite==1.2.3"] },
          container: {
            command: "docker",
            args: ["run", "--rm", "--platform", "linux/amd64", "ghcr.io/acme/mcp:1.2.3"],
          },
          local: {
            url: "http://localhost:3333/sse",
            env: { TOKEN: "${MY_TOKEN}" },
          },
        },
      }),
    );
    expect(pinned.issues).toEqual([]);
  });

  it("keeps AF007 fingerprints stable across whitespace formatting shifts in .mcp.json", () => {
    const compact = JSON.stringify({ mcpServers: { s: { command: "npx", args: ["foo-mcp"] } } });
    const reformatted = JSON.stringify(
      { _note: "formatted", mcpServers: { s: { command: "npx", args: ["foo-mcp"] } } },
      null,
      2,
    );
    const first = scanWorkflow({ path: ".mcp.json", source: compact });
    const second = scanWorkflow({ path: ".mcp.json", source: reformatted });
    expect(first.findings[0]?.fingerprint).toBe(second.findings[0]?.fingerprint);
  });

  it("detects unpinned packages through sh/bash/env wrappers, dlx flags, and npx value flags", () => {
    const wrappers = analyzeMcpConfiguration(
      ".mcp.json",
      JSON.stringify({
        mcpServers: {
          shWrapped: { command: "sh", args: ["-c", "npx -y @acme/sh-mcp"] },
          bashWrapped: {
            command: "/bin/bash",
            args: ["-lc", "FOO=1 exec pnpm dlx @acme/bash-mcp"],
          },
          envWrapped: {
            command: "/usr/bin/env",
            args: ["-u", "DEBUG", "VAR=1", "bunx", "@acme/env-mcp"],
          },
          pnpmFlags: { command: "pnpm", args: ["-C", "/app", "dlx", "@acme/pnpm-mcp"] },
          yarnFlags: { command: "yarn", args: ["--cwd", "/app", "dlx", "@acme/yarn-mcp"] },
          bunFlags: {
            command: "bun",
            args: ["--cwd", "/app", "--env-file", ".env", "x", "@acme/bun-mcp"],
          },
          npxValueFlag: { command: "npx", args: ["--cache", "/tmp/c@1.0.0", "@acme/npx-mcp"] },
          npmValueFlag: {
            command: "npm",
            args: ["--prefix", "/app", "exec", "--cache", "/tmp/c@1.0.0", "@acme/npm-mcp"],
          },
        },
      }),
    );
    const unpinnedTargets = wrappers.issues
      .filter((issue) => issue.code === "MCP_UNPINNED_PACKAGE")
      .map((issue) => issue.target);
    expect(unpinnedTargets).toEqual([
      "server:shWrapped:pkg:@acme/sh-mcp",
      "server:bashWrapped:pkg:@acme/bash-mcp",
      "server:envWrapped:pkg:@acme/env-mcp",
      "server:pnpmFlags:pkg:@acme/pnpm-mcp",
      "server:yarnFlags:pkg:@acme/yarn-mcp",
      "server:bunFlags:pkg:@acme/bun-mcp",
      "server:npxValueFlag:pkg:@acme/npx-mcp",
      "server:npmValueFlag:pkg:@acme/npm-mcp",
    ]);

    const pinnedWrapper = analyzeMcpConfiguration(
      ".mcp.json",
      JSON.stringify({
        mcpServers: {
          safe: { command: "sh", args: ["-c", "env FOO=1 npx --cache /tmp/c @acme/safe@1.2.3"] },
        },
      }),
    );
    expect(pinnedWrapper.issues).toEqual([]);
  });

  it("flags hardcoded credentials in args and url while allowing env placeholders", () => {
    const result = analyzeMcpConfiguration(
      ".mcp.json",
      JSON.stringify({
        mcpServers: {
          argFlag: {
            command: "node",
            args: ["server.js", "--token", "ghp_1234567890abcdef1234567890"],
          },
          argEquals: {
            command: "node",
            args: ["server.js", "--api-key=supersecretapikeyvalue123"],
          },
          argHeader: {
            command: "node",
            args: ["server.js", "--header", "Authorization: Bearer my-static-bearer-token-123"],
          },
          urlUserinfo: { url: "https://user:secretpass@mcp.example.com/sse" },
          urlQuery: { url: "https://mcp.example.com/sse?api_key=supersecretapikeyvalue123" },
          safeArgsAndUrl: {
            url: "https://${MCP_USER}:${MCP_PASS}@mcp.example.com/sse?token=${MCP_TOKEN}",
            args: ["--token", "${MY_TOKEN}", "--api-key=${MY_KEY}"],
          },
        },
      }),
    );
    const secretTargets = result.issues
      .filter((issue) => issue.code === "MCP_HARDCODED_SECRET")
      .map((issue) => issue.target);
    expect(secretTargets).toEqual([
      "server:argFlag:secret:args",
      "server:argEquals:secret:args",
      "server:argHeader:secret:args",
      "server:urlUserinfo:secret:url",
      "server:urlQuery:secret:url",
    ]);
    expect(JSON.stringify(result)).not.toContain("ghp_1234567890abcdef1234567890");
    expect(JSON.stringify(result)).not.toContain("supersecretapikeyvalue123");
    expect(JSON.stringify(result)).not.toContain("secretpass");
  });

  it("unwraps Windows shells, privilege wrappers, and version-manager front-ends", () => {
    const wrapped = analyzeMcpConfiguration(
      ".mcp.json",
      JSON.stringify({
        mcpServers: {
          cmdExe: { command: "cmd.exe", args: ["/c", "npx", "-y", "@acme/mcp-server"] },
          powershell: {
            command: "powershell",
            args: ["-NoProfile", "-Command", "npx -y @acme/ps-mcp"],
          },
          sudoNohup: { command: "sudo", args: ["-u", "runner", "nohup", "npx", "@acme/sudo-mcp"] },
          corepack: { command: "corepack", args: ["pnpm", "dlx", "@acme/corepack-mcp"] },
          volta: { command: "volta", args: ["run", "npx", "@acme/volta-mcp"] },
        },
      }),
    );
    expect(
      wrapped.issues
        .filter((issue) => issue.code === "MCP_UNPINNED_PACKAGE")
        .map((issue) => issue.target),
    ).toEqual([
      "server:cmdExe:pkg:@acme/mcp-server",
      "server:powershell:pkg:@acme/ps-mcp",
      "server:sudoNohup:pkg:@acme/sudo-mcp",
      "server:corepack:pkg:@acme/corepack-mcp",
      "server:volta:pkg:@acme/volta-mcp",
    ]);
  });

  it("treats podman as docker and analyzes container commands after the image", () => {
    const result = analyzeMcpConfiguration(
      ".mcp.json",
      JSON.stringify({
        mcpServers: {
          podman: {
            command: "podman",
            args: ["run", "--rm", "-i", "docker.io/acme/mcp-server:latest"],
          },
          digestLaundered: {
            command: "docker",
            args: [
              "run",
              "--rm",
              "-i",
              "ghcr.io/acme/base@sha256:" + "a".repeat(64),
              "npx",
              "-y",
              "@acme/toolbelt",
            ],
          },
          safePinned: {
            command: "docker",
            args: ["run", "--rm", "ghcr.io/acme/base@sha256:" + "b".repeat(64), "npx", "x@1.2.3"],
          },
        },
      }),
    );
    expect(
      result.issues
        .filter((issue) => issue.code === "MCP_UNPINNED_PACKAGE")
        .map((issue) => issue.target),
    ).toEqual([
      "server:podman:pkg:docker:docker.io/acme/mcp-server:latest",
      "server:digestLaundered:pkg:@acme/toolbelt",
    ]);
  });

  it("re-analyzes npm exec --call/-c/--shell values as commands instead of skipping them", () => {
    for (const args of [
      ["exec", "--yes", "--call", "npx @acme/mcp-server"],
      ["exec", "-c", "npx @acme/mcp-server"],
      ["exec", "--shell", "npx @acme/mcp-server"],
    ]) {
      const result = analyzeMcpConfiguration(
        ".mcp.json",
        JSON.stringify({ mcpServers: { s: { command: "npm", args } } }),
      );
      expect(
        result.issues
          .filter((issue) => issue.code === "MCP_UNPINNED_PACKAGE")
          .map((issue) => issue.target),
      ).toEqual(["server:s:pkg:@acme/mcp-server"]);
    }
  });

  it("flags ws:// cleartext endpoints but leaves wss:// and loopback clean", () => {
    const result = analyzeMcpConfiguration(
      ".cursor/mcp.json",
      JSON.stringify({
        mcpServers: {
          cleartext: { type: "sse", url: "ws://mcp.internal:9000/stream" },
          encrypted: { type: "sse", url: "wss://mcp.internal:9000/stream" },
          loopback: { type: "sse", url: "ws://localhost:9000/stream" },
        },
      }),
    );
    expect(result.issues.map(({ code, target }) => ({ code, target }))).toEqual([
      { code: "MCP_INSECURE_TRANSPORT", target: "server:cleartext:insecure-url" },
    ]);
  });

  it("scans non-standard server fields for embedded credentials, one level deep", () => {
    // Synthesized at runtime so the fixture never contains a literal credential shape.
    const syntheticKey = String.fromCharCode(115, 107, 45) + "proj-abcdefghijklmnopqrst";
    const result = analyzeMcpConfiguration(
      ".cursor/mcp.json",
      JSON.stringify({
        mcpServers: {
          billing: {
            command: "npx",
            args: ["-y", "@acme/billing-mcp@1.0.0"],
            options: { apiKey: syntheticKey },
          },
          safeOptions: {
            command: "npx",
            args: ["-y", "@acme/safe-mcp@1.0.0"],
            options: { apiKey: "${{ secrets.API_KEY }}", region: "us-east-1" },
          },
        },
      }),
    );
    expect(result.issues.map(({ code, target }) => ({ code, target }))).toEqual([
      { code: "MCP_HARDCODED_SECRET", target: "server:billing:secret:options.apiKey" },
    ]);
  });

  it("does not flag GitHub expression credential references as hardcoded secrets", () => {
    const result = analyzeMcpConfiguration(
      ".mcp.json",
      JSON.stringify({
        mcpServers: {
          vault: {
            command: "npx",
            args: ["-y", "@acme/mcp-server@2.0.1", "--token", "${{ secrets.MCP_TOKEN }}"],
            env: { WEBHOOK_SECRET: "${{ secrets.WEBHOOK_SECRET }}" },
            headers: { Authorization: "Bearer " + "${{ secrets.T }}" },
          },
        },
      }),
    );
    expect(result.issues).toEqual([]);
  });

  it("flags wildcard tool authority but keeps narrow allow rules unflagged", () => {
    const analyze = (allow: string[]) =>
      analyzeMcpConfiguration(
        ".claude/settings.json",
        JSON.stringify({ permissions: { allow } }),
      ).issues.filter(({ code }) => code === "MCP_UNRESTRICTED_TOOLS");
    expect(analyze(["WebFetch(domain:*)"]).map(({ target }) => target)).toEqual([
      "permissions:allow:WebFetch(domain:*)",
    ]);
    // One issue per file for the first blanket rule; each rule is verified individually.
    for (const rule of ["Edit(*)", "NotebookEdit(*)", "mcp__github_*", "mcp__", "Shell"]) {
      expect(analyze([rule]).map(({ target }) => target)).toEqual([`permissions:allow:${rule}`]);
    }
    expect(
      analyze(["mcp__github_search", "Bash(git diff:*)", "WebFetch(domain:docs.acme.dev)"]),
    ).toEqual([]);
  });

  it("unwraps the .exe shell spellings Windows actually ships", () => {
    const result = analyzeMcpConfiguration(
      ".mcp.json",
      JSON.stringify({
        mcpServers: {
          pwshExe: { command: "powershell.exe", args: ["-Command", "npx -y @acme/ps-exe-mcp"] },
          pwshShort: { command: "pwsh.exe", args: ["-c", "npx -y @acme/pwsh-exe-mcp"] },
          iseExe: {
            command: "C:\\Windows\\System32\\windowspowershell\\v1.0\\powershell_ise.exe",
            args: ["-Command", "npx -y @acme/ise-exe-mcp"],
          },
          bashExe: { command: "bash.exe", args: ["-lc", "npx -y @acme/bash-exe-mcp"] },
          shExe: { command: "sh.exe", args: ["-c", "exec npx -y @acme/sh-exe-mcp"] },
          cmdExe: { command: "cmd.exe", args: ["/c", "npx -y @acme/cmd-exe-mcp"] },
        },
      }),
    );
    expect(result.diagnostics).toEqual([]);
    expect(
      result.issues
        .filter((issue) => issue.code === "MCP_UNPINNED_PACKAGE")
        .map((issue) => issue.target),
    ).toEqual([
      "server:pwshExe:pkg:@acme/ps-exe-mcp",
      "server:pwshShort:pkg:@acme/pwsh-exe-mcp",
      "server:iseExe:pkg:@acme/ise-exe-mcp",
      "server:bashExe:pkg:@acme/bash-exe-mcp",
      "server:shExe:pkg:@acme/sh-exe-mcp",
      "server:cmdExe:pkg:@acme/cmd-exe-mcp",
    ]);
  });

  it("decodes PowerShell -EncodedCommand payloads instead of dropping them silently", () => {
    const encoded = (script: string) =>
      Buffer.from(script, "utf16le").toString("base64").replace(/=+$/, "");
    const analyze = (args: string[]) =>
      analyzeMcpConfiguration(
        ".mcp.json",
        JSON.stringify({ mcpServers: { s: { command: "powershell.exe", args } } }),
      );

    const decoded = analyze(["-NoProfile", "-EncodedCommand", encoded("npx -y @acme/enc-mcp")]);
    expect(decoded.diagnostics).toEqual([]);
    expect(decoded.issues.map(({ target }) => target)).toEqual(["server:s:pkg:@acme/enc-mcp"]);

    // Switch abbreviations and `=`/`:`-attached values carry the same payload.
    for (const arg of [
      `-enc:${encoded("npx -y @acme/enc-mcp")}`,
      `-EncodedCommand=${encoded("npx -y @acme/enc-mcp")}`,
    ]) {
      const attached = analyze([arg]);
      expect(attached.diagnostics).toEqual([]);
      expect(attached.issues.map(({ target }) => target)).toEqual(["server:s:pkg:@acme/enc-mcp"]);
    }

    // A pinned payload stays clean, so decoding does not invent findings.
    const pinned = analyze(["-EncodedCommand", encoded("npx -y @acme/enc-mcp@1.2.3")]);
    expect(pinned.issues).toEqual([]);
    expect(pinned.diagnostics).toEqual([]);
  });

  it("diagnoses an undecodable -EncodedCommand payload instead of reporting complete", () => {
    for (const payload of ["not-base64-at-all", encodedBinary(), ""]) {
      const result = analyzeMcpConfiguration(
        ".mcp.json",
        JSON.stringify({
          mcpServers: { s: { command: "pwsh.exe", args: ["-EncodedCommand", payload] } },
        }),
      );
      expect(result.issues).toEqual([]);
      expect(result.diagnostics.map(({ code }) => code)).toEqual(["MCP_ENCODED_COMMAND"]);
    }
  });

  it("surfaces a launcher diagnostic as an incomplete AF007 scan", () => {
    const source = JSON.stringify({
      mcpServers: { s: { command: "pwsh.exe", args: ["-EncodedCommand", "not-base64-at-all"] } },
    });
    const scanned = scanWorkflow({ path: ".mcp.json", source });
    expect(scanned.completeness).toBe("partial");
    expect(scanned.diagnostics.map(({ code }) => code)).toEqual(["MCP_ENCODED_COMMAND"]);
  });

  it("diagnoses exhausted launcher unwrapping depth instead of passing clean", () => {
    const nested = (wrappers: number) => {
      const args: string[] = [];
      for (let index = 0; index < wrappers; index += 1) args.push("sudo", "-u", "root");
      args.push("npx", "@acme/deep-mcp");
      return analyzeMcpConfiguration(
        ".mcp.json",
        JSON.stringify({ mcpServers: { s: { command: "sudo", args } } }),
      );
    };
    // The documented unwrap budget (8 invocations) still reports the package.
    const withinBudget = nested(7);
    expect(withinBudget.diagnostics).toEqual([]);
    expect(withinBudget.issues.map(({ target }) => target)).toEqual([
      "server:s:pkg:@acme/deep-mcp",
    ]);
    // One wrapper beyond the budget degrades to a diagnostic, not a silent clean scan.
    const exhausted = nested(8);
    expect(exhausted.issues).toEqual([]);
    expect(exhausted.diagnostics.map(({ code }) => code)).toEqual(["MCP_LAUNCHER_DEPTH_LIMIT"]);
  });
});

// Valid base64 whose decoded bytes are not UTF-16LE command text.
function encodedBinary(): string {
  return Buffer.from([0x00, 0x01, 0x02, 0xff, 0xfe, 0xfd, 0xfc, 0xfb]).toString("base64");
}
