#!/usr/bin/env node
// Runtime guard runs before the analyzer bundle loads. The bundle targets Node 18
// syntax (see scripts/build.mjs) so this check itself parses on older runtimes and
// can explain the requirement instead of crashing with a SyntaxError.
const [majorRaw, minorRaw] = process.versions.node.split(".");
const major = Number(majorRaw ?? 0);
const minor = Number(minorRaw ?? 0);
if (!(major > 22 || (major === 22 && minor >= 12))) {
  process.stderr.write(
    `AgentFence needs Node.js 22.12 or newer (running ${process.versions.node}).\n` +
      "Upgrade with nvm or fnm (https://github.com/nvm-sh/nvm), then re-run.\n" +
      "Details: https://agentfence.tensorjetai.com/\n",
  );
  process.exit(78);
}

const { USAGE_HINT, runCli } = await import("./cli.js");

const args = process.argv.slice(2);
if (args.length === 0) {
  // Bare invocation: show the one command that produces a first finding instead of
  // silently scanning. runCli([]) still scans for library and test callers.
  process.stdout.write(USAGE_HINT);
  process.exitCode = 0;
} else {
  const result = await runCli(args);
  process.stdout.write(result.output);
  process.exitCode = result.exitCode;
}
