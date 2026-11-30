import { execFileSync } from "node:child_process";
import { cp, mkdir, mkdtemp, readFile, readdir, rm, chmod, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const TARGETS = [
  { name: "agentfence-cli", access: null },
  { name: "@tensorjetai/agentfence", access: "public" },
];

function parseArgs(argv) {
  const npmFlags = [];
  let only = null;
  let skipBuild = false;
  let packOnly = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--") {
      continue;
    }
    if (arg === "--skip-build") {
      skipBuild = true;
      continue;
    }
    if (arg === "--pack-only") {
      packOnly = true;
      continue;
    }
    if (arg === "--only" || arg === "--package") {
      only = argv[i + 1] ?? null;
      i += 1;
      continue;
    }
    if (arg.startsWith("--only=") || arg.startsWith("--package=")) {
      only = arg.slice(arg.indexOf("=") + 1);
      continue;
    }
    if (arg === "--help" || arg === "-h") {
      console.log(
        [
          "Usage: pnpm publish:npm [--dry-run] [--pack-only] [--tag <dist-tag>] [--otp <code>] [--only <pkg>] [--skip-build]",
          "",
          "Builds @agentfence/analyzer once and publishes clean staged tarballs for:",
          "  - agentfence-cli",
          "  - @tensorjetai/agentfence",
        ].join("\n"),
      );
      process.exit(0);
    }
    npmFlags.push(arg);
  }

  const selected = only ? TARGETS.filter((target) => target.name === only) : TARGETS;
  if (selected.length === 0) {
    throw new Error(
      `Unknown package "${only}". Expected one of: ${TARGETS.map((t) => t.name).join(", ")}`,
    );
  }

  return { selected, npmFlags, skipBuild, packOnly };
}

function buildPublishManifest(sourcePkg, targetName) {
  return {
    name: targetName,
    version: sourcePkg.version,
    description: sourcePkg.description,
    license: sourcePkg.license,
    homepage: "https://agentfence.tensorjetai.com",
    repository: {
      type: "git",
      url: "git+https://github.com/tensorjetai/agentfence.git",
    },
    type: sourcePkg.type,
    engines: sourcePkg.engines,
    bin: sourcePkg.bin,
    files: sourcePkg.files,
    exports: {
      ".": {
        types: "./dist/src/index.d.ts",
        default: "./dist/src/index.js",
      },
    },
    dependencies: {
      ...sourcePkg.dependencies,
      // The published provider schema exposes Zod types. CLI execution uses its own bundle.
      zod: sourcePkg.devDependencies.zod,
    },
    ...(targetName.startsWith("@") ? { publishConfig: { access: "public" } } : {}),
  };
}

async function stagePackage(analyzerDir, stageDir, sourcePkg, target) {
  await mkdir(join(stageDir, "dist"), { recursive: true });

  const cliEntry = join(stageDir, "dist", "cli-entry.js");
  await cp(join(analyzerDir, "dist", "cli-entry.js"), cliEntry);
  await chmod(cliEntry, 0o755);

  await cp(join(analyzerDir, "dist", "src"), join(stageDir, "dist", "src"), {
    recursive: true,
    filter: (src) => basename(src) !== ".DS_Store",
  });

  const declarations = join(stageDir, "dist", "src");
  const policyTypes = join(declarations, "policy-types.d.ts");
  await cp(join(analyzerDir, "..", "policy", "dist", "types.d.ts"), policyTypes);
  for (const name of await readdir(declarations, { recursive: true })) {
    if (!name.endsWith(".d.ts")) continue;
    const declaration = join(declarations, name);
    const original = await readFile(declaration, "utf8");
    if (!original.includes('"@agentfence/policy"')) continue;
    const importPath = relative(dirname(declaration), policyTypes)
      .split(sep)
      .join("/")
      .replace(/\.d\.ts$/, ".js");
    await writeFile(
      declaration,
      original.replaceAll(
        '"@agentfence/policy"',
        JSON.stringify(importPath.startsWith(".") ? importPath : `./${importPath}`),
      ),
    );
  }

  await cp(join(analyzerDir, "README.md"), join(stageDir, "README.md"));
  await cp(join(analyzerDir, "LICENSE"), join(stageDir, "LICENSE"));

  const manifest = buildPublishManifest(sourcePkg, target.name);
  await writeFile(join(stageDir, "package.json"), `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
}

function verifyStagedPackage(stageDir, version) {
  const cliVersion = execFileSync(process.execPath, ["dist/cli-entry.js", "--version"], {
    cwd: stageDir,
    encoding: "utf8",
  }).trim();
  if (cliVersion !== version)
    throw new Error(`Staged CLI reported ${cliVersion}, expected ${version}`);
  execFileSync(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `import assert from "node:assert/strict";
     import { scanWorkflow } from "./dist/src/index.js";
     const result = scanWorkflow({ path: "check.yml", source: "on: push\\njobs: {}" });
     assert.equal(result.completeness, "complete");
     assert.deepEqual(result.findings, []);`,
    ],
    { cwd: stageDir, stdio: "inherit" },
  );
}

async function main() {
  const { selected, npmFlags, skipBuild, packOnly } = parseArgs(process.argv.slice(2));
  const rootDir = resolve(fileURLToPath(new URL("..", import.meta.url)));
  const analyzerDir = join(rootDir, "packages", "analyzer");

  const isLocalLivePublish =
    !packOnly && !npmFlags.includes("--dry-run") && !process.env.CI && !process.env.GITHUB_ACTIONS;
  if (isLocalLivePublish) {
    try {
      const user = execFileSync("npm", ["whoami"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      }).trim();
      console.log(`Authenticated on npm as: ${user}`);
    } catch {
      console.error(
        "Not logged in to npm (npm whoami failed).\n" +
          "To publish without local 2FA/login, push a v<version> tag to GitHub (triggers publish-npm.yml),\n" +
          "or run 'npm login' locally first.",
      );
      process.exit(1);
    }
  }

  if (!skipBuild) {
    execFileSync("pnpm", ["--filter", "@agentfence/analyzer...", "build"], {
      cwd: rootDir,
      stdio: "inherit",
    });
  }

  const sourcePkg = JSON.parse(await readFile(join(analyzerDir, "package.json"), "utf8"));
  const stagingRoot = await mkdtemp(join(tmpdir(), "agentfence-npm-publish-"));

  try {
    for (const target of selected) {
      const folderName = target.name.replace(/^@/, "").replace(/\//g, "__");
      const stageDir = join(stagingRoot, folderName);
      await stagePackage(analyzerDir, stageDir, sourcePkg, target);
      verifyStagedPackage(stageDir, sourcePkg.version);

      const writeTarballs = npmFlags.some(
        (flag) => flag === "--pack-destination" || flag.startsWith("--pack-destination="),
      );
      const args = packOnly
        ? ["pack", ...(writeTarballs ? [] : ["--dry-run"]), ...npmFlags]
        : ["publish", ...npmFlags];
      if (!packOnly && target.access && !args.includes("--access")) {
        args.push("--access", target.access);
      }

      console.log(`\n=== npm ${args.join(" ")} (${target.name}@${sourcePkg.version}) ===`);
      execFileSync("npm", args, {
        cwd: stageDir,
        stdio: "inherit",
      });
    }
  } finally {
    await rm(stagingRoot, { recursive: true, force: true });
  }
}

await main();
