import { build } from "esbuild";
import { chmodSync, copyFileSync, mkdirSync } from "node:fs";

mkdirSync(new URL("../dist/", import.meta.url), { recursive: true });
mkdirSync(new URL("../dist/src/", import.meta.url), { recursive: true });

const outfile = new URL("../dist/cli-entry.js", import.meta.url);
const compatOutfile = new URL("../dist/src/cli-entry.js", import.meta.url);

const bundleOptions = {
  bundle: true,
  platform: "node",
  mainFields: ["module", "main"],
  format: "esm",
  // Conservative syntax target: the Node-version guard in cli-entry.ts must parse on
  // runtimes older than the supported 22.12+ so it can explain the requirement
  // instead of failing with a SyntaxError.
  target: "node18",
  minify: true,
  banner: {
    js: "import { createRequire } from 'node:module'; const require = createRequire(import.meta.url);",
  },
  external: ["node:*"],
};

await Promise.all([
  build({
    ...bundleOptions,
    entryPoints: [new URL("../src/cli-entry.ts", import.meta.url).pathname],
    outfile: outfile.pathname,
  }),
  build({
    ...bundleOptions,
    entryPoints: [new URL("../src/index.ts", import.meta.url).pathname],
    outfile: new URL("../dist/src/index.js", import.meta.url).pathname,
  }),
]);

chmodSync(outfile, 0o755);
copyFileSync(outfile, compatOutfile);
chmodSync(compatOutfile, 0o755);
