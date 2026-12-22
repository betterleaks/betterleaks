// Opt-in source build for the Node.js examples. No npm install or global links.
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, readlinkSync } from "node:fs";
import { copyFile, mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const examples = join(root, "examples/node");
const sdk = join(root, "dist/node-examples/sdk");
const link = join(examples, "node_modules/@betterleaks/sdk");
const target = relative(dirname(link), sdk);

// Accept our own link on rebuilds, including after dist/ has been cleaned.
const existing = lstatSync(link, { throwIfNoEntry: false });
if (existing && (!existing.isSymbolicLink() || readlinkSync(link) !== target)) {
  throw new Error(`Move the existing SDK at ${link} aside before running local setup.`);
}

const go = spawnSync("go", ["env", "GOVERSION"], { cwd: root, encoding: "utf8" });
if (go.status !== 0 || !go.stdout.startsWith("go1.26.")) {
  throw new Error("Install Go 1.26.x to build the native addon.");
}
if (process.platform === "darwin" && spawnSync("xcrun", ["--find", "clang"]).status !== 0) {
  throw new Error("Install Xcode Command Line Tools with xcode-select --install.");
}
const header = join(dirname(process.execPath), "../include/node/node_api.h");
if (!existsSync(header)) {
  throw new Error(`Missing ${header}. Use an official Node.js distribution with C headers.`);
}

// Run the same host build as npm run build:addon, then pair the SDK with its addon.
const { addonPath, manifestPath } = await import("./build-addon.mjs");
const { engine_version: version } = JSON.parse(await readFile(manifestPath, "utf8"));
const name = `@betterleaks/sdk-${process.platform}-${process.arch}`;
const addon = join(sdk, "node_modules", name);
await mkdir(addon, { recursive: true });
for (const file of ["index.js", "index.d.ts"]) {
  await copyFile(join(root, "bindings/node/sdk", file), join(sdk, file));
}
await copyFile(addonPath, join(addon, "betterleaks.node"));
for (const [dir, packageName] of [[sdk, "@betterleaks/sdk"], [addon, name]]) {
  await writeFile(join(dir, "package.json"), JSON.stringify({ name: packageName, version, private: true }) + "\n");
}

if (!existing) {
  await mkdir(dirname(link), { recursive: true });
  await symlink(target, link, "dir");
}
const require = createRequire(join(examples, "scan.mjs"));
const report = await require("@betterleaks/sdk").scanText("hello world");
if (report.engine_version !== version || report.summary.findings !== 0) {
  throw new Error("The local SDK failed its smoke test.");
}
console.log("Local SDK ready. Run node examples/node/scan.mjs from the repository root.");
