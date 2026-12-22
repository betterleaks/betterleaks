import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { publishPackages } from "./publish.mjs";

const cli = ["darwin", "linux", "win32"].flatMap(os => ["arm64", "x64"].map(cpu => `@betterleaks/cli-${os}-${cpu}`));
const addons = ["darwin", "linux"].flatMap(os => ["arm64", "x64"].map(cpu => `@betterleaks/sdk-${os}-${cpu}`));
const allPackages = [...cli, ...addons, "@betterleaks/sdk", "betterleaks"];

async function fixture(t, version, names = allPackages) {
  const dir = await mkdtemp(join(tmpdir(), "betterleaks-npm-publish-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const files = new Map();
  const checksums = [];
  for (const name of names) {
    const filename = `${name.replace("@", "").replace("/", "-")}-${version}.tgz`;
    const path = join(dir, filename);
    // The package name doubles as the tarball's contents for checksum tests.
    await writeFile(path, name);
    checksums.push(`${createHash("sha256").update(name).digest("hex")}  ${filename}`);
    files.set(name, path);
  }
  await writeFile(join(dir, "SHA256SUMS"), checksums.join("\n") + "\n");
  await writeFile(join(dir, "SHA256SUMS.sigstore.json"), "");
  const metadata = new Map();
  const commands = [];
  const io = {
    fetch(url) {
      const name = decodeURIComponent(new URL(url).pathname.slice(1));
      return metadata.has(name) ? Response.json(metadata.get(name)) : new Response(null, { status: 404 });
    },
    npm: args => commands.push(args),
  };
  return { dir, files, metadata, commands, io, run: () => publishPackages(dir, `v${version}`, io) };
}

test("publishes stable packages to latest in dependency order, skipping macOS", async t => {
  const { metadata, files, run, commands } = await fixture(t, "2.0.0");
  metadata.set("betterleaks", { "dist-tags": { latest: "0.0.0-stage", next: "2.0.0-rc.9" } });
  await run();
  const publishable = allPackages.filter(name => !name.includes("-darwin-"));
  assert.deepEqual(commands, publishable.map(name =>
    ["publish", files.get(name), "--access=public", "--tag=latest", "--ignore-scripts"]));
});

test("a partial stable release resumes from verified bytes and repairs only latest", async t => {
  const version = "2.1.0";
  const { metadata, commands, files, run } = await fixture(t, version);
  for (const name of allPackages) {
    const integrity = "sha512-" + createHash("sha512").update(name).digest("base64");
    metadata.set(name, { versions: { [version]: { dist: { integrity } } }, "dist-tags": { latest: version, next: "2.2.0-rc.1" } });
  }
  const repair = "@betterleaks/cli-linux-arm64";
  delete metadata.get(repair)["dist-tags"].latest;
  metadata.delete("@betterleaks/sdk");
  metadata.get("betterleaks")["dist-tags"].latest = "2.0.9";
  await run();
  assert.deepEqual(commands, [
    ["dist-tag", "add", `${repair}@${version}`, "latest"],
    ["publish", files.get("@betterleaks/sdk"), "--access=public", "--tag=latest", "--ignore-scripts"],
    ["dist-tag", "add", `betterleaks@${version}`, "latest"],
  ]);
});

test("a conflict in the final package prevents all registry writes", async t => {
  for (const [version, tags] of [
    ["2.0.9", { latest: "2.0.10" }],
    ["2.0.0", { latest: "2.0.0-rc.20" }],
    ["2.0.0", { latest: "2.0.0-beta.1" }],
  ]) {
    const { metadata, commands, run } = await fixture(t, version);
    const live = { dist: { integrity: "sha512-different" } };
    metadata.set("betterleaks", { "dist-tags": tags, versions: { [version]: live } });
    await assert.rejects(run(), /Refusing to replace/);
    metadata.set("betterleaks", { versions: { [version]: live } });
    await assert.rejects(run(), /Published bytes differ/);
    assert.deepEqual(commands, []);
  }
});

test("missing or stale latest cannot promote an older release over a newer stable version", async t => {
  const { metadata, commands, run } = await fixture(t, "2.0.9");
  const integrity = "sha512-" + createHash("sha512").update("betterleaks").digest("base64");
  for (const latest of [undefined, "2.0.8", "0.0.0-stage"]) {
    metadata.set("betterleaks", {
      "dist-tags": { latest },
      versions: { "2.0.9": { dist: { integrity } }, "2.0.10": {} },
    });
    await assert.rejects(run(), /Refusing to promote betterleaks@2\.0\.9 over published 2\.0\.10/);
    assert.deepEqual(commands, []);
  }
});

test("requires the signed SDK packages", async t => {
  const { run, commands } = await fixture(t, "2.0.0", [...cli, "betterleaks"]);
  await assert.rejects(run(), /Unexpected files/);
  assert.deepEqual(commands, []);
});

test("verifies even the paused macOS packages before contacting npm", async t => {
  const { files, run, io, commands } = await fixture(t, "2.0.2");
  await writeFile(files.get("@betterleaks/sdk-darwin-x64"), "modified");
  io.fetch = () => assert.fail("unexpected registry lookup");
  await assert.rejects(run(), /Signed tarball checksums differ/);
  assert.deepEqual(commands, []);
});

test("rejects release candidates and noncanonical tags before reading artifacts", async () => {
  for (const tag of ["v2", "2.0.0", "v2.01.0", "v2.0.01", "v2.0.0-rc.1", "v2.0.0-rc.23",
                     "v2.0.0-beta.1", "v2.0.0+build", "v1.10.1", "v3.0.0", "v0.0.0-stage"]) {
    await assert.rejects(publishPackages(".", tag, {}), /stable v2 tag/);
  }
});

test("the publisher CLI accepts only the oidc invocation used for stable releases and retries", async t => {
  const script = fileURLToPath(new URL("./publish.mjs", import.meta.url));
  // An incomplete artifact stops the real CLI before it can contact npm.
  const { dir } = await fixture(t, "2.0.2", []);
  const invoke = (...args) => spawnSync(process.execPath, [script, dir, "v2.0.2", ...args], { encoding: "utf8" });
  assert.match(invoke("oidc").stderr, /Unexpected files in the signed release artifact/);
  for (const args of [[], ["bootstrap"], ["oidc", "bootstrap"]]) {
    const result = invoke(...args);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Usage: publish.mjs DIRECTORY TAG oidc/);
  }
});
