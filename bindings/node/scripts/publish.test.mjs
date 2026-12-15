import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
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
  return { dir, files, metadata, commands, io, run: (mode = "oidc") => publishPackages(dir, `v${version}`, mode, io) };
}

const publishable = names => names.filter(name => !name.includes("-darwin-"));

for (const [version, channel, names] of [
  ["2.0.0", "latest", allPackages],
  ["2.0.0-rc.17", "next", allPackages],
  ["2.0.0-rc.12", "next", [...cli, "betterleaks"]],
]) {
  test(`publishes ${version} under ${channel} in dependency order`, async t => {
    const { metadata, files, run, commands } = await fixture(t, version, names);
    metadata.set("betterleaks", { "dist-tags": { latest: "0.0.0-stage", next: "2.0.0-rc.9" } });
    await run();
    assert.deepEqual(commands, publishable(names).map(name =>
      ["publish", files.get(name), "--access=public", `--tag=${channel}`, "--ignore-scripts"]));
  });
}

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
    ["2.0.0-rc.19", { next: "2.0.0-rc.20" }],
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

test("stable and modern RC releases require the signed SDK packages", async t => {
  for (const version of ["2.0.0", "2.0.0-rc.13"]) {
    const { run, commands } = await fixture(t, version, [...cli, "betterleaks"]);
    await assert.rejects(run(), /Unexpected files/);
    assert.deepEqual(commands, []);
  }
});

test("only canonical v2 stable and RC tags are accepted", async () => {
  for (const tag of ["v2", "2.0.0", "v2.0.01", "v2.0.0-rc.01", "v2.0.0-beta.1", "v2.0.0+build", "v3.0.0"]) {
    await assert.rejects(publishPackages(".", tag, "oidc"), /Expected an artifact directory/);
  }
});

test("bootstrap verifies an existing stage and stages the remaining stable packages", async t => {
  const previousToken = process.env.NODE_AUTH_TOKEN;
  process.env.NODE_AUTH_TOKEN = "test-stage-token";
  t.after(() => {
    if (previousToken === undefined) delete process.env.NODE_AUTH_TOKEN;
    else process.env.NODE_AUTH_TOKEN = previousToken;
  });
  const version = "2.0.0";
  const { io, files, commands, run } = await fixture(t, version);
  const item = { id: "77f9b05a-5923-4205-892c-eb951c733668", tag: "next", version, packageName: "betterleaks" };
  const lookup = io.fetch;
  io.fetch = (url, options) => {
    if (!url.endsWith(`/-/stage/${item.id}/tarball`)) return lookup(url);
    assert.equal(options.headers.Authorization, "Bearer test-stage-token");
    return new Response(item.packageName);
  };
  io.npm = args => {
    if (args[1] === "list") return JSON.stringify(args[2] === item.packageName ? [item] : []);
    commands.push(args);
  };
  await assert.rejects(run("bootstrap"), /Conflicting npm stage/);
  assert.deepEqual(commands, []);
  item.tag = "latest";
  await run("bootstrap");
  assert.deepEqual(commands, publishable(allPackages).slice(0, -1).map(name =>
    ["stage", "publish", files.get(name), "--access=public", "--tag=latest", "--ignore-scripts"]));
});
