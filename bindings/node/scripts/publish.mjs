// Called after Cosign has authenticated SHA256SUMS for this tag and release commit.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { resolve } from "node:path";

const registry = "https://registry.npmjs.org";
const releaseVersion = /^2\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-rc\.(0|[1-9]\d*))?$/;
const hash = (algorithm, data, encoding) => createHash(algorithm).update(data).digest(encoding);
const compareVersions = (a, b) => a.localeCompare(b, "en", { numeric: true });
const channelFor = version => version.includes("-rc.") ? "next" : "latest";

async function readSignedPackages(directory, version) {
  const names = ["darwin", "linux", "win32"].flatMap(os => ["arm64", "x64"].map(cpu => `@betterleaks/cli-${os}-${cpu}`));
  // Before 2.0.0-rc.13 the addon shipped inside the CLI platform packages.
  const bundledAddon = version.startsWith("2.0.0-rc.") && compareVersions(version, "2.0.0-rc.13") < 0;
  if (!bundledAddon) {
    for (const os of ["darwin", "linux"]) {
      for (const cpu of ["arm64", "x64"]) names.push(`@betterleaks/sdk-${os}-${cpu}`);
    }
    names.push("@betterleaks/sdk");
  }
  names.push("betterleaks");
  const packages = names.map(name => {
    const filename = `${name.replace("@", "").replace("/", "-")}-${version}.tgz`;
    return { name, filename, path: resolve(directory, filename) };
  });

  const entries = await readdir(directory, { withFileTypes: true });
  const expected = new Set([...packages.map(pkg => pkg.filename), "SHA256SUMS", "SHA256SUMS.sigstore.json"]);
  if (entries.length !== expected.size || entries.some(entry => !entry.isFile() || !expected.has(entry.name))) {
    throw new Error("Unexpected files in the signed release artifact");
  }
  const signed = (await readFile(resolve(directory, "SHA256SUMS"), "utf8")).trimEnd().split("\n");
  const checksums = [];
  for (const pkg of packages) {
    const bytes = await readFile(pkg.path);
    checksums.push(`${hash("sha256", bytes, "hex")}  ${pkg.filename}`);
    pkg.integrity = `sha512-${hash("sha512", bytes, "base64")}`;
  }
  if (signed.sort().join("\n") !== checksums.sort().join("\n")) throw new Error("Signed tarball checksums differ");
  return packages;
}

function runNpm(args, capture = false) {
  return execFileSync("npm", [...args, `--registry=${registry}`], {
    encoding: "utf8", stdio: capture ? ["ignore", "pipe", "inherit"] : "inherit",
  });
}

async function alreadyStaged(pkg, version, channel, fetch, npm) {
  const stages = JSON.parse(npm(["stage", "list", pkg.name, "--json"], true));
  const staged = stages.filter(item => item.packageName === pkg.name && item.version === version);
  if (staged.length === 0) return false;

  const [item] = staged;
  if (staged.length !== 1 || item.tag !== channel || !/^[0-9a-f-]{36}$/i.test(item.id)) {
    throw new Error(`Conflicting npm stage for ${pkg.name}@${version}`);
  }
  const tarball = await fetch(`${registry}/-/stage/${item.id}/tarball`, {
    headers: { Authorization: `Bearer ${process.env.NODE_AUTH_TOKEN}` },
  });
  if (!tarball.ok || `sha512-${hash("sha512", Buffer.from(await tarball.arrayBuffer()), "base64")}` !== pkg.integrity) {
    throw new Error(`Cannot verify the staged bytes for ${pkg.name}@${version}`);
  }
  console.log(`Already staged: ${pkg.name}@${version}`);
  return true;
}

export async function publishPackages(directory, tag, mode, { fetch = globalThis.fetch, npm = runNpm } = {}) {
  const version = tag?.slice(1);
  if (!directory || !tag?.startsWith("v") || !releaseVersion.test(version) || !["bootstrap", "oidc"].includes(mode)) {
    throw new Error("Expected an artifact directory, v2 stable or RC tag, and bootstrap or oidc mode");
  }
  const bootstrap = mode === "bootstrap";
  if (bootstrap && !process.env.NODE_AUTH_TOKEN) throw new Error("Configure the npm environment's NPM_STAGE_TOKEN");
  const channel = channelFor(version);
  const packages = await readSignedPackages(directory, version);

  // Check every package before changing the registry. Keep platform packages ahead of their dependents.
  const pending = [];
  for (const pkg of packages) {
    // macOS npm packages are temporarily skipped pending github/advisory-database#12684.
    if (pkg.name.includes("-darwin-")) continue;
    const response = await fetch(`${registry}/${encodeURIComponent(pkg.name)}`);
    if (response.status !== 404) {
      if (!response.ok) throw new Error(`Registry lookup for ${pkg.name} returned ${response.status}`);
      const metadata = await response.json();
      const current = metadata["dist-tags"]?.[channel];
      if (current && current !== "0.0.0-stage" &&
          (!releaseVersion.test(current) || channelFor(current) !== channel || compareVersions(current, version) > 0)) {
        throw new Error(`Refusing to replace ${pkg.name}@${channel} (${current}) with ${version}`);
      }
      const live = metadata.versions?.[version];
      if (live) {
        if (live.dist?.integrity !== pkg.integrity) throw new Error(`Published bytes differ for ${pkg.name}@${version}`);
        if (current !== version) {
          if (bootstrap) throw new Error(`Retry without bootstrap to update ${pkg.name}@${channel}`);
          pending.push(["dist-tag", "add", `${pkg.name}@${version}`, channel]);
        } else {
          console.log(`Already published: ${pkg.name}@${version} (${channel})`);
        }
        continue;
      }
    }
    if (bootstrap && await alreadyStaged(pkg, version, channel, fetch, npm)) continue;
    const command = bootstrap ? ["stage", "publish"] : ["publish"];
    pending.push([...command, pkg.path, "--access=public", `--tag=${channel}`, "--ignore-scripts"]);
  }
  for (const command of pending) npm(command);
}

if (import.meta.main) await publishPackages(...process.argv.slice(2));
