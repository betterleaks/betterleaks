// Called after Cosign has authenticated SHA256SUMS for this tag and release commit.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { resolve } from "node:path";

const registry = "https://registry.npmjs.org";
const releaseVersion = /^2\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const hash = (algorithm, data, encoding) => createHash(algorithm).update(data).digest(encoding);
const compareVersions = (a, b) => a.localeCompare(b, "en", { numeric: true });

async function readSignedPackages(directory, version) {
  const names = ["darwin", "linux", "win32"].flatMap(os => ["arm64", "x64"].map(cpu => `@betterleaks/cli-${os}-${cpu}`));
  for (const os of ["darwin", "linux"]) {
    for (const cpu of ["arm64", "x64"]) names.push(`@betterleaks/sdk-${os}-${cpu}`);
  }
  names.push("@betterleaks/sdk", "betterleaks");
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

function runNpm(args) {
  execFileSync("npm", [...args, `--registry=${registry}`], { stdio: "inherit" });
}

export async function publishPackages(directory, tag, { fetch, npm }) {
  const version = tag?.slice(1);
  if (!directory || !tag?.startsWith("v") || !releaseVersion.test(version)) {
    throw new Error("Expected an artifact directory and a stable v2 tag");
  }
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
      const current = metadata["dist-tags"]?.latest;
      // A first stable release can replace npm's placeholder on a previously paused platform.
      if (current && current !== "0.0.0-stage" &&
          (!releaseVersion.test(current) || compareVersions(current, version) > 0)) {
        throw new Error(`Refusing to replace ${pkg.name}@latest (${current}) with ${version}`);
      }
      // A retry must not promote an older release when latest is missing or stale.
      const newer = Object.keys(metadata.versions ?? {}).find(v => releaseVersion.test(v) && compareVersions(v, version) > 0);
      if (newer) throw new Error(`Refusing to promote ${pkg.name}@${version} over published ${newer}`);
      const live = metadata.versions?.[version];
      if (live) {
        if (live.dist?.integrity !== pkg.integrity) throw new Error(`Published bytes differ for ${pkg.name}@${version}`);
        if (current !== version) {
          pending.push(["dist-tag", "add", `${pkg.name}@${version}`, "latest"]);
        } else {
          console.log(`Already published: ${pkg.name}@${version} (latest)`);
        }
        continue;
      }
    }
    pending.push(["publish", pkg.path, "--access=public", "--tag=latest", "--ignore-scripts"]);
  }
  for (const command of pending) npm(command);
}

if (import.meta.main) {
  if (process.argv.length !== 5 || process.argv[4] !== "oidc") {
    throw new Error("Usage: publish.mjs DIRECTORY TAG oidc");
  }
  await publishPackages(process.argv[2], process.argv[3], { fetch: globalThis.fetch, npm: runNpm });
}
