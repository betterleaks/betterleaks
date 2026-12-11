"use strict";

let addon;
function native() {
  if (addon) return addon;
  const { platform, arch } = process;
  if (!["darwin", "linux"].includes(platform) || !["x64", "arm64"].includes(arch)) {
    throw new Error(`Betterleaks bindings support macOS and glibc Linux on x64 and arm64 (running ${platform}/${arch})`);
  }
  const name = `@betterleaks/sdk-${platform}-${arch}`;
  const version = require("./package.json").version;
  let manifest;
  try {
    manifest = require(`${name}/package.json`);
  } catch (cause) {
    throw new Error(`Install @betterleaks/sdk with optional dependencies enabled to load ${name}@${version}`, { cause });
  }
  if (manifest.version !== version) throw new Error(`Expected ${name}@${version}, found ${manifest.version}`);
  addon = require(`${name}/betterleaks.node`);
  return addon;
}

function object(value, name) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError(`Expected a ${name} object`);
  }
  return Object.entries(value);
}

const commonOptions = {
  configPath: "string", configToml: "string", workers: "integer",
  maxDecodeDepth: "integer", maxInputBytes: "integer",
};

function parseOptions(options, allowed, name) {
  const config = Object.create(null);
  for (const [key, value] of object(options, name + " options")) {
    if (!Object.hasOwn(allowed, key)) throw new TypeError(`Unknown ${name} option: ${key}`);
    if (value === undefined) continue;
    const type = allowed[key];
    if (type === "bytes") {
      if (!(value instanceof Uint8Array)) throw new TypeError(`${key} must be a Uint8Array`);
      if (value.byteLength > (8 << 20)) throw new RangeError("Options exceed 8 MiB");
      config.fingerprint_key = Buffer.from(value).toString("base64");
      continue;
    }
    if (type === "strings") {
      if (!Array.isArray(value) || value.some(item => typeof item !== "string")) {
        throw new TypeError(`${key} must be an array of strings`);
      }
    } else if (type === "integer" ? !Number.isSafeInteger(value) : typeof value !== type) {
      throw new TypeError(`${key} must be a ${type}`);
    }
    if (key === "configPath" && (!value || value.includes("\0"))) {
      throw new TypeError("configPath must be a nonempty path without NUL");
    }
    if (typeof value === "string" && value.length > (8 << 20)) throw new RangeError("Options exceed 8 MiB");
    config[key.replace(/[A-Z]/g, c => "_" + c.toLowerCase())] = value;
  }
  return config;
}

function attributesJSON(attributes) {
  if (attributes === undefined) return "";
  const entries = object(attributes, "source attributes");
  if (entries.some(([, value]) => typeof value !== "string")) {
    throw new TypeError("Source attributes must have string values");
  }
  return JSON.stringify(Object.fromEntries(entries));
}

exports.scanSpans = async function scanSpans(text, attributes) {
  return JSON.parse(await native().scanSpans(text, attributesJSON(attributes)));
};

exports.scanText = async function scanText(text, attributes) {
  return JSON.parse(await native().scanText(text, attributesJSON(attributes)));
};

exports.scanFile = async function scanFile(path) {
  return JSON.parse(await native().scanFile(path));
};

exports.createScanner = async function createScanner(options = {}) {
  const config = parseOptions(options, {
    ...commonOptions, maxFindings: "integer", redact: "boolean",
    validate: "boolean", analyze: "boolean",
    minimumConfidence: "string", matchContext: "string", allowSignatures: "strings",
    ignoredFingerprints: "strings", fingerprintKey: "bytes",
  }, "scanner");
  const scanner = await native().createScanner(JSON.stringify(config));
  return {
    async scanSpans(text, attributes) {
      return JSON.parse(await scanner.scanSpans(text, attributesJSON(attributes)));
    },
    async scanText(text, attributes) {
      return JSON.parse(await scanner.scanText(text, attributesJSON(attributes)));
    },
    async scanFile(path) { return JSON.parse(await scanner.scanFile(path)); },
    ...sourceMethods(scanner, config.max_input_bytes),
    close() { scanner.close(); },
  };
};

exports.createRedactor = async function createRedactor(options = {}) {
  const config = parseOptions(options, { ...commonOptions, replacement: "string", minimumConfidence: "string" }, "redactor");
  const redactor = await native().createRedactor(JSON.stringify(config));
  return {
    async redactText(text, attributes) { return redactor.redactText(text, attributesJSON(attributes)); },
    close() { redactor.close(); },
  };
};

let defaultRedactor;
exports.redactText = async function redactText(text, attributes) {
  defaultRedactor ??= exports.createRedactor();
  return (await defaultRedactor).redactText(text, attributes);
};

const sourceOptions = {
  container: { target: "string", platforms: "strings", maxFileBytes: "integer", maxArchiveBytes: "integer",
    maxArchiveDepth: "integer", useLocalCredentials: "boolean", daemonHost: "string" },
  git: { revision: "string", commits: "strings", maxCommits: "integer", include: "strings", exclude: "strings" },
  git_diff: {},
  directory: {},
};

async function scanSource(scanner, kind, input, options = {}, maxInputBytes = 8 << 20) {
  const { signal, onFinding, timeoutMs, strict, ...source } = Object.fromEntries(object(options, "source options"));
  if (onFinding !== undefined && typeof onFinding !== "function") throw new TypeError("Expected onFinding callback");
  const request = parseOptions({ timeoutMs, strict }, { timeoutMs: "integer", strict: "boolean" }, "scan");
  request[kind] = parseOptions(source, sourceOptions[kind], kind);
  signal?.throwIfAborted();
  // startScan also accepts paths, whose byte limit is independent of the content limit.
  if (typeof input === "string" && Buffer.byteLength(input) > (kind === "git_diff" ? maxInputBytes : 1 << 20)) {
    throw Object.assign(new RangeError("Source input exceeds the byte limit"), { status: 4 });
  }
  const cursor = await scanner.startScan(input, JSON.stringify(request));
  const cancel = () => cursor.cancel();
  try {
    signal?.addEventListener("abort", cancel, { once: true });
    signal?.throwIfAborted();
    const findings = [];
    for (;;) {
      const part = JSON.parse(await cursor.next(""));
      signal?.throwIfAborted();
      if (part.summary) return { ...part, findings };
      for (const finding of part.findings) {
        if (!onFinding) findings.push(finding);
        else if (await onFinding(finding) === false) {
          throw Object.assign(new Error("scan cancelled"), { status: 6 });
        }
      }
    }
  } catch (error) {
    signal?.throwIfAborted();
    throw error;
  } finally {
    cursor.close();
    signal?.removeEventListener("abort", cancel);
  }
}

async function scanContainer(scanner, options) {
  const { archive, ociLayout, registry, docker, podman, ...rest } = Object.fromEntries(object(options, "container options"));
  const targets = Object.entries({ archive, oci_layout: ociLayout, registry, docker, podman })
    .filter(([, value]) => value !== undefined);
  if (targets.length !== 1 || Object.hasOwn(rest, "target")) {
    throw new TypeError("Supply exactly one of archive, ociLayout, registry, docker or podman");
  }
  const [[target, input]] = targets;
  return scanSource(scanner, "container", input, { ...rest, target });
}

function sourceMethods(scanner, maxInputBytes) {
  return {
    scanGit: (path, options) => scanSource(scanner, "git", path, options),
    scanGitDiff: (diff, options) => scanSource(scanner, "git_diff", diff, options, maxInputBytes),
    scanContainer: options => scanContainer(scanner, options),
    scanDirectory: (path, options) => scanSource(scanner, "directory", path, options),
  };
}

exports.scanGit = async (path, options) => scanSource(native(), "git", path, options);
exports.scanGitDiff = async (diff, options) => scanSource(native(), "git_diff", diff, options);
exports.scanDirectory = async (path, options) => scanSource(native(), "directory", path, options);
exports.scanContainer = async options => scanContainer(native(), options);
