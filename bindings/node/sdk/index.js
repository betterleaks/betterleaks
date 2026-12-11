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

function optionsJSON(options, allowed, name) {
  const config = Object.create(null);
  for (const [key, value] of object(options, name + " options")) {
    if (!Object.hasOwn(allowed, key)) throw new TypeError(`Unknown ${name} option: ${key}`);
    if (value === undefined) continue;
    const type = allowed[key];
    if (type === "integer" ? !Number.isSafeInteger(value) : typeof value !== type) {
      throw new TypeError(`${key} must be a ${type}`);
    }
    if (key === "configPath" && (!value || value.includes("\0"))) {
      throw new TypeError("configPath must be a nonempty path without NUL");
    }
    if (typeof value === "string" && value.length > (8 << 20)) throw new RangeError("Options exceed 8 MiB");
    config[key.replace(/[A-Z]/g, c => "_" + c.toLowerCase())] = value;
  }
  return JSON.stringify(config);
}

function attributesJSON(attributes) {
  if (attributes === undefined) return "";
  const entries = object(attributes, "source attributes");
  if (entries.some(([, value]) => typeof value !== "string")) {
    throw new TypeError("Source attributes must have string values");
  }
  return JSON.stringify(Object.fromEntries(entries));
}

exports.scanText = async function scanText(text, attributes) {
  return JSON.parse(await native().scanText(text, attributesJSON(attributes)));
};

exports.scanFile = async function scanFile(path) {
  return JSON.parse(await native().scanFile(path));
};

exports.createScanner = async function createScanner(options = {}) {
  const config = optionsJSON(options, { ...commonOptions, maxFindings: "integer", redact: "boolean" }, "scanner");
  const scanner = await native().createScanner(config);
  return {
    async scanText(text, attributes) {
      return JSON.parse(await scanner.scanText(text, attributesJSON(attributes)));
    },
    async scanFile(path) { return JSON.parse(await scanner.scanFile(path)); },
    close() { scanner.close(); },
  };
};

exports.createRedactor = async function createRedactor(options = {}) {
  const config = optionsJSON(options, { ...commonOptions, replacement: "string", minimumConfidence: "string" }, "redactor");
  const redactor = await native().createRedactor(config);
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
