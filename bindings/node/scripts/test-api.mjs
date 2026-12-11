// Copied into the clean npm consumer so both import styles use the installed package.
import assert from "node:assert/strict";
import { unlink, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { once } from "node:events";
import { isMainThread, Worker } from "node:worker_threads";

const packageName = process.argv[2];
const { createScanner, scanText, scanFile, createRedactor, redactText } = await import(packageName);
const require = createRequire(import.meta.url);
assert.equal(createScanner, require(packageName).createScanner);
assert.equal(scanText, require(packageName).scanText);
assert.equal(scanFile, require(packageName).scanFile);

const inlineConfig = "[[rules]]\nid = 'inline-rule'\nregex = 'INLINE_[A-Z]{6}'\n";
async function testConfiguredScanners(defaultToken) {
  await writeFile("rules.toml", "[[rules]]\nid = 'file-rule'\nregex = 'FILE_[A-Z]{6}'\n");
  const [inline, fromFile] = await Promise.all([
    createScanner({ configToml: inlineConfig, configPath: "inline-source.toml" }),
    createScanner({ configPath: "rules.toml" }),
  ]);
  await unlink("rules.toml"); // The scanner has compiled its own copy.
  const input = "INLINE_ABCDEF FILE_ABCDEF";
  await writeFile("custom.txt", input);
  const pending = [inline.scanText(input), inline.scanFile("custom.txt"), fromFile.scanText(input),
    fromFile.scanFile("custom.txt"), scanText(input)];
  inline.close();
  inline.close();
  const [inlineText, inlineFile, fileText, fileScan, defaults] = await Promise.all(pending);
  for (const report of [inlineText, inlineFile]) assert.deepEqual(report.findings.map(f => f.rule_id), ["inline-rule"]);
  for (const report of [fileText, fileScan]) assert.deepEqual(report.findings.map(f => f.rule_id), ["file-rule"]);
  assert.equal(fileScan.findings[0].location.path, "custom.txt");
  assert.equal(inlineText.config_hash, inlineFile.config_hash);
  assert.notEqual(inlineText.config_hash, fileText.config_hash);
  assert.deepEqual(defaults.findings, []);
  await assert.rejects(inline.scanText(input), /closed/);
  assert.equal((await fromFile.scanText(input)).summary.findings, 1);
  fromFile.close();

  const extended = await createScanner({ configToml: "[extend]\nuseDefault = true\n" + inlineConfig });
  try {
    const report = await extended.scanText(defaultToken + "\n" + input);
    assert.ok(report.findings.some(f => f.rule_id === "github-pat"));
    assert.ok(report.findings.some(f => f.rule_id === "inline-rule"));
  } finally {
    extended.close();
  }

  await assert.rejects(createScanner({ configPath: "missing.toml" }), /missing\.toml/);
  await assert.rejects(createScanner({ configToml: "bad = [", configPath: "bad.toml" }), /bad\.toml/);
  await assert.rejects(createScanner({ config_path: "typo.toml" }), /Unknown scanner option/);
  await assert.rejects(createScanner({ configToml: 42 }), TypeError);
  await assert.rejects(createScanner({ configPath: "" }), TypeError);
  await assert.rejects(createScanner({ configPath: "bad\0path" }), TypeError);
}

if (process.platform === "win32") {
  await assert.rejects(scanText("hello"), /bindings support macOS and glibc Linux/);
  await assert.rejects(createScanner({ configToml: inlineConfig }), /bindings support macOS and glibc Linux/);
} else if (!isMainThread) {
  assert.equal((await scanText("hello")).summary.findings, 0);
  // Exercise finalization when the Worker exits with an open scanner.
  const scanner = await createScanner({ configToml: inlineConfig });
  assert.equal((await scanner.scanText("INLINE_ABCDEF")).summary.findings, 1);
} else {
  // Load the Go runtime first in a short-lived Worker, then reuse it in the main thread.
  const worker = new Worker(new URL(import.meta.url), { argv: [packageName] });
  assert.deepEqual(await once(worker, "exit"), [0]);
  const token = "GITHUB_TOKEN=ghp_aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5"; // betterleaks:allow
  const path = "settings.env";
  await writeFile(path, token);
  const input = "ñ\0text\n" + token;
  const [empty, text, file] = await Promise.all([
    require(packageName).scanText(""), scanText(input), scanFile(path),
  ]);
  assert.deepEqual(empty.findings, []);
  assert.equal(text.schema_version, 1);
  assert.equal(text.summary.bytes_inspected, Buffer.byteLength(input));
  assert.equal(text.findings.find((f) => f.rule_id === "github-pat")?.location.start_line, 2);
  const match = file.findings.find((f) => f.rule_id === "github-pat");
  assert.equal(match?.location.path, path);
  assert.equal(match.location.start_line, 1);
  assert.equal(file.summary.findings, file.findings.length);
  assert.ok(file.config_hash);
  const { version } = require(`${packageName}/package.json`);
  if (!version.includes("-SNAPSHOT-")) assert.equal(file.engine_version, version);
  await assert.rejects(scanText(null), TypeError);
  await assert.rejects(scanText("é".repeat((4 << 20) + 1)), /exceeds/);
  await assert.rejects(scanFile("missing.env"), /missing\.env/);
  await assert.rejects(scanFile("."), /regular file/);
  await assert.rejects(scanFile(path + "\0suffix"), /NUL/);
  await testConfiguredScanners(token);
  assert.equal(createRedactor, require(packageName).createRedactor);
  assert.equal(await redactText(token + " # betterleaks:allow"), "GITHUB_TOKEN=[REDACTED] # betterleaks:allow");
  const redactor = await createRedactor({ configToml: inlineConfig, replacement: "<{n}>" });
  const pending = redactor.redactText("ñ\0INLINE_ABCDEF INLINE_QWERTY INLINE_ABCDEF");
  redactor.close();
  assert.equal(await pending, "ñ\0<1> <2> <1>");
  await assert.rejects(redactor.redactText(""), /closed/);
  const remove = await createRedactor({ configToml: inlineConfig, replacement: "" });
  assert.equal(await remove.redactText("INLINE_ABCDEF"), "");
  remove.close();
  const masked = await createScanner({ configToml: inlineConfig, workers: 1, redact: true,
    maxDecodeDepth: 1, maxFindings: 1, maxInputBytes: 64 });
  const result = await masked.scanText("INLINE_ABCDEF", { path: "example.env", tag: "test" });
  assert.equal(result.findings[0].location.path, "example.env");
  assert.equal(result.findings[0].attributes.tag, "test");
  assert.ok(!JSON.stringify(result).includes("INLINE_ABCDEF"));
  await assert.rejects(masked.scanText("INLINE_ABCDEF INLINE_ABCDEF"), { status: 4 });
  await assert.rejects(masked.scanText("é".repeat(33)), { status: 4 });
  await assert.rejects(masked.scanText("a", { path: 1 }), TypeError);
  const reused = await masked.scanText("INLINE_ABCDEF", { path: "inline.env" });
  assert.equal(reused.summary.findings, 1);
  masked.close();
  const small = await createRedactor({ configToml: inlineConfig, maxInputBytes: 4 });
  assert.equal(await small.redactText("éé"), "éé");
  await assert.rejects(small.redactText("éé!"), { name: "RangeError", status: 4 });
  small.close();
  await assert.rejects(redactText("x".repeat((8 << 20) + 1)), { name: "RangeError", status: 4 });
  const shared = await createScanner({ configToml: inlineConfig, redact: true });
  const multiple = await shared.scanText("INLINE_ABCDEF INLINE_QWERTY", {
    path: "INLINE_QWERTY", INLINE_ABCDEF: "INLINE_QWERTY",
  });
  assert.equal(multiple.summary.findings, 2);
  assert.doesNotMatch(JSON.stringify(multiple), /INLINE_ABCDEF|INLINE_QWERTY/);
  shared.close();
  await assert.rejects(createScanner({ workers: 1.5 }), TypeError);
  await assert.rejects(createRedactor({ configToml: "[" }), { status: 2 });
}
