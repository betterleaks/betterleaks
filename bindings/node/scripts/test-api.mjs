// Copied into the clean npm consumer so both import styles use the installed package.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { mkdir, unlink, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { once } from "node:events";
import { isMainThread, Worker } from "node:worker_threads";

const packageName = process.argv[2];
const { createScanner, scanText, scanFile, createRedactor, redactText, scanDirectory, scanGit, scanGitDiff, scanContainer } = await import(packageName);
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
  const patch = "diff --git a/file.env b/file.env\n--- a/file.env\n+++ b/file.env\n@@ -5 +5 @@\n-INLINE_OLDOLD\n+INLINE_NEWNEW\n";
  const local = await createScanner({ configToml: inlineConfig });
  const [addition] = (await local.scanGitDiff(patch)).findings;
  assert.equal(addition.location.start_line, 5);
  assert.equal(addition.match.value, "INLINE_NEWNEW");
  assert.equal((await scanGitDiff(patch.replace("INLINE_NEWNEW", token))).summary.findings, 1);
  await assert.rejects(scanGit("missing", { revision: "HEAD", commits: [] }), { status: 1 });
  await assert.rejects(scanGit("missing"), { status: 3 });
  await assert.rejects(scanGit(".", { url: "no" }), /Unknown/);
  await mkdir("tree", { recursive: true });
  await writeFile("tree/fixture.txt", "INLINE_ABCDEF\n".repeat(10));
  const filtered = await createScanner({
    configToml: `prefilter = 'attributes["resource"] == "fs.content"'\n${inlineConfig}`,
    maxInputBytes: 16,
  });
  try {
    // Excluded files do not produce size warnings, even in strict mode.
    const excluded = await filtered.scanDirectory("tree");
    assert.deepEqual(excluded.findings, []);
    assert.equal(excluded.summary.bytes_inspected, 0);
  } finally {
    filtered.close();
  }
  const seen = [];
  const report = await local.scanDirectory("tree", { onFinding: async f => { seen.push(f.rule_id); } });
  assert.equal(report.summary.findings, 10);
  assert.equal(seen.length, 10);
  assert.deepEqual(report.findings, []);
  await assert.rejects(local.scanDirectory("tree", { onFinding: () => false }), { status: 6 });
  const controller = new AbortController();
  await assert.rejects(local.scanDirectory("tree", {
    signal: controller.signal, onFinding: () => controller.abort(),
  }), { name: "AbortError" });
  await assert.rejects(scanDirectory("tree", { signal: controller.signal }), { name: "AbortError" });
  await assert.rejects(scanContainer({}), /exactly one/);
  await assert.rejects(scanContainer({ archive: "missing", docker: "example" }), /exactly one/);
  await assert.rejects(scanContainer({ archive: "missing", useLocalCredentials: true }), { status: 1 });
  await assert.rejects(scanContainer({ archive: "missing" }), { status: 3 });
  await mkdir("layout/blobs/sha256", { recursive: true });
  await writeFile("layout/oci-layout", JSON.stringify({ imageLayoutVersion: "1.0.0" }));
  async function blob(content, type) {
    const data = Buffer.from(JSON.stringify(content));
    const hash = createHash("sha256").update(data).digest("hex");
    await writeFile("layout/blobs/sha256/" + hash, data);
    return { size: data.length, digest: "sha256:" + hash, mediaType: "application/vnd.oci.image." + type };
  }
  const config = await blob({ architecture: "amd64", os: "linux", config: { Env: ["SECRET=INLINE_ABCDEF"] },
    rootfs: { type: "layers", diff_ids: [] } }, "config.v1+json");
  const manifest = await blob({ schemaVersion: 2, config, layers: [] }, "manifest.v1+json");
  await writeFile("layout/index.json", JSON.stringify({ schemaVersion: 2, manifests: [manifest] }));
  const image = await local.scanContainer({ ociLayout: "layout", platforms: ["linux/amd64"] });
  assert.ok(image.findings.some(f => f.attributes["container.digest"] === manifest.digest));
  await assert.rejects(local.scanContainer({ ociLayout: "layout", platforms: ["linux/arm64"] }), /platform/);
  const running = local.scanDirectory("tree");
  local.close();
  assert.equal((await running).findings.length, 10);
  assert.equal(createRedactor, require(packageName).createRedactor);
  assert.equal(await redactText(token + " # betterleaks:allow"), "GITHUB_TOKEN=[REDACTED] # betterleaks:allow");
  const curlCred = "admin:" + "Hunter2Secret99";
  const curlBearer = "cfcabd11c7ed9a41" + "b1a3e063c32d5114";
  assert.equal(
    await redactText(`PASS=${curlCred} && curl -u ${curlCred} https://example.com`),
    "PASS=[REDACTED] && curl -u [REDACTED] https://example.com",
  );
  assert.equal(
    await redactText(`TOKEN=${curlBearer} && curl -H "Authorization: Bearer ${curlBearer}" https://example.com`),
    'TOKEN=[REDACTED] && curl -H "Authorization: Bearer [REDACTED]" https://example.com',
  );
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
  await assert.rejects(masked.scanGitDiff("é".repeat(33)), { name: "RangeError", status: 4 });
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
    path: "INLINE_QWERTY", note: "INLINE_ABCDEF INLINE_QWERTY",
  });
  assert.equal(multiple.summary.findings, 2);
  assert.doesNotMatch(JSON.stringify(multiple), /INLINE_ABCDEF|INLINE_QWERTY/);
  assert.ok(multiple.findings.every(f => f.attributes.note === "REDACTED REDACTED"));
  shared.close();
  await assert.rejects(createScanner({ workers: 1.5 }), TypeError);
  await assert.rejects(createRedactor({ configToml: "[" }), { status: 2 });
}

async function testControls() {
  const configToml = inlineConfig + 'confidence = "medium"\n';
  const key = Buffer.from([0, 255, 1]);
  const scanner = await createScanner({ configToml, matchContext: "3L", allowSignatures: [],
    minimumConfidence: "medium", fingerprintKey: key, redact: true });
  const [f] = (await scanner.scanText("before\nINLINE_ABCDEF # betterleaks:allow\nafter")).findings;
  scanner.close();
  assert.match(f.match.context, /before/);
  assert.doesNotMatch(f.match.context, /INLINE_ABCDEF/);
  assert.match(f.match.fingerprint, /^hmac-sha256:[0-9a-f]{64}$/);
  const filtered = await createScanner({ configToml, ignoredFingerprints: [f.match.fingerprint], fingerprintKey: key });
  assert.deepEqual((await filtered.scanText("INLINE_ABCDEF")).findings, []);
  filtered.close();
  await assert.rejects(createScanner({ configToml, fingerprintKey: "not bytes" }), TypeError);
  await assert.rejects(createScanner({ configToml, ignoredFingerprints: ["bad"] }), { status: 1 });
}
if (isMainThread && process.platform !== "win32") await testControls();

async function testAnalysis() {
  const requests = [];
  let active = true;
  const server = createServer((req, res) => {
    requests.push(req.url);
    if (req.headers["x-fixture"] !== "INLINE_ABCDEF") return res.end("unknown");
    if (req.url === "/validate") return res.end(active ? "valid" : "revoked");
    if (req.url === "/account" && active) return res.end("demo-user");
    res.writeHead(403).end();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const origin = `http://127.0.0.1:${server.address().port}`;
    const configToml = inlineConfig + `
validate = '''
let check = http.get("${origin}/validate", {"X-Fixture": finding.secret});
{"result": check.body, "analysis": {"private": "internal-only"}}
'''
analyze = '''
let user = http.get("${origin}/account", {"X-Fixture": finding.secret});
{"identity": {"username": user.body}, "capabilities": ["read"]}
'''
`;
    const plain = await createScanner({ configToml });
    try {
      assert.equal((await plain.scanText("INLINE_ABCDEF")).findings[0].analysis, undefined);
      assert.deepEqual(requests, []);
    } finally {
      plain.close();
    }
    const validateOnly = await createScanner({ configToml, validate: true });
    try {
      const [finding] = (await validateOnly.scanText("INLINE_ABCDEF")).findings;
      assert.equal(finding.analysis.status, "valid");
      assert.equal(finding.analysis.identity, undefined);
      assert.deepEqual(requests, ["/validate"]);
    } finally {
      validateOnly.close();
    }
    const scanner = await createScanner({ configToml, analyze: true, redact: true });
    try {
      assert.deepEqual(await scanner.scanSpans("INLINE_ABCDEF"), [{ start: 0, end: 13 }]);
      assert.deepEqual(requests, ["/validate"]);
      const [finding] = (await scanner.scanText("INLINE_ABCDEF")).findings;
      assert.equal(finding.analysis.status, "valid");
      assert.equal(finding.analysis.identity.username, "demo-user");
      assert.deepEqual(finding.analysis.capabilities, ["read"]);
      assert.equal(finding.analysis.severity, "medium");
      assert.doesNotMatch(JSON.stringify(finding), /INLINE_ABCDEF|internal-only/);
      active = false;
      const [revoked] = (await scanner.scanText("INLINE_ABCDEF")).findings;
      assert.equal(revoked.analysis.status, "revoked");
      assert.equal(revoked.analysis.identity, undefined);
      assert.equal(revoked.analysis.capabilities, undefined);
      assert.deepEqual(requests, ["/validate", "/validate", "/account", "/validate"]);
    } finally {
      scanner.close();
    }
  } finally {
    server.close();
  }
}
if (isMainThread && process.platform !== "win32") await testAnalysis();

async function testSpans() {
  const { scanSpans } = await import(packageName);
  assert.deepEqual(await scanSpans(""), []);
  const scanner = await createScanner({ configToml: inlineConfig, maxInputBytes: 48, maxFindings: 1 });
  const text = "🙂é\0INLINE_ABCDEF";
  assert.deepEqual(await scanner.scanSpans(text), [{ start: 7, end: Buffer.byteLength(text) }]);
  await assert.rejects(scanner.scanSpans("a".repeat(49)), { status: 4 });
  await assert.rejects(scanner.scanSpans("INLINE_ABCDEF INLINE_QWERTY"), { status: 4 });
  const pending = scanner.scanSpans(text);
  scanner.close();
  assert.equal((await pending).length, 1);
  await assert.rejects(scanner.scanSpans(text), /closed/);
}
if (isMainThread && process.platform !== "win32") await testSpans();

async function testRedactLines() {
  const { redactLines } = await import(packageName);
  const { pipeline } = await import("node:stream/promises");
  const { Readable } = await import("node:stream");
  async function join(lines) {
    let result = "";
    for await (const line of lines) result += line;
    return result;
  }
  const r = await createRedactor({ configToml: inlineConfig, replacement: "<{n}>", maxInputBytes: 40 });
  const text = "🙂éINLINE_ABCDEF INLINE_QWERTY\r\n\nINLINE_QWERTY\nINLINE_ABCDEF";
  const expected = "🙂é<1> <2>\r\n\n<1>\n<1>";
  assert.equal(await join(r.redactLines(text.split(""))), expected);
  const chunks = [...Buffer.from(text)].map(byte => Uint8Array.of(byte));
  assert.equal(await pipeline(Readable.from(chunks), r.createTransform(), join), expected);
  assert.equal(await join(redactLines(["plain\r", "\n"])), "plain\r\n");
  assert.equal(await join(r.redactLines(["a".repeat(40) + "\r", "\n"])), "a".repeat(40) + "\r\n");
  await assert.rejects(join(r.redactLines([Buffer.from([0xff])])), TypeError);
  await assert.rejects(join(r.redactLines(["é".repeat(21)])), { status: 4 });
  const it = r.redactLines(["INLINE_ABCDEF\nINLINE_QWERTY"]);
  assert.equal((await it.next()).value, "<1>\n");
  r.close();
  await assert.rejects(it.next(), /closed/);
}
if (isMainThread && process.platform !== "win32") await testRedactLines();
