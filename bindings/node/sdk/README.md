# @betterleaks/sdk

Scan text and local files for leaked credentials from a Node.js application. npm installs the prebuilt native addon for your OS and CPU. Scans run in the Node process, off the JavaScript thread. The SDK installation includes no CLI executable.

## Try it in a new project

```sh
mkdir secret-scanner
cd secret-scanner
npm init -y
npm install @betterleaks/sdk
```

Use `npm install @betterleaks/sdk@next` for the release candidate, including before the first stable v2 release.

Save the following as `scan.mjs`.

```js
import { scanFile, scanText } from "@betterleaks/sdk";

const path = process.argv[2];
const report = path ? await scanFile(path) : await scanText("hello world");
console.log(`Findings: ${report.summary.findings}`);
for (const { rule_id, location } of report.findings) {
  console.log(rule_id, location.path ?? "<text>", location.start_line);
}
```

Run `node scan.mjs` for an empty result, or `node scan.mjs settings.env` to scan an existing file. Findings can contain credentials in `match.full` and `match.value`. The example logs only rule IDs and locations.

CommonJS supports `const { scanText, scanFile, createScanner } = require("@betterleaks/sdk")`. TypeScript declarations are included. Both scan functions return a promise. The SDK allows up to 8 MiB of input and 10,000 findings per scan. A file error or an exceeded limit rejects the promise.

## Use your own rules

```js
import { createScanner } from "@betterleaks/sdk";

const scanner = await createScanner({ configPath: "./betterleaks.toml" });
try {
  const report = await scanner.scanFile("settings.env");
  console.log(report.summary.findings);
} finally {
  scanner.close();
}
```

You can also pass TOML directly. This example adds a rule to the built-in rules.

```js
const scanner = await createScanner({
  configToml: `
[extend]
useDefault = true

[[rules]]
id = "internal-token"
regex = 'INTERNAL_[A-Z]{12}'
`,
});
try {
  const report = await scanner.scanText("token=INTERNAL_ABCDEFGHIJKL");
  console.log(report.findings.map(finding => finding.rule_id));
} finally {
  scanner.close();
}
```

`createScanner` reads and compiles the configuration once, off the JavaScript thread. A missing file or invalid configuration rejects its promise. If you pass both options, the scanner reads `configToml` and uses `configPath` as its source name for diagnostics. Use configuration you trust, since TOML extensions can read local files.

Reuse a scanner for concurrent text and file scans. Call `close()` when finished to release the native scanner as soon as pending scans complete. Each scanner has its own rules. The top-level `scanText` and `scanFile` functions always use the built-in rules.

The native addon supports macOS 12+ and glibc Linux 2.35+ on x64 and arm64. Keep optional dependencies enabled and install them for the platform where Node will run. Installation works with `--ignore-scripts`.

For remote repository cloning, archive expansion, or the `betterleaks` command, install the [combined CLI and SDK package](https://www.npmjs.com/package/betterleaks).

## Redact complete messages

```js
import { createRedactor, redactText } from "@betterleaks/sdk";

const safe = await redactText(message);
const redactor = await createRedactor({ replacement: "[SECRET_{n}]" });
try {
  const numbered = await redactor.redactText(message, { path: "session.txt" });
} finally {
  redactor.close();
}
```

Redactors return text and ignore inline allow markers. The default replacement is
`[REDACTED]`. An empty string removes each value. Numbering restarts per message.
Inputs excluded by a prefilter pass through unchanged.
Redaction fails with status 4 if a call exceeds 100,000 regex matches across
rules and decoding passes or produces more than 64 MiB of output.

Both factories accept `configPath`, `configToml`, `workers`, `maxInputBytes`
(default 8 MiB, maximum 64 MiB) and `maxDecodeDepth` (default five for redaction,
zero for scanning). Redactors also accept `minimumConfidence`.
`scanText(text, attributes)` accepts a map of string metadata, including `path`.
Scanners accept `maxFindings` and `redact: true` to mask detected credentials
in the report before serialization. For streaming sources, metadata masking
covers credentials found in the same input fragment. A later fragment cannot
change an earlier callback. Fingerprints remain available. Treat other metadata
and errors as sensitive. Native failures expose `error.status`
(1 invalid argument, 2 configuration, 3 scan, 4 limit, 5 internal).

## Redact line-oriented streams

Use `redactLines(input)` on the module or on a redactor. Supply an iterable
or async iterable of strings or UTF-8 byte chunks. For Node pipelines,
`createTransform()` returns an async generator function.

```js
import { pipeline } from "node:stream/promises";
import { createRedactor } from "@betterleaks/sdk";

const redactor = await createRedactor();
try {
  await pipeline(process.stdin, redactor.createTransform(), process.stdout);
} finally {
  redactor.close();
}
```

The iterator joins split records, preserves LF and CRLF, and emits a final
unterminated line. Each line is a separate message. Numbering and byte limits
restart per line, excluding its separator. An error stops output, though
previous lines may already have been delivered. Use the complete-message
API for secrets that can span lines. Keep the redactor open while iterating.

## Scanner controls

- `minimumConfidence` filters classified findings by `low`, `medium` or `high`. Unclassified findings remain visible.
- `matchContext` requests surrounding text in `match.context` using CLI syntax such as `2L` or `60C`. Context may contain sensitive data and is off by default.
- `allowSignatures` replaces inline allow markers. Pass `[]` to disable them.
- `ignoredFingerprints` suppresses matching value fingerprints across locations. A nonempty `fingerprintKey` (`Uint8Array`) selects HMAC-SHA-256. Use a stable private key and ignore entries generated with that key. Plain and keyed fingerprints cannot be mixed.

## Local validation and analysis

By default the scanner only detects findings. Set `localChecks` to `"validate"`
to run a rule's local `validate` expression. Use `"analyze"` to also run
`analyze` after a local `valid` result. Read `finding.analysis` for the status,
reason, identity, capabilities, severity and public metadata when available.
Rules with no validation expression omit analysis. Redaction is applied after
the checks and before delivery, including callbacks.

These expressions can use Expr built-ins, `finding` and `components`.
Analysis also sees `validation` and `analysis.capabilities`. The evaluation
environment has no HTTP, provider or environment-variable helpers. A local
`valid` result only means the rule accepted the input. Provider liveness and
access remain unverified. Validation expressions that cannot compile locally
produce `needs_validation`. Unsupported analysis sets `metadata.analysis_error`.
Use trusted rules and treat any returned metadata as sensitive.

## Capture spans

`scanSpans(text)` is available on the module and reusable scanner. It returns
sorted, distinct half-open ranges with zero-based UTF-8 byte offsets. Use
`Buffer.from(text).subarray(span.start, span.end)` to index the original bytes.
Overlapping captures can produce overlapping ranges. A decoded finding covers
the original encoded segment. No matched text is returned.

Content rules, prefilters, confidence, inline markers and limits apply.
Span scans skip fingerprint ignores and local checks. Each call examines
at most 100,000 regex matches.

## Scan local sources

```js
import { scanGit, scanGitDiff, scanDirectory } from "@betterleaks/sdk";

const changes = await scanGitDiff(patch);
const history = await scanGit(".", { revision: "main..HEAD", maxCommits: 100 });
const report = await scanDirectory("src", {
  timeoutMs: 30000,
  onFinding(f) { console.log(f.rule_id, f.location.path); },
});
```

Only scan local paths your application has authorized. If a request comes
from another user, map it to an approved directory or repository before
calling the SDK. The SDK reads with the host process's permissions.

These functions also work on a reusable scanner. Patch scans inspect added
lines. Git reads local committed history without running Git or fetching
remotes. The default walks HEAD and non-note refs and skips merge patches.
Use `revision` for a revision or range, or `commits` for full commit IDs (an
empty array scans none). Use `include` and `exclude` to select Git resources.
Directory scans skip symlinks. Neither source expands archives. The input
limit applies per file, Git blob or complete patch. Source warnings fail the
scan unless you set `strict: false` and check `report.summary.warnings`.

Supply `onFinding` for incremental delivery. Each callback is awaited and the
final findings array stays empty. Return `false` to cancel, or pass an
`AbortSignal` in `signal`. Findings remain provisional until the scan resolves.
Native timeouts and callback cancellation use status 6.

## Scan a container image

```js
import { scanContainer } from "@betterleaks/sdk";

const report = await scanContainer({ archive: "image.tar", platforms: ["linux/amd64"] });
for (const f of report.findings) {
  console.log(f.rule_id, f.location.path, f.attributes?.["container.layer_index"]);
}
```

Supply one target. `archive` reads a Docker save or OCI tar and `ociLayout`
reads a local OCI directory. These scans work offline. `registry` explicitly
fetches a registry image and defaults to anonymous access. Set
`useLocalCredentials: true` to read Docker or Podman credential files.
Credential helper executables stay disabled. `docker` and `podman` request
an image export from the configured engine, optionally using `daemonHost`.
Engine connections may be remote. Only use trusted targets and endpoints.

The scanner checks all platforms by default, including historical layers
and image metadata. `maxFileBytes` overrides the scanner input limit for
individual layer files and artifact blobs. `maxArchiveBytes` bounds expanded
outer tar files and daemon exports (20 GiB by default). These use temporary
disk space. `maxArchiveDepth` controls nested archives inside layers (0–8,
default 8). The outer tar limit does not bound nested expansion.
Use `signal`, `timeoutMs` or `onFinding` as with directory scans.
