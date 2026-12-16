# Betterleaks SDK examples

Run these commands from the repository root. Start with a [Python or Node.js example](#python-and-nodejs),
[Go program](#go), or the [Rust and C examples](#rust-and-c).

## Python and Node.js

Choose one language and install its v2 SDK. Each script stands alone.
If a release lacks an API used here, check out the matching release tag or use
a local SDK build.

**[Python SDK](../bindings/python/sdk/README.md)** (macOS and glibc Linux)

```sh
python -m pip install betterleaks-sdk
python examples/python/scan.py
```

**[Node.js SDK](../bindings/node/sdk/README.md)** (glibc Linux 2.35+ on x64 and arm64)

> [!NOTE]
> On macOS, skip the npm install below and [build the examples locally](#nodejs-on-macos).
> The Homebrew cask provides the CLI. The Node.js examples need the native SDK addon.

```sh
npm install --prefix examples/node --no-save --package-lock=false @betterleaks/sdk
node examples/node/scan.mjs
```

Both scripts scan the same synthetic message and print the rule ID, source
and line number. To scan a file with the built-in rules, append its path.

```text
Findings 1
demo <text> 1
```

### Node.js on macOS

We've paused npm publishing for macOS pending
[our appeal of the malware classifications](https://github.com/github/advisory-database/issues/12684#issue-7015597319).
To build the addon locally, use macOS 12+ with Xcode Command Line Tools,
Go 1.26.x and an official Node.js installation with C headers.

Run these commands from the repository root. They put the SDK, addon and
examples together under `dist/node-examples/` and use the version from the
native build for both packages. Your existing npm installation stays untouched.

```sh
npm --prefix bindings/node run build:addon
platform="darwin-$(node -p 'process.arch')"
cpu=x86_64
if [ "$platform" = darwin-arm64 ]; then cpu=aarch64; fi
manifest="./dist/native/$cpu-apple-darwin/lib/betterleaks-native.json"
sdk="dist/node-examples/node_modules/@betterleaks/sdk"
addon="$sdk-$platform"
mkdir -p "$sdk" "$addon"
cp bindings/node/sdk/index.* "$sdk/"
cp "dist/node-addons/betterleaks-$platform.node" "$addon/betterleaks.node"
node -p 'JSON.stringify({private: true, version: require(process.argv[1]).engine_version})' \
  "$manifest" > "$sdk/package.json"
cp "$sdk/package.json" "$addon/"
cp examples/node/*.mjs dist/node-examples/
node dist/node-examples/scan.mjs
```

For the other examples below, replace `examples/node/` with `dist/node-examples/`.
After editing a script, repeat the last `cp` command to refresh the local copies.

### Try with sample data

These scripts include their own inputs and rules. They need no credentials
or external services. The analysis example starts a temporary HTTP server
on `127.0.0.1`.

| Task | Python | Node.js |
| --- | --- | --- |
| Scan a message or a file | [`python examples/python/scan.py`](python/scan.py) | [`node examples/node/scan.mjs`](node/scan.mjs) |
| Share a scanner across concurrent calls | [`python examples/python/concurrent_scanner.py`](python/concurrent_scanner.py) | [`node examples/node/concurrent_scanner.mjs`](node/concurrent_scanner.mjs) |
| Filter by confidence, customize ignore markers and read context | [`python examples/python/filters.py`](python/filters.py) | [`node examples/node/filters.mjs`](node/filters.mjs) |
| Ignore a reviewed value across files with a keyed fingerprint | [`python examples/python/fingerprints.py`](python/fingerprints.py) | [`node examples/node/fingerprints.mjs`](node/fingerprints.mjs) |
| Scan only the added lines of a patch | [`python examples/python/git_diff.py`](python/git_diff.py) | [`node examples/node/git_diff.mjs`](node/git_diff.mjs) |
| Validate and analyze a mock credential before and after revocation | [`python examples/python/analysis.py`](python/analysis.py) | [`node examples/node/analysis.mjs`](node/analysis.mjs) |
| Mask captures using UTF-8 byte offsets | [`python examples/python/spans.py`](python/spans.py) | [`node examples/node/spans.mjs`](node/spans.mjs) |
| Give repeated values the same redaction label | [`python examples/python/redact.py`](python/redact.py) | [`node examples/node/redact.mjs`](node/redact.mjs) |
| Redact a stream split across chunks | [`python examples/python/redact_lines.py`](python/redact_lines.py) | [`node examples/node/redact_lines.mjs`](node/redact_lines.mjs) |

The analysis example prints `valid`, then `demo-reader read`. After the mock
revokes the fixture, the same scanner returns `revoked` without an identity.
Real provider rules can send credentials over the network before redaction.
Use trusted rules and only check credentials you have permission to verify.

The stream examples split a value and a CRLF pair across chunks. Numbering
restarts on each line. Use the complete-message redactor for multiline secrets.

### Try with local inputs

Replace the arguments below with your own paths. These scans use the built-in
rules with output redaction enabled. Provider checks are off.

| Task | Python | Node.js |
| --- | --- | --- |
| Count findings by rule using a callback | [`python examples/python/directory.py src`](python/directory.py) | [`node examples/node/directory.mjs src`](node/directory.mjs) |
| Scan a local Git revision range | [`python examples/python/git.py . main..HEAD`](python/git.py) | [`node examples/node/git.mjs . main..HEAD`](node/git.mjs) |
| Inspect a saved image | [`python examples/python/container.py --archive image.tar`](python/container.py) | [`node examples/node/container.mjs --archive image.tar`](node/container.mjs) |

Omit both Git arguments to scan the current repository's latest commit.
For an unpacked OCI image, use `--oci-layout ./layout` instead of `--archive image.tar`.
Neither image mode needs a running daemon or registry.

## Go

Run one file at a time, for example `go run examples/simple.go`.

| Task | Program |
| --- | --- |
| Scan text with built-in or custom rules | [simple.go](simple.go), [custom_config.go](custom_config.go) |
| Share a scanner across goroutines | [concurrent_scanner.go](concurrent_scanner.go) |
| Write redacted JSON Lines, with optional mock analysis | [without_analysis.go](without_analysis.go), [with_analysis.go](with_analysis.go) |
| Redact messages or customize replacements | [redact.go](redact.go), [redact_custom.go](redact_custom.go) |
| Select a regex engine | [with_stdlib_regexp.go](with_stdlib_regexp.go), [with_re2_regexp.go](with_re2_regexp.go) |
| Scan local history | [`go run examples/git.go -repo . -revision HEAD`](git.go) |

## Rust and C

[Build the native artifact](../bindings/README.md#build-the-native-artifact)
and set `BETTERLEAKS_LIB_DIR` to its `lib` directory for your target.

- [Rust consumer](rust/src/main.rs) — `cargo run --manifest-path examples/rust/Cargo.toml`
- [C ABI smoke test using Python ctypes](python/native_smoke.py) — `python examples/python/native_smoke.py`
