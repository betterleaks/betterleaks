# betterleaks-sdk

Native in-process Python SDK for [Betterleaks](https://github.com/betterleaks/betterleaks), powered by Go (`bindings/c`).

`pip install betterleaks-sdk` installs **only** the C ABI shared library and Python bindings (`import betterleaks_sdk`) on macOS and glibc Linux — no CLI binary is bundled, and Windows is not supported.

For the full bundle (Python SDK + `betterleaks` CLI), install [`betterleaks`](https://github.com/betterleaks/betterleaks/blob/main/bindings/python/README.md). For the standalone CLI binary, install [`betterleaks-cli`](https://github.com/betterleaks/betterleaks/blob/main/bindings/python/cli/README.md).

---

## Installation

```bash
pip install betterleaks-sdk
```

### Platform Support

| Platform | Architecture | Python API (`scan_string` / `scan_file`) |
| --- | --- | --- |
| macOS 12+ | ARM64 & x86-64 | Native C ABI (`libbetterleaks_ffi.dylib`) |
| Linux (glibc) | x86-64 & ARM64 | Native C ABI (`libbetterleaks_ffi.so`) |
| Windows | — | **Not supported** (install `betterleaks` or `betterleaks-cli` instead) |

### Building from Source

```bash
git clone https://github.com/betterleaks/betterleaks.git
cd betterleaks
pip install ./bindings/python/sdk
```

---

## Quickstart & Typed Data Models

All scan results are returned as strongly typed Python dataclasses (`Finding`, `Match`, `Location`) with `collections.abc.Mapping` compatibility:

```python
from typing import List
import betterleaks_sdk
from betterleaks_sdk import BetterleaksError, Finding

try:
    findings: List[Finding] = betterleaks_sdk.scan_string(
        "GITHUB_TOKEN=ghp_example..."
    )
    for finding in findings:
        print(finding.rule_id, finding.location.start_line)
except BetterleaksError as err:
    print(f"Scan failed: {err}")
```

Use `scanner.scan_string_report(text)` or `scanner.scan_file_report(path)` to obtain the full engine report, including `engine_version`, `config_hash`, and `summary`. The existing scan methods return typed findings.

## License

MIT License. See [LICENSE](https://github.com/betterleaks/betterleaks/blob/main/LICENSE) for details.

## Redact complete messages

```python
from betterleaks_sdk import create_redactor, create_scanner, redact_string

safe = redact_string(message)
with create_redactor(replacement="[SECRET_{n}]") as r:
    safe = r.redact_string(message, attributes={"path": "session.txt"})

with create_scanner(redact=True) as scanner:
    report = scanner.scan_string_report(message)
```

A redactor returns only text. Each call assigns the same number to repeated values.
The default replacement is `[REDACTED]` and an empty replacement removes the value.
Redaction ignores inline allow markers and defaults to five decoding passes.
Use `max_decode_depth=0` to disable decoding. You can supply `config_path`,
`config_toml`, `workers`, `max_input_bytes` and `minimum_confidence`.
Inputs excluded by a prefilter pass through unchanged.
Redaction fails with status 4 if a call exceeds 100,000 regex matches across
rules and decoding passes or produces more than 64 MiB of output.

Scanner option `redact=True` masks detected credentials in findings before serialization.
For streaming sources, metadata masking covers credentials found in the same
input fragment. A later fragment cannot change an earlier callback.
Fingerprints remain available. Treat other metadata and errors as sensitive.
A scanner defaults to zero decoding passes, 8 MiB per input and 10,000 findings.
The maximum input is 64 MiB. Native errors expose `BetterleaksError.status`
(1 invalid argument, 2 configuration, 3 scan, 4 limit, 5 internal).
Scanners and redactors support concurrent calls. Closing rejects new work
and allows active calls to finish.

## Redact line-oriented streams

Use `redact_lines(chunks)` on the module or on a redactor. Supply an iterable
of text chunks, including a text file opened with `newline=""` to retain CRLF.

```python
import sys
from betterleaks_sdk import Redactor

with Redactor() as redactor:
    for line in redactor.redact_lines(sys.stdin):
        sys.stdout.write(line)
```

The iterator joins split records, preserves LF and CRLF, and emits a final
unterminated line. Each line is a separate message. Numbering and byte limits
restart per line, excluding its separator. An error stops output, though
previous lines may already have been delivered. Use the complete-message
API for secrets that can span lines. Keep the redactor open while iterating.

## Scanner controls

- `minimum_confidence` filters classified findings by `low`, `medium` or `high`. Unclassified findings remain visible.
- `match_context` requests surrounding text in `match.context` using CLI syntax such as `2L` or `60C`. Context may contain sensitive data and is off by default.
- `allow_signatures` replaces inline allow markers. Pass `[]` to disable them.
- `ignored_fingerprints` suppresses matching value fingerprints across locations. A nonempty `fingerprint_key` (`bytes`) selects HMAC-SHA-256. Use a stable private key and ignore entries generated with that key. Plain and keyed fingerprints cannot be mixed.

## Local validation and analysis

By default the scanner only detects findings. Set `local_checks` to `"validate"`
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

`scan_spans(text)` is available on the module and reusable scanner. It returns
sorted, distinct half-open ranges with zero-based UTF-8 byte offsets. Use
`text.encode("utf-8")[span.start:span.end]` to index the original bytes.
Overlapping captures can produce overlapping ranges. A decoded finding covers
the original encoded segment. No matched text is returned.

Content rules, prefilters, confidence, inline markers and limits apply.
Span scans skip fingerprint ignores and local checks. Each call examines
at most 100,000 regex matches.

## Scan local sources

```python
from betterleaks_sdk import Scanner

with Scanner(redact=True) as scanner:
    changes = scanner.scan_git_diff(patch)
    history = scanner.scan_git(".", revision="main..HEAD", max_commits=100)
    report = scanner.scan_directory_report(
        "src", timeout_ms=30000,
        on_finding=lambda f: print(f.rule_id, f.file),
    )
```

`scan_git_diff`, `scan_git` and `scan_directory` also work as module functions.
Scanner methods with the `_report` suffix include the final summary. Supply
`on_finding` for incremental delivery instead of collecting the list. Return
`False` to stop or call `scanner.cancel()` from another thread to cancel active
source scans on that scanner. Cancellation and deadlines raise status 6.
Findings are provisional until the scan finishes successfully.

Only scan local paths your application has authorized. If a request comes
from another user, map it to an approved directory or repository before
calling the SDK. The SDK reads with the host process's permissions.

Diff scans inspect additions from Git patches. Local Git scans read committed
history without running Git or fetching remotes. The default walks HEAD and
non-note refs and skips merge patches. Pass a revision or range, or select full
commit IDs with `commits` (an empty list scans none). `include` and `exclude`
select Git resources. Directory scans skip symlinks. Neither source expands
archives. The input limit applies per file, Git blob or complete patch.
Directory and Git warnings fail the scan by default. Only use `strict=False`
on report methods if you check `report["summary"].get("warnings", 0)`.

## Scan a container image

```python
from betterleaks_sdk import scan_container

for finding in scan_container(archive="image.tar", platforms=["linux/amd64"]):
    print(finding.rule_id, finding.file, finding.attributes.get("container.layer_index"))
```

Supply one target. `archive` reads a Docker save or OCI tar and `oci_layout`
reads an OCI directory. Both work offline. `registry` explicitly fetches an
image anonymously unless you set `use_local_credentials=True` to read Docker
or Podman credential files. Credential helper executables stay disabled.
`docker` and `podman` request an export from the configured engine, optionally
using `daemon_host`. Engine connections may be remote. Only use trusted targets
and endpoints.

The default covers all platforms, historical layers and metadata. Set
`max_file_bytes` to override the scanner input limit for individual layer files
and stored artifacts. `max_archive_bytes` bounds expanded outer tar files and
daemon exports (default 20 GiB). These use temporary disk space. Set
`max_archive_depth` from 0 to 8 to control nested archives inside layers
(default 8). The outer tar limit does not bound nested expansion.
`Scanner.scan_container_report` also accepts an `on_finding` callback.
Use `timeout_ms` or `Scanner.cancel()` to stop long-running scans.
