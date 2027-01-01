# Advanced Scanning Guide

[Pick a target](#pick-a-target), [read scan reports](#finding-output), or
[ignore known values](#ignore-exact-secret-values). For performance tuning,
see [parallel jobs](#parallel-jobs) and [scan diagnostics](#scan-diagnostics).
Run `betterleaks <command> --help` for the full set of flags.

## Provider modes and v1 flag migration

Scan commands detect secrets without credential validation or analysis by default.
`-v` / `--validate` enables credential validation. `-a` / `--analyze` enables
identity and permissions analysis and implies validation.
Fetching a remote source can still use the network in any mode.
`--status` filters results after validation or analysis. It requires one of
those modes and accepts a comma-separated list of `valid`, `invalid`, `revoked`,
`needs_validation`, `unknown`, `error`, and `none`. Use `none` for findings
without a validation status.

**Upgrading from v1?** Remove `-v` from scripts that used it for verbose output.
In v2, findings print by default and `-v` can send detected credentials to
provider APIs. Use `-V` / `--version` to print the version.
`--offline`, `--no-analysis`, and `--no-validation` are no longer accepted.

`BETTERLEAKS_VALIDATE` and `BETTERLEAKS_ANALYZE` accept `true` or `false` and
default to `false` when unset. Precedence is explicit flag, then the corresponding
environment variable, then the default. Analysis implies validation after these
values are resolved, so disabling validation alone does not disable analysis.
These variables apply to scan commands; the explicit `validate`, `analyze`, and
`revoke` commands keep their own behavior.

```sh
BETTERLEAKS_VALIDATE=true betterleaks fs .
BETTERLEAKS_ANALYZE=true betterleaks fs .
# Override both environment settings for this scan
betterleaks fs . --analyze=false --validate=false
```

Update v1 scripts to use the following flags.

| Old flag | v2 flag |
| :--- | :--- |
| `--validation` | `--validate` |
| `--validation-status` | `--status` |
| `--validation-workers` | `--provider-workers` |
| `--validation-debug` | `--provider-debug` |
| `--validation-timeout` | `--provider-timeout` |
| `--validation-max-requests` | `--provider-max-requests` |
| `--validation-rps` | `--provider-rps` |
| `--validation-rps-rule` | `--provider-rps-rule` |
| `--validation-env-vars` | `--provider-env-vars` |

## Parallel jobs

Use `-j` or `--jobs` to set detection concurrency. Zero (the default) uses
`4 * GOMAXPROCS`; positive values are used as supplied. More detection workers
also allow more fragment results to be buffered and can increase memory use.

```sh
# use up to eight concurrent detections
betterleaks filesystem . -j 8
betterleaks github https://github.com/my-company -j 8
```

Sources choose their own bounded I/O concurrency, independently of detection:

| Source work | Concurrency |
| :--- | :--- |
| Filesystem readers | `GOMAXPROCS` |
| Git history workers | Up to `min(GOMAXPROCS, 16)` |
| S3 and Hugging Face object reads | 4 |
| GitHub Actions runs | 4 |
| Provider repositories or buckets | One target at a time |
| URL and stdin | Serial |
| Container images and layers | Serial input; detection uses the normal worker pool |

Reading and detection overlap. When detection or finding output falls behind,
yielding blocks, readers stop advancing, and bounded enumeration queues stop
further read-ahead. Provider enumeration can queue one upcoming target while the
current target is scanned. Paginated listings stream into bounded work instead
of collecting every page first. S3 can request its next object-list page while
the previous page's bounded reads finish.

These limits bound concurrent work and queued content, not total process memory.
Each active reader can retain buffers and archive workspaces; individual API
responses and regex-engine memory also contribute. Independent source invocations
have independent limits.

`-j 1` serializes detection. Sources can still read ahead. When you enable
validation or analysis, `--provider-workers` controls a separate pool of
credential checks. It defaults to 10 workers, and zero selects that default.

Use [provider request limits](config.md#request-limits) to cap requests to
credential providers independently of source downloads. For `betterleaks fs dir1 dir2`,
each distinct root gets its own request limits and result caches.
`--provider-debug` bypasses the validation and analysis caches.

The Go API configures detection with `scan.WithWorkers(n)` and credential
evaluation with `analyze.WithWorkers(n)`. Source concurrency is independent;
`gogit.Source` exposes history worker counts as `Workers`. The
detection limit is shared across concurrent `Scan` and `ScanString` calls on the
same scanner. As with the CLI, zero uses `4 * GOMAXPROCS` and explicit positive
counts are not capped at `GOMAXPROCS`.

Custom sources keep `Fragments(ctx, yield)`: bound readers and queues, allow
blocking yields to stop upstream work, and honor cancellation. No scanner worker
count or shared budget is passed to sources.

### Scan diagnostics

To see which rules take the most time, run a representative scan with
`--diagnostics=rules`. Choose an output directory outside the scan target.

```sh
betterleaks fs ./project --redact --diagnostics=rules --diagnostics-dir ./profiles
```

Open `profiles/rule-timings.txt` for total and average time per rule. `Hits`
counts rule evaluations, including those that produced no findings. Evaluations
can overlap across workers, so their total can exceed the elapsed scan time.

Combine file-based modes with commas, as in `--diagnostics=rules,cpu,mem,trace`.
The other modes write `cpu.pprof`, `mem.pprof`, and `trace.out` respectively.
The default output directory is `./diagnostics`. For live profiling, use
`--diagnostics=http` alone, without `--diagnostics-dir`, and open
`http://localhost:6060/debug/pprof/` while the scan runs.

## Pick a target

| Want to scan | Use |
| :--- | :--- |
| [Local files and directories](#filesystem-scanning) | `betterleaks <path>` or `betterleaks filesystem <path>` |
| [Git history](#git) | `betterleaks git [path-or-http-url]` |
| [One HTTP(S) response or archive](#url) | `betterleaks url <url>` |
| [Staged changes](#caller-supplied-patches) | Pipe `git diff --cached` into `betterleaks stdin --git-diff` |
| [Unstaged changes to tracked files](#caller-supplied-patches) | Pipe `git diff` into `betterleaks stdin --git-diff` |
| [Custom history or hook ranges](#caller-supplied-patches) | Pipe selected `git log -p` output into `betterleaks stdin --git-diff` |
| [GitHub](#github) repos, issues, PRs, Actions, releases, discussions, gists | `betterleaks github <url>` |
| [GitLab](#gitlab) projects, issues, MRs, snippets, releases, CI jobs and artifacts | `betterleaks gitlab <url>` |
| [Hugging Face](#huggingface) models, datasets, Spaces, discussions, PRs, buckets | `betterleaks huggingface <url>` or `betterleaks hf <url>` |
| [S3 and compatible stores](#s3) including R2 and MinIO | `betterleaks s3 <url>` |
| [Container images, historical layers, and metadata](#container) | `betterleaks container <image>` or `betterleaks container --archive image.tar` |
| [Piped content](#stdin) | `betterleaks stdin` |

For other tasks, use a dedicated command.

| Task | Command |
| :--- | :--- |
| [Check a known credential](#validate-and-analyze) | `betterleaks validate --rule <rule-id>` |
| [Look up identity and permissions](#validate-and-analyze) | `betterleaks analyze --rule <rule-id>` |
| [Revoke a known credential](#revoke) | `betterleaks revoke --rule <rule-id>` |
| [Redact a file or stream](#redact) | `betterleaks redact [file]` |
| [Generate an ignore-file entry](#ignore-exact-secret-values) | `betterleaks fingerprint` |

For filesystem scanning, `filesystem` (or `fs`) is optional before one or more
file or directory paths:
`betterleaks .` and `betterleaks filesystem .` are equivalent.
Command names take precedence, so use `./git` or `filesystem git` to scan a directory
named `git`. Running `betterleaks` without arguments shows help.

### Automatic source selection

Omit the command (or use `auto`) to scan one or more local paths or a single URL.

```sh
betterleaks ./my-project
betterleaks auto ./my-project
betterleaks https://github.com/betterleaks/betterleaks
betterleaks https://gitlab.com/group/project.git
betterleaks https://huggingface.co/datasets/owner/dataset
betterleaks s3://bucket/prefix
betterleaks hf://buckets/owner/bucket
```

An existing local path always selects filesystem scanning, even inside a Git
checkout or when named `github.com/owner/repo`. Use `git` explicitly for local
history. A nonexistent scheme-less path is an error; no `https://` is inferred.
Multiple local paths are supported, but a remote scan accepts one target and
cannot be mixed with local paths.

GitHub and Hugging Face repository URLs and HTTP(S) paths ending in `.git`
select a temporary Git clone and a history scan. Recognized provider owners,
organizations, buckets, and supported resource URLs select their existing
provider sources. GitLab project/group ambiguity and other HTTP(S) URLs use
Git smart HTTP discovery: a five-second request, at most three redirects, and
at most 64 KiB of advertisement inspection. A valid v0/v1/v2 advertisement
selects Git; an ordinary non-Git response or 404/410 selects URL content
(GitLab namespaces select the GitLab source). Authentication failures,
throttling, server errors, malformed Git responses, and timeouts stop with an
error. They do not silently scan a different source.

Explicit commands always override detection. Use `git <url>` when discovery
cannot identify a repository, or `url <url>` to scan the HTTP response itself.
Source-specific flags such as `--include`, `--token`, `--clone-ref`,
`--clone-all-refs`, `--revision`, and `--region` require an explicit command.
Shared scan flags work before or after an implicit target. `--follow-symlinks`
requires a local path. `--max-target-megabytes` applies only to local paths and
single HTTP(S) downloads.
SSH Git URLs and scheme-less remote addresses are not supported by this shorthand.
Self-hosted provider resources and custom S3-compatible endpoints use explicit
provider commands; arbitrary HTTP(S) Git servers can use discovery or `git`.

The SDK exposes the same classification without constructing a source through
`github.com/betterleaks/betterleaks/v2/sources/auto`:

```go
kind, err := auto.Auto(ctx, target)
if err != nil {
    return err // kind == auto.UnknownKind
}
switch kind {
case auto.FilesystemKind:
    // Construct filesystem.Files with Path: target.
case auto.GitKind:
    // Construct gogit.Source with URL: target.
case auto.URLKind:
    // Construct web.URL with URL: target.
    // Set MaxArchiveDepth if archives should be scanned.
}
```

Other kinds are `auto.GitHubKind`, `auto.GitLabKind`, `auto.HuggingFaceKind`,
and `auto.S3Kind`.
`auto.WithAutoHTTPClient(client)` supplies a discovery client, including custom
authentication. Detection can make network requests and respects context
cancellation. `auto.WithAutoLogger(logger)` enables SDK diagnostics; the CLI logs the
selected source at info level and Git discovery at debug level (`--log-level debug`).
Logged URLs omit userinfo, query parameters, and fragments. The SDK does not read
credential environment variables.

---

## Structured credential patterns

Some provider rules can use a surrounding call, object, or configuration
section to identify a credential. For example, the Deepgram rule recognizes
the `api_key` field in `DeepgramClient(api_key="…")` or under a `[deepgram]`
section. The value still has to match the rule's format and pass its filters.

The generic rules recognize adjacent fields such as
`{"name": "SERVICE_API_KEY", "value": "..."}` and
`{"name": "DB_PASSWORD", "value": "..."}`. The label may also use `key`;
bare property names work too. At most one line break may separate the fields.
The rules also allow up to two opening JSON containers (with quoted child keys)
or XML elements between a credential label and a literal. The API-key rule
recognizes XML attribute records and CDATA. XML password text needs opening and
closing tags, with at most one line break before a closing tag's `>`.
Opening tags allow up to five quoted, single-line attributes, with one line
break between attributes or before `>`. CDATA passwords allow one padding line
break on each side of a single-line value; inline spaces remain part of the value.
Identifiers stay on one line, so a credential word in a comment
cannot absorb the next assignment. Existing value filters still apply. For API
keys, child names such as `turkey` do not invalidate the credential label, but
metadata fields such as `public_key` and `access_id` remain excluded.
For XML element matches, attributes do not participate in these name checks.

Inside a credential object, an explicit `"value"` field may follow up to five
scalar siblings (strings, numbers, booleans, or null). Each skipped field must
fit on one line; nested objects and arrays are not skipped. Sibling metadata
does not participate in credential-name filtering.

These are text patterns, so the enclosing document need not be complete. They
otherwise find only the first value under a shared parent label. Reversed fields
and other later siblings are not reliably detected. An element
name does not supply context for an attribute on another line. Padding does not
skip closing containers.

## Finding output

Scan commands print human-readable findings **including secret values** by
default. Use `--redact` to mask secrets in both terminal findings and reports.
`--redact` is equivalent to `--redact=100` and replaces values with `REDACTED`.
Partial masking such as `--redact=40` can leave a visible prefix followed by
`...`. Use `--redact=0` to disable masking. To rewrite the input text, use
[`betterleaks redact`](#redact).

`--confidence` sets the minimum detection confidence to `low`, `medium`, or
`high`. Findings with unset or custom confidence values remain eligible.
Use [`--status`](#provider-modes-and-v1-flag-migration) to filter by the
outcome of a credential check.

A completed scan exits `0` when no findings remain after filtering and `1`
(or `--exit-code=N`) when it reports findings. Errors and incomplete scans
exit `2`, even if findings were emitted before failure. See [Exit codes](#exit-codes).

Use `--jsonl` to emit one versioned finding envelope per line, followed by a final scan
metadata record. The final record is also emitted when no findings are found.
Each finding record has the shape `{"schema_version":"1","finding":{...}}`.
Findings themselves do not contain `schema_version`; JSON reports version the
whole document, while JSONL versions each envelope independently.

Binary previews show readable context, replacing runs of binary bytes with
`⟨binary⟩` and underlining the secret with carets. Bytes inside the secret are
escaped rather than omitted. The original source line number appears in the
usual snippet gutter. Decoded findings
show the decoded match with carets and an `encoding` field (such as `base64` or
`percent`). Report coordinates still point to the encoded source. JSON and JSONL store the extracted secret in `match.value`;
terminal escaping does not change that value. JSON preserves text and control
characters, but invalid UTF-8 bytes are replaced with U+FFFD by the JSON encoder.

The CLI tries up to five decoding passes by default. Set `--max-decode-depth=0`
to scan only the original text. The Go scanner defaults to zero passes.
Use `scan.WithMaxDecodeDepth(5)` to match the CLI default.

Decoded findings include top-level `encodings` and `decode_depth` fields.

```json
{
  "encodings": ["percent", "base64"],
  "decode_depth": 3
}
```

`encodings` lists distinct encodings encountered, not their decoding order.
`decode_depth` counts decoding passes, so an encoding used repeatedly appears
only once in the list. Both fields are omitted when no decoding occurred.
Component findings carry their own decoding metadata independently of the primary
finding. These fields replace the generated `decoded:*` and `decode-depth:*` tags;
`tags` contains rule-defined labels. Encoding metadata describes how the match was
decoded, not the source file's MIME type or character set.

Scanner findings and their components include `rule_hash`, identifying each
rule's definition and component dependencies, including provider expressions.
Global filters are excluded. The hash is preserved through analysis and
redaction but is not printed in pretty output. Externally constructed SDK
findings may omit it.

Primary and component matches include `match.fingerprint` in
[`.betterleaksignore` format](#ignore-exact-secret-values). The default is
SHA-256 of the original `match.value` bytes, encoded as 64 lowercase hexadecimal
characters. With `--hmac-key`, `BETTERLEAKS_FINGERPRINT_HMAC_KEY`, or the SDK's
`scan.WithFingerprintKey`, the fingerprint is `hmac-sha256:` followed by the
HMAC-SHA-256 digest. Rule and config hashes are unaffected. The value can be a
secret or a non-secret component, such as an account ID. The fingerprint does
not include the rule, location, full regex match, captures, or other components.
Decoded values are hashed after decoding. Redaction and analysis preserve the
fingerprint; it is not recomputed from the redacted value. The field is omitted
for empty values (such as path-only findings), and externally constructed SDK
matches may omit it. Pretty output does not display fingerprints.

CLI JSON reports contain `schema_version`, `findings`, and `scan`:

```json
{
  "schema_version": "1",
  "findings": [],
  "scan": {
    "state": "complete",
    "source": {"type": "filesystem", "targets": ["./src", "./tests"]},
    "started": "2026-12-16T17:00:00Z",
    "finished": "2026-12-16T17:00:01Z",
    "betterleaks_version": "2.0.3",
    "config_hash": "ffcfc54b042bbad8dd2e9022697c6432825590d72229a76c4c337235cd3c7b9e",
    "bytes_scanned": 1234,
    "num_findings": 0,
    "confidence_counts": {"high": 0, "medium": 0, "low": 0, "none": 0, "other": 0},
    "severity_counts": {"high": 0, "medium": 0, "unknown": 0, "none": 0},
    "status_counts": {"valid": 0, "invalid": 0, "revoked": 0, "needs_validation": 0, "unknown": 0, "error": 0, "none": 0}
  }
}
```

`state` is `complete` when scanning finishes normally, even when findings or
recoverable warnings (such as filesystem/Git archive warnings, Git content over a
size limit, or permission-denied skips) are reported. It is `incomplete` when
cancellation or a source or detection error prevents full coverage, including
failures before any findings are emitted.
Container scans treat unreadable or corrupt nested archives as coverage errors,
so those failures mark the report incomplete even if other files finish scanning.

`num_findings` counts reported top-level findings after all filters, including
`--status`. It equals the length of `findings` in JSON, or the number of finding
records in JSONL. Components and component sets are not counted separately.
Each of `confidence_counts`, `severity_counts`, and `status_counts` sums to
`num_findings`, and all buckets are included even when zero. `none` means the
field is unset; `unknown` is an explicit analysis or validation result. Custom
confidence values count as `other`. Incomplete scans count findings emitted so
far. A provider validation result of `error` does not itself make a scan incomplete.

`started` and `finished` are UTC timestamps for invocation start and report
finalization. `bytes_scanned` totals inspected fragment bytes across all targets,
after exclusions and source archive expansion; it is not the input's disk size.
`config_hash` identifies the resolved config after `--isolate-rule`
and `--disable-rule`. All targets use the same configuration, loaded once per
invocation. `.betterleaks.toml` files in targets or the current directory are
not loaded automatically; select a config explicitly with `--config` or the
configuration environment variables. The hash is logged at info level before
each target scan. It includes detection configuration and provider expressions
but excludes runtime settings; see
[SDK cache hashes](config.md#configuration-hashes-for-sdk-caches).

`source` records the resolved source `type` and selected `targets`. Types are
`filesystem`, `git`, `url`, `github`, `gitlab`, `huggingface`, `s3`, `container`, and `stdin`;
auto-detection reports the selected type. Stdin omits `targets`. Filesystem
targets reflect removal of nested paths and default to `["."]` when no path
is supplied. Local paths retain their spelling. Remote URLs omit credentials,
query strings, and fragments. On incomplete scans the list can include targets
that were not reached. It identifies the inputs, without recording source settings
such as Git revisions or symlink handling. When a source reports summary counters
or flags, `source.metadata` records them under source-prefixed keys (for example,
`git.commits_scanned`, `git.partial_clone`, `fs.files_scanned`, or
`github.repos_scanned`) rolled up across nested sources and multiple targets.

Findings are streamed immediately; `scan` is appended during finalization, so
metadata does not require retaining findings in memory. JSONL emits the same
metadata as its last line, `{"schema_version":"1","scan":{...}}`. Consumers should
distinguish this record from findings by the `scan` field. `finished` is recorded
for both states; it does not by itself indicate successful completion. On errors
or cancellation, `scan.error` records the failure message (up to 4 KiB), the
byte count reflects work completed so far, and already emitted findings remain
in the report. URLs in `scan.error` omit credentials, query strings, and
fragments; other text is not covered by `--redact`. `scan.error` is omitted when
`state` is `complete`. Raw command arguments are not included.

JSON Schema definitions are available for [one finding](schemas/finding.schema.json)
and [a JSON scan report](schemas/findings.schema.json), using
[Draft 2020-12](https://json-schema.org/draft/2020-12). For CLI JSONL, validate each
record against `findings.schema.json#/$defs/jsonlRecord`. Keep both schema files
together so relative references resolve. Low-level SDK `report.WriteJSON` and
`report.WriteJSONL` emit an unversioned finding array or versioned finding
envelopes, respectively. The CLI adds invocation metadata. The standalone
`validate`, `analyze`, and `revoke` commands share a separate
[credential report schema](schemas/credential.schema.json). Fixed objects
reject unknown fields. Source attributes and provider metadata are extensible.
Unclassified confidence is an empty string. `tags` is omitted when empty.

`-o, --output <path>` writes a second, streaming report. The filename selects the
format: `.json` writes a JSON scan report and `.jsonl` writes JSON Lines. Use
`--output -` to write the report to stdout; it writes JSON by default and JSONL
when combined with `--jsonl`. A stdout report replaces the normal finding
output so the two formats are never interleaved. If a scan is interrupted, the
report is finalized with the findings emitted before cancellation, including
the closing delimiters required for valid JSON. Abrupt termination may prevent
finalization; JSONL findings already written remain independently readable.

`-s` / `--silent` hides terminal findings and the banner. The scan summary and
explicit reports are still written. Use `--no-banner` to hide just the banner.

---

## Exit codes

Betterleaks uses the same exit-code contract across every command:

| Exit code | Meaning |
| :---: | :--- |
| `0` | Success: completed scan with no findings after filtering, or non-scan command completed (`redact`, `validate`, `analyze`, `revoke`, `config`, `fingerprint`, `version`, `--help`). |
| `1` | Completed scan reported findings. Override with `--exit-code=N` (for example, `--exit-code=0` to treat findings as non-fatal). |
| `2` | Error or incomplete scan: invalid flags or arguments, config or ignore-file error, missing target, incomplete scan (even if findings were emitted before failure or `--exit-code` was set), or command failure. |

Because findings (`1`) and errors or incomplete scans (`2`) are distinct by
default, CI scripts can handle them directly without parsing reports:

```sh
betterleaks git . --redact -o results.json
case $? in
  0) echo "clean" ;;
  1) echo "leaks found"; exit 1 ;;
  *) echo "scan failed or incomplete"; exit 2 ;;
esac
```

If you override `--exit-code`, pick a value other than `2` so findings remain
distinct from errors and incomplete scans (Betterleaks logs a warning if
`--exit-code=2` is set). Non-scan commands such as `redact`
(even when secrets were masked) and `validate` / `analyze` / `revoke` (even for
`invalid`, `revoked`, `unknown`, or provider `error` outcomes) exit `0` when
they complete and `2` on CLI, config, I/O, or cancellation errors.

---

## Allow signatures

Add `betterleaks:allow` or `gitleaks:allow` to a finding's line to suppress it.
These are the default allow signatures. Matching is a case-sensitive literal
substring check; Betterleaks does not parse comment syntax.

Use repeatable `--allow-signature` flags to replace the defaults:

```sh
betterleaks fs . --allow-signature betterleaks:allow --allow-signature '#nosec'
```

This honors only `betterleaks:allow` and `#nosec`. Commas are literal parts of
signatures, not list separators. A marker anywhere on the finding's line can
suppress it, including inside a string or a longer word.

Use `--no-allow-signatures` to report findings regardless of allow markers.
It cannot be combined with `--allow-signature`. Empty signatures are rejected.

In the Go SDK, `scan.WithAllowSignatures("betterleaks:allow", "#nosec")` replaces
the defaults, and `scan.WithAllowSignatures()` disables allow signatures. Omitting
the option keeps the defaults. The option copies the supplied slice; when supplied
more than once, the last option sets the list.

---

## Ignore exact secret values

`.betterleaksignore` suppresses a secret everywhere it appears, independent of
rule, path, source, location, commit, or decoding. By default, each entry is the complete
SHA-256 digest of the exact secret bytes as 64 hexadecimal characters, without
a prefix:

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

Ignore fingerprints apply to primary and component `match.value` bytes before
validation or analysis. Ignoring a primary suppresses every finding with that
primary. Ignoring a component suppresses its standalone finding and excludes
that component match from assembly. For a required component, other combinations
remain eligible:

```text
Ignore: sha256 of ACCOUNT_B
TOKEN_A + ACCOUNT_B -> suppressed
TOKEN_A + ACCOUNT_C -> retained
```

If a required component has no remaining matches, the primary finding is
suppressed. Ignored optional components are treated as absent: the primary
survives without them, and non-ignored optional alternatives remain attached.
Only matches within the component's configured proximity participate. Captures
are not independently checked against ignore hashes.

Ignored component matches are excluded before the combination limit is applied,
so they do not consume the slots available to non-ignored combinations.

Ignore files do not modify the configured filter. Projects can also write an
explicit global filter for exact values:

```toml
filter = '''
crypto.sha256(finding["secret"]) in [
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
]
'''
```

Both forms hash exact `match.value` bytes and exclude matching components before
assembly. A filtered or ignored optional component is treated as absent.

SDK callers can pass hashes directly to `scan.WithIgnoredFingerprints(hashes...)`.
The public `fingerprint` package provides `Sum`, `SumWithKey`, `Parse`, `Format`,
and `Load`. `SumWithKey(value, key)` selects HMAC-SHA-256 for a non-empty key
and ordinary SHA-256 for an empty key. `Hash` is an opaque, comparable value
that retains its hash mode; `Hash.IsHMAC()` identifies keyed entries.
`Load` accepts an `io.Reader` and returns deduplicated hashes, line diagnostics,
and a read error. The scanner copies supplied hashes and performs no ignore-file
discovery; callers control which policy to load.

Blank lines and full-line `#` comments are allowed. Hex digits may be uppercase
or lowercase. Invalid entries are reported with their file and line number and
do not prevent valid entries from loading. The `hmac-sha256:` prefix selects
keyed fingerprints. The `sha256:` prefix, legacy `.gitleaksignore` location
fingerprints, Argon2id, and shortened hashes are not accepted.

Generate an entry without putting the secret in an argument:

```sh
# prompts without echo when stdin is a terminal
betterleaks fingerprint

# Hash the exact bytes without adding a trailing newline
printf '%s' "$SECRET" | betterleaks fingerprint
```

For private fingerprints, supply a stable random key through
`BETTERLEAKS_FINGERPRINT_HMAC_KEY` or `--hmac-key KEY` (the flag takes precedence).
Without either, fingerprints remain SHA-256. An explicitly empty flag, or an
empty environment variable when no flag is supplied, is an error. Keys are used
as exact bytes, without trimming or decoding.

```sh
# Use the same key for both commands without passing it in process arguments
export BETTERLEAKS_FINGERPRINT_HMAC_KEY="$KEY"
printf '%s' "$SECRET" | betterleaks fingerprint >> .betterleaksignore
betterleaks fs . --ignore-file .betterleaksignore --redact -o report.json
```

HMAC fingerprints use `hmac-sha256:<hex>`. Use the same private key for scans and
ignore generation; changing it requires regenerating ignore entries. Mixed
SHA-256/HMAC ignore modes are rejected. HMAC protects against guessing values
from published fingerprints without the key; ordinary SHA-256 does not.
It does not redact report contents.

The SDK remains explicit: `scan.WithFingerprintKey(key)` copies a non-empty key;
`fingerprint.SumWithKey(value, key)` generates matching ignore entries. SDK code
does not read the environment automatically. Rule/config hashes and
`crypto.sha256` expressions are unaffected.

You can also copy fingerprints from JSON reports, including redacted reports:

```sh
# Primary secret fingerprints
jq -r '.findings[].match.fingerprint // empty' results.json

# Component value fingerprints (including non-secret values)
jq -r '.findings[].component_sets[]?.components[]?.match.fingerprint // empty' results.json
```

Select the values you intend to ignore; primary and component entries follow
the suppression rules above. Hashing a redacted `match.value` instead would
identify the replacement text, not the original value.

For external reproduction, use `printf`, not `echo`:

```sh
printf 'secret bytes' | sha256sum
printf 'secret bytes' | shasum -a 256
```

Ignore files are never loaded automatically from scan targets or the working
directory, matching `--config`. Select one explicitly with `--ignore-file PATH`
or `BETTERLEAKS_IGNORE_FILE` (the flag takes precedence, and `--ignore-file=""`
disables an inherited environment variable). The selected ignore file applies to
every target in the invocation, and a missing or unreadable file is an error.
Git scans never load a historical or remotely fetched policy file. The active
ignore file is excluded from scanning.

In `.pre-commit-config.yaml`, pass `--ignore-file` explicitly (the same way
custom `--config` files are passed):

```yaml
hooks:
  - id: betterleaks
    args: ["--ignore-file", ".betterleaksignore"]
```

Fingerprints are identifiers, not confidential storage. Weak secrets can be
guessed offline from their SHA-256 values. Protect reviews of
`.betterleaksignore`—for example with `CODEOWNERS`—and keep each entry subject to
the same review as an ordinary allowlist exception.

---

## Filesystem scanning

Use `filesystem` (or `fs`) to scan files and directories in their current state.
`--max-target-megabytes` limits individual files and URL downloads in decimal
megabytes (1 MB = 1,000,000 bytes). The default of zero leaves size unlimited.
Object stores have their own size limits.

Files are not skipped by MIME type. The default source `prefilter` still excludes
common image and font extensions. Binary files that pass
the configured path exclusions are scanned for matching byte sequences; this
does not extract rendered text from documents or images.

UTF-16 text is decoded before detection in files, Git content, patches and
stdin, including text in a file that also contains other encodings. Text from
provider APIs, such as issues and gists, is scanned as received. Without a
byte-order mark at the start of the file, UTF-16 is recognized by eight
consecutive ASCII characters, and non-ASCII text before them can stay undecoded.
Reported lines and columns refer to the decoded text. UTF-16 inside Base64, as
in PowerShell's `-EncodedCommand`, is decoded by the same rules, but without a
byte-order mark it must also be little-endian and start with a Latin character.

```sh
# current directory
betterleaks filesystem .

# multiple paths
betterleaks filesystem services/api infra/terraform

# triage with context
betterleaks filesystem . --match-context 3L

# follow file and directory symlinks (each directory is visited once)
betterleaks filesystem /mnt/data --follow-symlinks

# skip large files
betterleaks filesystem . --max-target-megabytes 20

# scan inside archives
betterleaks filesystem ./release-bundles --max-archive-depth 2

# JSON report
betterleaks filesystem . --output findings.json

# JSONL report
betterleaks filesystem . --output findings.jsonl
```

Filesystem, Git, URL, and S3 scans expand up to eight levels of nested archives
by default. Set `--max-archive-depth=0` to disable expansion for these sources.
GitHub and GitLab API downloads and Hugging Face bucket objects always allow
at least one level of expansion.

Each top-level file has a limit of 100,000 archive entries and 2 GiB of
expanded reads across all nested layers. Each decoded stream and regular
entry is limited to 512 MiB. Reading a decoded container and reading its
entries both count. Betterleaks can skip an oversized entry and stops
traversal when the shared limit is exhausted.

ZIP and 7z need seekable input. If the input is a stream, Betterleaks copies
it to a temporary file with a separate 2 GiB limit per copy. Raw top-level
input does not count as expansion. Copying a decoded stream or nested entry
does not count its bytes twice. Seekable input needs no copy. Strict archive
mode reports incomplete coverage when any of these limits is exceeded.

Betterleaks recognizes supported archive formats by content, even when a filename has
no extension or uses a different one such as `.jar`, `.apk`, `.gem`, or `.crate`.
Brotli has no signature, so Betterleaks requires a `.br` extension.

---

## `url`

Download and scan one HTTP(S) response, without following links in its content:

```sh
betterleaks url https://example.com/config.txt
betterleaks url https://example.com/bundle.zip --max-archive-depth 2
betterleaks url https://example.com/export.txt --max-target-megabytes 20
```

The response is downloaded to a temporary file and scanned through the shared
file and archive handling. Archives are identified by content, including downloads
with no filename extension and redirects to download endpoints. The default
request timeout is five minutes.
`--max-target-megabytes` limits the downloaded response (zero is unlimited);
oversized responses are skipped before scanning, including chunked responses.
Archive recursion follows `--max-archive-depth`. Temporary downloads are removed
on completion or failure. Findings use `resource=url.content`. The `path` is the
URL path without the leading slash, or the hostname for a root URL. The `url`
attribute omits userinfo, query parameters, and fragments.
URL userinfo can supply HTTP Basic authentication. SDK callers can
supply `web.URL.HTTPClient` from `sources/web` for other authentication or
timeout policies.
Archive entries retain the URL attributes, so prefilters can combine `url`,
`resource`, and the full archive entry `path` (for example, `download!secret.txt`).

Like other sources, this command uses the explicitly selected configuration or
embedded defaults. Source fetching uses the network even when credential
validation and analysis are disabled, as they are by default.

---

## `git`

The Git source reads repository objects in process using go-git v5 and
Betterleaks' own object and pack readers. It does not invoke the `git`
executable, hooks, diff or textconv helpers, filters, SSH, or credential helpers.

With no target, `betterleaks git` scans the repository containing the current
directory. By default it scans the history reachable from HEAD and every ref
except `refs/notes/*`, which has a separate `notes` resource. Each commit is
compared with its first parent and added lines are scanned. Merge commits are
walked through all parents but not diffed; `--include=merge-edits` adds the lines
a merge itself changed, and `--include=merges` its whole patch. The latest
`git stash` entry is scanned too, including changes that were not staged. Older
entries exist only in the stash reflog and need `--include=reflogs`. Temporary ref
files and directories ending in `.lock` are ignored.
To scan added lines in staged or uncommitted working-tree changes, use the
[patch workflow](#caller-supplied-patches).

By default, HTTP(S) URL scans fetch branches (`refs/heads/*`), tags (`refs/tags/*`),
and notes (`refs/notes/*`). This also applies to Git history fetched by the `github`,
`gitlab`, and `huggingface` sources. Hosting services also publish refs for pull
requests, merge requests, and other code reviews, such as `refs/pull/*`,
`refs/merge-requests/*`, `refs/changes/*`, and `refs/pr/*`. These refs are excluded
by default, so history reachable only through them is not downloaded or scanned.
Notes are scanned when `--include=notes` is selected.

```sh
betterleaks git .                                # added lines in non-merge commits
betterleaks git . --revision=origin/main..HEAD   # commits not yet on origin/main
betterleaks git . --commit-list-file=commits.txt # only the listed commits
git rev-list main..feature | betterleaks git . --commit-list-file=-
betterleaks git . --include=commit-messages,notes
betterleaks git . --since=2026-01-01 --author='Example <'
betterleaks git https://github.com/owner/repo
```

### Git options

These options belong to the explicit `git` command. Shared detection, output,
validation, and diagnostic flags are also available; see `betterleaks git --help`.

| Option | Default | Effect |
|---|---|---|
| `[repo]` | `.` | Local repository, a path inside it, or an HTTP(S) repository URL. |
| `--token` | Known-host environment variable, if set | Authenticate an HTTPS clone; see [Remote repositories](#remote-repositories). |
| `--clone-ref` | None | Add a fully qualified ref or pattern to the URL fetch; repeatable. |
| `--clone-all-refs` | Off | Fetch all advertised refs under `refs/`; URL scans only. |
| `--revision` | HEAD and all non-note refs | Start at a revision, or select an `A..B` range, from available history. |
| `--commit-list-file` | None | Scan only the full commit IDs listed in a file, or stdin with `-`, without walking their history. |
| `--since`, `--until` | Unbounded | Inclusive committer-date bounds, RFC3339 or `YYYY-MM-DD` (UTC). |
| `--author`, `--committer` | No filter | Go regular expressions over `Name <email>`. |
| `--max-commits` | `0` (unlimited) | Limit selected commits in the history walk. |
| `--include` | No additions | Add resource types; comma-separated or repeated. |
| `--exclude` | No exclusions | Remove resource types; comma-separated or repeated. |
| `--git-max-blob-mib` | `64` | Skip larger blobs with a warning; `0` also selects 64, maximum 4096. |
| `--max-archive-depth` | `8` | Expand nested archives up to this depth; `0` disables expansion. |
| `--allow-external-objects` | Off | Permit Git storage outside the repository's directory. |
| `--platform` | Infer from the fetch remote | Link platform: `github`, `gitlab`, `azuredevops`, `gitea`, `bitbucket`, `unknown` (auto), or `none`. |

### What to fetch

For `git` URL scans, `--clone-ref` adds a fully qualified ref or a pattern with at
most one `*` to the default branches, tags, and notes. Repeat the flag for multiple
refs, and quote patterns to keep the shell from expanding them. Names are kept
unchanged in the clone; short branch names, commit hashes, and `source:destination`
refspecs are not accepted. A missing exact ref is an error; an unmatched pattern
adds nothing. Values are not comma-separated: a comma is part of the ref name.

```sh
# Add all GitHub PR heads, including PRs from forks
betterleaks git https://github.com/owner/repo --clone-ref='refs/pull/*/head'

# Add all GitLab merge-request heads
betterleaks git https://gitlab.com/owner/repo --clone-ref='refs/merge-requests/*/head'

# Fetch every advertised ref, including review and other host-specific refs
betterleaks git https://github.com/owner/repo --clone-all-refs
```

`--clone-all-refs` includes every advertised ref under `refs/`. When both options
are supplied, `--clone-ref` values are checked for valid syntax but otherwise
ignored. Fetching all refs can download substantially more history. It does not
enumerate or clone fork repositories, but review refs in the target repository
can bring in commits from forks. Hidden refs and unreachable objects are not
requested.

Both options require a URL and always produce a temporary bare repository with
full history and no checkout. They control the download; `--revision` and
`--include`/`--exclude` control the scan afterwards. Without a revision, fetched
review history is scanned along with the repository's ordinary history. Notes
still require `--include=notes`. These options fetch Git content, not PR titles,
descriptions, or comments. To scan just one PR, see below. Local scans read the
refs already present and never fetch; clone flags are rejected for local paths.
The `github`, `gitlab`, and `huggingface` commands accept `--clone-all-refs` and
apply it to every repository they clone. `--clone-ref` needs the `git` command,
and implicit targets accept neither flag.

### What to scan

`--include` adds resources to the default and `--exclude` removes them. Both take
comma-separated or repeated values. Unknown names, a name in both lists, and a
selection that leaves nothing to scan are errors.

| Resource | Scans | Default |
|---|---|---|
| `history` | Added lines in each commit's patch | On |
| `merge-edits` | Lines in merge commits that none of their parents has | Off |
| `merges` | Merge commits' patches against their first parent, which include `merge-edits` | Off |
| `commit-messages` | Each commit's full message | Off |
| `notes` | Every version of every note under `refs/notes/*`, including removed notes | Off |
| `tag-messages` | Annotated tag messages | Off |
| `reflogs` | The text of local reflog entries, and the commits they remember, such as ones removed by reset, amend, or rebase | Off |
| `objects` | Every stored blob, whole, once per object | Off |
| `unreachable-objects` | Stored blobs not reachable from HEAD or any ref | Off |

`merge-edits` and `merges` control which history patches are scanned and require
`history`.
`reflogs` adds the commits it remembers to `history` and `commit-messages`,
whichever are on, and always scans the entry text. Entries record each commit's
subject line and URLs passed to `git pull`, credentials included.
Without either, merge commits are still walked through all parents, and their
messages are scanned when `commit-messages` is on.

`merge-edits` finds secrets added by a conflict resolution or slipped into a merge,
like the `++` lines of `git show --cc`, without repeating what the merged branch's
commits already added. `merges` repeats those changes, but shows them as one patch.
That can reveal a secret no single commit adds whole, such as a key built up or
replaced in place over several commits. It also covers merged commits that a
commit list or filter leaves out. Selecting both is the same as `merges`.

`objects` and `unreachable-objects` scan whole blobs, archives included, with
`resource=git.blob` and `git.blob_sha`. A blob has no intrinsic repository path
or commit. Archive entries can still have paths within the archive.
Reflogs and the index don't make a blob reachable. A blob referenced only by
the index or a reflog counts as unreachable. `objects` includes these blobs.

| Goal | Flags |
|---|---|
| History with secrets added in merges | `--include=merge-edits` |
| History with full merge patches | `--include=merges` |
| Only commit messages | `--include=commit-messages --exclude=history` |
| Abandoned local history | `--include=reflogs` |
| All Git resources | `--include=merges,commit-messages,notes,tag-messages,reflogs,objects` |

### Which commits

- `--revision=REV` starts at one revision. `--revision=A..B` scans the commits
  reachable from B but not from A; `A..` means `A..HEAD` and `..B` means `HEAD..B`.
  `A...B` is not supported. This selects commits from available history; it does
  not fetch additional refs. Abbreviated object IDs must identify a unique
  commit or annotated tag that peels to a commit; ambiguous prefixes fail.
  A full object ID naming a blob, tree, or missing object fails even if a branch
  has the same name. Use `refs/heads/NAME` to select such a branch explicitly.
- `--commit-list-file=PATH` scans exactly the full commit IDs in PATH, one per
  line; use `--commit-list-file=-` to read the list from stdin. Surrounding
  whitespace and blank lines are ignored. Duplicate commits are scanned once.
  Earlier commits are not selected automatically. Each selected commit is compared
  with its first parent. Annotated tags select the commits they point to; an ID
  naming a blob, tree, or missing object fails the scan. Empty input scans no
  commits. It cannot be combined with `--revision` or `--include=reflogs`.
  Date and identity filters and `--max-commits` still apply. Merge commits still
  require `--include=merge-edits` or `--include=merges`. Files and stdin are read
  once during execution, with a 256 MiB input limit, including whitespace and duplicate IDs. Oversized
  input fails the scan rather than scanning a partial list. `--max-commits` does
  not reduce how much of the input list is read or validated.
- `--since` and `--until` filter by committer time, in RFC3339 or `YYYY-MM-DD`
  (UTC). A date-only `--until` includes that whole day. Filtering never prunes the
  walk, so backdated commits are still found.
- `--author` and `--committer` are Go regular expressions matched against
  `Name <email>`.
- `--max-commits=N` stops after N commits pass the date and identity filters,
  across all history starting points. The walk prioritizes newer committer dates
  among discovered commits. Parents become available as their children are
  visited, so timestamps out of ancestry order do not produce a global date sort.
- `--include=reflogs` adds the reflogs' commits to whatever `--revision`
  selects. Commits a range excludes stay excluded.
- A path inside a worktree selects the whole repository containing it.
- In a shallow clone, the oldest fetched commits are scanned as if they were root
  commits, as `git log -p` shows them: their whole tree appears as added. For
  exact attribution, fetch full history (`fetch-depth: 0` in GitHub Actions).

The revision or commit list, date, and identity filters combine with AND. Object
scans are not restricted by these filters or `--max-commits`. Notes and tag messages
aren't restricted by `--revision` or `--commit-list-file`; reflog messages aren't
restricted by `--revision`. Date and identity filters apply to note
commits, and `--max-commits` applies separately to each notes ref. Tag and reflog
messages have none of these commit filters.

On URL scans these flags do not reduce the fetch. Branch refs are stored as
`refs/heads/main` (short name `main`), rather than `origin/main`. Use
`--revision=main..feature-branch` for a URL and your local ref names for a local scan.

### Scanning a pull request

For a PR whose source branch exists in the target repository, a URL scan can
select its commits directly. For example, to scan commits on `feature-branch`
that are not reachable from `main`:

```sh
betterleaks git https://github.com/owner/repo --revision=main..feature-branch
```

For a GitHub PR from a fork, add that specific PR ref to the URL fetch and select
its commits with `--revision`. Replace `main` with the PR's base branch and `123`
with its number:

```sh
betterleaks git https://github.com/owner/repo \
  --clone-ref=refs/pull/123/head \
  --revision=main..refs/pull/123/head

# The equivalent for a GitLab merge request
betterleaks git https://gitlab.com/owner/repo \
  --clone-ref=refs/merge-requests/123/head \
  --revision=main..refs/merge-requests/123/head
```

`--clone-ref` adds the PR's history to the download; the range scans only commits
reachable from the PR head but not from `main`. Passing only
`--revision=refs/pull/123/head` does not fetch the PR ref and fails because it is
unavailable. This also works for a GitHub PR whose source branch has been deleted,
provided its PR ref is still advertised. For a local scan, fetch the PR yourself:

```sh
git fetch origin main
git fetch origin refs/pull/123/head:refs/heads/pr-123
betterleaks git . --revision=origin/main..pr-123
```

### Finding metadata

- Patches: `path`, line numbers, `git.sha`, author, committer, and `git.blob_sha`.
- Commit messages: `resource=git.commit_message` with commit metadata. Line
  numbers are relative to the message.
- Notes: `resource=git.note`, `git.notes_ref`, and `git.note_target` (the
  annotated object). `git.sha` and author describe the note edit, not the
  annotated commit.
- Tag messages: `resource=git.tag_message`, `git.tag_sha`, `git.tag_target`,
  tagger, and `git.tag_source_ref`. Only the outermost annotation of a nested tag
  has `git.tag_ref` and a tag link.
- Reflog messages: `resource=git.reflog_message`, `git.reflog_ref`, actor,
  `git.reflog_date`, old and new IDs, and the log file and line. Reftable entries
  name their table and have no line. A reflog actor is who moved the ref, not who
  wrote the commit.

Links are built from the repository's fetch remote. `--platform` accepts
`github`, `gitlab`, `azuredevops`, `gitea` (also for Forgejo), and `bitbucket`;
set it explicitly for self-hosted services. Omit it or use `unknown` to infer
the platform from known public hosts, or use `none` to disable links.
This only controls finding metadata and links, not authentication or fetching.
Links aren't checked over the network, so an unpublished commit can produce a
link that 404s. Findings without a link show
`local only` in terminal output.

### Limits and incomplete scans

Git history scans compare text lines. If a changed file contains a NUL byte
in its first 8,000 bytes and isn't mostly [UTF-16 text](#filesystem-scanning),
Betterleaks checks it for a supported archive and skips the binary diff. Use
`--include=objects` to scan the stored blobs, including binary content, subject
to the configured limits.

- A blob larger than `--git-max-blob-mib` (default 64) is skipped with a
  warning. If rename detection would have to read a blob that large, that
  commit's files aren't paired as renames. A renamed file then scans as an
  addition, which can repeat findings.
- A commit whose tree comparison exceeds 1,000,000 entries, 100,000 changed
  paths, or 16 MiB of path names is skipped with a warning.
- After trimming identical leading and trailing lines, Betterleaks limits a
  diff to one million lines across both versions and a one-minute edit search.
  If either limit is exceeded, it scans the entire remaining section of the new
  file. This can repeat findings for unchanged lines within that section.

Skipped content and damaged archives produce warnings, as in filesystem scans.
The rest of the repository is still scanned, the scan stays complete, and the
exit code depends only on findings. To scan larger blobs, raise
`--git-max-blob-mib` (up to 4096). Missing or corrupt objects and invalid refs
stop the scan and mark it incomplete. `unreachable-objects` holds up to eight
million object IDs to classify reachability; for larger repositories, use
`objects`.

Rename detection can choose different pairings when files have equal similarity
scores. This inherited go-git behavior can change which added lines are scanned
and occasionally change findings between runs.

Local SHA-1 and SHA-256 repositories, with refs stored as files or reftables,
work in the same binary, without build tags. Partial clones missing required
objects are not supported; these produce incomplete scans rather than fetching
missing objects. To scan a partial clone's full history, fetch the missing objects
first (`git backfill --all` on Git 2.54+, or
`git fetch && git fetch --refetch --no-filter`; the plain fetch first ensures
every ref is re-requested) or clone without `--filter`. Config files are limited
to 16 MiB, individual refs to 1 MiB, and ref directory nesting to 128 levels.
The reftables of one Git directory are limited to 256 MiB, and to about 2.5
million refs or reflog entries.
Alternate traversal allows at most 4,096 distinct object directories, including
the primary store. Exceeding these bounds is an error.

When memory mapping is unavailable, pack and index reads share a pool of at
most 64 open files across the repository and its alternates. Files are reopened
as needed; reopening a replaced or modified file causes an incomplete scan.

### Storage outside the repository

A `.git` file, `commondir`, symlinked `objects` directory, or
`objects/info/alternates` can point at Git storage
anywhere on disk. Git can also name object directories through
`GIT_OBJECT_DIRECTORY` and `GIT_ALTERNATE_OBJECT_DIRECTORIES`, which a
`receive-pack` quarantine uses. Betterleaks reads them like alternates, before
the `objects/info/alternates` entries. By default Betterleaks refuses storage
outside the repository's directory, so a crafted repository cannot make it read,
and report the secrets of, another repository on the same machine. Linked
worktrees created with `git worktree add` are allowed because their main
repository registers them.
Shared refs come from the common Git directory; `refs/bisect`, `refs/rewritten`,
and `refs/worktree` come from the selected worktree. Default history and
`unreachable-objects` reachability also include the main repository's `HEAD` and
every registered linked worktree's `HEAD` (including detached worktree `HEAD`s).
Reflog scanning includes the journals of all registered worktrees.
When `extensions.worktreeConfig` is enabled, worktree remote and branch
settings override individual shared settings. Unspecified settings are retained,
and URL rewrite rules are applied after merging.

Repositories cloned with `--shared` or `--reference`, repositories with a
symlinked `.git/objects` directory outside the repository (such as Android
`repo` checkouts), submodule checkouts scanned directly, and directories named
by the object-directory environment variables need `--allow-external-objects`.
Relative alternates are not supported.

Symlinks inside Git storage must stay inside it, and storage files must be
regular files, even with `--allow-external-objects`. A FIFO or device stops the
scan instead of blocking it.

### Remote repositories

HTTP(S) repositories are fetched in Go into a temporary bare repository, with no
checkout or submodules, and removed after scanning. `--token` supplies HTTPS basic
authentication; for github.com, gitlab.com, and huggingface.co the token can also
come from `GITHUB_TOKEN`, `GITLAB_TOKEN`, or `HUGGINGFACE_TOKEN`/`HF_TOKEN`.
Tokens are never inferred for other hosts. URLs with credentials, queries, or
fragments are rejected, and SSH is not supported. The GitHub, GitLab, and Hugging
Face sources clone and scan repositories the same way.
HTTP(S) cloning currently supports SHA-1 repositories. Scan an existing local
clone for SHA-256 repositories.

Fetched packs are indexed as they download, without limiting pack size,
object count, or object size: plain objects of any size are streamed. Objects
stored as deltas are then rebuilt in parallel, one delta chain per worker,
keeping up to 1 GiB of chains in memory and rebuilding older links when needed.
Index metadata grows with the object count, about 52 bytes per object. Structural
limits reject delta chains longer than 4,096 links (Git writes at most 4,095), and
delta bases or results over 4 GiB (Git deltifies only objects under
`core.bigFileThreshold`, 512 MiB by default). A corrupt pack, a response missing
a requested pack, or cancellation aborts the fetch and removes its temporary
files. `--git-max-blob-mib` applies to scanning, not fetching.

### SDK

```go
history := &gogit.Source{RepoPath: "."}
pullRequest := &gogit.Source{RepoPath: ".", Revision: "origin/main..HEAD"}
remote := &gogit.Source{URL: "https://github.com/owner/repo"}
remotePR := &gogit.Source{
    URL:       "https://github.com/owner/repo",
    CloneRefs: []string{"refs/pull/123/head"},
    Revision:  "main..refs/pull/123/head",
}
```

Set exactly one of `RepoPath` or `URL`; an empty `Source` is invalid. With an
empty `Revision`, history starts at HEAD and all non-note refs.
`Include`/`Exclude` use the CLI's resource names. `CloneRefs` and `CloneAllRefs`
correspond to the URL-only clone flags. Supply `Token` explicitly for an
authenticated URL; the SDK does not infer environment tokens.
Platform types and constants come from
`github.com/betterleaks/betterleaks/v2/scm`. For example, set
`Platform: scm.NoPlatform` to disable finding links.

| CLI option | `gogit.Source` field | SDK behavior |
|---|---|---|
| `--commit-list-file` | `Commits` | Full commit IDs; `nil` uses `Revision`, and an empty slice selects no commits. |
| `--author`, `--committer` | `Author`, `Committer` | Go regular expressions over `Name <email>`. |
| `--max-commits` | `MaxCount` | `0` is unlimited. |
| `--since`, `--until` | `Since`, `Until` | Inclusive `*time.Time` bounds; callers parse dates and choose any end-of-day adjustment. |
| `--git-max-blob-mib` | `MaxBlobBytes` | Bytes, not MiB; `0` selects 64 MiB. |
| `--max-archive-depth` | `MaxArchiveDepth` | `0` disables expansion; set `8` to match the CLI default. |
| `--allow-external-objects` | `AllowExternalObjects` | Off by default. |
| `--platform` | `Platform` | An `scm.Platform` value; `scm.NoPlatform` disables links. |

Skipped content is logged as a warning on `Logger`, and the scan continues.
Storage outside the repository fails with `gogit.ErrExternalStore` unless
`AllowExternalObjects` is set. The SDK additionally exposes `Workers` (default
`min(GOMAXPROCS, 16)`, maximum 16) and `CacheMiB` (default repository-aware
24–224 MiB, maximum 4096). `DiskCacheMiB` is deprecated and ignored (retained
for Go SDK compatibility; `Validate` still checks `0..4096`).
These tuning fields have no CLI flags. `RemoteURL` overrides the fetch
remote used for finding links. Don't change a Source while it is scanning.

`CommitParents(ctx, rev)` returns a commit's parent object IDs, first parent
first. A root commit has none and a merge has more than one, so a pre-receive
hook can skip merges in-process instead of running `git rev-list --parents -n 1`.
`rev` names a single commit (an object ID, ref, tag, or a bounded `^`/`~`
suffix), not a range, and message-search suffixes are rejected because resolving
them would walk history. Reading the resolved commit's parents does not. It
reads objects under the same confinement as a scan (a quarantine named by
`GIT_OBJECT_DIRECTORY` needs `AllowExternalObjects`) and requires a local
`RepoPath`.

For a complete program that applies the configuration's source prefilter and
reports warnings, see [`examples/git.go`](../examples/git.go).

### Caller-supplied patches

For anything the Git source doesn't select, such as staged changes or a
pre-receive hook, produce a patch with Git and pipe it to `stdin --git-diff`.
Betterleaks parses the stream and runs nothing itself:

```sh
set -o pipefail

# Staged additions, including an initial commit
git diff --cached --no-ext-diff --no-textconv --no-color --src-prefix=a/ --dst-prefix=b/ |
  betterleaks stdin --git-diff --redact

# Unstaged additions to tracked files
git diff --no-ext-diff --no-textconv --no-color --src-prefix=a/ --dst-prefix=b/ |
  betterleaks stdin --git-diff

# Any history selection your Git supports
git log -p --all --since='90 days ago' --diff-merges=first-parent --format=medium --no-abbrev-commit \
  --no-ext-diff --no-textconv --no-color --src-prefix=a/ --dst-prefix=b/ |
  betterleaks stdin --git-diff
```

Each flag matters:

- `--no-ext-diff` and `--no-textconv` keep Git from running diff helpers that
  repository configuration selects.
- `--no-color` is needed even when piping, because configuration can force color.
- The fixed prefixes keep file paths intact under settings like `diff.noprefix`.
- For `git log`, `--diff-merges=first-parent` supplies supported merge patches;
  `--format=medium --no-abbrev-commit` supplies the commit metadata the parser reads.
- `pipefail` makes a failed Git command fail the pipeline instead of looking like
  an empty, clean scan.

Removed and context lines and commit messages aren't scanned. Binary patches
don't contain file bytes and are skipped. Combined merge patches are rejected;
use `--diff-merges=first-parent` or `--diff-merges=separate`. SDK callers can use
`gitpatch.GitDiff{Content: reader}` from `sources/gitpatch`.

A pre-receive hook scans the commits being pushed. Git quarantines them until
the hook accepts the push, and `git log` inside the hook can read them:

```sh
#!/usr/bin/env bash
set -euo pipefail
while read -r old new ref; do
  [[ $new =~ ^0+$ ]] && continue                   # deleted ref
  if [[ $old =~ ^0+$ ]]; then
    range=("$new" --not --all)                      # new ref: commits on no existing ref
  else
    range=("$old..$new")
  fi
  git log -p --diff-merges=first-parent --format=medium --no-abbrev-commit \
    --no-ext-diff --no-textconv --no-color --src-prefix=a/ --dst-prefix=b/ "${range[@]}"
done | betterleaks stdin --git-diff --redact
```

The SDK can instead read the quarantine in-process, without invoking Git: within
the hook, `GIT_OBJECT_DIRECTORY` and `GIT_ALTERNATE_OBJECT_DIRECTORIES` name the
quarantine objects, and a `gogit.Source` with `AllowExternalObjects` reads them.
`Revision` takes a single revision or an `old..new` range, so scan a ref update
as `old..new`; add `Include: []string{"merges"}` to scan merge patches, matching
`--diff-merges=first-parent`, or `"merge-edits"` for conflict resolutions alone:

```go
// old, new, ref come from a line of the pre-receive stdin.
src := &gogit.Source{
    RepoPath:             ".",
    Revision:             old + ".." + new, // an existing-ref update
    Include:              []string{"merges"},
    AllowExternalObjects: true,
}
```

Deleted refs (`new` all zeros) have nothing to scan. A created ref (`old` all
zeros) has no `old` to bound the range; `Revision` cannot exclude every existing
ref, so scan the new tip (`Revision: new`) or use the `stdin --git-diff` loop
above, whose `--not --all` selects only commits on no existing ref.

---

## `github`

`github` scans Git history by default for a repository, user, or organization
URL. Use `--include` to add API resources and `--exclude=repos` to skip Git
history. Select comments and workflow artifacts separately, for example
`--include=prs,pr-comments`. A [single resource URL](#single-github-resource)
includes its associated comments, artifacts, or assets by default.

Add `--include=forks` to scan forked repositories, even when you name a fork
directly. `prs` and `pr-comments` select API text. For PR Git history,
`--clone-all-refs` adds every advertised ref, including `refs/pull/*`, to each
repository's clone. To scan one PR's commits, use
[`git --clone-ref` with `--revision`](#scanning-a-pull-request).
Use `--since` and `--until` to filter API listings. For issues and PRs, the
creation time must be on or after `--since` and before `--until`. Date-only
values mean midnight UTC. Actions uses whole dates for workflow runs. Git
history is unaffected.

Set `GITHUB_TOKEN` or pass `--token` for private repositories, owner enumeration,
and API resources. A single public repository's Git history needs no token.

### Resource types

| Type | Description |
| :--- | :--- |
| `repos` | Git repository history (default) |
| `forks` | Include forked repositories |
| `prs` | Pull request titles and descriptions |
| `pr-comments` | Pull request comments and review threads |
| `issues` | Issue titles and descriptions |
| `issue-comments` | Comments on issues |
| `actions` | Action run console output |
| `action-artifacts` | Workflow artifacts (use with `actions`) |
| `discussions` | Discussion threads and replies |
| `releases` | Release names and descriptions |
| `release-assets` | Downloadable release assets and source archives (auto-included with `releases`) |
| `gists` | Gist file contents (all public gists for user targets, or one gist URL) |

### Target selection

```sh
# scan a repo's git history
betterleaks github https://github.com/betterleaks/betterleaks

# scan non-fork repositories under an org
betterleaks github https://github.com/my-company

# scan non-fork repositories under a user
betterleaks github https://github.com/octocat

# include forks and skip repositories matching either glob
betterleaks github \
	--include=forks \
	--exclude-repo 'my-company/*-archive' \
	--exclude-repo 'my-company/playground-*' \
	https://github.com/my-company

# skip repo git history, scan only API resources
betterleaks github \
	--include=issues,prs,issue-comments,pr-comments \
	--exclude=repos \
	https://github.com/my-company
```

### Issues, PRs, comments

```sh
betterleaks github \
	--include=issues,prs,issue-comments,pr-comments \
	--since 2026-01-01 \
	https://github.com/my-company/backend

betterleaks github \
	--include=issues,prs,issue-comments \
	--since 2026-01-01 \
	--until 2026-04-01 \
	https://github.com/my-company
```

### Actions

```sh
# workflow logs
betterleaks github \
	--include=actions \
	https://github.com/my-company/backend

# only one workflow, recent runs only
betterleaks github \
	--include=actions \
	--actions-workflow ci.yml \
	--since 2026-01-01 \
	https://github.com/my-company/backend

# include workflow artifacts
betterleaks github \
	--include=actions,action-artifacts \
	https://github.com/my-company/backend
```

### Discussions, releases, gists

```sh
# discussions (comments included automatically)
betterleaks github \
	--include=discussions \
	https://github.com/my-company/backend

# releases and release assets
betterleaks github \
	--include=releases \
	https://github.com/my-company/backend

# releases, but skip downloadable assets
betterleaks github \
	--include=releases \
	--exclude=release-assets \
	https://github.com/my-company/backend

# user gists only
betterleaks github \
	--include=gists \
	--exclude=repos \
	https://github.com/octocat
```

### Single GitHub resource

```sh
# pull request
betterleaks github https://github.com/my-company/backend/pull/1234

# issue
betterleaks github https://github.com/my-company/backend/issues/99

# discussion
betterleaks github https://github.com/my-company/backend/discussions/45

# release tag
betterleaks github https://github.com/my-company/backend/releases/tag/v1.2.3

# actions run
betterleaks github https://github.com/my-company/backend/actions/runs/123456789

# gist
betterleaks github https://gist.github.com/octocat/aaaaaaaaaaaaaaaaaaaa
```

### GitHub Enterprise

```sh
betterleaks github https://github.example.com/platform-team
```

---

## `gitlab`

`gitlab` scans Git history by default for a project, group, or user URL.
Use `--include` to add API resources and `--exclude=repos` to skip Git history.
Select comments separately, for example `--include=mrs,mr-comments`.
A [single resource URL](#single-gitlab-resource) includes its associated
comments, artifacts, or assets by default.

Add `--include=forks` to scan forked projects, even when you name a fork
directly. `mrs` and `mr-comments` select API text. For merge-request Git history,
`--clone-all-refs` adds every advertised ref, including `refs/merge-requests/*`,
to each project's clone. To scan one MR's commits, use
[`git --clone-ref` with `--revision`](#scanning-a-pull-request).
Use `--since` and `--until` to filter API listings. For issues and MRs, the
creation time must be on or after `--since` and before `--until`. Date-only
values mean midnight UTC. Git history is unaffected.

Set `GITLAB_TOKEN` or pass `--token`. The `gitlab` command uses the API to resolve
project, group, and user URLs. To scan just the history of a public project
without a token, use `betterleaks git https://gitlab.com/my-company/backend.git`.

### Resource types

| Type | Description |
| :--- | :--- |
| `repos` | Git repository history (default) |
| `forks` | Include forked projects |
| `mrs` | Merge request titles and descriptions |
| `mr-comments` | Comments on merge requests |
| `issues` | Issue titles and descriptions |
| `issue-comments` | Comments on issues |
| `snippets` | Project snippet contents |
| `releases` | Release descriptions |
| `release-assets` | Downloadable release assets and source archives (auto-included with `releases`) |
| `ci-jobs` | CI job logs |
| `ci-artifacts` | CI job artifacts (auto-included with `ci-jobs`) |

### Target selection

```sh
# scan a project's git history
betterleaks gitlab https://gitlab.com/my-company/backend

# scan non-fork projects under a group, including subgroups by default
betterleaks gitlab https://gitlab.com/my-company

# scan a group without recursing into subgroups
betterleaks gitlab \
	--include-subgroups=false \
	https://gitlab.com/my-company

# enumerate every group visible to the token
betterleaks gitlab \
	--all-groups \
	https://gitlab.com/

# include forks and skip projects matching either glob
betterleaks gitlab \
	--include=forks \
	--exclude-repo 'my-company/*-archive' \
	--exclude-repo 'my-company/playground-*' \
	https://gitlab.com/my-company

# skip repo git history, scan only API resources
betterleaks gitlab \
	--include=issues,mrs,issue-comments,mr-comments \
	--exclude=repos \
	https://gitlab.com/my-company
```

### Issues, MRs, comments

```sh
betterleaks gitlab \
	--include=issues,mrs,issue-comments,mr-comments \
	--since 2026-01-01 \
	https://gitlab.com/my-company/backend

betterleaks gitlab \
	--include=issues,mrs,issue-comments \
	--since 2026-01-01 \
	--until 2026-04-01 \
	https://gitlab.com/my-company
```

### Releases, snippets, CI

```sh
# snippets
betterleaks gitlab \
	--include=snippets \
	https://gitlab.com/my-company/backend

# releases and release assets
betterleaks gitlab \
	--include=releases \
	https://gitlab.com/my-company/backend

# releases, but skip downloadable assets
betterleaks gitlab \
	--include=releases \
	--exclude=release-assets \
	https://gitlab.com/my-company/backend

# CI job logs without artifacts
betterleaks gitlab \
	--include=ci-jobs \
	--exclude=ci-artifacts \
	https://gitlab.com/my-company/backend

# CI job logs and artifacts
betterleaks gitlab \
	--include=ci-jobs \
	https://gitlab.com/my-company/backend
```

### Single GitLab resource

```sh
# merge request
betterleaks gitlab https://gitlab.com/my-company/backend/-/merge_requests/1234

# issue
betterleaks gitlab https://gitlab.com/my-company/backend/-/issues/99

# snippet
betterleaks gitlab https://gitlab.com/my-company/backend/-/snippets/55

# release tag
betterleaks gitlab https://gitlab.com/my-company/backend/-/releases/v1.2.3

# pipeline
betterleaks gitlab https://gitlab.com/my-company/backend/-/pipelines/123456789

# job
betterleaks gitlab https://gitlab.com/my-company/backend/-/jobs/987654321
```

### Self-managed GitLab

```sh
betterleaks gitlab \
	--base-url=https://gitlab.example.com/ \
	https://gitlab.example.com/platform-team/backend
```

---

## `huggingface`

`huggingface` (or `hf`) takes a Hugging Face owner, repository, or Storage
Bucket URL. Owner and repository targets scan model, dataset, and Space Git
history by default. Use `--include` to add community resources or buckets,
and `--exclude` to skip resource types.

`--include=prs` scans community PR comments; it does not fetch PR Git refs.
`--clone-all-refs` adds every advertised ref, including `refs/pr/*`, to each
repository's clone. To add specific refs, use the [`git` command](#what-to-fetch).

For resources that require authentication, Betterleaks checks `--token` first,
then `HUGGINGFACE_TOKEN`, then `HF_TOKEN`.

### Resource types

| Type | Description |
| :--- | :--- |
| `repos` | Model, dataset, and Space git repository history (default for owner/repo targets) |
| `discussions` | Hugging Face discussion comments |
| `prs` | Hugging Face pull request comments |
| `buckets` | Hugging Face Storage Bucket object contents (default for bucket targets) |

### Target selection

```sh
# scan all models, datasets, and Spaces for an owner
betterleaks hf https://huggingface.co/my-company

# scan a model repository
betterleaks hf https://huggingface.co/my-company/model-name

# scan a dataset repository
betterleaks hf https://huggingface.co/datasets/my-company/dataset-name

# scan a Space repository
betterleaks hf https://huggingface.co/spaces/my-company/space-name

# include discussions and PR comments
betterleaks hf \
	--include=discussions,prs \
	https://huggingface.co/my-company/model-name

# skip repo git history, scan only community content
betterleaks hf \
	--include=discussions,prs \
	--exclude=repos \
	https://huggingface.co/my-company/model-name

# exclude repos or buckets by owner/name glob
betterleaks hf \
	--exclude-repo 'my-company/test-*' \
	https://huggingface.co/my-company
```

### Storage Buckets

Use `hf` for Hugging Face Storage Buckets. Both web URLs and `hf://` paths work.
The default object size limit is 250 MiB. `--max-bucket-object-size` accepts
bytes or sizes such as `1GB` and `1GiB`. Zero selects the default.

```sh
# scan a bucket or bucket prefix
betterleaks hf hf://buckets/my-company/logs/prod/

betterleaks hf https://huggingface.co/buckets/my-company/logs/prod/

# include buckets when scanning an owner
betterleaks hf \
	--include=buckets \
	https://huggingface.co/my-company

# skip bucket objects above a custom size
betterleaks hf \
	--max-bucket-object-size=1GiB \
	hf://buckets/my-company/logs/

# scan archives inside bucket objects
betterleaks hf \
	--max-archive-depth=2 \
	hf://buckets/my-company/artifacts/
```

Bucket objects larger than 1 GiB log a warning before download when they are not skipped by `--max-bucket-object-size`.

---

## `s3`

`s3` takes one URL identifying a bucket or a glob of buckets. It supports
AWS S3 and compatible endpoints such as Cloudflare R2 and MinIO.

### Choosing a URL form

- For one AWS bucket, a regional HTTPS URL avoids an extra request. With
  `s3://` or an AWS URL that omits the region, Betterleaks sends a `HEAD`
  request to read `x-amz-bucket-region` unless you supply `--region`.
- For Cloudflare R2, use the account endpoint. The signing region defaults to `auto`.
- For other endpoints, use a path-style URL (`https://host/bucket/prefix`)
  and pass `--region`. Plain HTTP is also supported for local testing.

### URL forms

| URL | What it scans |
| :--- | :--- |
| `https://my-bucket.s3.us-west-2.amazonaws.com/prefix/` | One AWS bucket, optionally narrowed by key prefix |
| `https://s3.us-east-1.amazonaws.com/my-bucket/` | AWS path-style |
| `s3://my-bucket/prefix/` | AWS shorthand (region auto-probed) |
| `https://<bucket>.<account>.r2.cloudflarestorage.com/` | One Cloudflare R2 bucket |
| `https://<account>.r2.cloudflarestorage.com/<bucket>/` | R2 path-style |
| `http://localhost:9000/my-bucket/` | MinIO or other generic endpoint (needs `--region`) |
| `'https://s3.us-east-1.amazonaws.com/*'` | Enumerate all buckets in the AWS account |
| `'https://s3.us-east-1.amazonaws.com/prod-*/logs/'` | Enumerate buckets matching `prod-*`, scan only the `logs/` prefix in each |
| `'https://<account>.r2.cloudflarestorage.com/*'` | Enumerate all R2 buckets in the account |
| `'http://localhost:9000/*'` | Enumerate all buckets at the MinIO endpoint |

Quote any URL containing `*` so your shell doesn't expand it.

### Authentication

Set `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` in the environment. Add
`AWS_SESSION_TOKEN` for temporary credentials. A complete pair of `--access-key`
and `--secret-key` flags takes precedence over the environment. When using
flags, pass the session token with `--session-token` too. Betterleaks does
not load `~/.aws/credentials`. Use `--anonymous` to ignore both flags and
environment credentials and send unsigned requests.

```sh
# AWS with credentials already in the environment
betterleaks s3 https://my-bucket.s3.us-east-1.amazonaws.com/

# The bucket must allow anonymous listing and object reads
betterleaks s3 --anonymous https://my-public-bucket.s3.us-east-1.amazonaws.com/

# Supply R2 credentials for this command only
AWS_ACCESS_KEY_ID="$R2_ACCESS_KEY_ID" AWS_SECRET_ACCESS_KEY="$R2_SECRET_ACCESS_KEY" \
  AWS_SESSION_TOKEN="" betterleaks s3 https://my-bucket.acct123.r2.cloudflarestorage.com/

# Local MinIO with its credentials in the AWS environment variables
betterleaks s3 --region=us-east-1 http://localhost:9000/my-bucket/
```

### Enumeration

To list buckets and scan each match, put a glob in the bucket position of an
`s3://` or path-style URL. The rest of the path is a literal key prefix.
For AWS, Betterleaks probes the region of each matched bucket, even when
the listing endpoint specifies a region.

```sh
# every AWS bucket (requires s3:ListAllMyBuckets on the credentials)
betterleaks s3 'https://s3.us-east-1.amazonaws.com/*'

# AWS buckets matching a prefix
betterleaks s3 'https://s3.us-east-1.amazonaws.com/prod-*'

# common key prefix across many buckets
betterleaks s3 'https://s3.us-east-1.amazonaws.com/prod-*/logs/'

# every R2 bucket in an account (requires an admin-scoped R2 API token)
betterleaks s3 'https://acct123.r2.cloudflarestorage.com/*'
```

Enumeration requires permission to call `ListBuckets`. If that call fails, the
scan stops. Use a single-bucket URL for bucket-scoped credentials. After listing,
Betterleaks logs errors for individual buckets or objects and continues scanning
the rest. Check the logs for skipped content.

### Object filters and limits

`--max-object-size` accepts bytes or sizes such as `1GB` and `1GiB`.
Setting it to zero restores the default 250 MiB limit.

```sh
# raise the per-object size cap
betterleaks s3 --max-object-size=1GiB https://my-bucket.s3.us-east-1.amazonaws.com/

# scan inside archives (.zip, .tar.gz, ...) in S3 objects
betterleaks s3 --max-archive-depth=2 https://my-bucket.s3.us-east-1.amazonaws.com/

# limit detection concurrency; object downloads remain independently bounded
betterleaks s3 -j 4 https://my-bucket.s3.us-east-1.amazonaws.com/
```

Objects in `GLACIER`, `GLACIER_IR`, and `DEEP_ARCHIVE` storage classes are skipped before fetching, as are empty objects and directory markers (`key/`).

---

## `container`

Scan Docker and OCI images without running them. `docker` is an alias for
`container`. Use an explicit command; automatic source selection does not infer
container images from registry references or saved archives.

### Registry images and authentication

```sh
# Public image; ignore saved credentials
betterleaks container ubuntu:24.04 --anonymous

# Private image with credentials stored directly in the Docker config
docker login ghcr.io
betterleaks container ghcr.io/example/app:latest

# Select a platform instead of scanning every platform
betterleaks container ubuntu:24.04 --platform linux/arm64

# Multiple images; platform selections are also repeatable
betterleaks container example/api:v1 example/worker:v1 \
  --platform linux/amd64 --platform linux/arm64
```

Without `--daemon`, an image reference selects a registry even if a local copy
exists. Registry scans work without a running Docker daemon. Use `--anonymous`
to skip authentication for public images. For private images, Betterleaks
looks for credentials in the first existing file in this order.

1. `$DOCKER_CONFIG/config.json` (or `~/.docker/config.json`)
2. `$REGISTRY_AUTH_FILE`
3. `$XDG_RUNTIME_DIR/containers/auth.json`
4. `$XDG_CONFIG_HOME/containers/auth.json` (or `~/.config/containers/auth.json`)

Basic credentials, identity tokens, registry tokens, and Docker Hub's legacy
`https://index.docker.io/v1/` key are supported. Legacy HTTP(S) registry URL keys
with API paths are matched by exact host and port, after exact credential keys.

Docker can use an external credential helper instead of keeping credentials in
the `auths` section of its `config.json`. Two JSON settings select that helper:

- `credsStore`: the default helper for registries without an override.
- `credHelpers`: a map from registry names to helpers, overriding the default.

For example, this Docker configuration selects `docker-credential-pass` for
`ghcr.io` and `docker-credential-desktop` for other registries:

```json
{
  "credsStore": "desktop",
  "credHelpers": { "ghcr.io": "pass" }
}
```

These are Docker configuration keys, not Betterleaks flags; the corresponding
helper programs must already be installed. Credential-helper execution is
disabled by default in Betterleaks. In that mode, nonempty file credentials take
precedence over helper settings; a helper-only configuration
returns an explicit error. To allow your configured helpers:

```sh
betterleaks container ghcr.io/example/private:latest --credential-helpers
```

With this opt-in, Betterleaks uses the registry-specific helper if configured,
otherwise the default helper. A selected helper takes precedence over credentials
stored directly in the file. Betterleaks executes
`docker-credential-<configured-suffix> get` directly, without a shell,
and supplies the registry on stdin. It uses `PATH` to locate the configured
helper; the flag does not accept a command or executable path. Only enable it
for helper configuration and executables you trust. Helpers have a 30-second
timeout (or the caller's earlier deadline) and a 1 MiB response limit. Helper
stdout/stderr are not included in failure diagnostics. The standard
credentials-not-found response permits anonymous registry access.

`--anonymous` bypasses all credential lookup, even when `--credential-helpers`
is also supplied. Local daemon exports, saved archives and layouts do not use
registry helpers. Library callers can set `CredentialHelpers: true` for the
same behavior, or explicitly provide a `Keychain` for other credential
providers; that caller-supplied code controls its own execution and timeouts. Use
`--plain-http` only for registries served over HTTP; it does not disable HTTPS
certificate verification. Tags and digest-pinned references are supported.

### Local images and saved archives

```sh
# Image in the local Docker daemon, using its API socket
betterleaks container --daemon docker wasilibs-build:latest

# Image in the local Podman image store
betterleaks container --daemon podman wasilibs-build:latest

# Explicit endpoint, including a rootless engine or a forwarded VM socket
betterleaks container --daemon podman \
  --daemon-host "unix://$XDG_RUNTIME_DIR/podman/podman.sock" wasilibs-build:latest

# Docker save archive
docker image save wasilibs-build:latest -o image.tar
betterleaks container --archive image.tar

# Compressed Docker/OCI archives and OCI layout directories
betterleaks container --archive image.tar.gz --archive second-image.tar.zst
betterleaks container --oci-layout ./image-layout
```

`--daemon` requires an explicit `docker` or `podman` value and access to its
running API service. Neither executable is required or invoked. Betterleaks
requests `GET /images/{name}/get`, then feeds the response into the existing
Docker/OCI archive reader. It never pulls a missing image or starts the engine.
Docker documents this [image export endpoint](https://docs.docker.com/reference/api/engine/version/v1.51/);
Podman supplies a [Docker-compatible API service](https://docs.podman.io/en/latest/markdown/podman-system-service.1.html).

`--daemon-host` overrides saved connection profiles and environment settings,
including Docker TLS settings. Supported schemes are `unix://`, `tcp://`,
`http://`, `https://`, and local Windows `npipe:////./pipe/name` endpoints.
Explicit `tcp://` uses HTTP; explicit `https://` verifies the server with system
roots. SDK callers can supply custom TLS through `DaemonTransport`.

Docker connection selection follows this order:

1. `--daemon-host`.
2. `DOCKER_CONTEXT` (a context **name**, not a socket address).
3. `DOCKER_HOST`.
4. The saved `currentContext` in `$DOCKER_CONFIG/config.json` (default
   `~/.docker/config.json`).
5. The default local socket: `unix:///var/run/docker.sock`, or
   `npipe:////./pipe/docker_engine` on Windows.

Named Docker contexts load their engine endpoint and CA/client certificates
from Docker's context store. They do not inherit Docker TLS environment settings.
The special `default` context uses `DOCKER_HOST` and Docker TLS environment
settings. For that connection, `DOCKER_TLS_VERIFY` enables verified TLS;
`DOCKER_TLS` alone enables TLS **without server certificate verification**, as
in Docker. Both variables are enabled by any nonempty value, including `0`.
`DOCKER_CERT_PATH` selects the directory containing `ca.pem`, `cert.pem`, and
`key.pem`; otherwise the Docker configuration directory is used. Without TLS
flags, an `https://` host enables verified TLS and loads those certificates.
Setting the certificate directory alone does not enable TLS. Without a host,
enabled TLS selects `tcp://localhost:2376`. Incomplete or invalid certificate files fail the
scan instead of falling back to plaintext. Context `SkipTLSVerify` is honored.

```sh
DOCKER_CONTEXT=desktop-linux betterleaks container --daemon docker myimage:latest
DOCKER_HOST=tcp://engine.example:2376 DOCKER_TLS_VERIFY=1 \
  DOCKER_CERT_PATH="$HOME/engine-certs" betterleaks container --daemon docker myimage:latest
```

Podman uses `--daemon-host`, then `CONTAINER_CONNECTION`, then `CONTAINER_HOST`,
then the default saved connection in `podman-connections.json`. The file is read
from `$XDG_CONFIG_HOME/containers` (default `~/.config/containers`), or
`PODMAN_CONNECTIONS_CONF`. Connections defined only in `containers.conf`, and
Podman connection-specific TLS certificate files, require an explicit endpoint
(and an SDK `DaemonTransport` for custom TLS). Without a saved connection, Linux
uses `$XDG_RUNTIME_DIR/podman/podman.sock`; root without `XDG_RUNTIME_DIR` uses
`/run/podman/podman.sock`. Other platforms require a configured endpoint.

SSH profiles produce an actionable error. Betterleaks does not launch SSH or
interpret SSH proxy commands. For Podman machines, supply a Unix socket forwarded
from the VM. Podman socket activation must be configured separately.
The source does not search for engine sockets, follow HTTP redirects, use
environment HTTP proxies for the engine connection, or fall back to a CLI.
The built-in engine transport waits up to 30 seconds for response headers.
The export body has no total timeout; library callers can set a context deadline
to limit the complete scan. A custom `DaemonTransport` controls its own header
timeout.
Omitting `--daemon` selects registry scanning for image references. Archive and
layout inputs need neither a container runtime nor registry credentials. Every
image in an archive is scanned. Use `docker save` or `podman save` to retain
layers and build metadata; `docker export` and `podman export` omit image history.

Remote layers are streamed. Outer image archives and daemon exports are unpacked
into a private temporary directory, removed on completion or failure. Nested
archives may also use temporary storage. Original images and input archives are
left in place.

Docker-format archives may contain Podman's legacy `layer.tar` links. These are
resolved only to regular files within the archive, without creating filesystem
links. Escaping, missing, cyclic, or conflicting targets fail the scan; chains
are limited to 32 links and total alias-path text to 64 MiB. Other outer-archive
links are unsupported.

### Coverage and reports

By default, scans traverse all platforms and historical layers, including file
versions that later layers deleted or replaced. They also scan image config
(including environment variables and labels), build history, manifest/index
metadata, tar metadata, and artifact payloads reached through the image index.
Platform filters accept `os/architecture[/variant]`; attestations marked
`unknown/unknown` remain in scope.

Findings carry container attributes for the image, platform, layer index,
available digests, and whether a historical path is visible, overwritten,
deleted, or unknown. Common detection, validation, analysis, redaction, and
output flags apply:

```sh
# Redacted JSON report
betterleaks container example/app:latest --redact --output image.json

# Validate detected credentials and emit redacted JSONL
betterleaks container example/app:latest --validate --redact --jsonl

# Show resolution, platform selection, and periodic layer progress
betterleaks container example/app:latest --log-level=debug
```

Debug progress reports stored layer bytes read, usually compressed. The final
scanned-byte total measures detector input after exclusions and archive
expansion; these numbers need not match. Default prefilters still exclude paths
such as Python libraries and `node_modules`. To include those paths, export a
standalone configuration and replace its top-level `prefilter` expression with
`false`:

```sh
betterleaks config show > exhaustive.toml
# Edit the top-level prefilter in exhaustive.toml to: prefilter = 'false'
betterleaks container example/app:latest --config exhaustive.toml
```

Extending the default configuration adds prefilters; it cannot remove the
inherited exclusions. Detection rules and finding filters still apply.

Filesystem layers support uncompressed tar, gzip, and zstd. Outer Docker/OCI
archives also support bzip2 and xz compression. Nested archives use the normal
file source's format detection. Missing blobs, unsupported encryption, and
legacy Docker schema-1 manifests produce incomplete scans.

An image scan does not inspect running containers' writable layers, mounted
volumes, runtime-injected environment variables, or build stages absent from the
image. Registry enumeration and OCI referrers discovery are outside its scope.

### Container provenance

`location.path` is the absolute container path, with `!` separating nested
archive members, for example `/app/bundle.zip!.env`. Metadata uses virtual paths
such as `@config`, `@history/0`, `@manifest`, and `@index`. Escaped JSON strings
also receive a decoded representation with a `#decoded` suffix; coordinates
refer to the indicated representation.

Look in each finding's `attributes` map for image and layer details. All values
are strings.

| Attribute | Meaning |
| :--- | :--- |
| `container.image`, `container.platform` | Image and platform that produced the finding. |
| `container.digest`, `container.index_digest`, `container.config_digest` | Digests of the current manifest or index, the enclosing index, and the image configuration, when available. |
| `container.tags` | Docker save repository tags encoded as a JSON array in a string. |
| `container.layer_index` | Zero-based layer number, starting at the base layer. |
| `container.layer_digest`, `container.diff_id` | Digest of the stored layer blob and digest of the uncompressed layer, when available. |
| `container.media_type` | Media type of the layer. |
| `container.history_index` | Zero-based position in the image history, including entries that created no filesystem layer. |
| `container.representation` | `json` for original metadata or `decoded` for decoded strings. |
| `container.path_state` | Whether this file occurrence is `visible`, `overwritten`, `deleted`, or `unknown`. |
| `container.hidden_by_layer` | Digest of the first layer that hid the file, falling back to its diff ID when available. |
| `container.authors`, `container.source_url`, `container.revision` | Authors, source repository, and revision declared by the image. |

Config labels take precedence over manifest annotations. Legacy maintainer
and author values provide a fallback for authors. Betterleaks does not verify
these declarations. Oversized attribution values are scanned as metadata but
omitted from repeated finding attributes.

Layers are read from newest to oldest, but provenance identifies the earliest
subsequent change to each historical occurrence. If layer 0 creates `/token`,
layer 1 deletes it, and layer 2 creates it again, the layer-0 finding is `deleted`
by layer 1. Recreating the pathname does not rewrite that history. Within one
layer, whiteouts remove older occurrences before additions; they never hide a
file introduced in that same layer.

Path state describes an occurrence at its original path, not whether the secret
is absent from the final image. Copies and hardlinks may retain the value.
Links are scanned as metadata and are never followed into the host filesystem.
An unreadable upper layer makes lower-layer path states `unknown`; Windows
images also use `unknown` because their filesystem visibility is not modeled.

Docker save archives do not preserve the original registry manifest digest or
necessarily the original compressed layer bytes. Those unavailable digests are
omitted. Config digests, diff IDs, tags, and layer indexes still identify findings.

### Limits and incomplete scans

| Flag | Default | Behavior |
| :--- | :--- | :--- |
| `--max-file-size` | Unlimited | Caps individual layer files and stored artifact blobs; sparse files use their expanded size |
| `--max-archive-depth` | `8` | Bounds nesting within layer files; the outer image archive and filesystem layer do not consume this budget |
| `--max-archive-size` | `20 GiB` | Caps the full expanded outer tar stream, including headers, padding and trailing data, and extracted file bytes; applies to daemon exports; `0` selects this default |

Sizes accept units such as `250MiB` or `30GiB`. These are not aggregate limits
on expansion inside nested archives.

Additional bounds apply per image: at most one million layer entries and 64 MiB
of normalized entry-path text across all its layers, including filtered entries.
These bound the names retained for duplicate detection and historical path
tracking. After a layer's tar end marker, at most 16 MiB of zero padding is
accepted while validating the compression trailer and digest. Nonzero trailing
data is an error. This padding bound does not cap normal layer file contents.
JSON metadata input and each decoded representation are limited to 64 MiB;
image-index nesting is limited to 32, outer archives to one million entries,
each target to 10,000 manifest visits (including the root, repeated index
references, and failed child fetches),
zstd decoder memory to 256 MiB, and XZ dictionaries to 64 MiB. Limit failures
mark the scan incomplete. Local archives, layout metadata, and blobs must be
regular files; FIFOs and devices are rejected. Unsupported layer entry types
and malformed whiteouts also mark coverage incomplete.

Container scans use strict archive verification: missing or corrupt blobs,
unreadable nested archives, checksum failures, and exceeded limits mark JSON/JSONL
`scan.state` as `incomplete` and cause an unsuccessful exit. Findings already
collected are preserved, and independent content continues where possible.
Configured prefilter exclusions do not count as errors. Strict verification is
automatic for containers; there is no `--strict-archives` flag.

### Container SDK

Import `github.com/betterleaks/betterleaks/v2/sources/container` and pass the source
to the standard scanner or pipeline:

```go
src := &container.Source{
    Images:          []string{"ghcr.io/example/app:latest"},
    MaxArchiveDepth: 8,
    Prefilter:       compiledPrefilter,
}
summary, err := scanner.Scan(ctx, src, handleFinding)
```

`Archives` and `Layouts` select local inputs; set `Daemon` to `"docker"` or
`"podman"` to export `Images` through its HTTP API. Set `DaemonHost` for an explicit
endpoint and `DaemonTransport` for custom engine TLS or transport. The source
closes its own connections; caller-supplied transports remain caller-owned.
`Keychain` and `Transport` allow
custom registry authentication and HTTP transport, while `Anonymous` disables
credential lookup. The zero value of `MaxArchiveDepth` disables nested archive
traversal; the CLI supplies its default explicitly.

For direct `Fragments` callers, recoverable coverage failures arrive through the
callback's error argument. A non-nil callback return stops traversal. A nil
`Fragments` return does not mean full coverage if errors were yielded; the
standard scanner accounts for both error channels automatically.

---

## `validate` and `analyze`

Use `validate` to check whether a credential works. Use `analyze` to validate
it and then look up its identity and permissions. Analysis reports observed
capabilities and derives severity from them. It requires a rule with an
`analyze` expression and runs that expression only if validation succeeds.

Both commands take an already extracted credential and a rule ID. They skip
source scanning, detection regexes, and filters. **These commands can contact
providers directly**, even when scan-time validation and analysis are disabled.

List the rules in the selected config that support each command:

```sh
betterleaks config show ids
betterleaks config show ids --validation
betterleaks config show ids --analysis
```

IDs are sorted and printed one per line. Use `--config <path>` or
`config show ids <path>` to select a config. `config show` prints the resolved
rules, including their components and provider expressions.

Pass a credential on stdin when possible so it is not stored in shell history
or exposed in the process argument list:

```sh
printf '%s\n' "$GITHUB_TOKEN" |
	betterleaks validate --rule github-pat

printf '%s\n' "$GITHUB_TOKEN" |
	betterleaks analyze --rule github-pat
```

A positional credential is also accepted for interactive use:

```sh
betterleaks validate --rule github-pat 'ghp_...'
```

With no positional credential, the command reads up to 1 MiB from piped or
redirected stdin, including line endings. It strips trailing CR and LF bytes
from the primary secret and otherwise preserves the input. This lets you pipe
a whole JSON credential, such as a GCP service account key, into the command.

Supply each required component with `--component rule-id=secret`. Components
declared with `optional = true` may be omitted. For example, the AWS rule can
detect a standalone access key ID, but checking the pair requires the matching
secret access key.

```sh
printf '%s\n' "$AWS_ACCESS_KEY_ID" |
	betterleaks validate \
	--rule aws-access-token \
	--component "aws-secret-access-key=$AWS_SECRET_ACCESS_KEY"
```

Use `--capture name=value` for a required named capture that cannot be
reconstructed from the credential. For a component capture, use
`--capture rule-id:name=value`. Missing required captures cause an input
error. Both `--component` and `--capture` are repeatable. Their values can be
visible in process arguments even when the primary secret comes from stdin.

Expressions read the primary value as `finding.secret`, primary captures as
`finding.captures["name"]`, and companion values as `components["rule-id"].secret`
or `components["rule-id"].captures["name"]`. These are the same paths used by
scan-based validation and analysis; the CLI supplies the values without regex
matching. See [the Expr input contract](config.md#data-available-to-expr).
Supplied capture values are treated as sensitive and redacted from validation
reasons and metadata just like primary and component secrets.

The default output is concise text. Use `--simple` when only the uppercase
status is needed:

```sh
printf '%s\n' "$GITHUB_TOKEN" |
	betterleaks validate --rule github-pat --simple
# VALID
```

`--simple` can be combined with `--no-color` for machine-readable output and
cannot be combined with JSONL.

JSONL output uses a versioned credential report. Each invocation emits one
compact object followed by a newline. Both commands use the same `analysis`
field: `validate` reports liveness; `analyze` adds available identity and permission
evidence. For example, an `analyze` report can include the identity and capabilities
shown below. Direct reports omit matched values and source locations. SDK
callers can supply report attributes, which appear at the root.

```json
{
  "schema_version": "1",
  "rule_id": "github-pat",
  "analysis": {
    "status": "valid",
    "identity": {"username": "octocat"},
    "capabilities": ["read"],
    "severity": "medium"
  }
}
```

Multipart records put credential combinations at the root. Each combination
identifies optional components and includes a compact `analysis` result with
status and, when available, severity. See the top-level `analysis` for details.

```json
{
  "schema_version": "1",
  "rule_id": "example-credential",
  "analysis": {"status": "valid"},
  "component_sets": [
    {
      "analysis": {"status": "valid"},
      "components": [
        {"rule_id": "account-id"},
        {"rule_id": "region", "optional": true}
      ]
    }
  ]
}
```

See the [credential report schema](schemas/credential.schema.json).

In both direct reports and [scan findings](#finding-output), `analysis.status`,
`analysis.status_reason`, and `analysis.status_metadata` describe the credential
check. Enrichment adds identity, capabilities, and a separate
`analysis.metadata` map. Look for caveats in `analysis.metadata.notes` and
runtime failures in `analysis.metadata.analysis_error`. An enrichment failure
leaves the validation status intact. See the [result contract](config.md#validation-and-credential-analysis).

During a scan, `component_sets_truncated` means discovery omitted some
combinations after reaching the limit of 100. A tested valid combination
establishes validity. Otherwise, validation reports `needs_validation` for
the truncated finding.

```sh
# JSONL on stdout
printf '%s\n' "$GITHUB_TOKEN" |
	betterleaks analyze \
	--rule github-pat \
	--jsonl
```

Both commands write results to stdout and do not support `--output`.
Output never includes the supplied primary, component,
or capture values. If a validator returns one in its reason or metadata, the
matching value is replaced with `[redacted]`. Attributes are sanitized the same
way. Analysis metadata may still contain sensitive identity or account
information.

Use `--provider-debug` with `validate`, `analyze`, or `revoke` to include provider
HTTP diagnostics in the pretty or JSONL report: request method and URL, headers,
request and response bodies, and response status. These appear under
`analysis.debug.validation`, `analysis.debug.analysis`, or
`analysis.debug.revocation`, depending on which stages ran. Debug output is
disabled by default, and `--simple` continues to print only the status.

Authorization, token, and cookie headers are masked. Supplied primary, component,
and capture values are redacted, including their JSON, URL, and Base64 encodings.
Debug bodies can still contain other sensitive provider data. Enabling
`--provider-debug` runs the requested operation, including revocation.

These commands honor `--provider-timeout`, `--provider-max-requests`,
`--provider-rps`, `--provider-rps-rule`, and `--provider-env-vars`. A completed
check exits `0` even for `invalid`, `revoked`, `unknown`, or `error`. In scripts,
read `analysis.status` or use `--simple --no-color` to determine the result.
Input, configuration, I/O, and cancellation failures return command errors.

---

## `revoke`

`revoke` executes a rule's optional `revoke` Expr for one supplied credential.
**Revocation only happens through this command. Scans never execute `revoke`
expressions.** The command does not automatically run validation or analysis;
the expression performs any prerequisite lookups itself.

```sh
# List rules with revocation support
betterleaks config show ids --revocation

# This immediately requests revocation of the supplied Buildkite token
printf '%s\n' "$BUILDKITE_TOKEN" |
  betterleaks revoke --rule buildkite-user-access-token --jsonl
```

The default config supports these providers:

| Provider | Rule IDs | Workflow |
| :--- | :--- | :--- |
| Buildkite | `buildkite-user-access-token` | Delete the authenticating token. |
| GitLab | `gitlab-pat`, `gitlab-pat-routable`, `gitlab-pat-routable-versioned` | Revoke the authenticating PAT through the `self` endpoint. |
| GitHub | `github-pat`, `github-fine-grained-pat`, `github-oauth`, `github-refresh-token` | Submit the token to the public credential revocation endpoint. |
| Hugging Face | `huggingface-access-token`, `huggingface-organization-api-token` | Submit the token for global invalidation. |
| PostHog | `posthog-personal-api-key` | Submit a `phx_` key for rotation. Try the EU endpoint only if the US endpoint reports no match. |
| Slack | `slack-user-token`, `slack-bot-token` | Revoke the token and check both `ok` and `revoked` in the response. |
| StackRadar | `stackradar-api-token` | Revoke the authenticating token through the logout endpoint. |
| Twitch | `twitch-api-token` | Look up the token's client ID, then revoke it. A failed lookup stops the workflow. |

GitHub's `202 Accepted` response produces `unknown`, with
`analysis.status_metadata.submitted: true` and a reason explaining that completion
is unconfirmed. Its [API documentation](https://docs.github.com/en/rest/credentials/revoke)
only promises acceptance. Hugging Face also returns `202`, but
[documents immediate invalidation of matching tokens](https://huggingface.co/docs/hub/security-tokens#revoking-a-leaked-token);
its result is `revoked`, with a reason noting that prior token validity is not
disclosed. Neither public submission endpoint receives an Authorization header.

For a custom GitLab instance, set `GITLAB_BASE_URL` to the instance URL and allow
it with `--provider-env-vars GITLAB_BASE_URL`. GitHub uses the existing
`GITHUB_BASE_URL` override with the same allowlist mechanism; the configured
server must support the credential revocation endpoint.

`revoke` shares the [credential inputs, report options, and request
controls](#validate-and-analyze) of `validate` and `analyze`. Use
`--simple --no-color` for `REVOKED`, `UNKNOWN`, or `ERROR`, or inspect
`analysis.status` in JSONL. All three outcomes can exit `0`. Input,
configuration, I/O, and cancellation failures return command errors.

Rule authors can use multiple requests and response extraction in a single Expr.
See [explicit credential revocation](config.md#explicit-credential-revocation)
for a lookup-then-delete example and the result contract.

---

## `stdin`

Use `stdin` for generated or piped content. It reads a plain byte stream.
Unpack archives before piping them in. The command does not accept
`--max-archive-depth` or `--max-target-megabytes`. For Git patches, use
[`stdin --git-diff`](#caller-supplied-patches) to scan added lines and preserve
file paths, line numbers, and available commit metadata.

With terminal input, the command displays a waiting message and reads until
end-of-file. Ctrl-C cancels both plain and `--git-diff` stdin scans, including
when no input has arrived; canceled scans exit `2` and reports are marked
incomplete.

```sh
# file through a pipe
cat .env | betterleaks stdin --redact

# generated JSON
terraform output -json | betterleaks stdin --redact

# decompressed stream
curl -sL https://example.com/blob.txt.gz | gunzip | betterleaks stdin

# JSON report to stdout
some-command | betterleaks stdin --output -

# name the piped content so path prefilters, filters, and report locations apply
kubectl get secret app -o yaml | betterleaks stdin --set-attr path=k8s/app-secret.yaml --redact
```

`--set-attr key=value` attaches a source attribute to piped content and can be
repeated. A `path` attribute becomes the finding's `location.path` and is checked
by `prefilter` and `filter` expressions like a file path. Other keys appear under
`attributes`. Values are literal, so commas are not separators. With
`--git-diff`, supplied attributes override matching keys from the patch,
including `path`.

---

## `redact`

`betterleaks redact [file]` reads a file or stdin (use `-` for explicit stdin)
and writes redacted text to stdout. It operates locally without provider
requests. Use a separate output file so the shell doesn't truncate the input.
To mask credentials in scan findings, use the [`--redact` flag](#finding-output).

**Inputs excluded by the config's `prefilter` pass through unchanged**, except
that decoded [UTF-16 text](#filesystem-scanning) is written as UTF-8.
Named files set the `path` attribute automatically. Use `--set-attr path=...`
to supply or override it on stdin or files.

```sh
# Redact a file using the default config
betterleaks redact session.txt > safe.txt

# Stream live line-oriented logs without waiting for a full chunk
tail -f app.log | betterleaks redact --line-buffered

# Limit line-buffered redaction to four concurrent workers
betterleaks redact --line-buffered -j 4 session.jsonl > safe.jsonl

# Buffer the full input to match multiline secrets across chunk boundaries
producer | betterleaks redact --whole

# Give repeated occurrences of the same secret the same placeholder
producer | betterleaks redact --replacement='[REDACTED_{n}]'

# Customize replacement text, confidence threshold, rules, and attributes
producer | betterleaks redact \
  --confidence=medium \
  --replacement='***' \
  --disable-rule generic-password \
  --set-attr path=app.log
```

### Streaming modes

`-j N` or `--jobs N` sets detection concurrency. Omitting the flag or passing
`-j 0` uses the scanner default of `4 * GOMAXPROCS`. Use `-j 1` to scan serially.

- **Default (chunked):** reads the same fragments as `betterleaks stdin`, scans
  them in parallel, and writes them in input order.
  A secret split across a fragment boundary can be missed,
  and a streaming error can leave an already sanitized prefix on stdout.
- **`--line-buffered`** scans each line independently, one line per worker.
  It writes each redacted line as soon as preceding lines have been written,
  even while stdin is open. EOF flushes a final line without a newline.
  Secrets that span line boundaries can be missed in this mode.
- **`--whole`** buffers the complete input until EOF before redacting, matching
  multiline secrets across all read boundaries. Cannot be combined with
  `--line-buffered`.

### Semantics and exit codes

- The default placeholder is `[REDACTED]`. Use `--replacement=''` to remove
  detected values. A `{n}` in the replacement assigns
  each distinct secret a number starting at 1, in order of first appearance
  in the output. For example, values A, B, A produce `[REDACTED_1]`,
  `[REDACTED_2]`, `[REDACTED_1]` with the template above. A plaintext secret
  and an encoded copy share a number. If several different secrets occupy one
  encoded segment, the segment gets one placeholder based on its original bytes.
  Numbering spans the entire CLI run. In Go, pass the template to
  `redact.WithReplacement`. Each message or stream call starts at 1 and keeps
  one lookup entry per distinct replacement for the duration of that call.
- Once a secret value is detected in a message or fragment, any other literal
  occurrence of that value in the same message or fragment is also masked, even
  without surrounding rule context (for example, `PASS=<secret> && curl -u <secret>`
  masks both occurrences). Streaming modes
  (`betterleaks redact`, `--line-buffered`, and `RedactSource`) apply repeat
  masking per fragment; use `--whole` to propagate repeats across the entire
  input.
- Like `betterleaks stdin`, redaction decodes up to five layers by default.
  If a secret is found inside an encoded segment, the whole segment
  is replaced once, even when it contains several secrets. For example,
  `echo <base64 payload>` becomes `echo [REDACTED]`. Set `--max-decode-depth`
  to change the limit, or use `--max-decode-depth=0` to scan only plaintext.
- Rule `path` patterns, finding `filter` expressions, `--confidence`,
  `-dr`/`--disable-rule`, `-ir`/`--isolate-rule`, and multipart `components`
  all apply. Both primary and matched component values are replaced.
- Input-controlled `betterleaks:allow` and `gitleaks:allow` markers never
  suppress redaction.
- Successful redaction exits `0` (even when secrets were redacted). CLI,
  configuration, filter evaluation, and I/O errors write to stderr and exit `2`.

### Go redaction

Use `redact.New()` to create a reusable redactor. Call `String` or `Bytes` for
a complete message, `Redact` for a stream, or `RedactSource` for an ordered
source with application-defined boundaries. The Go redactor defaults to
`GOMAXPROCS` workers. Set `redact.WithWorkers(n)` to override it.

`redact.New()` defaults to five decoding layers. A scanner created with
`scan.New(cfg)` defaults to zero. Use `scan.WithMaxDecodeDepth(5)` for the
same decoding coverage, or set both limits explicitly with
`scan.WithMaxDecodeDepth(n)` and `redact.WithMaxDecodeDepth(n)`.
See the [message and stream example](../examples/redact.go) and
[custom redaction example](../examples/redact_custom.go).

---

## Handy shared patterns

```sh
# use a specific config
betterleaks filesystem . --config .betterleaks.toml

# only run selected rules
betterleaks git . --isolate-rule github-pat --isolate-rule aws-access-token

# disable selected rules
betterleaks git . --disable-rule generic-api-key

# retain only selected validation results
betterleaks filesystem . -a --status valid,unknown

# validate without credential analysis
betterleaks filesystem . --validate --status valid

# detect without validation or analysis (the default)
betterleaks filesystem .

# cap requests per provider target and limit global and per-rule rates
betterleaks filesystem . -a \
	--provider-max-requests 1000 \
	--provider-rps 10 \
	--provider-rps-rule github-pat=2

# mask credentials in findings
betterleaks git . --redact

# show clipped context
betterleaks filesystem . --match-context 5L,40C

# scan archives and decoded content together
betterleaks filesystem ./artifacts --max-archive-depth 2 --max-decode-depth 5
```

---

## Related docs

- [Configuration, rules, and expressions](config.md)
- [Migrating CLI commands, reports, and Go code to v2](v2_migration.md)
- [Runnable SDK examples](../examples/README.md)
