# Migrating to Betterleaks v2

This guide covers upgrades from Betterleaks v1.8.1 through v1.10.1 to v2.
Earlier v1 releases may require additional changes. See the
[scanning guide](scanning.md) for source options and the
[configuration reference](config.md) for rule and expression details.

**Remove `-v` from scripts and CI jobs before your first v2 scan.** In v1 it
enabled verbose output. In v2.0.x it enables live validation, which can send
detected credentials to providers. Since v2.1.0 it is rejected.

**Findings, including secret values, now print by default.** A v1 CI job that
logged only a summary will log secrets after the upgrade unless you change the
command. Pass `--silent --output report.json` to log only the count and write
full findings to a file, or `--redact` to mask secrets in both the log and any
report.

- **[Select custom configs and ignore files explicitly](#configuration-changes).** Pass `--config` and
  `--ignore-file` with paths to trusted files.
- **[Update report consumers](#report-changes).** JSON has a new envelope and finding schema.
  Scan JSONL includes a final summary.
- **[Update Go imports and construction](#go-sdk-changes).** The module is now
  `github.com/betterleaks/betterleaks/v2`. Use `scan.Scanner` in place of `detect.Detector`.

## Installing v2

Download a binary from the
[releases page](https://github.com/betterleaks/betterleaks/releases) or install
v2 with a package manager, Docker, or Go.

```sh
# Package managers (choose one)
brew install betterleaks
pip install betterleaks-cli
mise use betterleaks@latest

# Container
docker pull ghcr.io/betterleaks/betterleaks:v2

# Go
go install github.com/betterleaks/betterleaks/v2@latest
betterleaks version
```

Stable v2 releases update the Docker tags `:v2` and `:latest`. Pin a release tag
such as `:v2.0.3` to keep a CI job on a specific version.

| Package | CLI | In-process SDK | SDK only |
| :--- | :--- | :--- | :--- |
| [`pip install betterleaks`](../bindings/python/README.md) | macOS, Linux, Windows | macOS 12+ and glibc Linux | `betterleaks-sdk` |
| [`npm install betterleaks`](../bindings/node/README.md) | Linux, Windows | Linux with glibc 2.35+ | `@betterleaks/sdk` |

These packages target x86-64 and ARM64. macOS npm publishing is paused.
See the [local macOS build instructions](../examples/README.md#nodejs-on-macos)
and the [experimental C and Rust bindings](../bindings/README.md).

Check your existing configuration before running a local, detection-only scan.

```sh
betterleaks config check --config .betterleaks.toml
betterleaks fs . --config .betterleaks.toml --validate=false --analyze=false --redact -o results.json
```

Use `betterleaks config path` with the same config flags and environment as your
scan to see which config is selected. `config check` compiles regexes and
expressions and runs embedded `[[rules.tests]]` without
contacting providers. You can also pass a directory to check each `.toml` file
directly inside it. Fix any errors before comparing findings with v1. Completed
scans exit `0` when clean and `1` (or `--exit-code=N`) when findings are
reported; incomplete scans and command errors exit `2`. If a v1 script passed
`--exit-code=2` to separate findings from errors, omit `--exit-code` (or use a
value other than `2`). See [exit codes](scanning.md#exit-codes).

## CLI changes

### Provider requests are opt-in

In v1, scanning required `--validation` to contact credential providers.
In v2, choose a mode for each scan.

| Scan mode | Behavior |
| :--- | :--- |
| Default | Detect and filter locally without credential validation or analysis. |
| `--validate` | Validate supported credentials. |
| `-a`, `--analyze` | Validate, then analyze valid credentials when the rule supports it. |

Analysis implies validation. `BETTERLEAKS_VALIDATE=true` and
`BETTERLEAKS_ANALYZE=true` enable the corresponding stages through the environment.
Both default to `false`. Explicit flags override the corresponding variable.
Use `--analyze=false --validate=false` to force detection only or
`--analyze=false --validate` for validation alone. `--status` requires validation
or analysis. Earlier v2 flags `--offline`, `--no-validation`, and `--no-analysis`
are no longer accepted.

Source downloads can still use the network. Use a local filesystem, local Git
repository, or stdin when no source network access is wanted.
Only the explicit [`revoke` command](scanning.md#revoke) runs a rule's `revoke`
expression.

### Commands and flags

| v1 command or flag | v2 replacement |
| :--- | :--- |
| `dir`, `directory`, `file` | `filesystem` or `fs` |
| `detect --source PATH` | `git PATH` |
| `detect --no-git --source PATH` | `fs PATH` |
| `detect --pipe` | `stdin` |
| `protect --source PATH`, `git --pre-commit PATH` | Pipe `git diff` into `betterleaks stdin --git-diff` |
| `protect --staged --source PATH`, `git --staged PATH` | Pipe `git diff --cached` into `betterleaks stdin --git-diff` |
| `--validation` | `--validate` (`--validation` also works since v2.1.0). Use `--analyze` / `-a` to also analyze identity and permissions. |
| `--validation-status` | `--status` |
| `--validation-workers`, `--validation-timeout`, `--validation-debug` | `--provider-workers`, `--provider-timeout`, `--provider-debug` |
| `--validation-max-requests`, `--validation-rps`, `--validation-rps-rule`, `--validation-env-vars` | Corresponding `--provider-*` flags. |
| `--git-workers`, `s3 --workers` | Each source chooses its read concurrency. Use `--jobs` / `-j` for detection. |
| `--unsafe-auto-load-config` | Pass `--config PATH` explicitly. |
| `--trust-local-git-config` | Remove this flag. Git scans run in process. |
| `--enable-rule` | `--isolate-rule` |
| `--ignore-gitleaks-allow` | `--no-allow-signatures` |
| `--gitleaks-ignore-path` / `-i` | `--ignore-file PATH` (or `BETTERLEAKS_IGNORE_FILE`), naming the file itself. Ignore files are no longer auto-loaded. |
| `--report-path` / `-r` | `--output` / `-o` on scans. Direct credential commands write to stdout. |
| `--report-format=json` | `--output report.json`, or `--output -` for stdout. |
| `--report-format=jsonl` on `validate` | `--jsonl` |
| `--verbose` / `-v` | Remove this flag. `-v` enables validation in v2.0.x and is rejected since v2.1.0. Use `-V` / `--version` for the version. |
| `validate --rule-id ID` | `validate --rule ID` |
| `validate --list` | `config show ids --validation` |

`--legacy-print`, `--baseline-path`, `--report-template`, and the CSV, JUnit,
SARIF, and template reporters have been removed. There is no automatic baseline
conversion. `--experiments`, `--validation-extract-empty`, and the old global
`--timeout` flag are also gone. `--provider-timeout` limits individual provider
requests, not the entire scan. Use `--silent` / `-s` to suppress terminal findings
and the banner while still writing an explicitly requested report. The old
`-s` source-path shorthand is not retained.

### Git history and patches

Betterleaks reads Git history in process without running the `git` executable.
Replace uses of `--log-opts`, `--pre-commit`, and `--staged` in scripts and hooks.

- For a commit range, use `--revision=A..B` (for example `origin/main..HEAD`).
- For staged or unstaged changes, pre-receive hooks, or any other Git selection,
  pipe a patch into [`stdin --git-diff`](scanning.md#caller-supplied-patches).
- `github`, `gitlab`, and `huggingface` also dropped `--log-opts`. Use
  `betterleaks git` with a repository path or HTTP(S) URL for commit selection.

For example, a Bash pre-commit hook can scan the staged diff with the following
pipeline. `pipefail` ensures a failed `git diff` fails the hook.

```sh
set -o pipefail
git diff --cached --no-ext-diff --no-textconv --no-color --src-prefix=a/ --dst-prefix=b/ |
  betterleaks stdin --git-diff --redact
```

Git scans skip blobs larger than 64 MiB with a warning. Use `--git-max-blob-mib`
to raise that limit. Repositories using shared object stores may need
[`--allow-external-objects`](scanning.md#storage-outside-the-repository).
Enable it only for trusted repositories.

In v1, `github`, `gitlab`, and `huggingface` mirrored every advertised Git ref.
In v2, these sources and the new HTTP(S) support in `git` fetch branches, tags,
and notes by default. Findings reachable only through pull request or other
review refs can disappear from default scans. Add `--clone-all-refs` to retain
the previous scope.

`--revision` selects available history and does not fetch excluded refs. To add
a single PR from a fork, use `--clone-ref=refs/pull/123/head`; see
[Scanning a pull request](scanning.md#scanning-a-pull-request).
`--clone-ref` belongs to the explicit `git` command. All URL clones are bare,
with full selected history and no checkout. Commit filters and
`--include`/`--exclude` affect scanning after the fetch.

The default scans history only. `--include` adds resources and `--exclude`
removes them: `--include=commit-messages,notes` adds messages and notes,
`--include=unreachable-objects` adds abandoned or uncommitted blobs, and
`--include=commit-messages --exclude=history` scans only messages.
`--include=reflogs` still scans reflog entries and the commits they remember.

By default, v2 skips merge patches. Add `--include=merges` to compare each merge
against its first parent. This catches conflict resolutions and edits made
during a merge and can repeat changes already found on the merged branch.
`--include=merge-edits` scans only the lines the merge itself added.

### Automatic source selection

You can now omit the command for a path or supported remote URL:

```sh
betterleaks ./project
betterleaks https://github.com/owner/repo
```

An existing local path selects filesystem scanning, even inside a Git checkout.
Use `git` explicitly for local history. For source selection, remote authentication,
and the new `url` command, see [automatic source selection](scanning.md#automatic-source-selection).

### New capabilities and scan coverage

- [`container`](scanning.md#container) scans images in registries, local Docker
  or Podman daemons, saved archives, and OCI layouts. It includes files that
  later layers deleted or replaced. Use the explicit command for image inputs.
- [`redact`](scanning.md#redact) writes sanitized input to stdout. The
  `--redact` scan flag masks secrets in findings, including JSON and JSONL
  reports. Neither edits the original file.
- [`stdin`](scanning.md#stdin) reads a plain stream or a Git patch. Unpack
  archives first or use `fs` to scan an archive directly.
- `analyze` validates a known credential and resolves supported identity and
  permissions. `revoke` requests revocation for a supplied credential.
  Find supporting rules with `config show ids --analysis` or
  `config show ids --revocation`.
- `config hash` identifies the resolved configuration or an individual rule;
  reports include these hashes for comparison.
- Reports stream findings and include scan state and summary counts. Binary and
  decoded findings have readable terminal previews and explicit decoding metadata.
- Files are no longer skipped solely by MIME type. The default prefilter no
  longer excludes `.git` or the broad document/executable extension group;
  image, font, and other configured exclusions still apply. A filesystem scan
  can therefore inspect more bytes and produce more findings than v1. Scanning
  binary bytes is not document text extraction, and scanning `.git` as files is
  not a substitute for `git` history scanning.

GitHub, GitLab, Hugging Face, and S3 sources already existed in v1. See the
[scanning guide](scanning.md#pick-a-target) for their current resource coverage.

## Configuration changes

### Config selection is explicit

Scans resolve one configuration for the entire invocation in this order.

1. `--config` / `-c`.
2. `BETTERLEAKS_CONFIG` (a file path).
3. `BETTERLEAKS_CONFIG_TOML` (inline TOML).
4. Embedded defaults.

Rename `GITLEAKS_CONFIG` and `GITLEAKS_CONFIG_TOML` environment variables to their
`BETTERLEAKS_*` equivalents. Neither `.betterleaks.toml` nor `.gitleaks.toml` is
automatically loaded from a target or the working directory. If different targets
need different configs, scan them in separate invocations. v1.10.1 allowed
discovery with `--unsafe-auto-load-config`. v2 removes that option. For
`config check`, `config show`, `config show ids`, and `config hash`, a positional
config path takes precedence over `--config`.

### Legacy fields are rejected

Unknown TOML fields now fail loading, including fields in inherited configs.
Remove compatibility fields rather than leaving them alongside their replacements.

| v1 configuration | v2 replacement |
| :--- | :--- |
| Global or rule `allowlist` / `allowlists` | Explicit `prefilter` / `filter` expressions. |
| Rule `entropy = 3.5` | `filter = 'entropy(finding.secret) <= 3.5'` |
| Rule `tokenEfficiency = true` | `filter = 'failsTokenEfficiency(finding.secret)'` |
| Rule `secretGroup` | `valueGroup`; capture selection behavior is unchanged. |
| `[[rules.required]]` with `withinLines` / `withinColumns` | `components = [{ id = "other-rule", within = "5L,100C" }]` for those example bounds. |
| `betterleaksMinVersion` | `minVersion`, now a minimum **Betterleaks** version. |

`minVersion` now refers to the Betterleaks version. Replace a Gitleaks minimum
such as `8.x.y` with `minVersion = "2.0.0"` to require stable v2 or later.

A filter returning `true` **discards** the input. Combine skip conditions with
`||`, preserving any existing filter. For example, replace this v1 rule:

```toml
[[rules]]
id = "example-token"
regex = '''example_[A-Za-z0-9]{32}'''
entropy = 3.5
tokenEfficiency = true
```

with:

```toml
[[rules]]
id = "example-token"
regex = '''example_[A-Za-z0-9]{32}'''
filter = '''
entropy(finding.secret) <= 3.5 || failsTokenEfficiency(finding.secret)
'''
```

Move whole-source path or commit exclusions into the global `prefilter`; use
global or rule `filter` expressions for secret, match, or line exclusions. Preserve
the original allowlist's AND/OR grouping and regex target when translating it.
See [filtering](config.md#filtering).

### Specificity defaults to zero

Omitting `specificity` now means `0`, matching the zero value of Go's
`Rule.Specificity`. Negative values lower a rule's precedence; positive values
raise it. Higher values still win when findings compete.

v1 and early v2 builds used a default of `100`. To preserve their relative
priorities, subtract `100` from explicitly configured values. `0` becomes
`-100`, `50` becomes `-50`, and `110` becomes `10`. Omitted values remain omitted.
The loader leaves explicit values unchanged.
Built-in rules have already been adjusted to preserve their ordering.
Rule and config hashes change because they include specificity.

### Inherited rules are replaced, not merged

A child rule with the same ID as an inherited rule replaces the **entire rule**.
An override containing only an ID and description is no longer valid. Copy the
full rule you want to retain, including its regex/path, keywords, filters,
components, and provider expressions, then edit it. Omitted fields do not inherit
their previous values, and lists are not concatenated.

Global `prefilter` and `filter` expressions remain additive across inheritance:
either config may discard an input. Duplicate rule IDs within one file are errors.
`extend.path` is relative to the working directory; `extend.url` is unsupported.
See [configuration structure and inheritance](config.md#top-level-shape).

### Expression inputs and results

v1.8.1 already used Expr. v2 removes legacy aliases and narrows provider inputs:

| Old expression form | v2 form |
| :--- | :--- |
| `filter.entropy(value)` and other `filter.*` helpers | `entropy(value)` and other top-level helpers. |
| Top-level `secret` | `finding.secret` |
| Top-level `captures["name"]` | `finding.captures["name"]` for primary captures. |
| Component values mixed into `captures` | `components["rule-id"].secret` and `.captures["name"]`. |

Provider expressions (`validate`, `analyze`, `revoke`) receive credential data,
not paths, source attributes, lines, or context. Keep occurrence-based decisions
in local filters. Optional component access should use `?.` and `??`.
The [helper migration table](config.md#native-expr-helpers-and-migration) lists
removed function aliases and replacements, including native Expr helpers.

Validation results are closed objects: use `result`, optional `reason`, public
`metadata`, and an optional private `analysis` object passed to the subsequent
analysis expression. Move arbitrary top-level result fields into `metadata`:

```expr
// v1
{"result": "valid", "account": "demo"}

// v2
{"result": "valid", "metadata": {"account": "demo"}}
```

An `analyze` expression requires `validate` and runs only for valid credentials.
It reads the validation result through `validation` and returns structured
identity/capability information. See [validation and analysis](config.md#validation-and-credential-analysis)
and [explicit revocation](config.md#explicit-credential-revocation).

### Ignore files

By default, v2 `.betterleaksignore` entries are bare SHA-256 digests (64 hexadecimal
characters) over the exact secret bytes. The `sha256:` prefix is not accepted.
They suppress that primary secret and exclude matching component values across
rules, paths, commits, and sources. If a required component has no
remaining matches, the primary is suppressed. Ignored optional components are
treated as absent, so the primary survives without them.
Legacy location fingerprints and automatic ignore-file discovery are not
supported: neither `.betterleaksignore` nor `.gitleaksignore` is loaded
automatically from a target or the working directory. Pass `--ignore-file PATH`
or set `BETTERLEAKS_IGNORE_FILE`, and regenerate entries from the original
secret values:

```sh
printf '%s' "$SECRET" | betterleaks fingerprint
```

For keyed fingerprints, use `--hmac-key KEY` or `BETTERLEAKS_FINGERPRINT_HMAC_KEY`
with scanning and `betterleaks fingerprint`. Entries use `hmac-sha256:<hex>`;
use the same private key for both commands. See [key setup and precedence](scanning.md#ignore-exact-secret-values).

Do not hash a redacted value or add a trailing newline. Existing `betterleaks:allow`
and `gitleaks:allow` comments still work by default. Repeat `--allow-signature`
to replace those markers, or use `--no-allow-signatures` to disable them.
The earlier v2 flag `--no-allow-comments` has been removed.
See [allow signatures](scanning.md#allow-signatures) and
[ignore semantics and discovery](scanning.md#ignore-exact-secret-values).

## Report changes

CLI JSON output is an object with `schema_version`, `findings`, and `scan`,
instead of a bare finding array. Read `.findings[]` rather than `.[]`.
The schema version is the string `"1"`: it versions this new report contract
independently of the Betterleaks major version.

JSONL emits one `{"schema_version":"1","finding":{...}}` envelope per finding,
then a final `{"schema_version":"1","scan":{...}}` record, even for zero findings.
Consumers must distinguish the two record types. For example:

```sh
jq '.findings[] | .rule_id' results.json
jq -c 'select(has("finding")) | .finding' results.jsonl
```

The Go fields and serialized names have changed together:

| v1 finding field | v2 Go field | v2 JSON field |
| :--- | :--- | :--- |
| `RuleID` | `RuleID` | `rule_id` |
| `Secret` | `Match.Value` | `match.value` |
| `Entropy` | `Match.Entropy` | `match.entropy` (bits per byte, three significant digits) |
| `Match` | `Match.Full` | `match.full` |
| `CaptureGroups` | `Match.Captures` | `match.captures` |
| `MatchContext` | `Match.Context` | `match.context` |
| `File`, `StartLine`, `StartColumn`, etc. | `Location.Path`, `Location.StartLine`, `Location.StartColumn`, etc. | `location.path`, `location.start_line`, `location.start_column`, etc. |
| `ValidationStatus`, `ValidationReason`, `ValidationMeta` | `Analysis.Status`, `Analysis.StatusReason`, `Analysis.StatusMetadata` | `analysis.status`, `analysis.status_reason`, `analysis.status_metadata` |
| `Commit`, `Author`, etc. | Source metadata in `Attributes` | `attributes`, using keys such as `git.sha` and `git.author_name`. |

The legacy location-based `Fingerprint` is replaced by `Match.Fingerprint`
(`match.fingerprint` in JSON): SHA-256 of the original `match.value` bytes as
64 lowercase hexadecimal characters without a prefix, in `.betterleaksignore`
format. `scan.WithFingerprintKey(key)` selects HMAC-SHA-256 with the
`hmac-sha256:` prefix instead, and copies the non-empty key. The fingerprint
is included on non-empty primary and component matches, including
non-secret components such as account IDs, and preserved through redaction and
analysis. The `Fragment` field is gone. `tags` remains
available for rule labels and is omitted when empty. Decoding uses `encodings`
and `decode_depth`, not generated `decoded:*` tags. Source coordinates point to
the encoded input; `match.value` contains the extracted secret. JSON encoding
replaces invalid UTF-8 bytes with U+FFFD, so reports are not a lossless binary format.

`fingerprint.Hash` is now an opaque comparable value carrying both digest and
mode; use `Sum`, `SumWithKey`, or `Parse` to construct it, and `Format` to serialize it.

`scan` records state (`complete` or `incomplete`), source targets (plus optional
source-prefixed `source.metadata` counts and flags), start/finish times,
Betterleaks version, config hash, inspected bytes, finding count, and
confidence/severity/status counts. A completed scan can still have findings or
warnings about skipped inputs. Provider status `error` alone does not make the
scan incomplete. An incomplete report retains findings emitted before failure
and records why in `scan.error` (up to 4 KiB; URLs omit credentials, queries,
and fragments, while other text is not covered by `--redact`).

See [finding output](scanning.md#finding-output) and the linked JSON Schemas for
the full contract. Direct `validate`, `analyze`, and `revoke` output uses the
separate credential report. Low-level SDK `report.WriteJSON` still writes a bare
array; `report.WriteJSONL` writes finding envelopes. Neither adds CLI scan metadata.

## Go SDK changes

Update all imports to `/v2` and use Go 1.26.0 or newer. Official release binaries
are built with the latest stable Go release. For source builds, use a current
patched Go release to receive security fixes. The Git source uses stable go-git v5:

```sh
go get github.com/betterleaks/betterleaks/v2@latest
```

If you tried a v2 build that used go-git v6 and compare Git errors against
its sentinels, update your imports to v5
(for example, `plumbing.ErrReferenceNotFound` or `git.ErrRepositoryNotExists`).
Sentinels from different major-version packages do not match with `errors.Is`.

### Replace Detector with Scanner and explicit sources

Replace `detect.NewDetector(cfg)` with `scan.New(cfg, options...)` and check its
error. Pass detection options at construction. Replace the v1 `Detector.Run`
iterator or `DetectSource` call with `Scanner.Scan`, which delivers findings to
a callback and returns a summary and an error. This example scans memory
without provider requests.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/prefilter"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	cfg, err := config.Default()
	if err != nil {
		return err
	}
	scanner, err := scan.New(cfg)
	if err != nil {
		return err
	}
	skip, err := prefilter.Compile(cfg.PrefilterExpr, prefilter.Options{})
	if err != nil {
		return err
	}
	const token = "ghp_aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5" // betterleaks:allow
	source := &sources.Reader{
		Content:    strings.NewReader("GITHUB_TOKEN=" + token),
		Attributes: map[string]string{sources.AttrPath: "application.env"},
		Prefilter: skip,
	}
	summary, err := scanner.Scan(context.Background(), source, func(f report.Finding) error {
		_, err := fmt.Println(f.RuleID, f.Location.Path)
		return err
	})
	if err != nil {
		return err
	}
	fmt.Printf("Bytes inspected: %d, findings: %d\n", summary.BytesInspected, summary.Findings)
	return nil
}
```

Replace `Detector.SkipFunc()` by compiling `cfg.PrefilterExpr` and setting the
source's `Prefilter`. The scanner does not apply it for you. Archive depth,
file-size limits, and symlink handling belong to sources. Use
`&gogit.Source{RepoPath: "."}` for repository history.
For staged changes, supply a caller-produced patch stream to
`&gitpatch.GitDiff{Content: reader}`.

GitHub, GitLab, and Hugging Face resource selection uses `Include`/`Exclude`;
the derived resource map is private. Configure a fresh source for each scan.
Configure remote Git scans through `gogit.Source.URL`, `Token`, `CloneRefs`,
and `CloneAllRefs`. By default, fetching includes branches, tags, and notes.
Provider sources expose `CloneAllRefs`.
`filesystem.File` manages its own read buffer. Remove `File.Buffer` from
initializers.

Callbacks run serially within a scan. Returning an error stops the scan.
Finding order is not guaranteed. Reuse scanners across concurrent calls with
independent sources. `Scanner.ScanString` replaces `Detector.DetectString` for
small strings. Use `Scan` when you need errors or a summary. Callers own
`sources.Reader.Content` and must close or cancel it to interrupt a blocked read.

For highlighting, [`Scanner.ScanSpans(ctx, fragment)`](../scan/spans.go) returns
zero-based byte ranges in the original input. Each range covers
`fragment.Raw[span.Start:span.End]`. A decoded match covers the full encoded
segment. `ScanSpanValues` also returns the plaintext value, so treat its output
as sensitive. Both methods apply finding filters, allow markers, and minimum
confidence. They skip fingerprint generation, ignore-file checks, and provider
requests. The source is responsible for prefiltering.

### Source package layout

The `sources` package contains `Source`, `Fragment`, `FragmentsFunc`,
`PrefilterFunc`, shared metadata constants, and `Reader`. It has no third-party
dependencies. Import concrete implementations separately; all paths below are
relative to `github.com/betterleaks/betterleaks/v2`.

| v1 or early v2 API | Current API | Import path |
| :--- | :--- | :--- |
| `sources.File`, `sources.Files` | `filesystem.File`, `filesystem.Files` | `sources/filesystem` |
| `sources.Stdin` | `sources.Reader` for plain input, `filesystem.File` for archives | `sources`, `sources/filesystem` |
| `sources.Git` | `gogit.Source` | `sources/gogit` |
| `sources.GitHub` | `github.Source` | `sources/github` |
| `sources.GitLab` | `gitlab.Source` | `sources/gitlab` |
| `sources.HuggingFace` | `huggingface.Source` | `sources/huggingface` |
| `sources.S3` | `s3.Source` | `sources/s3` |
| `sources.URL` | `web.URL` | `sources/web` |
| `sources.GitDiff` | `gitpatch.GitDiff` | `sources/gitpatch` |
| `sources.Auto`, `Kind`, `AutoOption`, and kind constants | Same names in `auto` | `sources/auto` |
| `sources.WithAutoHTTPClient`, `sources.WithAutoLogger` | Same names in `auto` | `sources/auto` |
| `scm.Platform`, platform constants, and remote URL helpers from `sources/scm` | Same names in `scm` | `scm` |

Rename `sources.SkipFunc` to `sources.PrefilterFunc` and `ShouldSkip` fields to
`Prefilter`. For images, use [`container.Source`](scanning.md#container-sdk)
from `sources/container`.

Provider-specific attribute and resource constants moved to each source
package. For example, `sources.AttrGitHubRepo` became `github.AttrRepo` and
`sources.AttrS3Bucket` became `s3.AttrBucket`. Their serialized keys remain
`github.repo` and `s3.bucket`.

Custom sources still implement
`Fragments(context.Context, sources.FragmentsFunc) error`. Put content in
`Fragment.Raw`. The `Bytes` and `InheritedFromFinding` fields are gone. For a
fragment starting mid-line, set `StartColumnOffset` to the zero-based byte
offset on its first line. Stop and return the callback error if it fails.
Leave the fragment and its attributes unchanged after handing them off.

Platform types and remote URL helpers now live in the top-level `scm` package.
`gogit.Source.Platform` accepts `scm.Platform` from
`github.com/betterleaks/betterleaks/v2/scm`.

The former public cloning helpers (`scm.CloneOptions`, `CloneAuthed`,
`CloneToTempDir`, and `SanitizeOutput`, later in `sources/scm/clone`) are now
implementation details in `internal/gitclone`. SDK callers configure remote
scans through Git-capable sources instead of calling cloning helpers directly.

### Config and engine construction

`Config.Rules` is now `[]config.Rule`, not a map. `Rule.RuleID` becomes `Rule.ID`;
`Rule.Regex` and `Rule.Path` are pattern strings, not compiled regex objects.
`Rule.SecretGroup` becomes `Rule.ValueGroup`, selecting `Finding.Match.Value`
for both secrets and non-secret components. The TOML key is `valueGroup`.
Go expression fields are `Rule.FilterExpr`, `Config.FilterExpr`, and
`Config.PrefilterExpr`; TOML retains `filter` and `prefilter`.
Components are `[]config.Component`. Keyword indexes and compiled expression
programs are no longer public config state. Use `config.Default`, `LoadFile`,
`ParseTOML`, or `ParseTOMLString`, or construct the data directly.

`Rule.Specificity` defaults to zero in both Go and TOML. The
`DefaultRuleSpecificity` constant has been removed; omit the field or use zero.
Rules and components are decoded directly into these public data types;
extension instructions and loading diagnostics stay private to the loader.

Constructors return errors and snapshot the config. Finish edits before calling
`scan.New` / `analyze.New`; construct new engines when rules change. Finding
filters compile in `scan.New`; detection regexes and validation/analysis programs
normally compile lazily. `scan.WithPrecompile()` and `analyze.WithPrecompile()`
check those programs at construction. Neither substitutes for compiling source
prefilters or checking a rule's `revoke` expression.

`scan.WithAllowSignatures(...)` replaces the default allow markers; calling it
without arguments disables them. It replaces `scan.WithIgnoreAllowComments`:
use `scan.WithAllowSignatures()` instead of `WithIgnoreAllowComments(true)`,
and omit the option to retain the defaults. Signatures are literal, case-sensitive
substrings on finding lines, and empty strings are rejected by `scan.New`.

### Provider work is an explicit opt-in

`scan.New(cfg)` never runs `validate`, `analyze`, or `revoke` expressions.
To validate and analyze discoveries, construct `analyze.New(cfg)` and combine
it with the scanner using `pipeline.New(scanner, analyzer)`, then call the
pipeline's `Scan` method. Use `pipeline.WithValidationOnly()` for validation
without enrichment. For already extracted credentials, use
`Analyzer.ValidateCredential` or `Analyzer.AnalyzeCredential` with `credential.Input`.

Configure detection workers with `scan.WithWorkers`, and provider workers and
request limits with `analyze` options. Sources choose their own concurrency
limits; only `gogit.Source` keeps a `Workers` field, for tuning Git history reads.
See [parallel jobs](scanning.md#parallel-jobs).
Scanners and analyzers are silent by default. Supply a `*slog.Logger` through
their `WithLogger` options.

For redacted reports, construct the scanner with `scan.WithRedaction(100)` to
mask credentials that appear in other findings' text in the same fragment.
Add `scan.WithRedactedMetadata()` to extend that masking to paths and source
attributes. The scanner retains values and captures for validation, so export
`finding.RedactedCopy(100)` from the callback. To redact the input itself, use
the [`redact` package](scanning.md#redact).

See the runnable [detection-only](../examples/without_analysis.go),
[analysis pipeline](../examples/with_analysis.go), and
[custom config](../examples/custom_config.go) examples.

### Regex selection no longer uses a global engine

The SDK defaults to Go's standard-library regex engine. It does not require
importing RE2/Wazero. Opt in through the separate package:

```go
// Import "github.com/betterleaks/betterleaks/v2/regexp/re2".
scanner, err := scan.New(cfg, scan.WithRegexEngine(re2.RE2{}))
```

The choice is local to each engine: configure `analyze.WithRegexEngine` for
provider regex helpers and `prefilter.Options.RegexEngine` for source prefilters
if they should also use RE2. There is no process-wide `regexp.SetEngine`.
The CLI still defaults to RE2; use `--regex-engine stdlib` to select stdlib there.
See the [RE2 SDK example](../examples/with_re2_regexp.go).

### Configuration identity for caches

Use `cfg.Hash()` for the resolved configuration, `cfg.RuleHash(id)` for one rule
and its components, or `cfg.RuleHashes()` for all rules. CLI equivalents are:

```sh
betterleaks config hash --config custom.toml
betterleaks config hash --config custom.toml --rule github-pat
```

Findings carry `rule_hash`; CLI scan metadata carries `config_hash`. Both hashes
include provider expressions as well as detection settings. They identify
configuration, not input content, runtime options, or live provider state. Keep
those other dependencies in your cache key or freshness policy. See
[configuration hashes](config.md#configuration-hashes-for-sdk-caches).
