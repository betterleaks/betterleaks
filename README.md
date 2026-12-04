# Betterleaks

<img src="docs/assets/betterleaks-cube-medium.gif" alt="Rotating Betterleaks cube" width="160" height="160" />

Betterleaks is a configurable, fast, and thorough secrets scanner. It is maintained by the folks who made Gitleaks, including the original author.
Check out this series of blog posts to learn how the detection engine works: 1. [Regex is all you need](https://lookingatcomputer.substack.com/p/regex-is-almost-all-you-need), 2. [Rare Not Random](https://lookingatcomputer.substack.com/p/rare-not-random), 3. [Express YourCELf](https://lookingatcomputer.substack.com/p/express-yourcelf-filtering-and-validating), 4. [Better generic secrets detection](https://www.aikido.dev/blog/better-generic-secrets-detection-non-secrets).

Development is supported by
<a href="https://www.aikido.dev"><img src="docs/assets/aikido_log.svg" alt="Aikido Security" width="80" /></a>

### Notable Features

| Feature | Description |
| :--- | :--- |
| **Fast scans** | About **30× the filesystem throughput of Gitleaks** on the full benchmark directory, using scanner-reported MB/s. [See benchmarks](#benchmarks). |
| **Secrets Validation** | Validate if a detected secret is active by making asynchronous HTTP requests directly from within the rule definition using Expr. |
| **Secrets Analysis** | Enrich valid credentials with provider-neutral identity, account, capability, and severity information. |
| **Secrets Revocation** | Optionally revoke secrets. |
| **Expr-based filtering** | Write contextual rule filters that evaluate fragment (data chunks) attributes (like git author, commit message, and file path) and finding data to reduce false positives. |
| **BPE filtering** | Filter out natural language false positives by using BPE tokenization to measure how "rare" or non-human a string is. |
| **New Sources** | Support for sources like GitHub, GitLab, Hugging Face, S3, and more. It's easy to add new sources too!   |
| **Container Images** | Scan all platforms, historical layers, configuration, and embedded attestations, with digest provenance and deleted/overwritten path reporting. See the [container guide](docs/scanning.md#container). |
| **Portability** | Runs on any modern OS/Arch. The small binary can be integrated in any system. |

### Benchmarks

The charts compare Gitleaks v8.30.1 with five Betterleaks releases on an Apple M5 using RE2. The v2 measurements use Betterleaks v2.0.0-rc.16 (`feb20f2a`).

![Filesystem throughput by release. Betterleaks v2 reached 1,460.26 MB/s on the GitLab checkout and 1,158.00 MB/s on the full benchmark directory.](docs/assets/fs-throughput-v2-milestones.svg)

![Git history scan time by release. Gitleaks took 315.94 seconds on GitLab and 14.42 seconds on Rails. Betterleaks v2 took 41.42 and 2.38 seconds, respectively.](docs/assets/git-scan-time-v2-milestones.svg)

### Installation

The `main` branch is for v2 development. V1 maintenance and documentation live on the [`v1.x` branch](https://github.com/betterleaks/betterleaks/tree/v1.x).

Upgrading from v1? See the [v2 migration guide](docs/v2_migration.md) for CLI, config, report, and SDK changes.

Until the first stable v2 release, package managers and the Docker `latest` tag
may still provide v1. Use the migration guide's [release candidate instructions](docs/v2_migration.md#trying-the-release-candidate)
to try v2 before then.

```
# Package managers
brew install betterleaks
brew install --cask betterleaks/tap/betterleaks

# Fedora Linux
sudo dnf install betterleaks

# Containers (stable v2)
docker pull ghcr.io/betterleaks/betterleaks:v2

# Go
go install github.com/betterleaks/betterleaks/v2@latest

# Source
git clone https://github.com/betterleaks/betterleaks
cd betterleaks
make build
```

Stable v2 releases update the tap's `betterleaks` cask and Docker `:v2` and
`:latest` tags. Homebrew core updates separately. To keep v1 installed alongside
v2, use `brew install --cask betterleaks/tap/betterleaks@1` (command:
`betterleaks-v1`) or the Docker `:v1` tag.

### Usage

Scans detect secrets without credential provider requests by default. Use
`-v` / `--validate` to check credentials, or `-a` / `--analyze` to also resolve
identity and permissions. Analysis implies validation. Set `BETTERLEAKS_VALIDATE=true` or `BETTERLEAKS_ANALYZE=true` to enable these stages through the environment. Explicit flags override the corresponding variable.

```
# Scan the filesystem
betterleaks /path/to/target
# Equivalent explicit command
betterleaks filesystem /path/to/target
# Short command alias
betterleaks fs /path/to/target
# Flags may also precede the command
betterleaks --no-banner fs /path/to/target

# Validate detected credentials
betterleaks fs /path/to/target -v
# Validate and analyze identity and permissions
betterleaks fs /path/to/target -a

# Scan a git repo
betterleaks git /path/to/repo

# Also scan merge commit patches (against the first parent)
betterleaks git /path/to/repo --include=merges

# Scan a remote PR's commits relative to its base branch
betterleaks git https://github.com/owner/repo \
  --clone-ref=refs/pull/123/head --revision=main..refs/pull/123/head

# Automatically detect a remote repository and scan its history
betterleaks https://github.com/betterleaks/betterleaks
# The default command can also be named explicitly
betterleaks auto https://github.com/betterleaks/betterleaks
# Explicitly download and scan a web response (without crawling)
betterleaks url https://example.com/config.txt

# Scan GitHub org
betterleaks github https://github.com/betterleaks
# Scan GitHub user
betterleaks github https://github.com/cooluser123456789 --include issues,prs,actions,releases,gists
# Scan a PR's title, description, and comments
betterleaks github https://github.com/betterleaks/betterleaks/pull/113

# Scan GitLab group or project
betterleaks gitlab https://gitlab.com/mygroup
betterleaks gitlab https://gitlab.com/mygroup/myproject --include issues,mrs,releases,ci-jobs
# Scan a specific GitLab merge request
betterleaks gitlab https://gitlab.com/mygroup/myproject/-/merge_requests/42

# Scan Hugging Face models, datasets, Spaces, and buckets
betterleaks huggingface https://huggingface.co/myorg
betterleaks hf https://huggingface.co/datasets/myorg/mydataset
betterleaks hf --include=discussions,prs https://huggingface.co/myorg/model
betterleaks hf hf://buckets/myorg/mybucket/path

# Scan a public s3 dataset (Common Crawl).
betterleaks s3 https://commoncrawl.s3.us-east-1.amazonaws.com/crawl-data/CC-MAIN-2018-17/segments/1524125937193.1/warc/
# Enumerate and scan every bucket in a Cloudflare R2 account
betterleaks s3 'https://<account-id>.r2.cloudflarestorage.com/*'

# Scan a registry image: every platform, historical layer, and image metadata
betterleaks container ghcr.io/owner/app:latest
# Scan one platform of a public image without saved registry credentials
betterleaks container ubuntu:24.04 --platform linux/amd64 --anonymous
# Scan an image from the local Docker daemon, or a `docker save` archive
betterleaks container --daemon docker myapp:latest
betterleaks container --archive image.tar

# Scan stdin
cat some_file.txt | betterleaks stdin

# Revalidate a known credential without running detection
printf '%s\n' "$GITHUB_TOKEN" | betterleaks validate --rule github-pat

# Find rule IDs that support credential analysis
betterleaks config show ids --analysis

# Validate it and resolve identity and permissions
printf '%s\n' "$GITHUB_TOKEN" | betterleaks analyze --rule github-pat

# Print only its status (for example, VALID)
printf '%s\n' "$GITHUB_TOKEN" | betterleaks validate --rule github-pat --simple
```

Git URL scans fetch full branch and tag history, plus notes, into a temporary
bare repository. Use `--clone-ref` to add specific review refs or patterns, or
`--clone-all-refs` to fetch all advertised refs. See the [Git scanning guide](docs/scanning.md#git)
for resource selection, commit filters, and staged-change scans.

Use `--hmac-key` or `BETTERLEAKS_FINGERPRINT_HMAC_KEY` for keyed match fingerprints;
see [fingerprint privacy and key setup](docs/scanning.md#ignore-exact-secret-values).

`-j` / `--jobs` controls detection concurrency only, defaulting to `4 * GOMAXPROCS`.
Sources manage their own bounded reads and downloads.

Rules may also define an optional `revoke` Expr for explicit credential revocation.
Use `betterleaks config show ids --revocation` to find configured support and
`betterleaks revoke --rule <id>` to execute it. Scans never run revocation.
See the [revocation guide](docs/config.md#explicit-credential-revocation).

### Redacting text

`betterleaks redact [file]` reads a file or stdin and writes sanitized text to stdout.
It uses the scanner's configured rules, RE2 by default, and replaces each detected
value with `[REDACTED]`. Use `-c` for a Betterleaks configuration.

```sh
betterleaks redact session.txt > safe.txt
producer | betterleaks redact --pending-bytes=16777216
producer | betterleaks redact --whole
git -C ../benchmarks/gitlab grep -Ih --no-color -e '^' -- | betterleaks redact > /dev/null
```

`redact` uses the same fragments as `betterleaks stdin`, processes them in
parallel, and writes them in input order. The default boundary can split a
credential and leave it visible.

For large inputs, `--pending-bytes=N` opts into regex-aware chunking in
`redact`, `stdin`, and `filesystem` (`fs`). An open multiline match can delay
output. If the reader cannot establish a safe cut within the limit, it returns
an error and withholds the pending bytes. Each file or archive member has its
own limit. The scanner uses its configured regex engine for detection. The
boundary check uses Go regexp reader probes to tell when a match is settled.
Workers may also hold previously submitted fragments. Long matches
and malformed UTF-8 can require a larger budget.

Keywords, filters, components, scanner allow markers, and recursive decoding
keep their existing fragment scope. A rule that requires a keyword elsewhere
in the file can still depend on the chosen fragment. For complete message
semantics, `redact --whole` buffers the input until EOF. A streaming error can
leave an already sanitized prefix on stdout. Successful redaction exits with
status 0. Processing and configuration errors exit with status 2.

```go
r, err := redact.New()
if err != nil {
    return err
}
safe, err := r.String(message)
```

For regex-aware SDK streaming, call `scan.NewChunkReader(cfg, maxPending)`
and set `ReadChunks` on a `sources.Reader` or `filesystem.Files`. Pass that
source to `Scanner.Scan` or `Redactor.RedactSource` using the same configuration.

Import `github.com/betterleaks/betterleaks/v2/redact` and reuse the redactor
across goroutines. Call `r.Redact(ctx, dst, src)` with an `io.Writer` and
an `io.Reader` for the same streaming behavior as the CLI. Use
`NewWithConfig(cfg, nil)` for your own config, `Fragment` for a message with
source attributes, and `RedactSource` for application-defined record boundaries.

The redactor applies source prefilters, rule paths, finding filters, and multipart
requirements. An excluded source passes through unchanged. Path-restricted rules need path metadata, which the
CLI supplies for named files. RE2 can miss matches that would have to consume
invalid UTF-8 bytes. Input-controlled
`betterleaks:allow` and `gitleaks:allow` comments have no effect on redaction.
An unchanged string can share its input storage. Go does not guarantee erasure
of the original bytes from process memory.

### Go SDK

Betterleaks can also be embedded as a Go library. Scanners and analyzers are silent by
default and safe to reuse across scans.

```sh
go get github.com/betterleaks/betterleaks/v2
```

```go
package main

import (
	"fmt"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/scan"
)

func main() {
	cfg, err := config.Default()
	if err != nil {
		panic(err)
	}
	scanner, err := scan.New(cfg)
	if err != nil {
		panic(err)
	}

	const token = "ghp_aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5" // betterleaks:allow
	for _, finding := range scanner.ScanString("GITHUB_TOKEN=" + token) {
		fmt.Println(finding.RuleID)
	}
}
```

See the [examples directory](examples/) for runnable SDK examples covering custom configuration, analysis, regex engines, and concurrent scanning.

See the [`scan` package documentation](https://pkg.go.dev/github.com/betterleaks/betterleaks/v2/scan)
for complete default-config and custom-config examples.

Experimental [C, Rust, and Node.js bindings](bindings/README.md) target macOS and
glibc Linux on x86-64 and ARM64. Rust consumers use a safe wrapper and do not need
Go installed when using a matching prebuilt archive.

### Configuration

Betterleaks' strength comes from its expressive configuration. Filtering,
validation, and analysis logic are defined as [Expr](https://expr-lang.org).
`prefilter`s run before any regex matching occurs and only have access to the
`attributes` map. `attributes` describe a resource like a git patch. Use
`prefilter`s to quickly bail out before more expensive scanning happens.
`filter`s, on the other hand, get evaluated post-regex match and have access to
the `attributes` map and candidate `finding` data like `finding["secret"]` or
`finding["match"]`.

```toml
# Global prefilter, it runs before expensive regex calls
prefilter = '''
matchesAny(attributes["path"], [
  `(?i)\.(?:bmp|gif|jpe?g|png|svg|tiff|pdf|exe)$`,
  `(?:^|/)node_modules(?:/.*)?$`,
  `(?:^|/)vendor(?:/.*)?$`
])
|| attributes["git.author_name"] == "renovate[bot]"
'''

# Global filter, it runs for _every_ candidate secret.
filter = '''
containsAny(finding["secret"], [
  "EXAMPLE",
  "CHANGEME",
  "YOUR_API_KEY_HERE",
  "0000000000000000"
])
'''

# An array of tables that contain data on how to detect secrets
[[rules]]
id = "github-pat"
description = "GitHub Personal Access Token, risking unauthorized repository access."
regex = '''ghp_[0-9a-zA-Z]{36}'''
keywords = ["ghp_"]

# Rule-level filter
filter = '''
(
    attributes["git.author_name"] == "ci-runner" &&
    matchesAny(attributes["path"], [`^mocks/`]) &&
    finding["secret"] contains "TESTING"
)
|| (entropy(finding["secret"]) <= 3.0)
'''

# Post-match-and-filter async validation check
validate = '''
let r = http.get("https://api.github.com/user", {
    "Accept": "application/vnd.github+json",
    "Authorization": "token " + finding["secret"]
  });
r.status == 200 && (r.json?.login ?? "") != "" ? {
    "result": "valid",
    "analysis": {
      "id": string(r.json?.id ?? ""),
      "username": r.json?.login ?? "",
      "scopes": strings.splitTrim(r.headers["x-oauth-scopes"] ?? "", ",")
    }
  } : r.status in [401, 403] ? {
    "result": "invalid",
    "reason": "Unauthorized"
  } : validate.unknown(r)
'''

# Analyze valid credentials using data returned by validation
analyze = '''
let input = validation.analysis;
let scopes = input["scopes"] ?? [];
{
  "identity": {
    "id": input["id"] ?? "",
    "username": input["username"] ?? ""
  },
  "metadata": {"scopes": scopes},
  "capabilities": analysis.capabilities({
    "read": matchesAny(scopes, [
      "^read:",
      "^(?:gist|notifications|project|public_repo|repo(?::status)?|repo_deployment|security_events|user(?::email)?)$"
    ]),
    "write": matchesAny(scopes, [
      "^write:",
      "^delete:packages$",
      "^(?:gist|notifications|project|public_repo|repo(?::status)?|repo_deployment|workflow)$"
    ]),
    "create_credentials": matchesAny(scopes, [
      "^admin:(?:gpg_key|public_key|ssh_signing_key)$"
    ])
  })
}
'''
```

Multipart rules declare nearby component rules with `components` and read them
through `components["rule-id"]?.secret ?? ""` or
`components["rule-id"]?.captures?.group ?? ""`. Primary-rule named groups are
available through `finding["captures"]`.

Refer to the default [betterleaks config](https://github.com/betterleaks/betterleaks/blob/main/config/betterleaks.toml) for examples and the [config docs](docs/config.md) for more information about the `betterleaks.toml` config. If you're using Betterleaks in production, it is recommended you maintain your own config instead of extending the upstream default config directly. This keeps your rule set stable across Betterleaks upgrades and lets you review new upstream rules before adopting them.

See the [scanning guide](docs/scanning.md#ignore-exact-secret-values) for
`.betterleaksignore`, `--ignore-file`, and `betterleaks fingerprint`.

Test out your rules in the [Betterleaks Playground](https://betterleaks.com/playground)

API providers can use the [provider guide](docs/provider_guide.md) to design
detectable credentials, expose validation and revocation APIs, and contribute
tested rules.

### Who uses Betterleaks?
Projects and organizations that run Betterleaks. Open a pull request to add yours!
- [Aikido Security](https://www.aikido.dev/)
- [Atlas](https://github.com/pacifio/atlas)
- [Chainloop](https://github.com/chainloop-dev/chainloop)
- [Chezmoi](https://github.com/twpayne/chezmoi)
- [CodeRabbit](https://www.coderabbit.ai/)
- [Entire.io](https://entire.io/)
- [GAMSPy](https://github.com/GAMS-dev/gamspy)
- [Kingfisher](https://github.com/mongodb/kingfisher)
- [LeakTK](https://github.com/leaktk)
- [MegaLinter](https://megalinter.io) - open-source linter aggregator for CI, ships Betterleaks out of the box ([Betterleaks page](https://megalinter.io/latest/descriptors/repository_betterleaks/))
- [Moyai](https://moyai.ai/)
- [Nhost](https://github.com/nhost/nhost)
- [Pipeleek](https://github.com/CompassSecurity/pipeleek)
- [Siemens](https://github.com/siemens)
- [Veridox](https://veridox.ai)
- [Webflow](https://github.com/webflow/ctxcop)
