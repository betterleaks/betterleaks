# Betterleaks

<p align="center">
  <img src="docs/assets/betterleaks-cube-medium.gif" alt="Rotating Betterleaks cube" width="160" height="160" />
</p>

<p align="center">
  <a href="https://discord.gg/VMXn6hj3bT"><img src="https://img.shields.io/badge/Discord-Join-5865F2?logo=discord&amp;logoColor=white" alt="Join our Discord" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license" /></a>
  <br />
  <a href="https://x.com/lookatcomputer"><img src="https://img.shields.io/badge/%40lookatcomputer-000000?logo=x&amp;logoColor=white" alt="@lookatcomputer on X" /></a>
</p>

Betterleaks is a better secrets scanner. Development supported by
<a href="https://www.aikido.dev"><img src="docs/assets/aikido_logo_simple.png" alt="Aikido" height="18" align="middle" /></a> <a href="https://www.aikido.dev">Aikido</a>.


```bash
~ betterleaks fs ohmygodddddd.txt -a

┌─posthog-personal-api-key──○
│
│ 1 │ phx_Pu3fGbTlyxJXfQGHEZ9xi4yUFAc5EVYu7K2wC6RzKoMRBbKz
│   │ ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
│
│   path ............ ohmygodddddd.txt
│   confidence ...... HIGH
│ attributes:
│   resource ...... fs.content
│ analysis:
│   capabilities ....................... read, write
│   identity.id ........................ 881540
│   metadata.expires_at ................ "2026-12-03T22:46:33.793000Z"
│   metadata.key_id .................... "BrfT2yY5Gv9U4evUb7mNUamaXwKYv8qgNzpyvHXW"
│   metadata.region .................... "us"
│   metadata.scoped_organizations ...... [01a1f0af-4ab3-0001-1e90-750e0d8627c7]
│   metadata.scopes .................... [canvas:read, notebook:write]
│   severity ........................... HIGH
│   status ............................. VALID
└○

~ betterleaks revoke --rule posthog-personal-api-key phx_Pu3fGbTlyxJXfQGHEZ9xi4yUFAc5EVYu7K2wC6RzKoMRBbKz

REVOKED
```

> [!NOTE]
> Learn how to [run scans](docs/scanning.md), [write rules](docs/config.md), [migrate to v2](docs/v2_migration.md), or [design API keys that scanners can detect](docs/provider_guide.md).

### Installation

```bash
# Package managers (choose one)
brew install betterleaks
brew install --cask betterleaks/tap/betterleaks
pip install betterleaks-cli
mise use betterleaks@latest

# Containers
docker pull ghcr.io/betterleaks/betterleaks:v2

# Go
go install github.com/betterleaks/betterleaks/v2@latest

# Source
git clone https://github.com/betterleaks/betterleaks
cd betterleaks
make build
```



### Usage


```bash
# Scan the filesystem
betterleaks fs /path/to/target

# Validate and analyze identity and permissions
betterleaks fs /path/to/target -a

# Scan a git repo
betterleaks git /path/to/repo

# Scan a container image for secrets
betterleaks container registry.example.com/team/api:1.2.3

# Validate it and resolve identity and permissions
printf '%s\n' "$GITHUB_TOKEN" | betterleaks analyze --rule github-pat

# Revoke a Buildkite user access token
printf '%s\n' "$BUILDKITE_TOKEN" | betterleaks revoke --rule buildkite-user-access-token

# Redact credentials in logs
tail -f app.log | betterleaks redact --line-buffered
```

**Exit codes:** `0` = clean / ok, `1` = completed scan with findings (override with `--exit-code`), `2` = error or incomplete scan. See [exit codes](docs/scanning.md#exit-codes) for details and CI examples.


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

Experimental [Python](bindings/python/README.md) and [C/Rust bindings](bindings/README.md)
target macOS and glibc Linux on x86-64 and ARM64. Rust consumers use a safe wrapper
and do not need Go installed when using a matching prebuilt archive.
For the [Node.js examples](examples/README.md#python-and-nodejs), install the SDK
from npm on glibc Linux or [build it locally on macOS](examples/README.md#nodejs-on-macos)
while [our appeal](https://github.com/github/advisory-database/issues/12684#issue-7015597319) is pending.

### Configuration

Betterleaks' strength comes from its expressive configuration. Filtering,
validation, analysis, and revocation logic are defined as [Expr](https://expr-lang.org).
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

# Submit the token to GitHub when running `betterleaks revoke --rule github-pat`
revoke = '''
let base_url = env.getOrDefault("GITHUB_BASE_URL", "https://api.github.com");
let r = http.post(base_url + "/credentials/revoke", {
  "Accept": "application/vnd.github+json",
  "Content-Type": "application/json",
  "X-GitHub-Api-Version": "2026-03-10"
}, toJSON({"credentials": [finding["secret"]]}));
r.status == 202 ? {
  "result": "unknown",
  "reason": "GitHub accepted the revocation request; completion is unconfirmed",
  "metadata": {"submitted": true}
} : revoke.unknown(r)
'''
```

Multipart rules declare nearby component rules with `components` and read them
through `components["rule-id"]?.secret ?? ""` or
`components["rule-id"]?.captures?.group ?? ""`. Primary-rule named groups are
available through `finding["captures"]`.

Refer to the default [betterleaks config](https://github.com/betterleaks/betterleaks/blob/main/config/betterleaks.toml) for examples and the [config docs](docs/config.md) for more information about the `betterleaks.toml` config. If you're using Betterleaks in production, it is recommended you maintain your own config instead of extending the upstream default config directly. This keeps your rule set stable across Betterleaks upgrades and lets you review new upstream rules before adopting them.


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
- [MegaLinter](https://megalinter.io)
- [Moyai](https://moyai.ai/)
- [Nhost](https://github.com/nhost/nhost)
- [OKForest](https://github.com/okforest/validate-action)
- [Pipeleek](https://github.com/CompassSecurity/pipeleek)
- [Siemens](https://github.com/siemens)
- [Veridox](https://veridox.ai)
- [Webflow](https://github.com/webflow/ctxcop)

---

**Join our community** [Discord](https://discord.gg/VMXn6hj3bT) | [X.com](https://x.com/lookatcomputer)
