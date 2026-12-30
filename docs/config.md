# Betterleaks config

The `betterleaks.toml` file controls detection, filtering, validation, analysis,
and optional explicit credential revocation.
It is TOML because rules are mostly flat data plus Expr expressions.
Unknown keys are errors at every level, including inherited configurations.
Errors identify the field and its line and column; a misspelled key is never
silently ignored.

Start with [rule fields](#top-level-shape), [filters](#filtering), or
[rule tests](#check-a-config-and-its-rule-tests). For provider integration, see
[validation and analysis](#validation-and-credential-analysis),
[revocation](#explicit-credential-revocation), and the
[provider guide](provider_guide.md) with a complete example.

Configuration selection follows this order:

1. `--config` / `-c`.
2. `BETTERLEAKS_CONFIG`, containing a file path.
3. `BETTERLEAKS_CONFIG_TOML`, containing inline TOML.
4. The embedded default configuration.

Files named `.betterleaks.toml` in scan targets or the current directory are not
loaded automatically. Use `--config .betterleaks.toml` to select one. A scan
invocation resolves configuration once and uses it for every target. Explicit
config paths passed to `config show`, `config check`, or `config hash` override these defaults.

## Inspect a config

```sh
# Print the selected path, env:BETTERLEAKS_CONFIG_TOML, or default
betterleaks config path

# Print the resolved TOML config
betterleaks config show
betterleaks config show path/to/betterleaks.toml

# List all rule IDs, or only those with a provider stage
betterleaks config show ids
betterleaks config show ids --validation
betterleaks config show ids --analysis
betterleaks config show ids --revocation
betterleaks config show ids --analysis path/to/betterleaks.toml
```

`config show ids` prints sorted IDs, one per line, without making provider
requests. It uses the same config resolution as `config show`, including
`--config` and the config environment variables. A positional config path takes
precedence over `--config`. Combine flags to list rules that support every
selected stage. Use the listed IDs with `validate --rule`, `analyze --rule`,
or `revoke --rule`.

## Check a config and its rule tests

```sh
# Check the selected config, including embedded defaults when none is selected
betterleaks config check

# Check one config or every .toml file directly inside a directory
betterleaks config check path/to/config.toml
betterleaks config check path/to/configs

# Exercise the same tests with the standard library regex backend
betterleaks --regex-engine stdlib config check path/to/config.toml
```

`config check` validates configuration, compiles regexes and all expressions,
and executes `[[rules.tests]]` using the scanner. It reports failing tests by
file, rule ID, and test name, with expected and actual results, and returns a
nonzero exit status if any test or configuration fails. It runs all fixtures
after an assertion failure. Configs without tests still receive compilation
checks and report zero tests. The embedded defaults omit the fixtures from
[`rules/`](../rules). Run `go test ./rules` to exercise those fixtures.
`config check` compiles validation, analysis, and revocation expressions
without executing them or making provider requests.

Each directory entry is an independent config, so its component definitions
must be in that file or inherited through `[extend]`. Directory checks are not
recursive.

Put examples below their owning rule:

```toml
[[rules]]
id = "example-key"
regex = '''\bexample_([A-Za-z0-9]{16})\b'''
keywords = ["example_"]

[[rules.tests]]
name = "environment assignment"
input = "EXAMPLE_KEY=example_aB3dE5fG7hI9jK1m"
attributes = { path = "local.env" }
expect = [{ secret = "aB3dE5fG7hI9jK1m" }]

[[rules.tests]]
name = "too short"
input = "example_short"
expect = []
```

Each test has a nonempty name unique within its rule, an `input` string (empty
is allowed), optional source `attributes`, and an explicit `expect` array.
Use `expect = []` for a negative case. Each expected finding specifies the
extracted `secret`, optional named `captures`, and optional `componentSets`.
See the [multipart rule example](#components) for a test using all three.

Assertions compare exact finding counts, values, captures, and component
combinations. Finding and component-set order does not matter; duplicates are
counted. Omitting captures or component sets asserts that none are present.
An optional `rule` in an expected finding must equal the owning rule's ID.

Rule tests isolate the owning rule and its required and optional components,
so unrelated rules cannot suppress it through specificity. Only the owning
rule's findings are asserted. Keywords, extraction, path restrictions, global
and rule filters, component proximity, and allow comments use scanner behavior.
Global prefilters also apply. Filter evaluation errors fail the test. Tests
describe a single fragment and do not enable recursive decoding.

The default `mode = "finding"` respects `skipReport`. Use `mode = "match"`
only on a `skipReport = true` leaf rule to expose its standalone match for
testing. This bypasses reporting suppression while preserving matching and
filtering. It cannot remove a primary rule's component requirements. Also add
a normal finding-mode negative case to check that a hidden component stays hidden.

`config show` preserves rule tests. They do not affect detection
hashes and are never executed during ordinary scans. Inherited rules keep their
tests; replacing or disabling a rule replaces or removes its tests too.

## Inspect configuration hashes

```sh
# Hash the whole resolved configuration
betterleaks config hash --config custom.toml

# Compare with a finding's rule_hash
betterleaks config hash --config custom.toml --rule github-pat

# Use embedded defaults or configuration selected through environment variables
betterleaks config hash --rule github-pat

# A positional config path is also supported
betterleaks config hash custom.toml --rule github-pat
```

The command prints one bare SHA-256 hash and a newline. Invalid configurations
and unknown rule IDs fail with a nonzero exit status. It makes no provider
requests and does not compile filter or provider expressions; use `config check`
to check expressions. `--rule` selects the hash to print, preserving the rule's
required and optional component definitions.

The whole-config hash describes the configuration as loaded. A scan using
`--isolate-rule` or `--disable-rule` hashes its reduced configuration instead.
A matching rule hash means its rule and component definitions are unchanged, not that a
rescan or provider validation will produce the same result. The included and
excluded fields are described below.

## Configuration hashes for SDK caches

After loading and customizing a configuration, use `cfg.Hash()` to
identify its resolved configuration. Use `cfg.RuleHash(ruleID)` to
identify one rule together with its required and optional component definitions;
this method returns an error for an invalid configuration or unknown rule ID.
`cfg.RuleHashes()` returns all rule hashes in a caller-owned map and
validates the configuration once. Scanner computes this map during construction
and includes the corresponding `rule_hash` in each finding and component.

```go
configHash := cfg.Hash()
ruleHash, err := cfg.RuleHash("github-pat")
if err != nil {
    return err
}
```

Both hashes include matching fields, filters, component references and proximity,
specificity, confidence, `skipReport`, rule descriptions, tags, and provider
`validate`, `analyze`, and `revoke` expressions, including those on components.
Changing a component definition also changes its parent's rule hash. Provider
expressions participate even in detection-only scans; runtime flags do not change
what the hash identifies.
Only the overall hash includes the global `filter` and `prefilter` and the order
of rules. Config title, description, file path, minimum version, and rule tests
are excluded.

Hashes describe current configuration data, not an existing scanner's snapshot.
Compute them from the same state used to construct your scanner and source
filters; they are not cached inside Config. Do not mutate Config concurrently
with hashing. `Hash` does not validate the configuration; a nil Config
returns an empty string. Neither method compiles provider expressions or forces
scanner regex compilation.

Both hashes are 64-character lowercase SHA-256 hex strings with no prefix.
Compare them as opaque identities. TOML comments and formatting outside string values do not
affect the hashes. Expression and regex text is hashed exactly; equivalent
expressions with different spelling can produce different hashes. Slice order
is preserved; nil and empty slices are equivalent.

A rule hash is useful for identifying changed rule definitions, but is not enough
to reuse final findings: global filters and competing rules can change which
findings survive. Use the overall hash as one part of a scan-result cache key,
alongside input content and attributes, source and scanner settings, Betterleaks
and regex backend versions, and redaction/output policy. Provider results need
their own freshness policy because credentials can change state independently
of configuration.

## Top-level shape

Every config can use these fields:

- `title`, `description`: optional descriptive text.
- `prefilter`: global Expr expression that skips entire files, commits, or other source fragments before regex matching.
- `filter`: global Expr expression that discards specific findings after regex matching.
- `minVersion`: minimum Betterleaks binary version required. Loading fails when
  a versioned build is older, using semantic version ordering (including
  prereleases). Builds reporting `dev` skip the comparison; malformed minimum
  versions are still rejected. Each inherited configuration is checked too.
- `[extend]`: inherit rules/settings from another config or from built-in defaults.
- `[[rules]]`: secret detection rules.

The `[extend]` table accepts:

- `path`: a local TOML file, resolved relative to the working directory.
- `useDefault`: inherit the built-in configuration (`false` by default).
- `disabledRules`: IDs to remove from the inherited rule set (empty by default).

`path` and `useDefault = true` are mutually exclusive. Remote `extend.url`
loading is unsupported and rejected. Extension chains may contain at most two
inheritance steps, including `useDefault`: a child can extend a base which
extends another base. A deeper chain or cycle returns an error instead of
silently omitting rules.

When a config extends another config, Betterleaks combines each pair of global
`prefilter` and `filter` expressions as `(base) || (child)`. The base expression
runs first. If it returns `true`, Betterleaks skips the input immediately.
Rule-specific filters retain override semantics when a child config redefines
the same rule.

Rule IDs must be unique within each TOML configuration. Duplicate IDs are errors.
A child configuration can still override an inherited rule by ID using `[extend]`.

A child rule replaces the entire base rule with the same ID. There is no
intra-rule merging: omitted fields use their normal defaults, and lists such as
`keywords`, `tags`, and `components` are not combined. The child must supply its
own `regex` or `path`; an ID and a changed description alone are not a valid rule.
Base rules with other IDs are inherited unchanged unless disabled.

Defaults and validation apply after rule replacement. An overridden or disabled
base regex is not validated separately. Global `prefilter` and `filter`
expressions retain the additive behavior described above. Duplicate rule IDs
and the removed `[[rules.required]]` syntax are rejected in every loaded file,
including declarations subsequently overridden or disabled.

Each `[[rules]]` entry can use:

- `id`: unique rule identifier.
- `description`: human-readable description.
- `keywords`: strings used for fast pre-regex filtering.
- `regex`: regular expression used to detect the secret.
- `path`: regular expression restricting matching to paths; can be used without
  `regex` for a path-only rule.
- `valueGroup`: capture group used for `match.value`, which may be a secret or
  a non-secret component. Positive values are 1-based capture group indexes.
  Zero (the default) selects the first non-empty capture group, falling back to
  `match.full` if none exists. An explicitly selected group that does not
  participate produces an empty value.
- `specificity`: precedence among overlapping source matches when the higher
  rule's value contains the lower rule's value; higher numbers win (default `0`).
  Locations cover full matches, and decoded matches can cover an entire encoded
  segment. Equal values within those ranges may be combined.
- `tags`: optional metadata labels.
- `skipReport`: suppress standalone reporting of this rule, commonly used for
  credential components (`false` by default).
- `filter`: rule-specific Expr expression to discard false positives.
- `confidence`: optional `low`, `medium`, or `high` likelihood classification.
- `validate`: Expr expression to actively verify whether a secret is live.
- `analyze`: Expr expression to enrich a valid credential with identity and capabilities. Requires `validate`.
- `revoke`: optional Expr expression executed only by the `revoke` command to invalidate a credential. Scans never execute it.
- `components`: required or optional component rules used to build multipart findings.
- `tests`: detection fixtures in `[[rules.tests]]` tables, executed by `config check`.

Betterleaks checks `keywords` with a case-insensitive Aho-Corasick matcher.
A top-level content rule with keywords runs only when the fragment contains at
least one of them. Choose keywords that cover every format the regex accepts.
Without keywords, the rule is a candidate on every fragment. Betterleaks
checks hidden component rules directly when a primary rule needs them.

## Expr overview

Betterleaks uses [Expr](https://expr-lang.org/) for `prefilter`, `filter`,
`validate`, `analyze`, and `revoke` expressions.

- `prefilter` runs before regex matching and only has `attributes`.
- `filter` runs after regex matching, before component assembly, and has
  `attributes` and `finding`, including `finding.captures`. Returning `true`
  discards that match. A component rule's filter sees its own match as `finding`.
- `validate` runs after filtering and component assembly when validation is
  enabled. It has credential-only `finding` fields and one combination of `components`.
- `analyze` runs for each valid combination when analysis is enabled. It has
  the same inputs plus that combination's `validation` result.
- `revoke` runs only for an explicitly supplied credential through the `revoke`
  command. It performs its own prerequisite lookups and does not run validation
  or analysis automatically.

Use brackets to access map values. For nested data that may be absent, use `?.`
and provide a fallback with `??`:

```expr
attributes["path"]
components["account-id"]?.secret ?? ""
r.json?.login ?? ""
```

## Data available to Expr

| Name | Scope | Description |
| :--- | :--- | :--- |
| `attributes` | prefilter, filter | Source metadata. Common keys include `path`, `git.sha`, `git.author_name`, `git.author_email`, `git.date`, `git.message`, `git.remote_url`, `git.platform`, `fs.symlink`, and the read-only `fs.first_fragment` (`"true"` for a file's first chunk and `"false"` thereafter; omitted from reports). |
| `finding` | filter, validate, analyze, revoke | Primary match data. `finding.secret` is its selected value and `finding.captures` contains its named regex groups. Provider programs can read only `secret`, `captures`, and `rule_id`. Filters also receive `match`, `line`, `description`, `confidence`, `entropy` (as a string), `context`, `fragment_raw`, and offsets. |
| `components` | validate, analyze, revoke | One combination of component matches, keyed by referenced rule ID. Each has `secret` and `captures` fields. Absent optional components have no entry. |
| `validation` | analyze | This combination's validation `status`, `reason`, public `metadata`, private `analysis` handoff data, and `json`, the private JSON response. |

Use these canonical paths in rule expressions:

```expr
finding.secret
finding.captures["username"]
components["account-id"].secret
components["account-id"].captures["region"]
```

`finding.secret` is the rule's primary value, not necessarily a complete
credential or its only sensitive field. Captures belong to that same match;
components come from other rules' matches. A capture can be required for
authentication without being a component. Named groups include the selected
value group if it has a name; unmatched or empty groups are omitted during
scanning. Use `?.` and `??` for values that may be absent.

For example, a URI rule can select the password from
`postgres://alice:password@example.com/database` while capturing the username,
host, and database. Its filter can exclude a fixture using those captures:

```expr
finding.captures["username"] == "example"
&& finding.captures["host"] == "example.invalid"
```

Validation and analysis read those same paths. A component rule's named
captures stay under `components[id].captures`, even if they have the same names
as the primary rule's captures.

Top-level `secret` and `captures` bindings are not supported. Expressions using
them fail compilation. Use `finding.secret`, `finding.captures`, and
`components[id].secret` / `.captures` instead. Dot and bracket access are
equivalent: `finding.secret` and `finding["secret"]` are both supported.

See [`sources/attribute.go`](../sources/attribute.go) for common attributes
and the individual [source packages](../sources) for source-specific keys.

`finding.context` is the explicitly captured `Finding.Match.Context`, or an empty
string when none was requested. Use `--match-context 5L` or
`scan.WithMatchContext("5L")` to retain context for local filters and reporting.
Analyzer preserves this field but provider expressions cannot read it.
This text is included in JSON reports as `match.context`; there is no separate
hidden context copy and no automatic fallback to the matching line.

`Finding.Match.Line` retains the original source line(s) covering the match for
pretty output and is omitted from JSON. Local filters still use `finding.line`
and `finding.context`; these expression names are unchanged. For decoded matches,
`finding.line` uses the decoded text while `Match.Line` retains the original source.

Filter expressions also receive `finding["fragment_raw"]` and the byte offsets
`match_start_idx`, `match_end_idx`, `match_line_start_idx`, and
`match_line_end_idx`. These can be combined with Expr string slicing:

```expr
let providerMatchContext = finding["fragment_raw"][
    max(finding["match_start_idx"] - 150, finding["match_line_start_idx"]):
    min(finding["match_end_idx"] + 50, finding["match_line_end_idx"])
];
containsAny(providerMatchContext, ["provider"])
```

Regex extraction can further restrict a context window. This example recreates
a `[\w.-]{0,50}` regex preamble by retaining only the contiguous word, dot, and
hyphen suffix immediately before the match:

```expr
let genericMatchPrefix = findMatch(
    finding["fragment_raw"][
        max(finding["match_start_idx"] - 50, finding["match_line_start_idx"]):
        finding["match_start_idx"]
    ],
    `[\w.-]{0,50}$`
);
let genericMatchContext =
    genericMatchPrefix +
    finding["fragment_raw"][finding["match_start_idx"]:finding["match_end_idx"]];
containsAny(genericMatchContext, ["example_"])
```

## Filtering

Betterleaks evaluates the global `filter` first, then the rule's `filter`.
If either returns `true`, Betterleaks discards the match. In an ordinary scan,
a filter evaluation error logs a warning and leaves the match eligible.
`config check` treats evaluation errors in rule tests as failures.

### Match a literal backtick

In an Expr filter, use a double-quoted string with a literal backtick
(`` "`" ``) or the Unicode escape `"\u0060"`. A backtick-delimited Expr
string preserves `\x60` as text.

Use a TOML multiline literal string (`'''`) to pass the expression to Expr.
This filter skips a finding whose value is `` `example` `` and keeps a
finding whose value is `example`.

```toml
filter = '''
len(finding.secret) > 2
&& finding.secret startsWith "\u0060"
&& finding.secret endsWith "\u0060"
'''
```

If a shell script writes the TOML, use a quoted here-document delimiter
such as `<<'TOML'` to preserve backslashes and backticks. For a shell script
embedded in a YAML workflow, use a literal block such as `run: |` and keep
the here-document delimiter quoted.

### Filter functions

| Function | Description |
| :--- | :--- |
| `matchesAny(string-or-list, patterns)` | Returns `true` if the string, or any string in the list, matches any regex pattern. Invalid patterns fail expression evaluation. |
| `findMatch(string, pattern)` | Returns the first substring matching the regex pattern, or an empty string if there is no match. Invalid patterns fail expression evaluation. |
| `containsAny(string-or-list, terms)` | Returns `true` if the string, or any string in the list, contains a term. Matching is case-insensitive. |
| `startsWithAny(string-or-list, prefixes)` | Returns `true` if the string, or any string in the list, starts with a prefix. Matching is case-sensitive. |
| `intersects(string-or-list, candidates)` | Returns `true` if at least one input string exactly equals a candidate. Matching is case-sensitive. |
| `crypto.sha256(string)` | Returns the SHA-256 fingerprint of the exact string bytes as 64 lowercase hexadecimal characters. Available in finding filters, validation, analysis, and revocation. |
| `entropy(string)` | Returns Shannon entropy as a float. Useful for filtering non-random placeholders. |
| `tokenRatio(string)` | Returns the string's byte length divided by its token count. Higher values are more tokenizer-compressible and therefore more likely to be readable text. |
| `failsTokenEfficiency(string)` | Returns `true` when the generic-secret heuristic identifies readable text using token ratio, wordlist matches, and a length-sensitive threshold. |
| `setConfidence(level)` | Sets the current finding's `confidence` field. Use as `let _ = setConfidence(level);`. |

Prefilters expose only `attributes`, `matchesAny`, `containsAny`, and
`startsWithAny`, plus native Expr operators and built-ins. Other helpers in this
table belong to finding filters or provider expressions; using them in a
prefilter fails compilation. Move content/tokenizer checks to finding filters.
`setConfidence` is available only in finding filters. There is no `filter` namespace: native Expr
collection filtering works directly, for example `filter([1, 2, 3], { # > 1 })`.
The former `filter.*` helper names fail compilation.

Other Betterleaks helpers use their documented namespace. Unknown members of
helper namespaces fail compilation; input maps such as `attributes`,
`finding.captures`, and provider response data remain dynamic.

### Native Expr helpers and migration

Use native Expr functions for general collection and string operations:

| Removed form | Use |
| :--- | :--- |
| `filter.<helper>(...)` | `<helper>(...)`, e.g. `filter.entropy(s)` → `entropy(s)` |
| `fingerprint.sha256(s)` | `crypto.sha256(s)` |
| `env_get(name)` | `env.get(name)` |
| `unknown(response)` | `validate.unknown(response)` |
| `obfuscate(s)` | `strings.obfuscate(s)` |
| `crypto.hmac_sha256(key, message)` | `crypto.hmacSha256(key, message)` |
| `strings.url_query_escape(s)` | `strings.urlQueryEscape(s)` |
| `time.now_unix()` | `time.nowUnix()` |
| `sha256(s)` | `crypto.sha256(s)` |
| `size(collection)` | `len(collection)` |
| `substring(s, start)` | `s[max(0, start):]` to preserve the old negative-index behavior |
| `get(object, key, fallback)` | `get(object, key) ?? fallback` |
| `json.string(s)` | `toJSON(s)` |

The removed forms fail compilation. `replace` and `lastIndexOf` now use Expr's
native implementations; their existing calls remain valid. Native `replace`
also accepts a fourth argument limiting the replacement count.

`len(string)` counts Unicode code points; use `len(bytes(string))` in provider
expressions when a byte count is required. Unlike the removed `size`, `len`
rejects unsupported values instead of returning zero. A `??` fallback applies to
nil or missing values, preserving meaningful zero, false, and empty-string values.
Native string slicing supports negative indices from the end; the explicit
`max(0, start)` above preserves the removed helper's clamping behavior.

Binary helpers (`bytes`, `hex.encode`, `base64.encode`, `base64.decode`) remain
available for composing provider signatures. `base64.decode` returns bytes;
Expr's `fromBase64` returns a string. `time.nowUnix` and `time.nowRFC3339` return
formatted strings; Expr's native `now()` returns a time value.

Use `tokenRatio` when a rule needs an explicit threshold without the
generic heuristic's wordlist check. For example, this skips low-entropy or
readable-looking candidates:

```expr
entropy(finding["secret"]) < 3.0 ||
tokenRatio(finding["secret"]) >= 2.5
```

Exact secret values can be filtered without storing the plaintext:

```toml
filter = '''
crypto.sha256(finding["secret"]) in [
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
]
'''
```

The constant list on the right side of `in` is compiled into a lookup map.
This explicit global filter also applies to internal component matches.
`crypto.sha256` always computes plain SHA-256, even when `--hmac-key` is set.

Use `--ignore-file .betterleaksignore` to load a separate list of SHA-256 or
keyed HMAC fingerprints. Its entries suppress primary secrets and exclude
ignored component matches before provider work. If a required component has no
remaining matches, the primary is suppressed. Ignored optional components are
treated as absent.
See [ignore semantics](scanning.md#ignore-exact-secret-values).
Ignore files do not modify the configured filter.

Example:

```toml
filter = '''
(
    matchesAny(attributes["git.author_name"], [`\[bot\]$`]) &&
    matchesAny(attributes["path"], [`^tests/fixtures/`]) &&
    containsAny(finding["secret"], ["_MOCK_", "_TEST_"])
)
||
(
    matchesAny(attributes["path"], [`(?i)\.(?:md|txt|csv)$`]) &&
    (
        containsAny(finding["line"], ["Example:", "Placeholder:", "Replace this with"]) ||
        finding["secret"] == "SUPER_SECRET_EXAMPLE_KEY_12345"
    )
)
||
(
    entropy(finding["secret"]) <= 2.5 &&
    failsTokenEfficiency(finding["secret"])
)
'''
```

Rules may set a default confidence and broad rules may refine it in their
filter:

```toml
[[rules]]
id = "example-api-key"
regex = '''\bexample_[A-Za-z0-9]{16}\b'''
keywords = ["example_"]
confidence = "low"
filter = '''
let level = matchesAny(finding["line"], [`(?i)\b[a-z0-9]+[_.-]+token\b`]) ? "medium" : "low";
let _ = setConfidence(level);
false
'''
```

`--confidence low|medium|high` keeps findings at or above that level. Findings
without a recognized confidence attribute remain included.

## Validation and credential analysis

Validation verifies whether a detected secret is live by evaluating the rule's
`validate` Expr expression. CLI scans leave validation disabled by default.
Enable it with `-v` / `--validate` or `BETTERLEAKS_VALIDATE=true`.

Credential analysis evaluates a rule's `analyze` expression after validation
returns `valid`. Enable it with `-a` / `--analyze` or `BETTERLEAKS_ANALYZE=true`,
which implies validation. Both environment variables default to `false` when
unset; explicit flags override the corresponding variable. Use
`--validate --analyze=false` for validation only, or
`--analyze=false --validate=false` to force detection only.

Analysis can identify the credential owner and report observed capabilities.
An omitted capability means the rule couldn't establish that grant. Betterleaks
derives severity from the evidence in the [finding](schemas/finding.schema.json).

| Observed capabilities | Severity |
| :--- | :--- |
| Any of `write`, `read_secrets`, `create_credentials`, `manage_users`, or `admin` | `high` |
| `read` alone | `medium` |
| Analysis ran but returned no capabilities | `unknown` |

Validation and analysis expressions can make outbound requests and should be
loaded only from trusted configuration. CLI scans make no credential provider
requests unless validation or analysis is enabled through flags or environment
variables; commands that fetch a remote scan source may still use the network.

Analysis results may also include a `metadata` object for provider-specific
evidence discovered during analysis, such as permission names.
Unlike opt-in HTTP debug data, analysis metadata is part of normal JSON output.

The report keeps the credential check and the enrichment results separate.

| Report field | Purpose |
| :--- | :--- |
| `analysis.status` | [Validation result](#result-format) or [revocation outcome](#explicit-credential-revocation). |
| `analysis.status_reason` | Optional explanation of credential status. |
| `analysis.status_metadata` | Public evidence from validation or revocation. |
| `analysis.identity` | Owner's `id`, `username`, `name`, `email`, and optional `account` with `id`, `name`, and `domains`. |
| `analysis.capabilities` | Grants observed by the analysis expression. |
| `analysis.severity` | Severity derived from those grants. |
| `analysis.metadata` | Public evidence from enrichment. |
| `analysis.metadata.notes` | Optional array of strings describing enrichment caveats. |
| `analysis.metadata.analysis_error` | Runtime failure or request-limit error during enrichment. |
| `analysis.debug` | [HTTP diagnostics](scanning.md#validate-and-analyze) for each stage when `--provider-debug` is enabled. |

Both metadata maps survive even when they contain the same key. The private
`validation.json` and `validation.analysis` values never appear in reports unless
the analysis expression returns them.

Analyzers return only `identity`, `capabilities`, and `metadata`, all optional.
Use `metadata.notes` for useful caveats; omit routine success messages and generic
severity explanations. Notes are trimmed, empty entries are dropped, and duplicate
entries are removed in order. Empty notes are omitted. The runtime owns
`metadata.analysis_error`; analysis expressions cannot supply that key directly.
All public evidence and diagnostics are sanitized for credential values.

Analysis expressions can use the same pure matching helpers, such as
`matchesAny` and `findMatch`, as validation expressions. They also receive an
`analysis` namespace:

| Value or function | Description |
| :--- | :--- |
| `analysis.capabilities(conditions)` | Converts a map of capability names to boolean predicates into the canonical positive-only capability list. Unknown names and non-boolean values fail evaluation. |

The successful validation result remains available through `validation`.
`validation.json` is the JSON response validation received: `r.json` of its last
`http.get` or `http.post`, or `nil` if it made no such request. Betterleaks keeps it
only if the analysis expression reads it.

```expr
{"identity": {"id": validation.json?.user?.id, "email": validation.json?.user?.email}}
```

Each identity field accepts a string, or a number, which is reported as text. A field
that is missing or has any other type is omitted, and the rest are kept. Pass numbers
as they are: `string(id)` writes 1140645 as `1.140645e+06`. The response is private,
but it can contain tokens, so return only the fields you need. If the response or a
parent such as `user` isn't an object, the expression fails with
`metadata.analysis_error` and the validation result stands.

Validation expressions can place other evidence, such as a response header, in the
reserved `analysis` object. Analysis expressions read that private, cached value
through `validation.analysis`.
Providers that return a delimited scope header can normalize it once in their
validation expression with `strings.splitTrim(value, separator)`.

Within a scan, Betterleaks caches validation and analysis results by rule ID,
secret, captures, and component credentials. Each expression can make multiple
requests. `--provider-debug` bypasses both caches.

Rule authors should target five or fewer analysis requests per credential and
reuse `validation.json` or `validation.analysis` whenever possible. Prefer `GET` for validation;
use `POST` only when it cannot create or modify provider resources. See the
[rule contribution safety requirements](../.github/CONTRIBUTING.md#provider-safety-for-validation-and-analysis).

To revalidate one known credential without scanning or re-running a rule's
detection regex, use `betterleaks validate --rule <rule-id>`. See the
[`validate` and `analyze` command guide](scanning.md#validate-and-analyze) for stdin, multipart
credentials, captures, request controls, and reporting.

### Request limits

Use `--provider-workers` to set the number of concurrent credential checks in a
scan, independently of detection jobs. The default is 10. The following flags
limit outbound requests from HTTP helpers and the built-in AWS, GCP, and Azure
validators. They also apply to the direct `validate`, `analyze`, and `revoke`
commands.

| Flag | Description |
| :--- | :--- |
| `--provider-timeout DURATION` | Per-request timeout, including reading the response body. The default is `10s` and `0` uses that default. |
| `--provider-max-requests N` | Sends at most `N` requests to each provider origin per scan or direct credential operation. `0` means unlimited. |
| `--provider-rps N` | Limits all provider requests to `N` requests per second. Fractional values are accepted; `0` means unlimited. |
| `--provider-rps-rule RULE=N` | Limits one exact rule ID to `N` provider requests per second. Repeat the flag for additional rules. |

For `betterleaks fs dir1 dir2`, each distinct root starts a separate scan
with fresh request limits and caches. Files under the same root share them.

The global and rule-specific rates compose: a request must satisfy both limits.
Rate limits use strict spacing with no initial burst. A provider target is an
HTTP origin such as `https://api.github.com`; multiple rules that use the same
origin share its maximum-request budget. The default expression client follows
redirects only when the scheme matches, the host matches (ASCII
case-insensitive, with explicit ports and IPv6 zones matched exactly), and the
destination has no user information. Otherwise the expression receives the
redirect response. This includes relative redirects that inherit user
information from the original URL. Injected clients retain their own policy.
Redirects and multi-request validation
expressions count each actual outbound request. Validation cache hits do not
count. Time spent waiting for an RPS slot does not consume
`--provider-timeout`; that timeout begins when the provider request starts and
remains active while its response body is read. Redirect hops share that one
provider-time budget, while each hop still counts as an outbound request for RPS
and maximum-request enforcement.

For example:

```sh
betterleaks filesystem . -a \
  --provider-max-requests 1000 \
  --provider-rps 10 \
  --provider-rps-rule github-pat=2 \
  --provider-rps-rule github-fine-grained-pat=2
```

Once a provider target reaches `--provider-max-requests`, further requests to
that origin are blocked. If this happens during validation, the result is
`needs_validation` and `analysis.status_metadata` includes `betterleaks_max_requests_hit`,
`betterleaks_validation_target`, `betterleaks_validation_max_requests`, and
`betterleaks_validation_requests_sent`. During analysis, the validation status
is preserved and `analysis.metadata.analysis_error` explains the limit.
During explicit revocation the result is `unknown`.

### Result format

A validation expression must return a map with a `"result"` key. Supported
statuses are:

- `"valid"`
- `"needs_validation"`
- `"invalid"`
- `"revoked"`
- `"unknown"`
- `"error"`

The `result` value must be a string naming one of these statuses (case-insensitive).
A missing, non-string, or unrecognized result produces `error` with an explanation.
Use `unknown` explicitly when the rule cannot establish credential liveness.
The optional `reason` must be a string and becomes `Analysis.StatusReason`.

Validation has a closed result contract:

```expr
{"result": "valid", "reason": "Accepted", "metadata": {"account": "demo"}, "analysis": {"private_evidence": "..."}}
```

`metadata` is an optional object exported as `Analysis.StatusMetadata`.
`analysis` is an optional private object available only to the subsequent
expression as `validation.analysis`. Unknown top-level keys are errors.
Enrichment writes its own `Analysis.Metadata`, identity, and capabilities. It
does not replace the status explanation or validation metadata. Enrichment
failures appear in `analysis.metadata.analysis_error` while preserving validation
status and evidence; severity remains `unknown` when no capabilities were obtained.

### Validation functions

Validation and analysis expressions can also use the matching helpers and
`entropy` from the [filter functions](#filter-functions). Keep tokenizer checks
in finding filters. Provider expressions have no tokenizer, so `tokenRatio`
returns `0` and `failsTokenEfficiency` returns `false`. Only finding filters
can call `setConfidence`.

| Function | Description |
| :--- | :--- |
| `http.get(url, headers)` | Sends a GET request. |
| `http.post(url, headers, body)` | Sends a POST request. |
| `validate.unknown(response)` | Returns `unknown` with reason `HTTP <status>`, or `rate limited` for HTTP 429. |
| `env.get(name)` | Reads a variable allowlisted with `--provider-env-vars`. Returns `""` if the allowlisted variable is unset. |
| `env.getOrDefault(name, default)` | Reads an allowlisted environment variable, or returns `default` when env access is disabled, the name is not allowlisted, or the variable is unset. |
| `strings.obfuscate(secret)` | Randomly substitutes characters while preserving length and character classes. Some or all of the input can remain unchanged. |
| `strings.splitTrim(value, separator)` | Splits a string, trims each part, and removes empty parts. The separator must not be empty. |
| `toJSON(value)` | Native Expr JSON serialization. String inputs become quoted JSON string literals. |
| `strings.urlQueryEscape(value)` | URL-query escapes a string. Useful when building signed validation request URLs. |
| `crypto.md5(bytes)` | Returns the MD5 hash as bytes. |
| `crypto.sha1(bytes)` | Returns the SHA-1 hash as bytes. |
| `crypto.sha256(string)` | Returns the SHA-256 digest as 64 lowercase hexadecimal characters, without a prefix. |
| `crypto.hmacSha1(key, msg)` | Returns the HMAC-SHA1 signature as bytes. |
| `crypto.hmacSha256(key, msg)` | Returns the HMAC-SHA256 signature as bytes. |
| `hex.encode(bytes)` | Returns lowercase hex encoding. |
| `time.nowUnix()` | Returns the current Unix timestamp as a string. |
| `time.nowRFC3339()` | Returns the current UTC timestamp in RFC3339 format. |
| `aws.validate(key, secret)` | Makes a SigV4-signed AWS STS request to validate AWS credentials. |
| `gcp.validate(json)` | Exchanges GCP service-account or ADC JSON for an OAuth token and returns validation metadata. |
| `azure.validateStorage(account, key)` | Makes a SharedKey-signed Azure Storage request to validate an account key. |
| `azure.validateServicePrincipal(tenant, client, secret)` | Requests a Microsoft identity token to validate an Azure service principal secret. |
| `azure.validateAppConfig(endpoint, id, secret)` | Makes an HMAC-signed Azure App Configuration request to validate a connection string. |
| `azure.validateServiceBusSAS(connectionString)` | Makes a SAS-authenticated Azure Service Bus/Event Hub request to validate a connection string. |
| `base64.encode(bytes)` / `base64.decode(string)` | Encodes or decodes standard base64. |
| `let name = value; expr` | Binds a variable to avoid repeating sub-expressions. |

`http.get` and `http.post` return a response map:

| Field | Description |
| :--- | :--- |
| `r.status` | HTTP status code as an integer. |
| `r.body` | First 1 MiB of the response body as a string. |
| `r.json` | Parsed JSON value from `r.body`, or an empty object if parsing fails. Every JSON number is a float. |
| `r.headers` | Response headers with lowercased keys. |

Example:

```toml
validate = '''
let r = http.get("https://api.github.com/app", {
    "Accept": "application/vnd.github+json",
    "Authorization": "Bearer " + finding["secret"]
  });
r.status == 200 && (r.json?.slug ?? "") != "" ? {
    "result": "valid",
    "metadata": {
      "slug": r.json?.slug ?? "",
      "name": r.json?.name ?? "",
      "html_url": r.json?.html_url ?? "",
      "external_url": r.json?.external_url ?? ""
    }
  } : r.status in [401, 403] ? {
    "result": "invalid",
    "reason": "Unauthorized"
  } : validate.unknown(r)
'''
```

For more complex validation setups, such as Basic Auth, dynamic request bodies,
HMAC signatures, or composite rules, check the built-in
rules in [`rules/`](../rules).

## Explicit credential revocation

A rule may define a `revoke` Expr independently of `validate` and `analyze`.
Only `betterleaks revoke --rule <id>` executes this field. Scans, direct
validation, and direct analysis never compile or execute it. `config check`,
`config show`, and rule generation can compile it to catch authoring errors;
they do not execute it.

The expression receives the same `finding.secret`, `finding.captures`, and
`components` inputs as validation. Required captures are inferred from the
revocation expression alone. It has no `validation` result: put any lookup or
authentication steps needed for revocation directly in the expression.

Use `let` bindings and conditional expressions for lookup-then-delete workflows.
HTTP responses expose parsed JSON as `response.json`, raw text as `response.body`,
and lowercase header names as `response.headers`. JSON field access and indexing,
`findMatch(response.body, pattern)`, and header access can extract values for a
later request. Check the lookup response and extracted value before sending the
revocation request.

The revocation scope includes the existing provider helpers plus
`http.delete(url, headers)` and `revoke.unknown(response)`. DELETE is available
only in the revocation scope; use `revoke.unknown` in place of `validate.unknown`.
`http.post` is also available for providers whose revocation API uses POST.

This illustrative rule targets a placeholder API; adapt the endpoint and response
checks to the provider's documented revocation contract:

```toml
[[rules]]
id = "example-token"
regex = '''example_[A-Za-z0-9]{32}'''
revoke = '''
let headers = {"Authorization": "Bearer " + finding.secret};
let lookup = http.get("https://api.example.com/tokens/self", headers);
lookup.status != 200 ? revoke.unknown(lookup) : (
  let id = lookup.json.id ?? "";
  !(id matches "^[A-Za-z0-9_-]+$") ? {
    "result": "unknown", "reason": "No unambiguous token ID"
  } : (
    let deleted = http.delete("https://api.example.com/tokens/" + id, headers);
    deleted.status == 204 ? {
      "result": "revoked", "reason": "Provider confirmed token removal"
    } : revoke.unknown(deleted)
  )
)
'''
```

Return an object with `result` set to `revoked`, `unknown`, or `error`, and optional
`reason` and `metadata` fields. The contract is closed: other fields or malformed
results produce an `error` status. Report `revoked` only when provider evidence
confirms invalidation. For asynchronous APIs, an accepted request alone should
produce `unknown` until completion is confirmed.

The command uses the existing credential report: `analysis.status` carries the
outcome, with `analysis.status_reason` and `analysis.status_metadata` for public
details. Supplied secrets, components, and captures are redacted. Intermediate
response bodies and extracted values stay in the expression unless explicitly
placed in its public metadata or included in opt-in `--provider-debug` HTTP
diagnostics. Revocation diagnostics appear under `analysis.debug.revocation`
and use the same credential redaction as validation and analysis diagnostics.

All workflow steps share the invocation's provider request limits and environment
allowlist. A request limit or transport timeout leaves revocation unconfirmed.
Cancellation returns a command error and stops further requests; it cannot undo
a request already accepted by the provider. Each explicit invocation runs fresh,
without a revocation result cache or automatic follow-up validation.

## Components

A rule can reference other rules as required or optional components. The
primary rule supplies the reported secret and anchors the proximity check.
Here, the credential requires an account ID and can also include a session token.

```toml
[[rules]]
id = "account-id"
regex = '''account=(?P<id>acct_[0-9]+)(?:@(?P<region>[a-z-]+))?'''
skipReport = true

[[rules]]
id = "session-token"
regex = '''session=([A-Za-z0-9_-]+)'''
skipReport = true

[[rules]]
id = "credential"
regex = '''credential[=: ]+(?P<token>[A-Za-z0-9_-]+)'''
components = [
  { id = "account-id", within = "5L" },
  { id = "session-token", optional = true, within = "-2L,+4C" },
]

[[rules.tests]]
name = "account present, session absent"
input = "account=acct_123@west\ncredential=synthetic-key"
expect = [
  { secret = "synthetic-key", captures = { token = "synthetic-key" }, componentSets = [{ "account-id" = "acct_123" }] },
]

[[rules.tests]]
name = "missing account"
input = "credential=synthetic-key"
expect = []
```

Components are required by default. Use `optional = true` to attach a component
when present while still reporting the primary finding when absent.
`within` uses the same grammar as `--match-context`. The component's match must
start inside the specified window. `5L` includes the primary match and up to four
lines before and after. `100C` allows 100 bytes on either side. Signs make a
boundary directional, as in `-2L,+4C`. Without `within`, the component only
needs to occur in the same fragment.

Validation and analysis receive primary captures and matched components in this
canonical shape:

```expr
finding.secret                              // primary rule's selected value
finding.captures                             // primary rule named capture groups
components["account-id"]?.secret            // component's selected secret
components["account-id"]?.captures?.id       // component named capture group
```

Use `?.` when a component or nested field may be absent, and `??` to select a
fallback. An optional component that is not found has no entry in `components`:

```expr
let account = components["account-id"]?.secret ?? "";
let session = components["session-token"]?.secret ?? "";
let region = components["account-id"]?.captures?.region ?? "";
```

Each component combination is validated separately with the same primary
match. Analysis runs separately for each valid combination, using that
combination's validation result. Expressions do not iterate over all component
sets. Filters run before assembly and cannot inspect `components` or provider
results.

Direct SDK validation supplies this same structure through `credential.Input`:
`Secret` becomes `finding.secret`, `Captures` becomes `finding.captures`, and
each `Components[id]` supplies `components[id].secret` and `.captures`.
Direct validation skips filters and requires callers to supply capture values;
it does not run the detection regex to reconstruct them.

### Overriding rule defaults with env vars

Use `env.getOrDefault` to let users override a rule's API host, region, or
account ID. Only allow trusted overrides. A provider URL determines where
the rule sends credentials.

```expr
let base_url = env.getOrDefault("SOME_BASE_URL", "https://default.example.com");
let r = http.get(base_url + "/whoami", {"Authorization": "Bearer " + finding.secret});
r.status == 200 && (r.json?.username ?? "") != "" ? {"result": "valid"} : validate.unknown(r)
```

Allowlist the variable with `--provider-env-vars`. Repeat the flag or use
comma-separated names for multiple variables. If access is disabled,
the variable is absent from the allowlist, or the variable is unset,
`env.getOrDefault` returns the default. An explicitly empty value returns `""`.

The GitHub source infers its host from the target URL. To also validate GitHub
credentials against GitHub Enterprise Server, set `GITHUB_BASE_URL` to the
server's API URL and allowlist it for the built-in rules.

```sh
export GITHUB_BASE_URL=https://github.example.com/api/v3
betterleaks github --validate --provider-env-vars GITHUB_BASE_URL https://github.example.com/owner
```

The built-in Sentry rules default to `https://sentry.io`. For a regional or
self-hosted instance, set `SENTRY_BASE_URL` to its trusted base URL, without
`/api/0`, and allowlist the variable:

```sh
export SENTRY_BASE_URL=https://sentry.example.com
betterleaks filesystem . -a --provider-env-vars SENTRY_BASE_URL
```

Tableau Cloud requires a site content URL for personal-access-token sign-in.
Set `TABLEAU_SITE_CONTENT_URL` to the site slug from the Tableau URL and
allowlist it. Without it, the rule returns `needs_validation` without a request.

```sh
export TABLEAU_SITE_CONTENT_URL=example-site
betterleaks filesystem . -a --provider-env-vars TABLEAU_SITE_CONTENT_URL
```

`env.get` returns an Expr error when env access is disabled or the name is
missing from the allowlist. If the variable is required, also check for an
empty string before making a request.

## Validation with an LLM

An LLM can help triage generic matches. Only the issuer can establish whether
a credential works. This example returns `needs_validation` for likely secrets
and `unknown` otherwise. Keep checks that depend on the source path or
surrounding text in local filters.

The example sends candidate data to an external service. Use it only if that
disclosure is acceptable. `strings.obfuscate` preserves a prefix on inputs
longer than 20 characters and can leave other characters unchanged. The
expression skips the request if the entire value is unchanged. To enable it,
set `OPENAI_API_KEY` and pass `--validate --provider-env-vars OPENAI_API_KEY`.

```toml
[[rules]]
id = "generic-secret-llm"
description = "Generic secret classified by an LLM"
regex = '''(?i)[\w.-]{0,50}?(?:access|auth|(?-i:[Aa]pi|API)|credential|creds|key|passw(?:or)?d|secret|token)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([\w.=-]{10,150}|[a-z0-9][a-z0-9+/]{11,}={0,3})(?:\\?['"\x60]|[\s;]|\\[nr]|$)'''
keywords = ["access", "api", "auth", "key", "credential", "creds", "pass", "secret", "token"]

filter = '''
entropy(finding["secret"]) <= 4.0 ||
failsTokenEfficiency(finding["secret"])
'''

validate = '''
let candidate = strings.obfuscate(finding.secret);
let key = env.get("OPENAI_API_KEY");
candidate == finding.secret || key == "" ? {"result": "unknown"} : (
  let r = http.post("https://api.openai.com/v1/chat/completions", {
    "Authorization": "Bearer " + key,
    "Content-Type": "application/json"
  }, toJSON({
    "model": "gpt-5.4-mini",
    "messages": [
      {"role": "system", "content": "Reply SECRET if the candidate looks like a credential, otherwise OTHER."},
      {"role": "user", "content": candidate}
    ]
  }));
  r.status != 200 ? validate.unknown(r) :
    trim(r.json?.choices?.[0]?.message?.content ?? "") == "SECRET" ?
      {"result": "needs_validation"} : {"result": "unknown"}
)
'''
```

## Expr function naming

General helpers use top-level camelCase names. Domain-specific functions use
short lower-case namespaces with camelCase function names. Examples: `http.get`, `crypto.hmacSha256`,
`matchesAny`, `env.getOrDefault`, and `validate.unknown`.

Project-owned data keys stay snake_case. This includes attribute keys, finding
keys, and response map keys such as `error_code`. Capture names and component
rule IDs are user-defined and are preserved exactly as map keys.

## Adding an Expr binding

For contributors adding a new Expr function:

1. Choose the expression scope: filter/prefilter, validation, analysis, or explicit revocation.
2. Add the Go implementation in the namespace file, or create
   `internal/exprruntime/bindings_<namespace>.go` for a new namespace.
3. Register the function in that scope's compile and runtime bindings. Revocation-only functions must remain unavailable to scan-time expressions.
4. Add focused tests for compile and evaluation behavior.
5. Run `go test ./internal/exprruntime`.

## Credential boundaries

Provider caching identifies a credential by rule ID, primary value, captures and
component credentials. Paths, source attributes, confidence, full matches, lines
and context never participate in provider execution or cache identity. Repeated
occurrences therefore share provider work within one Analyzer operation
unless provider debugging is enabled.

Components must be flat: a referenced component rule cannot have components of
its own and must match content. Path-only rules may use local filters, but cannot
declare components, validation, analysis, or revocation. Their content text and offsets are
empty/zero in filter expressions.

Discovery and Analyzer input are bounded to 100 component combinations per
finding. `component_sets_truncated` records omitted combinations. A tested valid
combination establishes validity; otherwise a truncated search yields
`needs_validation`, preserving each attempted set's actual result.

`Analyzer.Requirements` describes primary and component captures needed across
validation and analysis. Use `Analyzer.ValidationRequirements` for validation
alone. Optional access and `??` fallbacks do not require a capture;
dynamic keys cannot be inferred. An explicitly selected named value group is
populated from the value, and contradictory supplied values are rejected.
