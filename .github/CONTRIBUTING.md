# Contribution guidelines

## General

### Issues

If you have a feature or bug fix you would like to contribute please check if
there are any open issues describing your proposed addition. If there are open
issues, make a comment stating you are working on fixing or implementing said
issue. If not, then please open an issue describing your addition. Make sure to
link your PR to an issue.

### Pull Requests

Make sure your tests pass. Run benchmarks if it's touching any critical scanning.
New rules better not be shit

### Code organization

Organize Go packages around cohesive files rather than one file per feature,
PR, or small helper.

- **Default to keeping a struct, its methods, and its supporting helpers in the
  same file.** This includes exported and unexported methods, especially on
  public SDK types. Use `analyze/analyzer.go` as the model: `Analyzer`, its
  direct credential operations, streaming methods, and requirement queries all
  live together.
- **Do not create a new file for each feature, operation, option struct, or
  small helper.** Add new methods and helpers alongside the code they serve.
  File length alone is not a reason to split a file.
- **Split files only for clear boundaries:** platform/build-tag splits (such as
  `_unix.go` and `_windows.go`) or substantial, distinct subsystems whose
  separation makes the package genuinely easier to navigate (such as provider
  bindings in `internal/exprruntime` or packfile, history, and reflog handling
  in `sources/gogit`). When a domain grows large enough for its own file,
  prefer giving it cohesive types or functions rather than scattering methods
  of one catch-all struct across many files.
- Read the existing package before adding files. Follow its ownership and
  layout; do not reintroduce files that were deliberately consolidated.

### Tests

Tests should protect meaningful behavior and be easy to find and maintain.
More test files and more assertions are not goals in themselves.

- **Use the existing test file for the behavior you are changing.** Read the
  package's tests before adding another file. For example, a regression proving
  that scans never execute revocation belongs in `pipeline/pipeline_test.go`.
- **Do not create a new test file for every feature, bug fix, or PR.** A single
  regression or a few related cases usually belong alongside existing coverage.
  Create a separate file when it owns a distinct area of behavior or a substantial
  test suite whose separation makes the package easier to navigate.
- Extend an existing table or reuse its fixtures when the new case exercises
  the same contract. Avoid duplicating setup and helpers across small files.
- Test observable results and consequential failure modes: incorrect findings,
  leaked credentials, unintended provider requests, broken cancellation, or
  incorrect command behavior. Avoid tests that merely restate implementation
  details, check that code contains a string, or repeat coverage at every layer
  without catching a different failure.
- Straightforward renames and documentation edits generally do not need new
  tests. Update affected existing tests and run the relevant checks.
- During review, consolidate overlapping tests and remove redundant assertions.
  Preserve useful regression coverage when reorganizing files.

## Adding new Betterleaks rules

See the [provider guide](../docs/provider_guide.md) for credential design,
validation and revocation API contracts, and testing the credential lifecycle.

Rules for the [default configuration](../config/betterleaks.toml) live in
[`rules/`](../rules), one file per provider. Rules that are not specific to a
provider, such as generic API keys and passwords, live in
[`rules/generic/`](../rules/generic). `config/betterleaks.toml` is generated
from them.

1. Run `make newrule NAME={provider}` to create `rules/{provider}.go` from a
   template, or add to the provider's existing file. Each rule registers
   itself with `rulebuilder.Add`; there is no list to update.
   The helpers live in [`internal/rulebuilder`](../internal/rulebuilder).
   Here's a rule modeled on `beamer.go`, with comments added for context:

   ```golang
   package rules

   import (
       "github.com/betterleaks/betterleaks/v2/config"
       "github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
   )

   var _ = rulebuilder.Add(config.Rule{
       // Unique ID for the rule
       ID: "beamer-api-token",

       // Human readable description of the rule
       Description: "Detected a Beamer API token, potentially compromising content management and exposing sensitive notifications and updates.",
       Confidence:  "medium",

       // Regex used for detecting secrets. See below for more details
       Regex: rulebuilder.ProviderAssignment([]string{"beamer"}, `(?i)b_[a-z0-9=_\-]{44}`),

       // Lowercase keywords used for string matching on fragments (think of this as a prefilter)
       Keywords: []string{"beamer"},

       // Inputs the rule must and must not detect
       Tests: []config.RuleTest{
           rulebuilder.Match("assignment", `beamerToken = "b_ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc903f"`, "b_ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc903f"),
           rulebuilder.NoMatch("firmware file name", "R21A-A-V010SP13RC181024R16900-CN-B_250K-Release-OTA-97B6C6C59241976086FABDC41472150C.bfu"),
       },
   })
   ```

   To help with maintenance, _most_ rules should be uniform, so build the regex
   with one of three `rulebuilder` helpers:

   - `Token(pattern)` for a credential distinctive enough to stand alone. It
     adds the standard token boundaries. Pulumi's API token has the prefix
     `pul-`, which is unique enough for `Token`.
   - `Assignment(names, pattern)` for a credential that is only recognizable
     next to a name, such as `BEAMER_TOKEN = "b_..."`. Beamer's `b_` prefix is
     not unique enough on its own. Names are case-insensitive regex fragments
     and should match the rule's `Keywords`: both tell Betterleaks "_at least
     one of these strings must be present to be considered a leak_".
   - `ProviderAssignment(names, pattern)` for a provider's only credential of
     this shape. It is `Assignment` that also finds the credential in a field
     such as `api_key` or `token` inside a call, object, or config block named
     for the provider: `BeamerClient(api_key="b_...")`, a `beamer:` YAML block,
     a `[beamer]` table, or `provider "beamer" {...}`. Here names must name the
     provider, not a field. Keep `Assignment` for component rules and sibling
     rules whose values share a shape. Most rules need no options:
     - `WithFields("api key")` accepts only the listed fields, in provider
       scopes and after the provider name: `PINECONE_API_KEY=...` and
       `Pinecone(api_key="...")` match, `PINECONE_PROJECT_ID=...` does not. Write
       field names as words separated by spaces; `"api key"` also matches
       `apiKey`, `API_KEY`, `api-key`, and `api.key`.
     - `WithAssignmentAliases("CO_API_KEY")` adds a direct assignment name that
       does not contain the provider's name. It does not open a provider scope.
       Add the alias to the rule's `Keywords` so it matches on its own.

   A leading `(?i)` makes the pattern case-insensitive. If a token's prefix has
   more than `3` characters then you could probably get away with `Token`.
   Write a raw `Regex` only when no helper fits.

   The helpers are tested once across common assignment syntaxes (env files,
   JSON, YAML, source code), so a rule's tests only need to prove its format:

   - `Match(name, input, secret)`: `input` must produce exactly one finding,
     `secret`.
   - `NoMatch(name, input)`: `input` must produce no findings.
   - `MatchComponent` and `NoMatchComponent` do the same for a `SkipReport`
     component rule, whose matches are never reported on their own.

   Name each test for what it checks, such as "wrong prefix" or "placeholder",
   and use literal values rather than generated ones. For expected component
   sets, named captures, or paths, write a `config.RuleTest` literal; see
   [rule tests](../docs/config.md#check-a-config-and-its-rule-tests).

2. If you want to include filters like entropy checking, attribute filtering, or
   token efficiency filtering, set the rule's `FilterExpr` field. A filter that
   returns `true` discards the match. See [filtering](../docs/config.md#filtering).

   ```golang
   FilterExpr: `entropy(finding["secret"]) <= 3.5 || failsTokenEfficiency(finding["secret"])`,
   ```

3. Betterleaks supports secrets validation, or liveness checking, so we expect
   new rules to have validation logic. Expr powers the validation engine. Set the
   rule's `ValidateExpr` field. The result object is closed: return `result`, an
   optional `reason`, and put public evidence under `metadata`. See
   [validation and credential analysis](../docs/config.md#validation-and-credential-analysis).

   ```golang
   ValidateExpr: `let r = http.get("https://api.github.com/app", {
       "Accept": "application/vnd.github+json",
       "Authorization": "Bearer " + finding["secret"]
     });
   r.status == 200 && (r.json?.slug ?? "") != "" ? {
       "result": "valid",
       "metadata": {
         "slug": r.json?.slug ?? "",
         "name": r.json?.name ?? ""
       }
     } : r.status in [401, 403] ? {
       "result": "invalid",
       "reason": "Unauthorized"
     } : validate.unknown(r)`,
   ```

   Multipart rules set `Components` on `config.Rule`. Validation expressions
   read the primary rule's named groups from `finding["captures"]`, component
   secrets from `components["rule-id"]?.secret ?? ""`, and component named
   groups from `components["rule-id"]?.captures?.group ?? ""`.

4. When the provider exposes identity, scope, or permission information, add an
   `AnalyzeExpr`. Pass data already returned by validation through its reserved
   `analysis` object and read it from `validation.analysis`. Do not repeat a
   provider request merely to obtain data validation already had.

   Keep analysis metadata focused on triage: credential ownership, actionable
   permissions, and affected resources. Omit empty/default values and routine
   provider settings that do not help assess or remediate the finding.

   Analyzers return `identity`, `capabilities`, and `metadata`, all optional.
   Validation and revocation export their `reason` and `metadata` as
   `analysis.status_reason` and `analysis.status_metadata`; enrichment exports
   its evidence as `analysis.metadata`. The maps remain separate.
   Put useful enrichment caveats in `metadata.notes`, an optional string array,
   and omit routine prose. The runtime reserves `metadata.analysis_error` for
   enrichment failures. See the [result contract](../docs/config.md#validation-and-credential-analysis).

### Provider safety for validation and analysis

Validation and analysis run against real provider APIs. Be polite:

- Target five or fewer analysis requests per credential. Reuse
  `validation.analysis` whenever possible.
- Prefer `GET` for validation. Use `POST` only when it is non-stateful and
  cannot create or modify provider resources.
- Avoid broad resource enumeration and unbounded pagination.
- Document the endpoints used. Tests should verify request methods, paths, and
  counts with an injected HTTP transport.

If a provider cannot be checked safely, omit validation or analysis.

Credential revocation belongs exclusively in a rule's optional `RevokeExpr`
(`revoke` in TOML). Only the `revoke` command executes it; do not put revocation
requests in validation or analysis expressions. Test lookup-then-revoke workflows
with a local HTTP server, including failed lookups, missing IDs, request limits,
and evidence confirming invalidation. Return `revoked` only when invalidation is
confirmed; an asynchronous acceptance response alone is `unknown`. See the
[revocation contract](../docs/config.md#explicit-credential-revocation).

5. Run your provider's tests while you iterate, then regenerate the default
   config:

   ```sh
   go test ./rules -run TestRules/beamer
   make config
   ```

   `make config` runs every rule test, then `go generate ./rules`. It also
   checks that each rule still reports its secrets with every rule active, so
   a new rule can't hide an existing one.

6. Check out your new rules in `config/betterleaks.toml`, commit it together
   with your `rules/` file, and open a PR. CI fails if the generated config is
   out of date. If `config/betterleaks.toml` conflicts with another change,
   don't merge it by hand: run `make config` and commit the result.
