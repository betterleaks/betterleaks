---
name: add-rule
description: Add or update a Betterleaks detection, validation, analysis, or revocation rule in rules/ and verify detection, performance, and generated config.
---

Follow `.github/CONTRIBUTING.md` (rule helpers, tests, provider safety) and
`docs/provider_guide.md` (credential and validation/revocation contracts). Never
edit `config/betterleaks.toml` by hand or commit real credentials.

## Workflow

1. Run `make newrule NAME=<provider>` for a new provider, or edit `rules/<provider>.go` (`rules/generic/` for generic rules).
2. Prefer `internal/rulebuilder` helpers (`Token`, `ProviderAssignment`, `Assignment`, `Domain`, `MinEntropy`) over raw regexes.
3. Add synthetic literal `Tests` (`Match`/`NoMatch`, or `MatchComponent`/`NoMatchComponent` for `SkipReport` rules).
4. For `ValidateExpr`, use `rulebuilder.HTTPCheck` when one `GET` request can check the credential. Read "Checking a credential with one request" in `.github/CONTRIBUTING.md` first.
   - Take every status and condition from the provider's docs, and link them in a comment above the check. Never guess what a status means: leave it out, and the result is `unknown`.
   - Add a `rulebuilder.Validation` test for every status and condition, as "Testing validation" in `.github/CONTRIBUTING.md` describes. When converting an existing rule, test only what its old expression did; add nothing from the provider's docs.
   - Write the Expr by hand only for the cases that section lists, and `rulebuilder.OAuthApp` for an OAuth client ID and secret.
5. If adding a handwritten `ValidateExpr`, or any `AnalyzeExpr`/`RevokeExpr`, extend `rules/analysis_test.go` with mock HTTP transport coverage (methods, paths, request counts, valid/invalid/ambiguous responses). Never mutate or revoke state in validation or analysis.

## Verification

1. `go test -race ./rules -run 'TestRules/<provider>|TestCompile'` (and `TestCredentialAnalysis` if provider expressions changed)
2. `make bench-rules RULE=<rule-id>` — check `WINDOW` narrowing, keyword warnings, and 64 KB `re2`/`stdlib` probes
3. `make config` — runs full rule tests + overlap precedence checks and regenerates `config/betterleaks.toml`
4. `go run . config check config/betterleaks.toml` and `go run . --regex-engine stdlib config check config/betterleaks.toml`
5. `make lint`

Commit `rules/<provider>.go` together with the regenerated `config/betterleaks.toml`.
