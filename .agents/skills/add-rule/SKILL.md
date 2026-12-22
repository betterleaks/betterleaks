---
name: add-rule
description: Add or update a Betterleaks detection, validation, analysis, or revocation rule in rules/ and verify detection, performance, and generated config.
---

Follow `.github/CONTRIBUTING.md` (rule helpers, tests, provider safety) and
`docs/provider_guide.md` (credential and validation/revocation contracts). Never
edit `config/betterleaks.toml` by hand or commit real credentials.

## Workflow

1. Run `make newrule NAME=<provider>` for a new provider, or edit `rules/<provider>.go` (`rules/generic/` for generic rules).
2. Prefer `internal/rulebuilder` helpers (`Token`, `ProviderAssignment`, `Assignment`, `Domain`, `MinEntropy`, `BearerGetValidationExpr`) over raw regexes.
3. Add synthetic literal `Tests` (`Match`/`NoMatch`, or `MatchComponent`/`NoMatchComponent` for `SkipReport` rules).
4. If adding `ValidateExpr`/`AnalyzeExpr`/`RevokeExpr`, extend `rules/analysis_test.go` with mock HTTP transport coverage (methods, paths, request counts, valid/invalid/ambiguous responses). Never mutate or revoke state in validation or analysis.

## Verification

1. `go test -race ./rules -run TestRules/<provider>` (and `TestCredentialAnalysis` if provider expressions changed)
2. `make bench-rules RULE=<rule-id>` — check `WINDOW` narrowing, keyword warnings, and 64 KB `re2`/`stdlib` probes
3. `make config` — runs full rule tests + overlap precedence checks and regenerates `config/betterleaks.toml`
4. `go run . config check config/betterleaks.toml` and `go run . --regex-engine stdlib config check config/betterleaks.toml`
5. `make lint`

Commit `rules/<provider>.go` together with the regenerated `config/betterleaks.toml`.
