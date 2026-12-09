package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "fal-api-key.1",
	Confidence:  "high",
	Description: "Fal.ai API key, which may allow access to model execution, billing, and platform APIs.",
	Regex: rulebuilder.ScopedAssignment(
		[]string{"falai", "fal_ai", "fal-ai", "fal.ai", "fal-api", "fal_api", "fal_key", "fal-key"}, []string{"falai", "fal_ai", "fal-ai", "fal.ai", "fal-api", "fal_api", "fal_key", "fal-key"}, []string{"api_key", "credentials", "key"},
		`[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}:[a-f0-9]{32}`,
	),
	Keywords: []string{"falai", "fal_ai", "fal-ai", "fal.ai", "fal-api", "fal_api", "fal_key", "fal-key"},
	ValidateExpr: `let r = http.get("https://api.fal.ai/v1/models/pricing?endpoint_id=fal-ai%2Fflux%2Fdev", {
    "Authorization": "Key " + finding["secret"],
    "Accept": "application/json"
  }); r.status == 200 && (r.body contains "\"prices\"") ? {
    "result": "valid"
  } : r.status == 401 && (r.json?.error?.type ?? "") == "authorization_error" ? {
    "result": "invalid",
    "reason": (r.json?.error?.message ?? "Invalid API key")
  } : validate.unknown(r)`,
	FilterExpr: rulebuilder.InScopeFilter([]string{"falai", "fal_ai", "fal-ai", "fal.ai", "fal-api", "fal_api", "fal_key", "fal-key"}, []string{"api_key", "credentials", "key"}, rulebuilder.MinEntropy(3.5)),
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", `fal.ai api key: "1f7b169c-1f7b-1f7b-1f7b-1f7b169c846f:bf5c97d2d2a313e4f95957818a7b3edc"`, "1f7b169c-1f7b-1f7b-1f7b-1f7b169c846f:bf5c97d2d2a313e4f95957818a7b3edc"),
		rulebuilder.Match("true positive 2", "fal-api=1f7b169c-1f7b-1f7b-1f7b-1f7b169c846f:bf5c97d2d2a313e4f95957818a7b3edc", "1f7b169c-1f7b-1f7b-1f7b-1f7b169c846f:bf5c97d2d2a313e4f95957818a7b3edc"),
		rulebuilder.NoMatch("false positive 1", "API_KEY=1f7b169c-1f7b-1f7b-1f7b-1f7b169c846f:bf5c97d2d2a313e4f95957818a7b3edc"),
		rulebuilder.NoMatch("false positive 2", "FAL_KEY=847c02a9-db27-42d5-b781-9cf5c72b3e0d:short"),
		rulebuilder.NoMatch("false positive 3", "FAL_KEY=00000000-0000-0000-0000-000000000000:00000000000000000000000000000000"),
	},
})
