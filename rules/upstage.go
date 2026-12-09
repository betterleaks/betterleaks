package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "upstage-api-key",
	Confidence:  "medium",
	Description: "Detected an Upstage AI API key, which may expose Solar language models and document AI services to unauthorized access.",
	Regex:       rulebuilder.ScopedAssignment([]string{"upstage"}, []string{"upstage"}, []string{"api_key", "key"}, `(?i)[A-Za-z0-9]{40,50}`),
	Keywords:    []string{"upstage"},
	FilterExpr:  rulebuilder.InScopeFilter([]string{"upstage"}, []string{"api_key", "key"}, `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`),
	ValidateExpr: `let r = http.get("https://api.upstage.ai/v1/models", {
    "Authorization": "Bearer " + finding["secret"]
  }); r.status == 200 && (r.body contains '"data"') ? {
    "result": "valid"
  } : r.status in [401, 403] ? {
    "result": "invalid",
    "reason": "Unauthorized"
  } : validate.unknown(r)`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `upstageToken = "RFbD56TI2smTyVsGd5Xav0yu99ZAMPTA7z7s575k"`, "RFbD56TI2smTyVsGd5Xav0yu99ZAMPTA7z7s575k"),
		rulebuilder.NoMatch("Low entropy", `upstage_token = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`),
	},
})
