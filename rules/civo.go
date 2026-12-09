package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "civo-api-key",
	Confidence:  "high",
	Description: "Detected a Civo Cloud API key, which may expose Kubernetes clusters and compute resources to unauthorized access.",
	Keywords:    []string{"civo"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	ValidateExpr: `let r = http.get("https://api.civo.com/v2/instances", {
    "Authorization": "Bearer " + finding["secret"]
  }); r.status == 200 ? {
    "result": "valid"
  } : r.status in [401, 403] ? {
    "result": "invalid",
    "reason": "Unauthorized"
  } : validate.unknown(r)`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `civoToken = "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1rysjl"`, "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1rysjl"),
		rulebuilder.NoMatch("Low entropy", `civo_token = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`),
	},
}, rulebuilder.Scope{
	Names:   []string{"civo"},
	Fields:  []string{"api_key", "token", "key"},
	Pattern: `(?i)[a-z0-9]{50}`,
}))
