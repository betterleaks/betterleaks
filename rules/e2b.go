package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "e2b-api-key",
	Confidence:  "high",
	Description: "Detected an E2B API key, which may allow unauthorized provisioning and management of E2B sandboxes.",
	Regex:       rulebuilder.Token(`e2b_[a-f0-9]{40}`),
	Keywords:    []string{"e2b_"},
	ValidateExpr: `let r = http.get("https://api.e2b.app/v2/templates?" + "limit=1", {"X-API-Key": finding["secret"]});
(r.status in [200]) ? {"result": "valid"} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
	FilterExpr: `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("shape 1", `token = "e2b_6587d1f1818fefc42f89e5de582364585c200b77"`, `e2b_6587d1f1818fefc42f89e5de582364585c200b77`),
		rulebuilder.NoMatch("near miss 1", `token = "e2b_0b6b415f9d1ea00b19fd09c0d0d2058b736d1a3"`),
	},
})
