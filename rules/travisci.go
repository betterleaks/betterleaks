package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "travisci-access-token",
	Confidence:  "medium",
	Description: "Identified a Travis CI Access Token, potentially compromising continuous integration services and codebase security.",
	Keywords: []string{
		"travis",
		"travisci",
	},
	FilterExpr: `entropy(finding["secret"]) < 3.0 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `travisToken = "5fbbd6p84oe7ut4qrttebi"`, "5fbbd6p84oe7ut4qrttebi"),
	},
}, rulebuilder.Scope{
	Names:   []string{"travis"},
	Owners:  []string{"travis", "travisci"},
	Fields:  []string{"access_token", "api_token", "token"},
	Pattern: `(?i)[a-z0-9]{22}`,
}))
