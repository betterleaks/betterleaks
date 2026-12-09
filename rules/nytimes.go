package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "nytimes-access-token",
	Confidence:  "high",
	Description: "Detected a Nytimes Access Token, risking unauthorized access to New York Times APIs and content services.",
	Keywords: []string{
		"nytimes",
		"new-york-times",
		"newyorktimes",
	},
	FilterExpr: `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `nytimesToken = "5fbbd6p84oe7ut4qrttebiwar77s63do"`, "5fbbd6p84oe7ut4qrttebiwar77s63do"),
	},
}, rulebuilder.Scope{
	Names: []string{
		"nytimes", "new-york-times", "newyorktimes"},
	Fields:  []string{"api_key", "key", "token"},
	Pattern: `(?i)[a-z0-9=_\-]{32}`,
}))
