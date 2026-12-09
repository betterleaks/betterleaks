package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "squarespace-access-token",
	Confidence:  "medium",
	Description: "Identified a Squarespace Access Token, which may compromise website management and content control on Squarespace.",
	Regex:       rulebuilder.ScopedAssignment([]string{"squarespace"}, []string{"squarespace"}, []string{"api_key", "access_token", "api_token", "token"}, `(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`),
	Keywords: []string{
		"squarespace",
	},
	FilterExpr: rulebuilder.InScopeFilter([]string{"squarespace"}, []string{"api_key", "access_token", "api_token", "token"}, ""),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `squarespaceToken = "1f7b169c-846f-218a-b552-fa82fbf86758"`, "1f7b169c-846f-218a-b552-fa82fbf86758"),
	},
})
