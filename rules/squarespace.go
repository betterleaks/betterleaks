package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "squarespace-access-token",
	Confidence:  "medium",
	Description: "Identified a Squarespace Access Token, which may compromise website management and content control on Squarespace.",
	Keywords: []string{
		"squarespace",
	},
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `squarespaceToken = "1f7b169c-846f-218a-b552-fa82fbf86758"`, "1f7b169c-846f-218a-b552-fa82fbf86758"),
	},
}, rulebuilder.Scope{
	Names:   []string{"squarespace"},
	Fields:  []string{"api_key", "access_token", "api_token", "token"},
	Pattern: `(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`,
}))
