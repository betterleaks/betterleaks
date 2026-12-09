package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "typeform-api-token",
	Confidence:  "high",
	Description: "Uncovered a Typeform API token, which could lead to unauthorized survey management and data collection.",
	Regex:       rulebuilder.ScopedAssignment([]string{"typeform"}, []string{"typeform"}, []string{"token", "access_token", "api_token", "api_key"}, `(?i)tfp_[a-z0-9\-_\.=]{59}`),
	Keywords: []string{
		"tfp_",
		"typeform",
	},
	FilterExpr: rulebuilder.InScopeFilter([]string{"typeform"}, []string{"token", "access_token", "api_token", "api_key"}, ""),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `typeformAPITokenToken = "tfp_ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc903fsrsj9cld-8001fa"`, "tfp_ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc903fsrsj9cld-8001fa"),
	},
})
