package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	Description: "Identified an Intercom API Token, which could compromise customer communication channels and data privacy.",
	ID:          "intercom-api-key",
	Confidence:  "medium",
	Regex:       rulebuilder.ScopedAssignment([]string{"intercom"}, []string{"intercom"}, []string{"api_key", "access_token", "token"}, `(?i)[a-z0-9=_\-]{60}`),
	Keywords:    []string{"intercom"},
	FilterExpr:  rulebuilder.InScopeFilter([]string{"intercom"}, []string{"api_key", "access_token", "token"}, `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `intercomToken = "ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc903fsrsj9cld-8001fa7"`, "ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc903fsrsj9cld-8001fa7"),
	},
})
