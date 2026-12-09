package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "gitter-access-token",
	Confidence:  "high",
	Description: "Uncovered a Gitter Access Token, which may lead to unauthorized access to chat and communication services.",
	Regex:       rulebuilder.ScopedAssignment([]string{"gitter"}, []string{"gitter"}, []string{"access_token", "api_token", "token"}, `(?i)[a-z0-9_-]{40}`),
	Keywords: []string{
		"gitter",
	},
	FilterExpr: rulebuilder.InScopeFilter([]string{"gitter"}, []string{"access_token", "api_token", "token"}, `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `gitterToken = "4v8l67z---wfu0y1vd_3l1cmfzxoud8et6xy88z3"`, "4v8l67z---wfu0y1vd_3l1cmfzxoud8et6xy88z3"),
	},
})
