package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "rapidapi-access-token",
	Confidence:  "high",
	Description: "Uncovered a RapidAPI Access Token, which could lead to unauthorized access to various APIs and data services.",
	Keywords: []string{
		"rapidapi",
	},
	FilterExpr: `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `rapidapiToken = "4v8l67z---wfu0y1vd_3l1cmfzxoud8et6xy88z3pomb2z7epj"`, "4v8l67z---wfu0y1vd_3l1cmfzxoud8et6xy88z3pomb2z7epj"),
	},
}, rulebuilder.Scope{
	Names:   []string{"rapidapi"},
	Fields:  []string{"api_key", "key", "token", "access_token"},
	Pattern: `(?i)[a-z0-9_-]{50}`,
}))
