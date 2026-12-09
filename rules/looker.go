package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	Description: "Found a Looker Client ID, risking unauthorized access to a Looker account and exposing sensitive data.",
	ID:          "looker-client-id",
	Confidence:  "medium",
	Keywords:    []string{"looker"},
	FilterExpr:  `entropy(finding["secret"]) < 3.0 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `lookerToken = "5fbbd6p84oe7ut4qrtte"`, "5fbbd6p84oe7ut4qrtte"),
	},
}, rulebuilder.Scope{
	Names:   []string{"looker"},
	Fields:  []string{"client_id"},
	Pattern: `(?i)[a-z0-9]{20}`,
}))

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	Description: "Found a Looker Client Secret, risking unauthorized access to a Looker account and exposing sensitive data.",
	ID:          "looker-client-secret",
	Confidence:  "medium",
	Keywords:    []string{"looker"},
	FilterExpr:  `entropy(finding["secret"]) < 3.0 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `lookerToken = "5fbbd6p84oe7ut4qrttebiwa"`, "5fbbd6p84oe7ut4qrttebiwa"),
	},
}, rulebuilder.Scope{
	Names:   []string{"looker"},
	Fields:  []string{"client_secret", "secret"},
	Pattern: `(?i)[a-z0-9]{24}`,
}))
