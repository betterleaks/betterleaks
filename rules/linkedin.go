package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "linkedin-client-id",
	Confidence:  "medium",
	Description: "Found a LinkedIn Client ID, risking unauthorized access to LinkedIn integrations and professional data exposure.",
	Keywords: []string{
		"linkedin",
		"linked_in",
		"linked-in",
	},
	FilterExpr: rulebuilder.MinEntropyAndTokenEfficiency,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `linkedinToken = "5fbbd6p84oe7ut"`, "5fbbd6p84oe7ut"),
	},
}, rulebuilder.Scope{
	Names:   []string{"linked[_-]?in"},
	Owners:  []string{"linkedin", "linked_in", "linked-in"},
	Fields:  []string{"client_id"},
	Pattern: `(?i)[a-z0-9]{14}`,
}))

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "linkedin-client-secret",
	Confidence:  "medium",
	Description: "Discovered a LinkedIn Client secret, potentially compromising LinkedIn application integrations and user data.",
	Keywords: []string{
		"linkedin",
		"linked_in",
		"linked-in",
	},
	FilterExpr: rulebuilder.MinEntropyAndTokenEfficiency,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `linkedinToken = "5fbbd6p84oe7ut4q"`, "5fbbd6p84oe7ut4q"),
	},
}, rulebuilder.Scope{
	Names:   []string{"linked[_-]?in"},
	Owners:  []string{"linkedin", "linked_in", "linked-in"},
	Fields:  []string{"client_secret", "secret"},
	Pattern: `(?i)[a-z0-9]{16}`,
}))
