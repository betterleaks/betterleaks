package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "linkedin-client-id",
	Confidence:  "medium",
	Description: "Found a LinkedIn Client ID, risking unauthorized access to LinkedIn integrations and professional data exposure.",
	Regex:       rulebuilder.ScopedAssignment([]string{"linked[_-]?in"}, []string{"linkedin", "linked_in", "linked-in"}, []string{"client_id"}, `(?i)[a-z0-9]{14}`),
	Keywords: []string{
		"linkedin",
		"linked_in",
		"linked-in",
	},
	FilterExpr: rulebuilder.InScopeFilter([]string{"linkedin", "linked_in", "linked-in"}, []string{"client_id"}, rulebuilder.MinEntropyAndTokenEfficiency),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `linkedinToken = "5fbbd6p84oe7ut"`, "5fbbd6p84oe7ut"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "linkedin-client-secret",
	Confidence:  "medium",
	Description: "Discovered a LinkedIn Client secret, potentially compromising LinkedIn application integrations and user data.",
	Regex:       rulebuilder.ScopedAssignment([]string{"linked[_-]?in"}, []string{"linkedin", "linked_in", "linked-in"}, []string{"client_secret", "secret"}, `(?i)[a-z0-9]{16}`),
	Keywords: []string{
		"linkedin",
		"linked_in",
		"linked-in",
	},
	FilterExpr: rulebuilder.InScopeFilter([]string{"linkedin", "linked_in", "linked-in"}, []string{"client_secret", "secret"}, rulebuilder.MinEntropyAndTokenEfficiency),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `linkedinToken = "5fbbd6p84oe7ut4q"`, "5fbbd6p84oe7ut4q"),
	},
})
