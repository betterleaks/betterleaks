package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	Description: "Discovered a potential Asana Client ID, risking unauthorized access to Asana projects and sensitive task information.",
	ID:          "asana-client-id",
	Confidence:  "high",
	Regex:       rulebuilder.ScopedAssignment([]string{"asana"}, []string{"asana"}, []string{"client_id"}, `(?i)[0-9]{16}`),
	Keywords:    []string{"asana"},
	FilterExpr:  rulebuilder.InScopeFilter([]string{"asana"}, []string{"client_id"}, `entropy(finding["secret"]) < 2.75`),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `asanaToken = "1779185060412984"`, "1779185060412984"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	Description: "Identified an Asana Client Secret, which could lead to compromised project management integrity and unauthorized access.",
	ID:          "asana-client-secret",
	Confidence:  "high",
	Regex:       rulebuilder.ScopedAssignment([]string{"asana"}, []string{"asana"}, []string{"client_secret", "api_secret", "secret"}, `(?i)[a-z0-9]{32}`),
	Keywords:    []string{"asana"},
	FilterExpr:  rulebuilder.InScopeFilter([]string{"asana"}, []string{"client_secret", "api_secret", "secret"}, `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `asanaToken = "5fbbd6p84oe7ut4qrttebiwar77s63do"`, "5fbbd6p84oe7ut4qrttebiwar77s63do"),
	},
})
