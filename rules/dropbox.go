package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	Description: "Identified a Dropbox API secret, which could lead to unauthorized file access and data breaches in Dropbox storage.",
	ID:          "dropbox-api-token",
	Confidence:  "medium",
	FilterExpr:  rulebuilder.MinEntropyAndTokenEfficiency,
	Keywords:    []string{"dropbox"},
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `dropboxToken = "5fbbd6p84oe7ut4"`, "5fbbd6p84oe7ut4"),
	},
}, rulebuilder.Scope{
	Names:   []string{"dropbox"},
	Fields:  []string{"access_token", "oauth2_access_token", "api_token", "app_secret", "token"},
	Pattern: `(?i)[a-z0-9]{15}`,
}))

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "dropbox-short-lived-api-token",
	Confidence:  "high",
	Description: "Discovered a Dropbox short-lived API token, posing a risk of temporary but potentially harmful data access and manipulation.",
	Keywords:    []string{"dropbox"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests:       []config.RuleTest{},
}, rulebuilder.Scope{
	Names:   []string{"dropbox"},
	Fields:  []string{"access_token", "oauth2_access_token", "api_token", "token"},
	Pattern: `(?i)sl\.[a-z0-9\-=_]{135}`,
}))

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "dropbox-long-lived-api-token",
	Confidence:  "high",
	Description: "Found a Dropbox long-lived API token, risking prolonged unauthorized access to cloud storage and sensitive data.",
	Keywords:    []string{"dropbox"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests:       []config.RuleTest{},
}, rulebuilder.Scope{
	Names:   []string{"dropbox"},
	Fields:  []string{"access_token", "oauth2_access_token", "api_token", "token"},
	Pattern: `(?i)[a-z0-9]{11}(?:AAAAAAAAAA)[a-z0-9\-_=]{43}`,
}))
