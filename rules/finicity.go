package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	Description: "Identified a Finicity Client Secret, which could lead to compromised financial service integrations and data breaches.",
	ID:          "finicity-client-secret",
	Confidence:  "high",
	Keywords:    []string{"finicity"},
	FilterExpr:  `entropy(finding["secret"]) < 3.0 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `finicityToken = "5fbbd6p84oe7ut4qrtte"`, "5fbbd6p84oe7ut4qrtte"),
	},
}, rulebuilder.Scope{
	Names:   []string{"finicity"},
	Fields:  []string{"partner_secret", "client_secret", "secret"},
	Pattern: `(?i)[a-z0-9]{20}`,
}))

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	Description: "Detected a Finicity API token, potentially risking financial data access and unauthorized financial operations.",
	ID:          "finicity-api-token",
	Confidence:  "high",
	Keywords:    []string{"finicity"},
	FilterExpr:  `entropy(finding["secret"]) < 3.3 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `finicityToken = "1f7b169c846f218ab552fa82fbf86758"`, "1f7b169c846f218ab552fa82fbf86758"),
	},
}, rulebuilder.Scope{
	Names:   []string{"finicity"},
	Fields:  []string{"app_key", "api_token", "access_token", "token"},
	Pattern: `(?i)[a-f0-9]{32}`,
}))
