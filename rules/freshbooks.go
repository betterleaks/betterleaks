package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "freshbooks-access-token",
	Confidence:  "high",
	Description: "Discovered a Freshbooks Access Token, posing a risk to accounting software access and sensitive financial data exposure.",
	Regex:       rulebuilder.ProviderAssignment([]string{"freshbooks"}, `(?i)[a-z0-9]{64}`),
	Keywords: []string{
		"freshbooks",
	},
	ValidateExpr: rulebuilder.HTTPCheck(rulebuilder.Check{
		URL:     "https://api.freshbooks.com/auth/api/v1/users/me",
		Headers: rulebuilder.Headers{"Authorization": "Bearer {secret}"},
		Responses: rulebuilder.Responses{
			200: rulebuilder.Valid,
			401: rulebuilder.Invalid,
			403: rulebuilder.Invalid,
		},
	}),
	FilterExpr: `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `freshbooksToken = "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1rysjl9p9f4p8u7nz6lc"`, "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1rysjl9p9f4p8u7nz6lc"),
		rulebuilder.Validation("active token", rulebuilder.MockResponse{Status: 200}, rulebuilder.Valid),
		rulebuilder.Validation("unauthorized", rulebuilder.MockResponse{Status: 401}, rulebuilder.Invalid),
		rulebuilder.Validation("forbidden", rulebuilder.MockResponse{Status: 403}, rulebuilder.Invalid),
	},
})
