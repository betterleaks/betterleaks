package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

// RubyGemsAPIToken validates by listing the owner's gems, a read-only call that needs no OTP.
// https://guides.rubygems.org/rubygems-org-api/
var _ = rulebuilder.Add(config.Rule{
	ID:          "rubygems-api-token",
	Confidence:  "high",
	Description: "Identified a Rubygem API token, potentially compromising Ruby library distribution and package management.",
	Regex:       rulebuilder.Token(`rubygems_[a-f0-9]{48}`),
	Keywords: []string{
		"rubygems_",
	},
	// Keys without the index scope get 403. Soft-deleted keys get 403 "invalid API key".
	ValidateExpr: rulebuilder.HTTPCheck(rulebuilder.Check{
		URL:     "https://rubygems.org/api/v1/gems.json",
		Headers: rulebuilder.Headers{"Authorization": "{secret}"},
		Responses: rulebuilder.Responses{
			200: rulebuilder.Valid,
			401: rulebuilder.Invalid,
			403: rulebuilder.Conditions{
				rulebuilder.BodyHas("invalid API key"): rulebuilder.Revoked.Because("API key was deleted"),
				rulebuilder.Otherwise:                  rulebuilder.Valid.Because("API key lacks the index scope"),
			},
		},
	}),
	FilterExpr: `entropy(finding["secret"]) <= 2.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `rubygemsAPITokenToken = "rubygems_1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4"`, "rubygems_1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4"),
		rulebuilder.Validation("active key", rulebuilder.MockResponse{Status: 200}, rulebuilder.Valid),
		rulebuilder.Validation("unauthorized", rulebuilder.MockResponse{Status: 401}, rulebuilder.Invalid),
		rulebuilder.Validation("deleted key", rulebuilder.MockResponse{Status: 403, Body: `invalid API key`}, rulebuilder.Revoked.Because("API key was deleted")),
		rulebuilder.Validation("missing index scope", rulebuilder.MockResponse{Status: 403}, rulebuilder.Valid.Because("API key lacks the index scope")),
	},
})
