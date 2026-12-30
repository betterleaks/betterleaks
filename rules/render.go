package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "render-api-key",
	Confidence:  "high",
	Description: "Detected a Render API key, which may expose hosted services and account resources to unauthorized access.",
	Regex:       rulebuilder.Token(`rnd_[A-Za-z0-9]{28}`),
	Keywords:    []string{"rnd_"},
	ValidateExpr: rulebuilder.HTTPCheck(rulebuilder.Check{
		URL:     "https://api.render.com/v1/services?limit=1",
		Headers: rulebuilder.Headers{"Authorization": "Bearer {secret}"},
		Responses: rulebuilder.Responses{
			200: rulebuilder.Valid,
			401: rulebuilder.Invalid,
			403: rulebuilder.Invalid,
		},
	}),
	FilterExpr: rulebuilder.MinEntropy(3.5),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `renderToken = "rnd_RFbD56TI2smTyVsGd5Xav0yu99ZA"`, "rnd_RFbD56TI2smTyVsGd5Xav0yu99ZA"),
		rulebuilder.NoMatch("false positive 1", "rnd_jYBekhjOgICntzWUNO2ye4yCNKb"),
		rulebuilder.NoMatch("false positive 2", "rnd_jYBekhjOgICntzWUNO2ye4y_NKbk"),
		rulebuilder.Validation("active key", rulebuilder.MockResponse{Status: 200}, rulebuilder.Valid),
		rulebuilder.Validation("unauthorized", rulebuilder.MockResponse{Status: 401}, rulebuilder.Invalid),
		rulebuilder.Validation("forbidden", rulebuilder.MockResponse{Status: 403}, rulebuilder.Invalid),
	},
})
