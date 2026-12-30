package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "deno-account-token",
	Confidence:  "high",
	Description: "Detected a Deno account token, which may expose Deno Deploy account access.",
	Regex:       rulebuilder.Token(`ddp_[A-Za-z0-9]{36}`),
	Keywords:    []string{"ddp_"},
	ValidateExpr: rulebuilder.HTTPCheck(rulebuilder.Check{
		URL:     "https://api.deno.com/v1/user",
		Headers: rulebuilder.Headers{"Authorization": "Bearer {secret}"},
		Responses: rulebuilder.Responses{
			200: rulebuilder.Conditions{rulebuilder.BodyHas(`"id"`): rulebuilder.Valid},
			401: rulebuilder.Invalid,
			403: rulebuilder.Invalid,
		},
	}),
	FilterExpr: rulebuilder.MinEntropy(3.5),
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", "DENO_DEPLOY_TOKEN=ddp_A7h3Lm9Qw2Rt6Yu8Ks4Vz1Np5Cx0Bd7EfGhJ", "ddp_A7h3Lm9Qw2Rt6Yu8Ks4Vz1Np5Cx0Bd7EfGhJ"),
		rulebuilder.Match("true positive 2", `deno_token = "ddp_M4nT7pQs8Vx1Zc3Df5Gh7Jk9Lm2Np4Qr6StU"`, "ddp_M4nT7pQs8Vx1Zc3Df5Gh7Jk9Lm2Np4Qr6StU"),
		rulebuilder.Validation("active token", rulebuilder.MockResponse{Status: 200, Body: `{"id": "1"}`}, rulebuilder.Valid),
		rulebuilder.Validation("no ID", rulebuilder.MockResponse{Status: 200, Body: `{}`}, rulebuilder.Unknown),
		rulebuilder.Validation("unauthorized", rulebuilder.MockResponse{Status: 401}, rulebuilder.Invalid),
		rulebuilder.Validation("forbidden", rulebuilder.MockResponse{Status: 403}, rulebuilder.Invalid),
	},
})
