package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "digitalocean-pat",
	Confidence:  "high",
	Description: "Discovered a DigitalOcean Personal Access Token, posing a threat to cloud infrastructure security and data privacy.",
	Regex:       rulebuilder.Token(`dop_v1_[a-f0-9]{64}`),
	Keywords:    []string{"dop_v1_"},
	FilterExpr:  `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `doToken = "dop_v1_1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edc"`, "dop_v1_1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edc"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "digitalocean-access-token",
	Confidence:  "high",
	Description: "Found a DigitalOcean OAuth Access Token, risking unauthorized cloud resource access and data compromise.",
	Regex:       rulebuilder.Token(`doo_v1_[a-f0-9]{64}`),
	Keywords:    []string{"doo_v1_"},
	FilterExpr:  `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `doToken = "doo_v1_1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edc"`, "doo_v1_1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edc"),
		rulebuilder.Validation("active token", rulebuilder.MockResponse{Status: 200}, rulebuilder.Valid),
		rulebuilder.Validation("unauthorized", rulebuilder.MockResponse{Status: 401}, rulebuilder.Invalid),
		rulebuilder.Validation("missing account:read scope", rulebuilder.MockResponse{Status: 403, Body: `{"message": "You are not authorized to perform this operation"}`}, rulebuilder.Valid.Because("Token lacks the account:read scope")),
		rulebuilder.Validation("other 403", rulebuilder.MockResponse{Status: 403}, rulebuilder.Unknown),
	},
	// A live token without the account:read scope gets a 403; a bad one gets a 401.
	// https://docs.digitalocean.com/reference/api/create-personal-access-token/
	ValidateExpr: rulebuilder.HTTPCheck(rulebuilder.Check{
		URL:     "https://api.digitalocean.com/v2/account",
		Headers: rulebuilder.Headers{"Authorization": "Bearer {secret}"},
		Responses: rulebuilder.Responses{
			200: rulebuilder.Valid,
			401: rulebuilder.Invalid,
			403: rulebuilder.Conditions{
				rulebuilder.JSONEquals("message", "You are not authorized to perform this operation"): rulebuilder.Valid.Because("Token lacks the account:read scope"),
			},
		},
	}),
	AnalyzeExpr: `{
  "identity": {
    "id": validation.json?.account?.uuid,
    "email": validation.json?.account?.email,
    "name": validation.json?.account?.name
  }
}`,
})

var _ = rulebuilder.Add(config.Rule{
	Description: "Uncovered a DigitalOcean OAuth Refresh Token, which could allow prolonged unauthorized access and resource manipulation.",
	ID:          "digitalocean-refresh-token",
	Confidence:  "high",
	Regex:       rulebuilder.Token(`(?i)dor_v1_[a-f0-9]{64}`),
	Keywords:    []string{"dor_v1_"},
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `doToken = "dor_v1_1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edc"`, "dor_v1_1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edc"),
	},
})
