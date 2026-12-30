package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "searchapi-api-key",
	Confidence:  "medium",
	Description: "Detected a SearchApi API key, which may allow unauthorized use of SearchApi search quota and account usage details.",
	Regex:       rulebuilder.ProviderAssignment([]string{"searchapi"}, `(?i)[a-z0-9]{24}`),
	Keywords:    []string{"searchapi"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	ValidateExpr: rulebuilder.HTTPCheck(rulebuilder.Check{
		URL:     "https://www.searchapi.io/api/v1/me",
		Headers: rulebuilder.Headers{"Authorization": "Bearer {secret}"},
		Responses: rulebuilder.Responses{
			200: rulebuilder.Conditions{rulebuilder.JSONHas("account"): rulebuilder.Valid},
			401: rulebuilder.Invalid,
			403: rulebuilder.Invalid,
		},
	}),
	Tests: []config.RuleTest{
		rulebuilder.Match("env assignment", `SEARCHAPI_API_KEY=Hq7RmXv2Tz9KpWc4NbYd8FsJ`, "Hq7RmXv2Tz9KpWc4NbYd8FsJ"),
		rulebuilder.Match("client keyword argument", `client = SearchApi(api_key="w3PxQ9mTn5RbZ2kVh7CdYs4G")`, "w3PxQ9mTn5RbZ2kVh7CdYs4G"),
		rulebuilder.NoMatch("too short", `SEARCHAPI_API_KEY=Hq7RmXv2Tz9KpWc4NbYd`),
		rulebuilder.NoMatch("too long", `SEARCHAPI_API_KEY=Hq7RmXv2Tz9KpWc4NbYd8FsJ7`),
		rulebuilder.NoMatch("low entropy", `SEARCHAPI_API_KEY=aaaaaaaaaaaaaaaaaaaaaaaa`),
		rulebuilder.Validation("active key", rulebuilder.MockResponse{Status: 200, Body: `{"account": {"id": "1"}}`}, rulebuilder.Valid),
		rulebuilder.Validation("no account", rulebuilder.MockResponse{Status: 200, Body: `{}`}, rulebuilder.Unknown),
		rulebuilder.Validation("unauthorized", rulebuilder.MockResponse{Status: 401}, rulebuilder.Invalid),
		rulebuilder.Validation("forbidden", rulebuilder.MockResponse{Status: 403}, rulebuilder.Invalid),
	},
})
