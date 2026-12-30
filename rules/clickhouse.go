package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "clickhouse-cloud-api-secret-key",
	Confidence:  "high",
	Description: "Identified a pattern that may indicate clickhouse cloud API secret key, risking unauthorized clickhouse cloud api access and data breaches on ClickHouse Cloud platforms.",
	Regex:       `\b(4b1d[A-Za-z0-9]{38})\b`,
	Keywords: []string{
		"4b1d", // Prefix
	},
	Components: []config.Component{
		{RuleID: "clickhouse-cloud-key-id"},
	},
	ValidateExpr: rulebuilder.HTTPCheck(rulebuilder.Check{
		URL:       "https://api.clickhouse.cloud/v1/organizations",
		BasicAuth: "{clickhouse-cloud-key-id}:{secret}",
		Responses: rulebuilder.Responses{
			200: rulebuilder.Conditions{rulebuilder.BodyHas(`"id":`, `"name":`): rulebuilder.Valid},
			401: rulebuilder.Invalid,
			403: rulebuilder.Invalid,
		},
	}),
	FilterExpr: `entropy(finding["secret"]) < 3.5`,
	Tests: []config.RuleTest{
		{
			Name:  "assignment",
			Input: "ClickHouseToken = \"4b1dwEZ8aNo1U9ODBqffSci1INBrltLHM2d1bHF4dq\"\nclickhouse_id = 4ywspD2Tb0gJh4QbLnDI",
			Expect: []config.ExpectedFinding{
				{Secret: "4b1dwEZ8aNo1U9ODBqffSci1INBrltLHM2d1bHF4dq", ComponentSets: []map[string]string{{"clickhouse-cloud-key-id": "4ywspD2Tb0gJh4QbLnDI"}}},
			},
		},
		{
			Name:  "ClickHouse assignment 2",
			Input: "ClickHouseToken = \"4b1dRFbD56TI2smTyVsGd5Xav0yu99ZAMPTA7z7s57\"\nclickhouse_id = 4ywspD2Tb0gJh4QbLnDI",
			Expect: []config.ExpectedFinding{
				{Secret: "4b1dRFbD56TI2smTyVsGd5Xav0yu99ZAMPTA7z7s57", ComponentSets: []map[string]string{{"clickhouse-cloud-key-id": "4ywspD2Tb0gJh4QbLnDI"}}},
			},
		},
		rulebuilder.NoMatch("Low entropy", "key = 4b1dXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"),
		rulebuilder.NoMatch("Not start of a word", "key = adf4b1dbRdW3rOcB7xLthrM4BTBGK1qPLkHigpN1bXD6z"),
		rulebuilder.Validation("active key", rulebuilder.MockResponse{Status: 200, Body: `{"id": "1", "name": "Acme"}`}, rulebuilder.Valid),
		rulebuilder.Validation("no name", rulebuilder.MockResponse{Status: 200, Body: `{"id": "1"}`}, rulebuilder.Unknown),
		rulebuilder.Validation("unauthorized", rulebuilder.MockResponse{Status: 401}, rulebuilder.Invalid),
		rulebuilder.Validation("forbidden", rulebuilder.MockResponse{Status: 403}, rulebuilder.Invalid),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "clickhouse-cloud-key-id",
	Confidence:  "high",
	Description: "Detected a ClickHouse Cloud key ID, used as a component of the clickhouse-cloud-api-secret-key composite rule.",
	Regex:       `(?i)\bclickhouse(?:.|[\n\r]){0,16}?(?:ID|USER)(?:.|[\n\r]){0,16}?([a-z0-9]{20})`,
	Keywords:    []string{"clickhouse"},
	SkipReport:  true,
	FilterExpr:  `entropy(finding["secret"]) < 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("true positive 1", "clickhouse_id = 4ywspD2Tb0gJh4QbLnDI", "4ywspD2Tb0gJh4QbLnDI"),
		rulebuilder.NoMatchComponent("false positive 1", "id = 4ywspD2Tb0gJh4QbLnDI"),
		rulebuilder.NoMatchComponent("false positive 2", "clickhouse_id = short"),
	},
})
