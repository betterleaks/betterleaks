package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

// Validate organization names before constructing the URL and exclude anonymous identities.
// Connection data can return HTTP 200 for anonymous callers.
// https://github.com/microsoft/azure-devops-node-api/blob/master/api/WebApi.ts
const azureDevopsValidate1 = `let organization = components["azure-devops-organization"].secret;
!(organization matches "^[A-Za-z0-9](?:[A-Za-z0-9-]{0,48}[A-Za-z0-9])?$") ? {
  "result": "unknown",
  "reason": "Invalid Azure DevOps organization name"
} : (
  let r = http.get("https://dev.azure.com/" + organization + "/_apis/connectionData", {
    "Authorization": "Basic " + base64.encode(bytes(":" + finding["secret"])),
    "Accept": "application/json",
    "X-TFS-FedAuthRedirect": "Suppress"
  });
  let user = type(r.json) == "map" ? r.json?.authenticatedUser : nil;
  r.status == 200 && type(user) == "map" && type(user?.id) == "string" &&
    lower(user.id) not in [
      "",
      "00000000-0000-0000-0000-000000000000",
      "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    ] ? {
      "result": "valid",
      "metadata": {
        "organization": organization,
        "user_id": user.id
      }
    } : r.status == 401 ? {"result": "invalid"} : validate.unknown(r)
)`

// https://learn.microsoft.com/en-us/purview/sit-defn-azure-devops-personal-access-token
var _ = rulebuilder.Add(config.Rule{
	ID:           "azure-devops-personal-access-token.1",
	Description:  "Azure DevOps personal access token (52 characters)",
	Confidence:   "medium",
	Regex:        `(?i:\b(?:azure[_-]?devops|ado)[_-][a-z0-9_-]{0,32}(?:pat|token|secret)\b[\t ]*["']?[\t ]*(?:=|:)[\t ]*["']?)([a-z2-7]{52})(?:$|[^A-Za-z0-9_+/%=-])`,
	Keywords:     []string{"azure", "ado"},
	ValidateExpr: azureDevopsValidate1,
	Components: []config.Component{
		{
			RuleID:   "azure-devops-organization",
			Within:   "8L",
			Optional: false,
		},
	},
	Tests: []config.RuleTest{
		{
			Name:  "valid - unquoted access token with organization URL",
			Input: "ADO_ACCESS_TOKEN=7ph4idmqkfo5tteutywmxse2j7hgrjejwltybhkw7sf3lyvxjipl\nADO_ORGANIZATION=https://dev.azure.com/build-team/project\n",
			Expect: []config.ExpectedFinding{
				{
					Secret: "7ph4idmqkfo5tteutywmxse2j7hgrjejwltybhkw7sf3lyvxjipl",
					ComponentSets: []map[string]string{
						{
							"azure-devops-organization": "build-team",
						},
					},
				},
			},
		},
		{
			Name:  "valid - JSON secret with organization URL",
			Input: "{\n    \"ado_secret\": \"7ph4idmqkfo5tteutywmxse2j7hgrjejwltybhkw7sf3lyvxjipl\",\n    \"organization\": \"https://dev.azure.com/build-team/project\"\n}\n",
			Expect: []config.ExpectedFinding{
				{
					Secret: "7ph4idmqkfo5tteutywmxse2j7hgrjejwltybhkw7sf3lyvxjipl",
					ComponentSets: []map[string]string{
						{
							"azure-devops-organization": "build-team",
						},
					},
				},
			},
		},
		{
			Name:   "invalid - missing organization URL",
			Input:  "AZURE_DEVOPS_PAT=\"7ph4idmqkfo5tteutywmxse2j7hgrjejwltybhkw7sf3lyvxjipl\"",
			Expect: []config.ExpectedFinding{},
		},
		{
			Name:   "invalid - build ID instead of credential name",
			Input:  "ADO_BUILD_ID=7ph4idmqkfo5tteutywmxse2j7hgrjejwltybhkw7sf3lyvxjipl\nADO_ORGANIZATION=https://dev.azure.com/build-team/project\n",
			Expect: []config.ExpectedFinding{},
		},
		{
			Name:   "invalid - token one character too short",
			Input:  "ADO_PAT=\"7ph4idmqkfo5tteutywmxse2j7hgrjejwltybhkw7sf3lyvxjip\"\nADO_ORGANIZATION=https://dev.azure.com/build-team/project\n",
			Expect: []config.ExpectedFinding{},
		},
		{
			Name:   "invalid - token one character too long",
			Input:  "ADO_PAT=\"7ph4idmqkfo5tteutywmxse2j7hgrjejwltybhkw7sf3lyvxjipla\"\nADO_ORGANIZATION=https://dev.azure.com/build-team/project\n",
			Expect: []config.ExpectedFinding{},
		},
		{
			Name:   "invalid - zero digit outside base32 alphabet",
			Input:  "ADO_PAT=\"0ph4idmqkfo5tteutywmxse2j7hgrjejwltybhkw7sf3lyvxjipl\"\nADO_ORGANIZATION=https://dev.azure.com/build-team/project\n",
			Expect: []config.ExpectedFinding{},
		},
	},
})

// Validate organization names before constructing the URL and exclude anonymous identities.
// Connection data can return HTTP 200 for anonymous callers.
// https://github.com/microsoft/azure-devops-node-api/blob/master/api/WebApi.ts
const azureDevopsValidate2 = `let organization = components["azure-devops-organization"]?.secret ?? "";
organization == "" ? {
  "result": "unknown",
  "reason": "Azure DevOps organization is required for validation"
} : !(organization matches "^[A-Za-z0-9](?:[A-Za-z0-9-]{0,48}[A-Za-z0-9])?$") ? {
  "result": "unknown",
  "reason": "Invalid Azure DevOps organization name"
} : (
  let r = http.get("https://dev.azure.com/" + organization + "/_apis/connectionData", {
    "Authorization": "Basic " + base64.encode(bytes(":" + finding["secret"])),
    "Accept": "application/json",
    "X-TFS-FedAuthRedirect": "Suppress"
  });
  let user = type(r.json) == "map" ? r.json?.authenticatedUser : nil;
  r.status == 200 && type(user) == "map" && type(user?.id) == "string" &&
    lower(user.id) not in [
      "",
      "00000000-0000-0000-0000-000000000000",
      "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    ] ? {
      "result": "valid",
      "metadata": {
        "organization": organization,
        "user_id": user.id
      }
    } : r.status == 401 ? {"result": "invalid"} : validate.unknown(r)
)`

// https://learn.microsoft.com/en-us/purview/sit-defn-azure-devops-personal-access-token
var _ = rulebuilder.Add(config.Rule{
	ID:           "azure-devops-personal-access-token.2",
	Description:  "Azure DevOps personal access token (84 characters)",
	Confidence:   "high",
	Regex:        `\b([A-Za-z0-9]{76}AZDO[A-Za-z0-9]{4})(?:$|[^A-Za-z0-9_+/%=-])`,
	Keywords:     []string{"azdo"},
	ValidateExpr: azureDevopsValidate2,
	Components: []config.Component{
		{
			RuleID:   "azure-devops-organization",
			Within:   "8L",
			Optional: true,
		},
	},
	Tests: []config.RuleTest{
		{
			Name:  "valid - quoted token with organization URL",
			Input: "ADO_PAT=\"det7YuJAZnRQO0kEqCfGK6tXotXNHCuKT0ahLn9yyWMiMErgnMkfvMBrofQyw7l1m9NoWFhRMB0oAZDOz4Tg\"\nADO_ORGANIZATION=https://dev.azure.com/build-team/project\n",
			Expect: []config.ExpectedFinding{
				{
					Secret: "det7YuJAZnRQO0kEqCfGK6tXotXNHCuKT0ahLn9yyWMiMErgnMkfvMBrofQyw7l1m9NoWFhRMB0oAZDOz4Tg",
					ComponentSets: []map[string]string{
						{
							"azure-devops-organization": "build-team",
						},
					},
				},
			},
		},
		{
			Name:  "valid - standalone token without organization URL",
			Input: "det7YuJAZnRQO0kEqCfGK6tXotXNHCuKT0ahLn9yyWMiMErgnMkfvMBrofQyw7l1m9NoWFhRMB0oAZDOz4Tg",
			Expect: []config.ExpectedFinding{
				{
					Secret: "det7YuJAZnRQO0kEqCfGK6tXotXNHCuKT0ahLn9yyWMiMErgnMkfvMBrofQyw7l1m9NoWFhRMB0oAZDOz4Tg",
				},
			},
		},
		{
			Name:  "valid - two space-separated tokens",
			Input: "det7YuJAZnRQO0kEqCfGK6tXotXNHCuKT0ahLn9yyWMiMErgnMkfvMBrofQyw7l1m9NoWFhRMB0oAZDOz4Tg det7YuJAZnRQO0kEqCfGK6tXotXNHCuKT0ahLn9yyWMiMErgnMkfvMBrofQyw7l1m9NoWFhRMB0oAZDOr8Kp",
			Expect: []config.ExpectedFinding{
				{
					Secret: "det7YuJAZnRQO0kEqCfGK6tXotXNHCuKT0ahLn9yyWMiMErgnMkfvMBrofQyw7l1m9NoWFhRMB0oAZDOz4Tg",
				},
				{
					Secret: "det7YuJAZnRQO0kEqCfGK6tXotXNHCuKT0ahLn9yyWMiMErgnMkfvMBrofQyw7l1m9NoWFhRMB0oAZDOr8Kp",
				},
			},
		},
		{
			Name:   "invalid - token one character too short",
			Input:  "ADO_PAT=\"det7YuJAZnRQO0kEqCfGK6tXotXNHCuKT0ahLn9yyWMiMErgnMkfvMBrofQyw7l1m9NoWFhRMB0oAZDOz4T\"",
			Expect: []config.ExpectedFinding{},
		},
		{
			Name:   "invalid - token one character too long",
			Input:  "ADO_PAT=\"det7YuJAZnRQO0kEqCfGK6tXotXNHCuKT0ahLn9yyWMiMErgnMkfvMBrofQyw7l1m9NoWFhRMB0oAZDOz4Tga\"",
			Expect: []config.ExpectedFinding{},
		},
		{
			Name:   "invalid - token attached to identifier prefix",
			Input:  "prefix_det7YuJAZnRQO0kEqCfGK6tXotXNHCuKT0ahLn9yyWMiMErgnMkfvMBrofQyw7l1m9NoWFhRMB0oAZDOz4Tg",
			Expect: []config.ExpectedFinding{},
		},
		{
			Name:   "invalid - punctuation inside token",
			Input:  "ADO_PAT=\"det7YuJAZn!QO0kEqCfGK6tXotXNHCuKT0ahLn9yyWMiMErgnMkfvMBrofQyw7l1m9NoWFhRMB0oAZDOz4Tg\"",
			Expect: []config.ExpectedFinding{},
		},
		{
			Name:   "invalid - lowercase AZDO signature",
			Input:  "det7YuJAZnRQO0kEqCfGK6tXotXNHCuKT0ahLn9yyWMiMErgnMkfvMBrofQyw7l1m9NoWFhRMB0oazdoz4Tg",
			Expect: []config.ExpectedFinding{},
		},
	},
})

// https://learn.microsoft.com/en-us/azure/devops/organizations/settings/naming-restrictions#organization-names
var _ = rulebuilder.Add(config.Rule{
	ID:          "azure-devops-organization",
	Description: "Azure DevOps organization used for PAT validation",
	Confidence:  "high",
	Regex:       `(?i)\bhttps://dev\.azure\.com(?::443)?/([a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?)(?:$|[/\s?#"'])`,
	Keywords:    []string{"dev.azure.com"},
	SkipReport:  true,
	Tests: []config.RuleTest{
		{
			Name:  "valid - organization extracted from project URL",
			Input: "https://dev.azure.com/build-team/project",
			Mode:  "match",
			Expect: []config.ExpectedFinding{
				{
					Secret: "build-team",
				},
			},
		},
		{
			Name:   "invalid - underscore in organization name",
			Input:  "https://dev.azure.com/build_team/project",
			Mode:   "match",
			Expect: []config.ExpectedFinding{},
		},
		{
			Name:   "invalid - Azure hostname used as a subdomain",
			Input:  "https://dev.azure.com.evil.example/build-team",
			Mode:   "match",
			Expect: []config.ExpectedFinding{},
		},
	},
})
