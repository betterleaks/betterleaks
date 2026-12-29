package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "salesforce-instance-url.1",
	Confidence:  "high",
	Description: "Salesforce instance host, used as a component of the Salesforce access-token rule.",
	Regex:       rulebuilder.Subdomain("salesforce.com"),
	Keywords:    []string{"salesforce.com"},
	SkipReport:  true,
	// Keep My Domain hosts and instance hosts such as na123.
	FilterExpr: `!(finding["secret"] matches "(?i)^(?:.+[.]my|[a-z]{2,8}[0-9]{1,4})[.]salesforce[.]com$")`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("true positive 1", "SALESFORCE_INSTANCE_URL=https://example123.my.salesforce.com", "example123.my.salesforce.com"),
		rulebuilder.MatchComponent("true positive 2", "SALESFORCE_INSTANCE_URL=https://acme--dev.sandbox.my.salesforce.com", "acme--dev.sandbox.my.salesforce.com"),
		rulebuilder.MatchComponent("true positive 3", "SALESFORCE_INSTANCE_URL=https://na123.salesforce.com", "na123.salesforce.com"),
		rulebuilder.NoMatchComponent("false positive 1", "SALESFORCE_INSTANCE_URL=https://example.com"),
		rulebuilder.NoMatchComponent("false positive 2", "SALESFORCE_INSTANCE_URL=https://-invalid.my.salesforce.com"),
		rulebuilder.NoMatchComponent("false positive 3", "SALESFORCE_INSTANCE_URL=https://my.salesforce.com.evil.example"),
		rulebuilder.NoMatchComponent("My Domain suffix alone", "SALESFORCE_INSTANCE_URL=https://my.salesforce.com"),
		rulebuilder.NoMatchComponent("shared login host", "SALESFORCE_LOGIN_URL=https://login.salesforce.com"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "salesforce-access-token.1",
	Confidence:  "high",
	Description: "Salesforce access token.",
	Regex:       rulebuilder.Token(`00[A-Za-z0-9]{13}![A-Za-z0-9._-]{80,260}`),
	Keywords:    []string{"salesforce.com"},
	Components: []config.Component{
		{RuleID: "salesforce-instance-url.1", Within: "30L"},
	},
	ValidateExpr: `let r = http.get("https://" + (components["salesforce-instance-url.1"]?.secret ?? "") + "/services/data/v67.0/limits", {
    "Authorization": "Bearer " + finding["secret"],
    "Accept": "application/json"
  }); r.status == 200 && (r.body contains "\"DailyApiRequests\"") ? {
    "result": "valid"
  } : r.status == 403 && (r.body contains "\"REQUEST_LIMIT_EXCEEDED\"") ? {
    "result": "valid",
    "reason": "Authenticated but the organization API request limit is exceeded"
  } : r.status == 401 ? {
    "result": "invalid",
    "reason": "Unauthorized"
  } : validate.unknown(r)`,
	FilterExpr: rulebuilder.MinEntropy(3.3),
	Tests: []config.RuleTest{
		{
			Name:  "true positive 1",
			Input: "SALESFORCE_INSTANCE_URL=https://example123.my.salesforce.com\nSALESFORCE_ACCESS_TOKEN=00RFbD56TI2smTy!YiZCmtb-JDzrn7j7hg5cgcVBx5xLq3EBscMTKTbcLb2GGFG7kQZEa7bbQGBv9ggrmBcF_Eyrdy5MAe9Xjj0jmpGeTFtm.U-G",
			Expect: []config.ExpectedFinding{
				{Secret: "00RFbD56TI2smTy!YiZCmtb-JDzrn7j7hg5cgcVBx5xLq3EBscMTKTbcLb2GGFG7kQZEa7bbQGBv9ggrmBcF_Eyrdy5MAe9Xjj0jmpGeTFtm.U-G", ComponentSets: []map[string]string{{"salesforce-instance-url.1": "example123.my.salesforce.com"}}},
			},
		},
		{
			Name:  "true positive 2",
			Input: "=== Org Description\nAccess Token      00DE0X0A0M0PeLE!AQcAQH0dMHEXAMPLEzmpkb58urFRkgeBGsxL_QJWwYMfAbUeeG7c1EXAMPLEDUkWe6H34r1AAwOR8B8fLEz6nEXAMPLEAAAA\nInstance Url      https://MyDomainName.my.salesforce.com",
			Expect: []config.ExpectedFinding{
				{Secret: "00DE0X0A0M0PeLE!AQcAQH0dMHEXAMPLEzmpkb58urFRkgeBGsxL_QJWwYMfAbUeeG7c1EXAMPLEDUkWe6H34r1AAwOR8B8fLEz6nEXAMPLEAAAA", ComponentSets: []map[string]string{{"salesforce-instance-url.1": "MyDomainName.my.salesforce.com"}}},
			},
		},
		rulebuilder.NoMatch("false positive 1", "SALESFORCE_INSTANCE_URL=https://example123.my.salesforce.com\nSALESFORCE_ACCESS_TOKEN=00DE0X0A0M0PeLE!short"),
		rulebuilder.NoMatch("false positive 2", "SALESFORCE_INSTANCE_URL=https://example123.my.salesforce.com\nSALESFORCE_ACCESS_TOKEN=00DE0X0A0M0PeLE!xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
		rulebuilder.NoMatch("false positive 3", "SALESFORCE_INSTANCE_URL=https://example123.my.salesforce.com\nSALESFORCE_ACCESS_TOKEN=00DE0X0A0M0PeLE!AQcAQH0dMHEXAMPLEzmpkb58urFRkgeBGsxL/QJWwYMfAbUeeG7c1EXAMPLEDUkWe6H34r1AAwOR8B8fLEz6nEXAMPLEAAAA"),
	},
})
