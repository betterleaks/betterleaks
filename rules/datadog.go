package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "datadog-api-key",
	Confidence:  "high",
	Description: "Detected a Datadog API key, potentially risking monitoring and analytics data exposure and manipulation.",
	Keywords: []string{
		"datadog",
	},
	ValidateExpr: `let r = http.get("https://api.datadoghq.com/api/v1/validate", {
    "Accept": "application/json",
    "DD-API-KEY": finding["secret"]
  }); r.status == 200 && !(r.body contains "\"Forbidden\"") ? {
    "result": "valid"
  } : r.status in [401, 403] || (r.body contains "\"Forbidden\"") ? {
    "result": "invalid",
    "reason": "Unauthorized"
  } : validate.unknown(r)`,
	FilterExpr: rulebuilder.MinEntropy(3.5),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `datadogToken = "5fbbd6p84oe7ut4qrttebiwar77s63do"`, "5fbbd6p84oe7ut4qrttebiwar77s63do"),
		rulebuilder.Match("true positive 1", "DATADOG_API_KEY=0024a29224affe29d173c0bf99e5a89d", "0024a29224affe29d173c0bf99e5a89d"),
	},
}, rulebuilder.Scope{
	Names:   []string{"datadog"},
	Fields:  []string{"api_key", "key"},
	Pattern: `(?i)[a-z0-9]{32}`,
}))

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "datadog-application-key",
	Confidence:  "high",
	Description: "Detected a Datadog application key, which may expose Datadog account and monitoring data when paired with an API key.",
	Keywords: []string{
		"datadog",
	},
	FilterExpr: rulebuilder.MinEntropy(3.5),
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", "DATADOG_APPLICATION_KEY=abcDEF0123456789abcDEF0123456789abcDEF01", "abcDEF0123456789abcDEF0123456789abcDEF01"),
	},
}, rulebuilder.Scope{
	Names:   []string{"datadog"},
	Fields:  []string{"app_key", "application_key"},
	Pattern: `(?i)[A-Za-z0-9-]{40}`,
}))
