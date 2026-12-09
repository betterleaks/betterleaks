package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "kimi-api-key",
	Confidence:  "high",
	Description: "Detected a Kimi API key, which may expose Moonshot AI model access and usage to unauthorized parties.",
	Regex:       rulebuilder.ScopedAssignment([]string{"kimi", "moonshot"}, []string{"kimi", "moonshot"}, []string{"api_key", "key"}, `(?i)sk-[A-Za-z0-9_-]{48}`),
	Keywords:    []string{"kimi", "moonshot"},
	ValidateExpr: `let r = http.get("https://api.moonshot.ai/v1/models", {
    "Authorization": "Bearer " + finding["secret"],
    "Accept": "application/json"
  }); r.status == 200 && (r.body contains '"data"') ? {
    "result": "valid"
  } : r.status in [401, 403] ? {
    "result": "invalid",
    "reason": "Unauthorized"
  } : validate.unknown(r)`,
	FilterExpr: rulebuilder.InScopeFilter([]string{"kimi", "moonshot"}, []string{"api_key", "key"}, `entropy(finding["secret"]) <= 3.5`),
	Tests: []config.RuleTest{
		rulebuilder.Match("kimi assignment", `kimiToken = "sk-WE6v05tg7Z5jXlNPAK_XEPcHzfjsqrpsQE_BdrxHCH92lITZ"`, "sk-WE6v05tg7Z5jXlNPAK_XEPcHzfjsqrpsQE_BdrxHCH92lITZ"),
		rulebuilder.Match("moonshot assignment", `moonshotToken = "sk-WE6v05tg7Z5jXlNPAK_XEPcHzfjsqrpsQE_BdrxHCH92lITZ"`, "sk-WE6v05tg7Z5jXlNPAK_XEPcHzfjsqrpsQE_BdrxHCH92lITZ"),
		rulebuilder.NoMatch("false positive 1", `api_key = "sk-uBf3S6jw9Akw0X6u9KDygGb5rDn1LdZ7G3mVtvHhQb7x0sMn"`),
		rulebuilder.NoMatch("false positive 2", `kimi_api_key = "sk-uBf3S6jw9Akw0X6u9KDy"`),
		rulebuilder.NoMatch("false positive 3", `moonshot_api_key = "sk-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`),
	},
})
