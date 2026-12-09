package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "workos-production-api-key.1",
	Confidence:  "high",
	Description: "WorkOS production API key.",
	Regex: rulebuilder.ScopedAssignment(
		[]string{`workos(?:[_. -]*(?:api))?[_. -]*(?:secret|key|token)`}, []string{"workos"}, []string{"api_key", "key"},
		`sk_live_a2V5Xz[A-Za-z0-9+/]{69}={0,2}`,
	),
	Keywords: []string{"workos"},
	ValidateExpr: `let r = http.get("https://api.workos.com/organizations", {
    "Authorization": "Bearer " + finding["secret"],
    "Accept": "application/json"
  }); r.status == 200 && (r.body contains "\"data\"") ? {
    "result": "valid"
  } : r.status == 403 ? {
    "result": "valid",
    "reason": "Authenticated but organization access is restricted"
  } : r.status == 401 ? {
    "result": "invalid",
    "reason": "Unauthorized"
  } : validate.unknown(r)`,
	FilterExpr: rulebuilder.InScopeFilter([]string{"workos"}, []string{"api_key", "key"}, `entropy(finding["secret"]) < 3.5
|| matchesAny(finding["secret"], ["(?i)example"])`),
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", "WORKOS_API_KEY=sk_live_a2V5XzAxS1BSWE1LTjBEWE1INlpBU0VEWjU2VFE3LFdjOWxFMTNDS29xRkdlYU9uMUpDbUpTZWE", "sk_live_a2V5XzAxS1BSWE1LTjBEWE1INlpBU0VEWjU2VFE3LFdjOWxFMTNDS29xRkdlYU9uMUpDbUpTZWE"),
		rulebuilder.NoMatch("false positive 1", "STRIPE_SECRET_KEY=sk_live_a2V5XzAxS1BSWE1LTjBEWE1INlpBU0VEWjU2VFE3LFdjOWxFMTNDS29xRkdlYU9uMUpDbUpTZWE"),
		rulebuilder.NoMatch("false positive 2", "WORKOS_API_KEY=sk_test_example"),
		rulebuilder.NoMatch("false positive 3", "WORKOS_API_KEY=sk_live_a2V5Xzexampleexampleexampleexampleexampleexampleexampleexampleexampleexample"),
	},
})
