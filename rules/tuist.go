package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "tuist-api-token",
	Confidence:  "high",
	Description: "Detected a Tuist API token, which may allow access to Tuist Cloud projects, builds, and preview updates.",
	Regex:       rulebuilder.Token(`tuist_[0-9a-zA-Z]{8}-[0-9a-zA-Z]{4}-[0-9a-zA-Z]{4}-[0-9a-zA-Z]{4}-[0-9a-zA-Z]{12}_[A-Za-z0-9+/=]{8,28}`),
	Keywords:    []string{"tuist_"},
	ValidateExpr: `let r = http.get("https://tuist.dev/api/projects/betterleaks-probe/betterleaks-probe/previews/tracks", {"Authorization": "Bearer " + finding["secret"]});
(r.status in [404] && (string(r.json?.message ?? "") contains "was not found")) ? {"result": "valid"} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
	FilterExpr: `entropy(finding["secret"]) <= 3.8`,
	Tests: []config.RuleTest{
		rulebuilder.Match("shape 1", `token = "tuist_MHTFeR0T-i4km-G9RM-6PxI-a1t13y9Ya5oQ_zLCghuK1Reff2RdaXlLdcbd8iZw"`, `tuist_MHTFeR0T-i4km-G9RM-6PxI-a1t13y9Ya5oQ_zLCghuK1Reff2RdaXlLdcbd8iZw`),
		rulebuilder.NoMatch("near miss 1", `token = "tuist_Qo4bl65z-UxTB-K7mv-cSFy-C7CKTjLw01NK_short"`),
	},
})
