package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "stability-ai-api-key",
	Confidence:  "medium",
	Description: "Detected a Stability AI API Key, which may expose AI image generation services to unauthorized access.",
	Keywords:    []string{"stability", "stabilityai"},
	FilterExpr:  `entropy(finding["secret"]) <= 3.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `stabilityToken = "sk-RFbD56TI2smTyVsGd5Xav0yu99ZAMPTA7z7s575klKiz9pyK"`, "sk-RFbD56TI2smTyVsGd5Xav0yu99ZAMPTA7z7s575klKiz9pyK"),
		rulebuilder.NoMatch("Too short", "stability_key = sk-AnmgropvAII5XEoxVPjbnSMG3XhacEwhJlLh8"),
		rulebuilder.NoMatch("Low entropy (all same chars)", "stability_key = sk-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
	},
}, rulebuilder.Scope{
	Names:   []string{"stability"},
	Owners:  []string{"stability", "stabilityai"},
	Fields:  []string{"api_key", "key"},
	Pattern: `(?i)sk-[A-Za-z0-9]{48}`,
}))
