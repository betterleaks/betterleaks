package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "flickr-access-token",
	Confidence:  "high",
	Description: "Discovered a Flickr Access Token, posing a risk of unauthorized photo management and potential data leakage.",
	Keywords: []string{
		"flickr",
	},
	FilterExpr: `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `flickrToken = "5fbbd6p84oe7ut4qrttebiwar77s63do"`, "5fbbd6p84oe7ut4qrttebiwar77s63do"),
	},
}, rulebuilder.Scope{
	Names:   []string{"flickr"},
	Fields:  []string{"api_key", "access_token", "token", "key"},
	Pattern: `(?i)[a-z0-9]{32}`,
}))
