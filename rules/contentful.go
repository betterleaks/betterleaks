package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	Description: "Discovered a Contentful delivery API token, posing a risk to content management systems and data integrity.",
	ID:          "contentful-delivery-api-token",
	Confidence:  "medium",
	Keywords:    []string{"contentful"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `contentfulToken = "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipma"`, "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipma"),
	},
}, rulebuilder.Scope{
	Names:   []string{"contentful"},
	Fields:  []string{"access_token", "delivery_token", "api_token", "token"},
	Pattern: `(?i)[a-z0-9=_\-]{43}`,
}))
