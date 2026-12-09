package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	Description: "Identified a potential Adafruit API Key, which could lead to unauthorized access to Adafruit services and sensitive data exposure.",
	ID:          "adafruit-api-key",
	Confidence:  "high",
	Regex:       rulebuilder.ScopedAssignment([]string{"adafruit"}, []string{"adafruit"}, []string{"api_key", "aio_key", "key"}, `(?i)[a-z0-9_-]{32}`),
	Keywords:    []string{"adafruit"},
	FilterExpr:  rulebuilder.InScopeFilter([]string{"adafruit"}, []string{"api_key", "aio_key", "key"}, `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `adafruitToken = "4v8l67z---wfu0y1vd_3l1cmfzxoud8e"`, "4v8l67z---wfu0y1vd_3l1cmfzxoud8e"),
	},
})
