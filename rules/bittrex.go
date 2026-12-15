package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

// Bittrex API keys and secrets share one format, so one rule reports both.
var _ = rulebuilder.Add(config.Rule{
	Description: "Identified a Bittrex API key or secret, which could lead to unauthorized access to cryptocurrency trading accounts and financial loss.",
	ID:          "bittrex-access-key",
	Confidence:  "high",
	Regex:       rulebuilder.ProviderAssignment([]string{"bittrex"}, `(?i)[a-z0-9]{32}`),
	Keywords:    []string{"bittrex"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `bittrexToken = "5fbbd6p84oe7ut4qrttebiwar77s63do"`, "5fbbd6p84oe7ut4qrttebiwar77s63do"),
		rulebuilder.Match("secret assignment", `BITTREX_API_SECRET = "5fbbd6p84oe7ut4qrttebiwar77s63do"`, "5fbbd6p84oe7ut4qrttebiwar77s63do"),
		rulebuilder.Match("client call", `Bittrex(api_secret="5fbbd6p84oe7ut4qrttebiwar77s63do")`, "5fbbd6p84oe7ut4qrttebiwar77s63do"),
	},
})
