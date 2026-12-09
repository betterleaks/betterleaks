package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	Description: "Identified a Bittrex Access Key, which could lead to unauthorized access to cryptocurrency trading accounts and financial loss.",
	ID:          "bittrex-access-key",
	Confidence:  "high",
	Keywords:    []string{"bittrex"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `bittrexToken = "5fbbd6p84oe7ut4qrttebiwar77s63do"`, "5fbbd6p84oe7ut4qrttebiwar77s63do"),
	},
}, rulebuilder.Scope{
	Names:   []string{"bittrex"},
	Fields:  []string{"access_key", "api_key"},
	Pattern: `(?i)[a-z0-9]{32}`,
}))

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	Description: "Detected a Bittrex Secret Key, potentially compromising cryptocurrency transactions and financial security.",
	ID:          "bittrex-secret-key",
	Confidence:  "high",
	Keywords:    []string{"bittrex"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `bittrexToken = "5fbbd6p84oe7ut4qrttebiwar77s63do"`, "5fbbd6p84oe7ut4qrttebiwar77s63do"),
	},
}, rulebuilder.Scope{
	Names:   []string{"bittrex"},
	Fields:  []string{"secret_key", "api_secret", "secret"},
	Pattern: `(?i)[a-z0-9]{32}`,
}))
