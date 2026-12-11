package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "finnhub-access-token",
	Confidence:  "high",
	Description: "Found a Finnhub Access Token, risking unauthorized access to financial market data and analytics.",
	Regex:       rulebuilder.Assignment([]string{"finnhub"}, `(?i)(?:[a-z0-9]{20}|[a-z0-9]{40})`),
	Keywords: []string{
		"finnhub",
	},
	FilterExpr: `entropy(finding["secret"]) < 3.0 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `finnhubToken = "5fbbd6p84oe7ut4qrtte"`, "5fbbd6p84oe7ut4qrtte"),
	},
	ValidateExpr: `let r = http.get("https://finnhub.io/api/v1/stock/market-status?" + "exchange=US", {"X-Finnhub-Token": finding["secret"]});
(r.status in [200]) ? {"result": "valid"} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
})
