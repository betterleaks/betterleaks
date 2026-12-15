package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "firecrawl-api-key",
	Confidence:  "high",
	Description: "Detected a Firecrawl API key, which may allow unauthorized web scraping, crawling, and account credit usage.",
	Regex:       rulebuilder.Token(`fc-[a-f0-9]{32}`),
	Keywords:    []string{"fc-"},
	ValidateExpr: `let r = http.get("https://api.firecrawl.dev/v2/team/credit-usage", {"Authorization": "Bearer " + finding["secret"]});
(r.status in [200]) ? {"result": "valid"} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
	FilterExpr: `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("shape 1", `token = "fc-db06aa636f04c770b5efd749bdcf0f05"`, `fc-db06aa636f04c770b5efd749bdcf0f05`),
		rulebuilder.NoMatch("near miss 1", `token = "fc-99b90f809d85d68ef6475a9193ac4b0"`),
	},
})
