package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "tumblr-api-key",
	Confidence:  "medium",
	Description: "Detected a Tumblr API key, which may allow unauthorized access to read and query Tumblr blog and API data.",
	Regex:       rulebuilder.ScopedAssignment([]string{"tumblr"}, []string{"tumblr"}, []string{"api_key", "consumer_key", "consumer_secret", "key"}, `[A-Za-z0-9]{50}`),
	Keywords:    []string{"tumblr"},
	ValidateExpr: `let r = http.get("https://api.tumblr.com/v2/blog/staff.tumblr.com/info?" + "api_key=" + strings.urlQueryEscape(finding["secret"]), {});
(r.status in [200]) ? {"result": "valid"} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
	FilterExpr: rulebuilder.InScopeFilter([]string{"tumblr"}, []string{"api_key", "consumer_key", "consumer_secret", "key"}, `entropy(finding["secret"]) <= 3.5`),
	Tests: []config.RuleTest{
		rulebuilder.Match("shape 1", `tumblr = "ny2TlgmYyBDw4NYB64LiLxeHflhmHK3Y17A9cwhH54eFnWUvR8"`, `ny2TlgmYyBDw4NYB64LiLxeHflhmHK3Y17A9cwhH54eFnWUvR8`),
		rulebuilder.NoMatch("near miss 1", `tumblr = "zphwsKpAikN2hKc8S7ckyXINh8H0zKmRJzbvGgMeRaG7QTkpa"`),
	},
})
