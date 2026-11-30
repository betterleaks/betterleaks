package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "infura-api-key",
	Confidence:  "medium",
	Description: "Detected an Infura API key, which may allow access to Infura RPC services and consume project quota.",
	Regex:       rulebuilder.Assignment([]string{"infura"}, `[0-9a-fA-F]{32}`),
	Keywords:    []string{"infura"},
	ValidateExpr: `let r = http.get("https://mainnet.infura.io/v3/" + finding["secret"], {});
(r.status in [200]) ? {"result": "valid"} :
(r.status in [403] && r.body contains "Project ID settings") ? {"result": "valid"} :
(r.status in [401] && r.body contains "invalid project id") ? {"result": "invalid"} :
validate.unknown(r)`,
	FilterExpr: `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("shape 1", `infura = "3CDBCcBec62baa21b8AbE2904c09ABaD"`, `3CDBCcBec62baa21b8AbE2904c09ABaD`),
		rulebuilder.NoMatch("near miss 1", `infura = "a6C9db4183efdEa2dEC6adBdC81D1D9"`),
	},
})
