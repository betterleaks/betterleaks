package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "etsy-open-api-key",
	Confidence:  "high",
	Description: "Found an Etsy Open API key, potentially compromising Etsy app access and shop integrations.",
	Keywords: []string{
		"etsy",
		"x-api-key",
	},
	ValidateExpr: `let k = split(finding["secret"], ":")[0]; (let r = http.get("https://api.etsy.com/v3/application/openapi-ping", {
      "x-api-key": k,
      "Accept": "application/json"
    }); r.status == 200 ? {
      "result": "valid"
    } : r.status in [401, 403] ? {
      "result": "invalid",
      "reason": "Unauthorized"
    } : validate.unknown(r))`,
	FilterExpr: rulebuilder.MinEntropy(3.0),
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", "x-api-key: 1aa2bb33c44d55eeeeee6fff:a1b2c3d4e5", "1aa2bb33c44d55eeeeee6fff:a1b2c3d4e5"),
		rulebuilder.Match("true positive 2", "ETSY_API_KEY=1aa2bb33c44d55eeeeee6fff:a1b2c3d4e5", "1aa2bb33c44d55eeeeee6fff:a1b2c3d4e5"),
		rulebuilder.NoMatch("false positive 1", "ETSY_API_KEY=your_api_key:your_key_here"),
	},
}, rulebuilder.Scope{
	Names:   []string{"etsy", "x-api-key"},
	Fields:  []string{"api_key", "keystring", "key"},
	Pattern: `(?i)[a-z0-9]{24}:[a-z0-9]{10,64}`,
}))
