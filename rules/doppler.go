package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "doppler-api-token",
	Confidence:  "high",
	Description: "Discovered a Doppler API token, posing a risk to environment and secrets management security.",
	Regex:       `dp\.pt\.(?i)[a-z0-9]{43}`,
	Keywords:    []string{`dp.pt.`},
	FilterExpr:  `entropy(finding["secret"]) <= 2.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `dopplerToken = "dp.pt.5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipma"`, "dp.pt.5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipma"),
	},
	ValidateExpr: `let r = http.get("https://api.doppler.com/v3/me", {"Authorization": "Bearer " + finding["secret"]});
(r.status in [200]) ? {
  "result": "valid",
  "analysis": {
    "id": reduce(["principal", "slug"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "account_id": reduce(["workplace", "slug"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "account_name": reduce(["workplace", "name"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json)
  }
} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
	AnalyzeExpr: `let input = validation.analysis ?? {};
{
  "identity": {
    "id": type(input["id"]) == "string" ? input["id"] : type(input["id"]) in ["int", "float"] ? toJSON(input["id"]) : "",
    "account": {
      "id": type(input["account_id"]) == "string" ? input["account_id"] : type(input["account_id"]) in ["int", "float"] ? toJSON(input["account_id"]) : "",
      "name": type(input["account_name"]) == "string" ? input["account_name"] : ""
    }
  }
}`,
})

// TODO add additional doppler formats:
// https://docs.doppler.com/reference/auth-token-formats
