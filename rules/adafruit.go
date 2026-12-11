package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	Description: "Identified a potential Adafruit API Key, which could lead to unauthorized access to Adafruit services and sensitive data exposure.",
	ID:          "adafruit-api-key",
	Confidence:  "high",
	Regex:       rulebuilder.ProviderAssignment([]string{"adafruit"}, `(?i)[a-z0-9_-]{32}`),
	Keywords:    []string{"adafruit"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `adafruitToken = "4v8l67z---wfu0y1vd_3l1cmfzxoud8e"`, "4v8l67z---wfu0y1vd_3l1cmfzxoud8e"),
	},
	ValidateExpr: `let r = http.get("https://io.adafruit.com/api/v2/user", {"X-AIO-Key": finding["secret"]});
(r.status in [200]) ? {
  "result": "valid",
  "analysis": {
    "id": reduce(["user", "id"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "username": reduce(["user", "username"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "name": reduce(["user", "name"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json)
  }
} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
	AnalyzeExpr: `let input = validation.analysis ?? {};
{
  "identity": {
    "id": type(input["id"]) == "string" ? input["id"] : type(input["id"]) in ["int", "float"] ? toJSON(input["id"]) : "",
    "username": type(input["username"]) == "string" ? input["username"] : "",
    "name": type(input["name"]) == "string" ? input["name"] : ""
  }
}`,
})
