package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	Description: "Identified an Intercom API Token, which could compromise customer communication channels and data privacy.",
	ID:          "intercom-api-key",
	Confidence:  "medium",
	Regex:       rulebuilder.ProviderAssignment([]string{"intercom"}, `(?i)[a-z0-9=_\-]{60}`),
	Keywords:    []string{"intercom"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `intercomToken = "ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc903fsrsj9cld-8001fa7"`, "ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc903fsrsj9cld-8001fa7"),
	},
	ValidateExpr: `let r = http.get("https://api.intercom.io/me", {"Authorization": "Bearer " + finding["secret"], "Intercom-Version": "2.11", "Accept": "application/json"});
(r.status in [200]) ? {
  "result": "valid",
  "analysis": {
    "id": reduce(["id"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "email": reduce(["email"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "name": reduce(["name"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "account_id": reduce(["app", "id_code"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "account_name": reduce(["app", "name"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json)
  }
} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
	AnalyzeExpr: `let input = validation.analysis ?? {};
{
  "identity": {
    "id": type(input["id"]) == "string" ? input["id"] : type(input["id"]) in ["int", "float"] ? toJSON(input["id"]) : "",
    "name": type(input["name"]) == "string" ? input["name"] : "",
    "email": type(input["email"]) == "string" ? input["email"] : "",
    "account": {
      "id": type(input["account_id"]) == "string" ? input["account_id"] : type(input["account_id"]) in ["int", "float"] ? toJSON(input["account_id"]) : "",
      "name": type(input["account_name"]) == "string" ? input["account_name"] : ""
    }
  }
}`,
})
