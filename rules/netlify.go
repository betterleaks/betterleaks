package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "netlify-access-token",
	Confidence:  "high",
	Description: "Detected a Netlify Access Token, potentially compromising web hosting services and site management.",
	Regex:       rulebuilder.ProviderAssignment([]string{"netlify"}, `(?i)[a-z0-9=_\-]{40,46}`),
	Keywords: []string{
		"netlify",
	},
	FilterExpr: `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `netlifyToken = "ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc"`, "ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc"),
	},
	ValidateExpr: `let r = http.get("https://api.netlify.com/api/v1/user", {"Authorization": "Bearer " + finding["secret"]});
(r.status in [200]) ? {
  "result": "valid",
  "analysis": {
    "id": reduce(["id"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "email": reduce(["email"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "name": reduce(["full_name"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "account_id": reduce(["account_id"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json)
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
      "id": type(input["account_id"]) == "string" ? input["account_id"] : type(input["account_id"]) in ["int", "float"] ? toJSON(input["account_id"]) : ""
    }
  }
}`,
})
