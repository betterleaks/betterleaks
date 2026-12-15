package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	// Human redable description of the rule
	Description: "Identified a Defined Networking API token, which could lead to unauthorized network operations and data breaches.",

	// Unique ID for the rule
	ID:         "defined-networking-api-token",
	Confidence: "high",

	// Regex used for detecting secrets. See regex section below for more details
	Regex: rulebuilder.Assignment([]string{"dnkey"}, `(?i)dnkey-[a-z0-9=_\-]{26}-[a-z0-9=_\-]{52}`),

	// Keywords used for string matching on fragments (think of this as a prefilter)
	Keywords: []string{"dnkey"},
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `dnkeyToken = "dnkey-ki=bm50nvcz3-wjwuth1tchax6-ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc903fsrsj9cld"`, "dnkey-ki=bm50nvcz3-wjwuth1tchax6-ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc903fsrsj9cld"),
	},
	ValidateExpr: `let r = http.get("https://api.defined.net/v2/whoami", {"Authorization": "Bearer " + finding["secret"]});
(r.status in [200]) ? {
  "result": "valid",
  "analysis": {
    "id": reduce(["data", "actor", "id"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "name": reduce(["data", "actor", "name"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "account_id": reduce(["data", "organization", "id"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "account_name": reduce(["data", "organization", "name"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json)
  }
} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
	AnalyzeExpr: `let input = validation.analysis ?? {};
{
  "identity": {
    "id": type(input["id"]) == "string" ? input["id"] : type(input["id"]) in ["int", "float"] ? toJSON(input["id"]) : "",
    "name": type(input["name"]) == "string" ? input["name"] : "",
    "account": {
      "id": type(input["account_id"]) == "string" ? input["account_id"] : type(input["account_id"]) in ["int", "float"] ? toJSON(input["account_id"]) : "",
      "name": type(input["account_name"]) == "string" ? input["account_name"] : ""
    }
  }
}`,
})
