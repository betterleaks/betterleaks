package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "greptile-api-key",
	Confidence:  "high",
	Description: "Detected a Greptile API Key, which may expose AI-powered code search and analysis services to unauthorized access.",
	Regex:       rulebuilder.ProviderAssignment([]string{"greptile"}, `(?i)[a-zA-Z0-9+/]{48}`),
	Keywords:    []string{"greptile"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", `greptile_api_key = "Bc4UcqgG6mG5ARxNAOH7TV2C/tDWaB7Kpne/pockv3iQcbSN"`, "Bc4UcqgG6mG5ARxNAOH7TV2C/tDWaB7Kpne/pockv3iQcbSN"),
		rulebuilder.Match("true positive 2", `greptile_api_key = "cRxqPehpNKq5Rtp+QvXBPb6p6n7d+2n4a6dLZqhGQVz2w4ln"`, "cRxqPehpNKq5Rtp+QvXBPb6p6n7d+2n4a6dLZqhGQVz2w4ln"),
		rulebuilder.Match("true positive 3", `greptile_api_key = "54tKjWAmKVvnREzrpe4d8/hfgBYf3mpcm/AeKsEHvUnWGx4g"`, "54tKjWAmKVvnREzrpe4d8/hfgBYf3mpcm/AeKsEHvUnWGx4g"),
		rulebuilder.Match("true positive 4", "greptile = VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxGBG81lHSY", "VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxGBG81lHSY"),
		rulebuilder.NoMatch("Too short", `greptile_api_key = "Bc4UcqgG6mG5ARxNAOH7TV2C"`),
		rulebuilder.NoMatch("Low entropy (all same chars)", `greptile_api_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`),
	},
	ValidateExpr: `let r = http.get("https://api.greptile.com/v1/whoami", {"Authorization": "Bearer " + finding["secret"]});
(r.status in [200]) ? {
  "result": "valid",
  "analysis": {
    "id": reduce(["id"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "email": reduce(["email"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json)
  }
} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
	AnalyzeExpr: `let input = validation.analysis ?? {};
{
  "identity": {
    "id": type(input["id"]) == "string" ? input["id"] : type(input["id"]) in ["int", "float"] ? toJSON(input["id"]) : "",
    "email": type(input["email"]) == "string" ? input["email"] : ""
  }
}`,
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "greptile-api-key-prefixed",
	Confidence:  "high",
	Description: "Detected a Greptile API Key, which may expose AI-powered code search and analysis services to unauthorized access.",
	Regex:       rulebuilder.Token(`gak_[A-Za-z0-9]{36}`),
	Keywords:    []string{"gak_"},
	ValidateExpr: `let r = http.get("https://api.greptile.com/v1/whoami", {"Authorization": "Bearer " + finding["secret"]});
(r.status in [200]) ? {
  "result": "valid",
  "analysis": {
    "id": reduce(["id"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "email": reduce(["email"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json)
  }
} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
	AnalyzeExpr: `let input = validation.analysis ?? {};
{
  "identity": {
    "id": type(input["id"]) == "string" ? input["id"] : type(input["id"]) in ["int", "float"] ? toJSON(input["id"]) : "",
    "email": type(input["email"]) == "string" ? input["email"] : ""
  }
}`,
	FilterExpr: `entropy(finding["secret"]) <= 0.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("shape 1", `token = "gak_ZEOP1HDfKlQVo6kl1YcAgoTkE23YEUgCa6yd"`, `gak_ZEOP1HDfKlQVo6kl1YcAgoTkE23YEUgCa6yd`),
		rulebuilder.NoMatch("near miss 1", `token = "gak_SZDqCTKrnxRy9z63Lx5MvGEiB4Q0jQhIFR3"`),
	},
})
