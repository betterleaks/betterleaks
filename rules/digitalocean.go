package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "digitalocean-pat",
	Confidence:  "high",
	Description: "Discovered a DigitalOcean Personal Access Token, posing a threat to cloud infrastructure security and data privacy.",
	Regex:       rulebuilder.Token(`dop_v1_[a-f0-9]{64}`),
	Keywords:    []string{"dop_v1_"},
	FilterExpr:  `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `doToken = "dop_v1_1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edc"`, "dop_v1_1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edc"),
	},
	ValidateExpr: `let r = http.get("https://api.digitalocean.com/v2/account", {"Authorization": "Bearer " + finding["secret"]});
(r.status in [200]) ? {
  "result": "valid",
  "analysis": {
    "id": reduce(["account", "uuid"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "email": reduce(["account", "email"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "name": reduce(["account", "name"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "account_id": reduce(["account", "team", "uuid"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "account_name": reduce(["account", "team", "name"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json)
  }
} :
(r.status in [403] && (r.json?.id == "Forbidden")) ? {"result": "valid"} :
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

var _ = rulebuilder.Add(config.Rule{
	ID:          "digitalocean-access-token",
	Confidence:  "high",
	Description: "Found a DigitalOcean OAuth Access Token, risking unauthorized cloud resource access and data compromise.",
	Regex:       rulebuilder.Token(`doo_v1_[a-f0-9]{64}`),
	Keywords:    []string{"doo_v1_"},
	FilterExpr:  `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `doToken = "doo_v1_1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edc"`, "doo_v1_1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edc"),
	},
	ValidateExpr: `let r = http.get("https://api.digitalocean.com/v2/account", {"Authorization": "Bearer " + finding["secret"]});
(r.status in [200]) ? {
  "result": "valid",
  "analysis": {
    "id": reduce(["account", "uuid"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "email": reduce(["account", "email"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "name": reduce(["account", "name"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json)
  }
} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
	AnalyzeExpr: `let input = validation.analysis ?? {};
{
  "identity": {
    "id": type(input["id"]) == "string" ? input["id"] : type(input["id"]) in ["int", "float"] ? toJSON(input["id"]) : "",
    "name": type(input["name"]) == "string" ? input["name"] : "",
    "email": type(input["email"]) == "string" ? input["email"] : ""
  }
}`,
})

var _ = rulebuilder.Add(config.Rule{
	Description: "Uncovered a DigitalOcean OAuth Refresh Token, which could allow prolonged unauthorized access and resource manipulation.",
	ID:          "digitalocean-refresh-token",
	Confidence:  "high",
	Regex:       rulebuilder.Token(`(?i)dor_v1_[a-f0-9]{64}`),
	Keywords:    []string{"dor_v1_"},
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `doToken = "dor_v1_1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edc"`, "dor_v1_1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edc"),
	},
})
