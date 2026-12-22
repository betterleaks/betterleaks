package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

// https://linear.app/developers/graphql
const linearValidateExpr = `let r = http.post("https://api.linear.app/graphql", {"Authorization": finding["secret"], "Content-Type": "application/json"}, "{\"query\":\"query { viewer { id name email } }\"}");
r.status == 200 && type(r.json) == "map" && type(r.json?.data) == "map" && type(r.json?.data?.viewer) == "map" && (r.json?.data?.viewer?.id ?? "") != "" && len(r.json?.errors ?? []) == 0 ? {
  "result": "valid",
  "analysis": {
    "identity": {
      "id": string(r.json?.data?.viewer?.id ?? ""),
      "name": string(r.json?.data?.viewer?.name ?? ""),
      "email": string(r.json?.data?.viewer?.email ?? "")
    }
  }
} : r.status == 401 ? {
  "result": "invalid", "reason": "Unauthorized"
} : validate.unknown(r)`

const linearAnalyzeExpr = rulebuilder.IdentityOnlyAnalyzeExpr

var _ = rulebuilder.Add(config.Rule{
	ID:           "linear-api-key",
	Confidence:   "high",
	Description:  "Detected a Linear API Token, posing a risk to project management tools and sensitive task data.",
	Regex:        `lin_api_(?i)[a-z0-9]{40}`,
	Keywords:     []string{"lin_api_"},
	ValidateExpr: linearValidateExpr,
	AnalyzeExpr:  linearAnalyzeExpr,
	FilterExpr:   `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `linearToken = "lin_api_5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7li"`, "lin_api_5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7li"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "linear-client-secret",
	Confidence:  "medium",
	Description: "Identified a Linear Client Secret, which may compromise secure integrations and sensitive project management data.",
	Regex:       rulebuilder.ProviderAssignment([]string{"linear"}, `(?i)[a-f0-9]{32}`),
	Keywords:    []string{"linear"},
	FilterExpr:  `entropy(finding["secret"]) < 3.3 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `linearToken = "1f7b169c846f218ab552fa82fbf86758"`, "1f7b169c846f218ab552fa82fbf86758"),
	},
	ValidateExpr: `(components["linear-client-secret-identifier"]?.secret ?? "") == "" ? {"result": "needs_validation", "reason": "validation needs the linear-client-secret-identifier value set beside the key"} : (
let r = http.post("https://api.linear.app/oauth/token", {"Content-Type": "application/x-www-form-urlencoded"}, "grant_type=client_credentials&client_id=" + strings.urlQueryEscape((components["linear-client-secret-identifier"]?.secret ?? "")) + "&client_secret=" + strings.urlQueryEscape(finding["secret"]));
(r.status in [200]) ? {"result": "valid"} :
((r.json?.error == "invalid_scope")) ? {"result": "valid"} :
((r.json?.error == "invalid_secret")) ? {"result": "invalid"} :
validate.unknown(r)
)`,
	Components: []config.Component{{RuleID: "linear-client-secret-identifier", Optional: true, Within: "5L"}},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "linear-client-secret-identifier",
	Confidence:  "high",
	Description: "Linear OAuth Client ID companion detector",
	Regex:       rulebuilder.Assignment([]string{"linear_client_id", "linear_oauth_client_id", "linear_app_id"}, `[0-9a-f]{32}`),
	Keywords:    []string{"linear_client_id", "linear_oauth_client_id", "linear_app_id"},
	SkipReport:  true,
	FilterExpr:  `entropy(finding["secret"]) <= 0.0`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("shape 1", `linear_client_id = "071191378b06e4817111468e318ecde9"`, `071191378b06e4817111468e318ecde9`),
		rulebuilder.NoMatchComponent("near miss 1", `linear_client_id = "8e135c059082c0c57f5665e5f135275"`),
		rulebuilder.NoMatchComponent("near miss 2", `linear_client_id = "b8f06dfa6a2c8be296c996fb3bb111241"`),
	},
})
