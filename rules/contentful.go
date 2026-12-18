package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	Description: "Discovered a Contentful delivery API token, posing a risk to content management systems and data integrity.",
	ID:          "contentful-delivery-api-token",
	Confidence:  "medium",
	Regex:       rulebuilder.ProviderAssignment([]string{"contentful"}, `(?i)[a-z0-9=_\-]{43}`),
	Keywords:    []string{"contentful"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `contentfulToken = "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipma"`, "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipma"),
	},
	ValidateExpr: `(components["contentful-delivery-api-token-identifier"]?.secret ?? "") == "" ? {"result": "needs_validation", "reason": "validation needs the contentful-delivery-api-token-identifier value set beside the key"} : (
let r = http.get("https://cdn.contentful.com/spaces/" + (components["contentful-delivery-api-token-identifier"]?.secret ?? ""), {"Authorization": "Bearer " + finding["secret"]});
(r.status in [200]) ? {
  "result": "valid",
  "analysis": {
    "account_id": r.headers["cf-organization-id"]
  }
} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)
)`,
	AnalyzeExpr: `let input = validation.analysis ?? {};
{
  "identity": {
    "account": {
      "id": type(input["account_id"]) == "string" ? input["account_id"] : type(input["account_id"]) in ["int", "float"] ? toJSON(input["account_id"]) : ""
    }
  }
}`,
	Components: []config.Component{{RuleID: "contentful-delivery-api-token-identifier", Optional: true, Within: "5L"}},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "contentful-delivery-api-token-identifier",
	Confidence:  "high",
	Description: "Contentful Space ID",
	Regex:       rulebuilder.Assignment([]string{"contentful_space_id", "contentful_space", "contentful_spaceid"}, `\b[a-zA-Z0-9]{12}\b`),
	Keywords:    []string{"contentful_space_id", "contentful_space", "contentful_spaceid"},
	SkipReport:  true,
	FilterExpr:  `entropy(finding["secret"]) <= 0.0`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("shape 1", `contentful_space_id = "YGPsGzRqVUqk"`, `YGPsGzRqVUqk`),
		rulebuilder.NoMatchComponent("near miss 1", `contentful_space_id = "HpoE8jJF1LS"`),
		rulebuilder.NoMatchComponent("near miss 2", `contentful_space_id = "XoWDe1SnSefUo"`),
	},
})
