package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "composio-api-key",
	Confidence:  "high",
	Description: "Detected a Composio API key, which may allow unauthorized access to AI agent integrations and external connected services.",
	Regex:       rulebuilder.ScopedAssignment([]string{"composio"}, []string{"composio"}, []string{"api_key", "key"}, `ak_[A-Za-z0-9]{20}`),
	Keywords:    []string{"composio"},
	ValidateExpr: `let r = http.get("https://backend.composio.dev/api/v3.1/toolkits/categories", {"x-api-key": finding["secret"]});
(r.status in [200]) ? {"result": "valid"} :
(r.status in [403]) ? {"result": "valid"} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
	FilterExpr: rulebuilder.InScopeFilter([]string{"composio"}, []string{"api_key", "key"}, `entropy(finding["secret"]) <= 3.5`),
	Tests: []config.RuleTest{
		rulebuilder.Match("shape 1", `composio = "ak_DGm7lyNdj7Bn9gkRQEBj"`, `ak_DGm7lyNdj7Bn9gkRQEBj`),
		rulebuilder.NoMatch("near miss 1", `composio = "ak_RemP1NYzjbAjOalgMUV"`),
		rulebuilder.NoMatch("near miss 2", `composio = "gkkorj9t174fqtq024a"`),
	},
})
