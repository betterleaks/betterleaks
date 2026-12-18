package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "assemblyai-api-key",
	Confidence:  "medium",
	Description: "Detected an AssemblyAI API Key, which may expose speech-to-text services and associated audio data to unauthorized access.",
	Regex:       rulebuilder.ProviderAssignment([]string{"assemblyai"}, `(?i)[a-z0-9]{32}`),
	Keywords:    []string{"assemblyai"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `assemblyaiToken = "5fbbd6p84oe7ut4qrttebiwar77s63do"`, "5fbbd6p84oe7ut4qrttebiwar77s63do"),
		rulebuilder.NoMatch("Too short", "assemblyai = fa0ed91518b345468f9df757"),
		rulebuilder.NoMatch("All same chars (low entropy)", "assemblyai = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
	},
	ValidateExpr: `let r = http.get("https://api.assemblyai.com/v2/transcript/00000000-0000-0000-0000-000000000000", {"Authorization": finding["secret"]});
(r.status in [409] && (string(r.json?.error ?? "") contains "disabled or deleted")) ? {"result": "revoked"} :
(r.status in [400] && (string(r.json?.error ?? "") contains "transcript id not found")) ? {"result": "valid"} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
})
