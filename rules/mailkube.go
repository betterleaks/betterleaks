package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:         "mailkube-api-key",
	Confidence: "high",
	// mk_<key id, 24>_<secret, 64>_<issuance tag: version character + 32 hex>
	Description:  "Detected a mailkube API key, which can send email from the key's verified domain and read its organization and plan details.",
	Regex:        rulebuilder.Token(`mk_[a-z0-9]{24}_[A-Za-z0-9]{64}_[0-9a-z][0-9a-f]{32}`),
	Keywords:     []string{"mk_"},
	FilterExpr:   `entropy(finding["secret"]) <= 3`,
	ValidateExpr: rulebuilder.BearerGetValidationExpr("https://api.mailkube.com/mta/v1/api-keys/me", `true`),
	Tests: []config.RuleTest{
		rulebuilder.Match("bare key", `mk_abcdefghijklmnopqrstuvwx_aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3d_1cbfd486fec407a9c8e6a37d8f22e0f12`, `mk_abcdefghijklmnopqrstuvwx_aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3d_1cbfd486fec407a9c8e6a37d8f22e0f12`),
		rulebuilder.Match("env file line", `MAILKUBE_API_KEY=mk_abcdefghijklmnopqrstuvwx_aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3d_1cbfd486fec407a9c8e6a37d8f22e0f12`, `mk_abcdefghijklmnopqrstuvwx_aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3d_1cbfd486fec407a9c8e6a37d8f22e0f12`),
		rulebuilder.Match("authorization header", `Authorization: Bearer mk_abcdefghijklmnopqrstuvwx_aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3d_1cbfd486fec407a9c8e6a37d8f22e0f12`, `mk_abcdefghijklmnopqrstuvwx_aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3d_1cbfd486fec407a9c8e6a37d8f22e0f12`),
		rulebuilder.NoMatch("documentation placeholder", `MAILKUBE_API_KEY="mk_..."`),
		rulebuilder.NoMatch("key without issuance tag", `MAILKUBE_API_KEY=mk_abcdefghijklmnopqrstuvwx_aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3d`),
		rulebuilder.NoMatch("uppercase key id", `MAILKUBE_API_KEY=mk_ABCDEFGHIJKLMNOPQRSTUVWX_aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3dE5aB3d_1cbfd486fec407a9c8e6a37d8f22e0f12`),
	},
})
