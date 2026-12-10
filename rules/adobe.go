package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "adobe-client-secret",
	Confidence:  "high",
	Description: "Discovered a potential Adobe Client Secret, which, if exposed, could allow unauthorized Adobe service access and data manipulation.",
	Regex:       rulebuilder.Token(`p8e-[a-zA-Z0-9-]{32}`),
	Keywords:    []string{"p8e-"},
	FilterExpr:  `entropy(finding["secret"]) < 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", `adobeClient := "p8e-1f7b169c846f218ab552fa82fbf86758"`, "p8e-1f7b169c846f218ab552fa82fbf86758"),
	},
	ValidateExpr: `(components["adobe-client-secret-identifier"]?.secret ?? "") == "" ? {"result": "needs_validation", "reason": "validation needs the adobe-client-secret-identifier value set beside the key"} : (
let r = http.post("https://ims-na1.adobelogin.com/ims/token/v3", {"Content-Type": "application/x-www-form-urlencoded"}, "client_id=" + strings.urlQueryEscape((components["adobe-client-secret-identifier"]?.secret ?? "")) + "&client_secret=" + strings.urlQueryEscape(finding["secret"]) + "&grant_type=invalid_grant_type&scope=openid");
(r.status in [400] && (r.json?.error == "unsupported_grant_type")) ? {"result": "valid"} :
(r.status in [400] && (r.json?.error == "invalid_client")) ? {"result": "invalid"} :
validate.unknown(r)
)`,
	Components: []config.Component{{RuleID: "adobe-client-secret-identifier", Optional: true, Within: "5L"}},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "adobe-client-secret-identifier",
	Confidence:  "medium",
	Description: "Adobe Client ID companion (sometimes called an Adobe API key).",
	Regex: rulebuilder.Assignment(
		[]string{"client_id", "clientid", "client-id", "api_key", "apikey", "api-key"},
		`[a-f0-9]{32}`,
	),
	Keywords:    []string{"p8e-"},
	SkipReport:  true,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("shape 1", `adobe_client_id = "b4a9e4c3dbe30ec976f961dc597b77bc\nadobeClientSecret := "p8e-1f7b169c846f218ab552fa82fbf86758""`, `b4a9e4c3dbe30ec976f961dc597b77bc`),
		rulebuilder.NoMatchComponent("near miss 1", `adobe_client_id = "20fe07de67bc1efee1ba507da79f7b9"`),
		rulebuilder.NoMatchComponent("near miss 2", `adobe_client_id = "7df6a8dc0bb3eeb75dbf6cec9ecaedfaa"`),
	},
})
