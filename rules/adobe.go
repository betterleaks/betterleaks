package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "adobe-client-id",
	Confidence:  "high",
	Description: "Detected a pattern that resembles an Adobe OAuth Web Client ID, posing a risk of compromised Adobe integrations and data breaches.",
	Regex:       rulebuilder.Assignment([]string{"adobe"}, `(?i)[a-f0-9]{32}`),
	Keywords:    []string{"adobe"},
	FilterExpr:  `entropy(finding["secret"]) < 3.0 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `adobeToken = "1f7b169c846f218ab552fa82fbf86758"`, "1f7b169c846f218ab552fa82fbf86758"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "adobe-client-secret",
	Confidence:  "high",
	Description: "Discovered a potential Adobe Client Secret, which, if exposed, could allow unauthorized Adobe service access and data manipulation.",
	Regex:       rulebuilder.Token(`p8e-(?i)(?:[a-z0-9]{32}|\-[a-zA-Z0-9]{18}\-[a-zA-Z]{9}\-[a-zA-Z]{2}|[a-zA-Z0-9]{16}_[a-zA-Z0-9]{15})`),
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
	Description: "Adobe Client ID companion",
	Regex:       rulebuilder.Assignment([]string{"adobe_client_id", "adobe_api_key", "adobe_client", "adobe_ims_client_id"}, `(?:[a-fA-F0-9]{32})`),
	Keywords:    []string{"adobe_client_id", "adobe_api_key", "adobe_client", "adobe_ims_client_id"},
	SkipReport:  true,
	FilterExpr:  `entropy(finding["secret"]) <= 0.0`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("shape 1", `adobe_client_id = "b4A9E4c3dbe30Ec976f961DC597B77Bc"`, `b4A9E4c3dbe30Ec976f961DC597B77Bc`),
		rulebuilder.NoMatchComponent("near miss 1", `adobe_client_id = "20fe07dE67bc1EfeE1bA507da79F7B9"`),
		rulebuilder.NoMatchComponent("near miss 2", `adobe_client_id = "7DF6a8dc0BB3eeB75dbF6CEC9eCaEdfaA"`),
	},
})
