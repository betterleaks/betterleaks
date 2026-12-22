package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "aikido-client-id",
	Confidence:  "high",
	Description: "Detected an Aikido client ID, used as a component of the aikido-client-secret composite rule.",
	Regex:       rulebuilder.Token(`AIK_CLIENT_[A-Za-z0-9]{24}`),
	Keywords:    []string{"aik_client_"},
	SkipReport:  true,
	FilterExpr:  `entropy(finding["secret"]) < 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("true positive 1", "AIK_CLIENT_ID=AIK_CLIENT_a1B2c3D4e5F6g7H8i9J0k1L2", "AIK_CLIENT_a1B2c3D4e5F6g7H8i9J0k1L2"),
		rulebuilder.NoMatchComponent("false positive 1", "AIK_CLIENT_ID=AIK_CLIENT_a1B2c3D4e5F6g7H8i9J0k1"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "aikido-client-secret",
	Confidence:  "high",
	Description: "Detected an Aikido client secret, which may allow unauthorized access to Aikido APIs when paired with a client ID.",
	Regex:       rulebuilder.Token(`AIK_SECRET_[A-Za-z0-9]{64}`),
	Keywords:    []string{"aik_secret_"},
	Components: []config.Component{
		{RuleID: "aikido-client-id"},
	},
	FilterExpr: `entropy(finding["secret"]) < 3.5`,
	Tests: []config.RuleTest{
		{
			Name:  "true positive 1",
			Input: "AIK_CLIENT_SECRET=AIK_SECRET_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2w3X4y5Z6a7B8c9D0e1F2\nAIK_CLIENT_ID=AIK_CLIENT_a1B2c3D4e5F6g7H8i9J0k1L2",
			Expect: []config.ExpectedFinding{
				{Secret: "AIK_SECRET_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2w3X4y5Z6a7B8c9D0e1F2", ComponentSets: []map[string]string{{"aikido-client-id": "AIK_CLIENT_a1B2c3D4e5F6g7H8i9J0k1L2"}}},
			},
		},
		rulebuilder.NoMatch("false positive 1", "AIK_CLIENT_SECRET=AIK_SECRET_a1B2c3D4e5F6g7H8i9J0k1L2"),
	},
	ValidateExpr: `(components["aikido-client-id"]?.secret ?? "") == "" ? {"result": "needs_validation", "reason": "validation needs the aikido-client-id value set beside the key"} : (
let r = http.post("https://app.aikido.dev/api/oauth/token", {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json", "Authorization": "Basic " + base64.encode(bytes((components["aikido-client-id"]?.secret ?? "") + ":" + finding["secret"]))}, "grant_type=client_credentials");
(r.status in [200]) ? {"result": "valid"} :
(r.status in [401] && (r.json?.error_description == "Your app is public, only meant for 3-legged oauth flow")) ? {"result": "valid"} :
((r.json?.error_description == "The provided credentials are invalid")) ? {"result": "invalid"} :
validate.unknown(r)
)`,
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "aikido-ci-token",
	Confidence:  "high",
	Description: "Detected an Aikido CI token, which may allow unauthorized CI scan integration activity in Aikido.",
	Regex:       `\b(AIK_CI_[A-Za-z0-9]{20,44})\b`,
	Keywords:    []string{"aik_ci_"},
	FilterExpr:  `entropy(finding["secret"]) < 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", "AIKIDO_TOKEN=AIK_CI_a1B2c3D4e5F6g7H8i9J0k1L2", "AIK_CI_a1B2c3D4e5F6g7H8i9J0k1L2"),
		rulebuilder.NoMatch("false positive 1", "AIKIDO_TOKEN=AIK_CI_short"),
	},
})
