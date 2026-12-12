package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "dockerhub-personal-access-token",
	Confidence:  "high",
	Description: "Detected a Docker Hub personal access token, which may expose Docker Hub account access.",
	Regex:       rulebuilder.Token(`dckr_pat_[A-Za-z0-9_-]{27}`),
	Keywords:    []string{"dckr_pat_"},
	FilterExpr:  rulebuilder.MinEntropy(3.5),
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", "docker login -u gemesa -p dckr_pat_hc8VxYclixyTr2rDFsa2rqzkP3Y", "dckr_pat_hc8VxYclixyTr2rDFsa2rqzkP3Y"),
		rulebuilder.Match("true positive 2", "docker login -u gemesa -p dckr_pat_tkzBYxjNNC3R_Yg6jd_O-G8FbrJ", "dckr_pat_tkzBYxjNNC3R_Yg6jd_O-G8FbrJ"),
	},
	ValidateExpr: `(components["dockerhub-personal-access-token-identifier"]?.secret ?? "") == "" ? {"result": "needs_validation", "reason": "validation needs the dockerhub-personal-access-token-identifier value set beside the key"} : (
let r = http.post("https://hub.docker.com/v2/auth/token", {"Content-Type": "application/json", "Accept": "application/json"}, "{\"identifier\": \"" + (components["dockerhub-personal-access-token-identifier"]?.secret ?? "") + "\", \"secret\": \"" + finding["secret"] + "\"}");
(r.status in [200]) ? {"result": "valid"} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)
)`,
	Components: []config.Component{{RuleID: "dockerhub-personal-access-token-identifier", Optional: true, Within: "5L"}},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "dockerhub-organization-access-token",
	Confidence:  "high",
	Description: "Detected a Docker Hub organization access token, which may expose organization repositories.",
	Regex:       rulebuilder.Token(`dckr_oat_[A-Za-z0-9_-]{32}`),
	Keywords:    []string{"dckr_oat_"},
	FilterExpr:  rulebuilder.MinEntropy(3.5),
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", "docker login -u docker-test -p dckr_oat_7bA9zRt5-JqX3vP0l_MnY8sK2wE-dF6h", "dckr_oat_7bA9zRt5-JqX3vP0l_MnY8sK2wE-dF6h"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "dockerhub-personal-access-token-identifier",
	Confidence:  "medium",
	Description: "Docker Hub username or identifier",
	Regex:       rulebuilder.Assignment([]string{"dockerhub_username", "docker_username", "dockerhub_user", "docker_user", "dockerhub_identifier"}, `[a-zA-Z0-9]{3,30}`),
	Keywords:    []string{"dockerhub_username", "docker_username", "dockerhub_user", "docker_user", "dockerhub_identifier"},
	SkipReport:  true,
	FilterExpr:  `entropy(finding["secret"]) <= 0.0`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("shape 1", `dockerhub_username = "3rWJiWarTiy9f3uwhq8P"`, `3rWJiWarTiy9f3uwhq8P`),
		rulebuilder.NoMatchComponent("near miss 1", `dockerhub_username = "Ep"`),
	},
})
