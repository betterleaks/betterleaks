package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	Description: "Identified a Dropbox API secret, which could lead to unauthorized file access and data breaches in Dropbox storage.",
	ID:          "dropbox-api-token",
	Confidence:  "medium",
	Regex:       rulebuilder.ProviderAssignment([]string{"dropbox"}, `(?i)[a-z0-9]{15}`),
	FilterExpr:  rulebuilder.MinEntropyAndTokenEfficiency,
	Keywords:    []string{"dropbox"},
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `dropboxToken = "5fbbd6p84oe7ut4"`, "5fbbd6p84oe7ut4"),
	},
	ValidateExpr: `(components["dropbox-api-token-identifier"]?.secret ?? "") == "" ? {"result": "needs_validation", "reason": "validation needs the dropbox-api-token-identifier value set beside the key"} : (
let r = http.post("https://api.dropboxapi.com/oauth2/token", {"Content-Type": "application/x-www-form-urlencoded"}, "grant_type=client_credentials&client_id=" + strings.urlQueryEscape((components["dropbox-api-token-identifier"]?.secret ?? "")) + "&client_secret=" + strings.urlQueryEscape(finding["secret"]));
(r.status in [200]) ? {"result": "valid"} :
(r.status in [400]) ? {"result": "invalid"} :
validate.unknown(r)
)`,
	Components: []config.Component{{RuleID: "dropbox-api-token-identifier", Optional: true, Within: "5L"}},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "dropbox-short-lived-api-token",
	Confidence:  "high",
	Description: "Discovered a Dropbox short-lived API token, posing a risk of temporary but potentially harmful data access and manipulation.",
	Regex:       rulebuilder.ProviderAssignment([]string{"dropbox"}, `(?i)sl\.[a-z0-9\-=_]{135}`),
	Keywords:    []string{"dropbox"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `DROPBOX_TOKEN = "sl.5fbbd6p84oe7ut4qrttebiwar77s63do1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edcki=bm50nvcz3-wjwuth1tchax6992fd-41l48so"`, "sl.5fbbd6p84oe7ut4qrttebiwar77s63do1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edcki=bm50nvcz3-wjwuth1tchax6992fd-41l48so"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "dropbox-long-lived-api-token",
	Confidence:  "high",
	Description: "Found a Dropbox long-lived API token, risking prolonged unauthorized access to cloud storage and sensitive data.",
	Regex:       rulebuilder.ProviderAssignment([]string{"dropbox"}, `(?i)[a-z0-9]{11}(AAAAAAAAAA)[a-z0-9\-_=]{43}`),
	Keywords:    []string{"dropbox"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `DROPBOX_TOKEN = "5fbbd6p84oeAAAAAAAAAA7ut4qrttebiwar77s63do1f7b169c846f218ab552fa"`, "5fbbd6p84oeAAAAAAAAAA7ut4qrttebiwar77s63do1f7b169c846f218ab552fa"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "dropbox-api-token-identifier",
	Confidence:  "high",
	Description: "Dropbox App Key (client_id)",
	Regex:       rulebuilder.Assignment([]string{"dropbox_app_key", "dropbox_client_id", "dropbox_key"}, `\b[a-zA-Z0-9]{15}\b`),
	Keywords:    []string{"dropbox_app_key", "dropbox_client_id", "dropbox_key"},
	SkipReport:  true,
	FilterExpr:  `entropy(finding["secret"]) <= 0.0`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("shape 1", `dropbox_app_key = "MAUprNugjR5s066"`, `MAUprNugjR5s066`),
		rulebuilder.NoMatchComponent("near miss 1", `dropbox_app_key = "B27HPf6tG1Bhiw"`),
		rulebuilder.NoMatchComponent("near miss 2", `dropbox_app_key = "njqswNE9HvTkona1"`),
	},
})
