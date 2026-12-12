package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "confluent-secret-key",
	Confidence:  "high",
	Description: "Found a Confluent Secret Key, potentially risking unauthorized operations and data access within Confluent services.",
	Regex:       rulebuilder.ProviderAssignment([]string{"confluent"}, `(?i)(?:[a-z0-9]{64}|[a-zA-Z0-9]{24}/[a-zA-Z]{13}/[a-zA-Z]{10}/[a-z0-9]{2}\+[a-zA-Z0-9]{7}\+[a-zA-Z0-9]{3}|[a-z0-9]{6}/[a-zA-Z]{5}/[a-zA-Z0-9]{37}/[a-zA-Z0-9]{11}\+[a-z]{1})`),
	Keywords: []string{
		"confluent",
	},
	FilterExpr: `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `confluentToken = "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1rysjl9p9f4p8u7nz6lc"`, "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1rysjl9p9f4p8u7nz6lc"),
	},
	ValidateExpr: `(components["confluent-secret-key-identifier"]?.secret ?? "") == "" ? {"result": "needs_validation", "reason": "validation needs the confluent-secret-key-identifier value set beside the key"} : (
let r = http.get("https://api.confluent.cloud/org/v2/environments?" + "page_size=1", {"Authorization": "Basic " + base64.encode(bytes((components["confluent-secret-key-identifier"]?.secret ?? "") + ":" + finding["secret"]))});
(r.status in [200]) ? {"result": "valid"} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)
)`,
	Components: []config.Component{{RuleID: "confluent-secret-key-identifier", Optional: true, Within: "5L"}},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "confluent-access-token",
	Confidence:  "high",
	Description: "Identified a Confluent Access Token, which could compromise access to streaming data platforms and sensitive data flow.",
	Regex:       rulebuilder.ProviderAssignment([]string{"confluent"}, `(?i)[a-z0-9]{16}`),
	FilterExpr:  rulebuilder.MinEntropyAndTokenEfficiency,
	Keywords: []string{
		"confluent",
	},
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `confluentToken = "5fbbd6p84oe7ut4q"`, "5fbbd6p84oe7ut4q"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "confluent-secret-key-identifier",
	Confidence:  "high",
	Description: "Confluent Cloud API Key ID",
	Regex:       rulebuilder.Assignment([]string{"confluent_api_key", "confluent_key", "confluent_cloud_api_key", "confluent_api_id"}, `\b[A-Za-z0-9]{16}\b`),
	Keywords:    []string{"confluent_api_key", "confluent_key", "confluent_cloud_api_key", "confluent_api_id"},
	SkipReport:  true,
	FilterExpr:  `entropy(finding["secret"]) <= 0.0`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("shape 1", `confluent_api_key = "cEueb7l9YbSFUmwb"`, `cEueb7l9YbSFUmwb`),
		rulebuilder.NoMatchComponent("near miss 1", `confluent_api_key = "aFtRnwa1nsE73Yc"`),
		rulebuilder.NoMatchComponent("near miss 2", `confluent_api_key = "yTO0W2GvAubLgRR75"`),
	},
})
