package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "octopus-deploy-api-key",
	Confidence:  "medium",
	Description: "Discovered a potential Octopus Deploy API key, risking application deployments and operational security.",
	Regex:       rulebuilder.Token(`API-(?:[A-Z0-9]{26}|[A-Z0-9]{30}|[A-Z0-9]{31})`),
	Keywords:    []string{"api-"},
	FilterExpr:  `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", `octopus_api_token = "API-5FBBD6P84OE7UT4QRTTEBIWAR7"`, "API-5FBBD6P84OE7UT4QRTTEBIWAR7"),
		rulebuilder.Match("true positive 2", `set apikey="API-ZNRMR7SL6L3ATMOIK7GKJDKLPY"`, "API-ZNRMR7SL6L3ATMOIK7GKJDKLPY"),
		rulebuilder.NoMatch("Invalid start", `msgstr "GSSAPI-VIRHEKAPSELOINTIMERKKIJONO."`),
		rulebuilder.NoMatch("false positive 1", "https://sonarcloud.io/api/project_badges/measure?project=Garden-Coin_API-CalculadoraDeInvestimentos&metric=alert_status"),
		rulebuilder.NoMatch("Invalid end", "https://fog-ringer-f42.notion.site/API-BD80F56CDC1441E6BF6011AB6D852875"),
		rulebuilder.NoMatch("Wrong case", `<iframe src="./archive/gifs/api-c99e353f761d318322c853c03e.gif"> </iframe>`),
	},
	ValidateExpr: `!matchesAny((components["octopus-deploy-api-key-identifier"]?.secret ?? ""), ["^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"]) ? {"result": "needs_validation", "reason": "validation needs the octopus-deploy-api-key-identifier value set beside the key"} : (
let r = http.get("https://" + (components["octopus-deploy-api-key-identifier"]?.secret ?? "") + ".octopus.app/api/users/me", {"X-Octopus-ApiKey": finding["secret"]});
(r.status in [200]) ? {
  "result": "valid",
  "analysis": {
    "id": reduce(["Id"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "username": reduce(["Username"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "name": reduce(["DisplayName"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "email": reduce(["EmailAddress"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json)
  }
} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)
)`,
	AnalyzeExpr: `let input = validation.analysis ?? {};
{
  "identity": {
    "id": type(input["id"]) == "string" ? input["id"] : type(input["id"]) in ["int", "float"] ? toJSON(input["id"]) : "",
    "username": type(input["username"]) == "string" ? input["username"] : "",
    "name": type(input["name"]) == "string" ? input["name"] : "",
    "email": type(input["email"]) == "string" ? input["email"] : ""
  }
}`,
	Components: []config.Component{{RuleID: "octopus-deploy-api-key-identifier", Optional: true, Within: "5L"}},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "octopus-deploy-api-key-identifier",
	Confidence:  "high",
	Description: "Resource hostname under octopus.app.",
	Regex:       `\b(?i:https://)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?i:\.octopus\.app)(?:[/?#\s'";)]|$)`,
	Keywords:    []string{"octopus.app"},
	SkipReport:  true,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("shape 1", `endpoint = "https://6KIB2C9j32LsqgwggOPrixof5uZMYOcuNauV4EhSaRLB9PSQ7j-9LHocDqnD.octopus.app"`, `6KIB2C9j32LsqgwggOPrixof5uZMYOcuNauV4EhSaRLB9PSQ7j-9LHocDqnD`),
		rulebuilder.NoMatchComponent("near miss 1", `endpoint = "https://cjy_dxc.octopus.app"`),
		rulebuilder.NoMatchComponent("another hostname", `endpoint = "https://6KIB2C9j32LsqgwggOPrixof5uZMYOcuNauV4EhSaRLB9PSQ7j-9LHocDqnD.octopus.app.example.invalid"`),
	},
})
