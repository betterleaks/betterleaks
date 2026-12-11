package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	dynatraceEnvironmentIDPattern = `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`
	dynatraceClassicTokenFixture  = "dt0c01.5fbbd6p84oe7ut4qrttebiwa.5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1rysjl9p9f4p8u7nz6lc"
	dynatracePlatformTokenFixture = "dt0s16." + "TEST2345" + "." +
		"TRPL5ZBBGYRUV4HLFVSJW5HMHBQLVJWM" + "DGL2FKTNJK747BXSEXUO4BYK7CJS5SZ5"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "dynatrace-environment-id",
	Confidence:  "high",
	Description: "Dynatrace SaaS environment ID used to validate API tokens.",
	Regex:       `(?i)\bhttps://(` + dynatraceEnvironmentIDPattern + `)\.(?:apps|live)\.dynatrace\.com(?:[/?#\s'"\x60,;)}\]]|$)`,
	Keywords:    []string{"dynatrace.com"},
	SkipReport:  true,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("platform URL", `DT_ENVIRONMENT="https://abc12345.apps.dynatrace.com"`, "abc12345"),
		rulebuilder.MatchComponent("classic URL with a path", `https://abc12345.live.dynatrace.com/api/v1/config/clusterversion`, "abc12345"),
		rulebuilder.NoMatchComponent("untrusted hostname suffix", `https://abc12345.apps.dynatrace.com.example.org`),
		rulebuilder.NoMatchComponent("untrusted userinfo", `https://abc12345.live.dynatrace.com@example.org`),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "dynatrace-api-token",
	Confidence:  "high",
	Description: "Detected a Dynatrace API token, potentially risking application performance monitoring and data exposure.",
	Regex:       `\b(?:dt0c01\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{64}|dt0s16\.[A-Z0-9]{8}\.[A-Z0-9]{64})\b`,
	Keywords:    []string{"dt0c01.", "dt0s16."},
	Components:  []config.Component{{RuleID: "dynatrace-environment-id", Optional: true, Within: "5L"}},
	// https://docs.dynatrace.com/latest/reference/api-environment-v1/cluster-config/config-clusterversion
	// Dynatrace checks authentication before checking the endpoint's required scope.
	ValidateExpr: `let environment = lower(components["dynatrace-environment-id"]?.secret ?? "");
!(environment matches "^` + dynatraceEnvironmentIDPattern + `$") ? {
  "result": "needs_validation", "reason": "A Dynatrace SaaS environment ID is required for validation"
} : (
  let scheme = finding.secret startsWith "dt0s16." ? "Bearer " : "Api-Token ";
  let r = http.get("https://" + environment + ".live.dynatrace.com/api/v1/config/clusterversion", {
    "Authorization": scheme + finding.secret,
    "Accept": "application/json"
  });
  let body = type(r.json) == "map" ? r.json : {};
  let apiError = type(body?.error) == "map" ? body.error : {};
  let message = apiError?.message;
  let missingScope = apiError?.code == 403 && type(message) == "string" &&
    (message startsWith "OAuth token is missing required scope." || message startsWith "Token is missing required scope.");
  r.status == 200 && type(body?.version) == "string" && body.version != "" ? {"result": "valid"} :
  r.status == 401 ? {"result": "invalid"} :
  r.status == 403 ? {"result": missingScope ? "valid" : "unknown"} :
  validate.unknown(r)
)`,
	FilterExpr: `entropy(finding["secret"]) <= 4.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `dynatraceToken = "`+dynatraceClassicTokenFixture+`"`, dynatraceClassicTokenFixture),
		rulebuilder.Match("platform token without environment", "DT_PLATFORM_TOKEN="+dynatracePlatformTokenFixture, dynatracePlatformTokenFixture),
		{
			Name:  "platform token with environment",
			Input: `DT_ENVIRONMENT="https://abc12345.apps.dynatrace.com" DT_PLATFORM_TOKEN="` + dynatracePlatformTokenFixture + `"`,
			Expect: []config.ExpectedFinding{{
				Secret:        dynatracePlatformTokenFixture,
				ComponentSets: []map[string]string{{"dynatrace-environment-id": "abc12345"}},
			}},
		},
		rulebuilder.NoMatch("platform token with extra characters", "DT_PLATFORM_TOKEN="+dynatracePlatformTokenFixture+"A"),
	},
})
