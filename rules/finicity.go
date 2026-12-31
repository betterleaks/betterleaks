package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	finicityTestPartnerID     = "2445533695152"
	finicityTestPartnerSecret = "5fbbd6p33oe7ut4qrtte"
	finicityTestAppKey        = "b7c1c533e52f7db113e54a757c61e91f"
	finicityTestAppToken      = "kW3pRt33yZ2mQv5LnB7d"
)

// The App Key identifies the partner's application and is sent in the
// Finicity-App-Key header of every request.
var _ = rulebuilder.Add(config.Rule{
	ID:          "finicity-app-key",
	Confidence:  "medium",
	Description: "Detected a Finicity App Key, used as a component of the finicity-client-secret rule.",
	Regex:       rulebuilder.ProviderAssignment([]string{"finicity"}, `(?i)[a-f0-9]{32}`, rulebuilder.WithFields("app key")),
	Keywords:    []string{"finicity"},
	SkipReport:  true,
	FilterExpr:  rulebuilder.MinEntropy(3.0),
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("header", "Finicity-App-Key: "+finicityTestAppKey, finicityTestAppKey),
		rulebuilder.MatchComponent("curl header", `curl -H "Finicity-App-Key: `+finicityTestAppKey+`" https://api.finicity.com/aggregation/v2/partners/authentication`, finicityTestAppKey),
		rulebuilder.MatchComponent("env file", "FINICITY_APP_KEY="+finicityTestAppKey, finicityTestAppKey),
		rulebuilder.NoMatchComponent("api key", "FINICITY_API_KEY="+finicityTestAppKey),
		rulebuilder.NoMatchComponent("too short", "FINICITY_APP_KEY=b7c1c5ffe52f7db113e54a757c61e91"),
	},
})

// finicityPartnerSecretValidateExpr authenticates the partner with the
// Partner ID, the Partner Secret and the App Key, which the finicity-app-key
// rule finds beside them. Finicity has no request that checks the credentials
// without issuing one, so a 200 mints a two-hour partner token; the token is
// never returned in the result.
// Valid: 200, `{"token":"..."}`
// Invalid: 401, `Invalid (Finicity-App-Key)`
//
//	401, `{"code":10001,"message":"Invalid credentials"}`
//	404, `{"code":12401,"message":"partner not found"}`
const finicityPartnerSecretValidateExpr = `let appKey = components["finicity-app-key"]?.secret ?? "";
appKey == "" ? {"result": "needs_validation", "reason": "validation needs the finicity-app-key value set beside the secret"} : (
let r = http.post("https://api.finicity.com/aggregation/v2/partners/authentication", {
  "Finicity-App-Key": appKey,
  "Content-Type": "application/json",
  "Accept": "application/json"
}, toJSON({"partnerId": client_id, "partnerSecret": client_secret}));
let code = type(r.json) == "map" && r.json?.code != nil ? string(r.json.code) : "";
r.status == 200 && type(r.json) == "map" && type(r.json?.token) == "string" && r.json.token != "" ? {"result": "valid", "reason": "Partner ID, secret and App Key accepted"} :
r.status == 401 && (code == "10001" || (r.body contains "Invalid (Finicity-App-Key)")) ? {"result": "invalid", "reason": code == "10001" ? "Partner ID or secret rejected" : "App Key rejected"} :
r.status == 404 && code == "12401" ? {"result": "invalid", "reason": "Partner ID invalid"} :
validate.unknown(r))`

// Finicity (Mastercard Open Banking) authenticates a partner with a Partner
// ID, a Partner Secret and an App Key.
var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords: []string{"finicity"},
	ClientID: rulebuilder.OAuthValue{
		ID:          "finicity-client-id",
		Pattern:     `[0-9]{13}`,
		ExtraFields: []string{"partner id"},
		// 13 digits rarely reach the default entropy of 2.5.
		FilterExpr: rulebuilder.MinEntropy(2.0),
	},
	ClientSecret: rulebuilder.OAuthValue{
		ID:          "finicity-client-secret",
		Pattern:     `(?i)[a-z0-9]{20}`,
		ExtraFields: []string{"partner secret"},
		FilterExpr:  rulebuilder.MinEntropyAndTokenEfficiency,
	},
	ValidateExpr: finicityPartnerSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "FINICITY_PARTNER_ID="+finicityTestPartnerID+"\nFINICITY_PARTNER_SECRET="+finicityTestPartnerSecret, finicityTestPartnerID, finicityTestPartnerSecret),
		rulebuilder.Pair("repeated digits", "FINICITY_PARTNER_ID=2445585547328\nFINICITY_PARTNER_SECRET="+finicityTestPartnerSecret, "2445585547328", finicityTestPartnerSecret),
		{
			Name:  "with App Key",
			Input: "FINICITY_PARTNER_ID=" + finicityTestPartnerID + "\nFINICITY_PARTNER_SECRET=" + finicityTestPartnerSecret + "\nFINICITY_APP_KEY=" + finicityTestAppKey,
			Expect: []config.ExpectedFinding{{Secret: finicityTestPartnerSecret, ComponentSets: []map[string]string{
				{"finicity-client-id": finicityTestPartnerID, "finicity-app-key": finicityTestAppKey},
			}}},
		},
		rulebuilder.Match("client secret", "FINICITY_CLIENT_SECRET="+finicityTestPartnerSecret, finicityTestPartnerSecret),
		rulebuilder.NoMatch("token field", `finicityToken = "`+finicityTestPartnerSecret+`"`),
		// The App Key is a separate API credential.
		rulebuilder.NoMatch("app key", "FINICITY_APP_KEY="+finicityTestPartnerSecret),
	},
}.Rules()...)

// finicityAppTokenValidateExpr reads the partner's applications with the
// token and the App Key, which the finicity-app-key rule finds beside it.
// Valid: 200
// Invalid: 401, `{"code":"10022","status":"401","message":"Invalid (Finicity-App-Token)"}`
//
//	401, `Invalid (Finicity-App-Key)`
const finicityAppTokenValidateExpr = `let appKey = components["finicity-app-key"]?.secret ?? "";
appKey == "" ? {"result": "needs_validation", "reason": "validation needs the finicity-app-key value set beside the token"} : (
let r = http.get("https://api.finicity.com/applications", {
  "Finicity-App-Key": appKey,
  "Finicity-App-Token": finding["secret"],
  "Accept": "application/json"
});
r.status == 200 ? {"result": "valid", "reason": "App token and App Key accepted"} :
r.status == 401 && (r.body contains "Invalid (Finicity-App-Token)") ? {"result": "invalid", "reason": "App token rejected"} :
r.status == 401 && (r.body contains "Invalid (Finicity-App-Key)") ? {"result": "invalid", "reason": "App Key rejected"} :
r.status == 401 && (r.body contains "Expired (Finicity-App-Token)") ? {"result": "invalid", "reason": "Expired app token"} :
validate.unknown(r))`

// The partner token that partners/authentication issues, sent in the
// Finicity-App-Token header. It expires after two hours.
var _ = rulebuilder.Add(config.Rule{
	ID:           "finicity-app-token",
	Confidence:   "medium",
	Description:  "Detected a Finicity App token, potentially risking financial data access and unauthorized financial operations.",
	Regex:        rulebuilder.ProviderAssignment([]string{"finicity"}, `[A-Za-z0-9]{20}`, rulebuilder.WithFields("token", "app token")),
	Keywords:     []string{"finicity"},
	FilterExpr:   rulebuilder.MinEntropyAndTokenEfficiency,
	Components:   []config.Component{{RuleID: "finicity-app-key", Optional: true, Within: "5L"}},
	ValidateExpr: finicityAppTokenValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Match("header", "Finicity-App-Token: "+finicityTestAppToken, finicityTestAppToken),

		rulebuilder.Match("env file", "FINICITY_APP_TOKEN="+finicityTestAppToken, finicityTestAppToken),
		rulebuilder.Match("assignment", `finicityToken = "`+finicityTestAppToken+`"`, finicityTestAppToken),
		{
			Name:  "with App Key",
			Input: "FINICITY_APP_KEY=" + finicityTestAppKey + "\nFINICITY_APP_TOKEN=" + finicityTestAppToken,
			Expect: []config.ExpectedFinding{{Secret: finicityTestAppToken, ComponentSets: []map[string]string{
				{"finicity-app-key": finicityTestAppKey},
			}}},
		},
		{
			Name:  "curl headers",
			Input: `curl -H "Finicity-App-Key: ` + finicityTestAppKey + `" -H "Finicity-App-Token: ` + finicityTestAppToken + `" https://api.finicity.com/applications`,
			Expect: []config.ExpectedFinding{{Secret: finicityTestAppToken, ComponentSets: []map[string]string{
				{"finicity-app-key": finicityTestAppKey},
			}}},
		},
		rulebuilder.NoMatch("partner secret", "FINICITY_PARTNER_SECRET="+finicityTestAppToken),
		rulebuilder.NoMatch("too short", "FINICITY_APP_TOKEN=kW3pRt8XyZ2mQv5LnB7"),
		rulebuilder.NoMatch("too long", "FINICITY_APP_TOKEN=kW3pRt8XyZ2mQv5LnB7dX"),
	},
})
