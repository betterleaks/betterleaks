package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	rampTestClientID     = "ramp_id_RFbD56TI2smTyVsGd5Xav0yu99ZAMPTA7z7s575k"
	rampTestClientSecret = "ramp_sec_RFbD56TI2smTyVsGd5Xav0yu99ZAMPTA7z7s575klKiz9pyK"
)

// rampClientSecretValidateExpr sends rulebuilder.OAuthProbeBody, which can't
// issue a token, with a Basic header to production and, if production rejects
// the client, to the demo environment, whose apps have their own credentials.
// The pair is invalid only if both reject it. Ramp returns DEVELOPER_7012 for
// an authenticated client and 5001 for a rejected one; the status alone isn't
// enough, since 400 and 401 have other causes.
// Valid: 400, `{"error_v2":{"message":"The provided authorization grant or refresh token is invalid.","error_code":"DEVELOPER_7012",...}}`
//
//	400, `{"error_v2":{"message":"The authenticated client is not authorized to use this authorization grant type.","error_code":"DEVELOPER_7012",...}}`
//
//	403, `{"error_v2":{"message":"IP address not allowed","error_code":"DEVELOPER_7108",...},...}` (the app has an IP allowlist)
//
// Invalid: 401, `{"error_v2":{"message":"Client credentials not found or malformed in authorization header or request form.","error_code":"5001",...},...}`
const rampClientSecretValidateExpr = `let headers = {
  "Authorization": "Basic " + base64.encode(bytes(strings.urlQueryEscape(client_id) + ":" + strings.urlQueryEscape(client_secret))),
  "Content-Type": "application/x-www-form-urlencoded",
  "Accept": "application/json"
};
let production = http.post("https://api.ramp.com/developer/v1/token", headers, "` + rulebuilder.OAuthProbeBody + `");
let productionCode = type(production.json) == "map" && type(production.json?.error_v2) == "map" ? string(production.json.error_v2?.error_code ?? "") : "";
production.status == 400 && productionCode == "DEVELOPER_7012" ? {"result": "valid", "reason": "Production accepted the client ID and secret"} :
production.status == 403 && productionCode == "DEVELOPER_7108" ? {"result": "valid", "reason": "Production accepted the client ID and secret; the app only allows listed IP addresses"} :
!(production.status == 401 && productionCode == "5001") ? validate.unknown(production) : (
let demo = http.post("https://demo-api.ramp.com/developer/v1/token", headers, "` + rulebuilder.OAuthProbeBody + `");
let demoCode = type(demo.json) == "map" && type(demo.json?.error_v2) == "map" ? string(demo.json.error_v2?.error_code ?? "") : "";
demo.status == 400 && demoCode == "DEVELOPER_7012" ? {"result": "valid", "reason": "Demo accepted the client ID and secret"} :
demo.status == 403 && demoCode == "DEVELOPER_7108" ? {"result": "valid", "reason": "Demo accepted the client ID and secret; the app only allows listed IP addresses"} :
demo.status == 401 && demoCode == "5001" ? {"result": "invalid", "reason": "Production and demo rejected the client ID and secret"} :
validate.unknown(demo))`

var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords:     []string{"ramp"},
	ClientID:     rulebuilder.OAuthValue{ID: "ramp-client-id", Pattern: `ramp_id_[A-Za-z0-9]{40}`, PrefixKeywords: []string{"ramp_id_"}},
	ClientSecret: rulebuilder.OAuthValue{ID: "ramp-client-secret", Pattern: `ramp_sec_[A-Za-z0-9]{48}`, PrefixKeywords: []string{"ramp_sec_"}},
	ValidateExpr: rampClientSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "RAMP_CLIENT_SECRET="+rampTestClientSecret+"\nRAMP_CLIENT_ID="+rampTestClientID, rampTestClientID, rampTestClientSecret),
		rulebuilder.Match("secret alone", "RAMP_CLIENT_SECRET="+rampTestClientSecret, rampTestClientSecret),
		rulebuilder.NoMatch("too short", "RAMP_CLIENT_SECRET=ramp_sec_short"),
		rulebuilder.NoMatch("low entropy", "RAMP_CLIENT_SECRET=ramp_sec_000000000000000000000000000000000000000000000000"),
		rulebuilder.NoMatchComponent("too short", "RAMP_CLIENT_ID=ramp_id_short"),
		rulebuilder.NoMatchComponent("low entropy", "RAMP_CLIENT_ID=ramp_id_0000000000000000000000000000000000000000"),
	},
}.Rules()...)
