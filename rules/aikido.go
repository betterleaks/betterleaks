package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	aikidoTestClientID     = "AIK_CLIENT_a1B2c3D4e5F6g7H8i9J0k1L2"
	aikidoTestClientSecret = "AIK_SECRET_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2w3X4y5Z6a7B8c9D0e1F2"
)

// aikidoClientSecretValidateExpr requests a token: there's no malformed request
// that answers whether this key pair is valid without minting a short-lived
// access token. The token is never returned in the result.
// Valid: 200, `{"access_token":"...",...}`
// Invalid: 401, `{"error":"invalid_client","error_description":"The provided credentials are invalid"}`
// (for a wrong secret and a wrong client ID alike)
const aikidoClientSecretValidateExpr = `let r = http.post("https://app.aikido.dev/api/oauth/token", {
  "Authorization": "Basic " + base64.encode(bytes(strings.urlQueryEscape(client_id) + ":" + strings.urlQueryEscape(client_secret))),
  "Content-Type": "application/x-www-form-urlencoded",
  "Accept": "application/json"
}, "grant_type=client_credentials");
let oauthError = type(r.json) == "map" ? string(r.json?.error ?? "") : "";
let description = type(r.json) == "map" ? string(r.json?.error_description ?? "") : "";
r.status == 200 && type(r.json) == "map" && type(r.json?.access_token) == "string" && r.json.access_token != "" ? {"result": "valid", "reason": "Client ID and secret accepted"} :
r.status == 401 && oauthError == "invalid_client" && description == "The provided credentials are invalid" ? {"result": "invalid", "reason": "Client ID and secret rejected"} :
validate.unknown(r)`

var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords: []string{"aikido"},
	ClientID: rulebuilder.OAuthValue{
		ID:             "aikido-client-id",
		Pattern:        `AIK_CLIENT_[A-Za-z0-9]{24}`,
		PrefixKeywords: []string{"AIK_CLIENT_"},
	},
	ClientSecret: rulebuilder.OAuthValue{
		ID:             "aikido-client-secret",
		Pattern:        `AIK_SECRET_[A-Za-z0-9]{64}`,
		PrefixKeywords: []string{"AIK_SECRET_"},
	},
	ValidateExpr: aikidoClientSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "AIK_CLIENT_SECRET="+aikidoTestClientSecret+"\nAIK_CLIENT_ID="+aikidoTestClientID, aikidoTestClientID, aikidoTestClientSecret),
		rulebuilder.Match("secret alone", "AIK_CLIENT_SECRET="+aikidoTestClientSecret, aikidoTestClientSecret),
		rulebuilder.NoMatch("too short", "AIK_CLIENT_SECRET=AIK_SECRET_a1B2c3D4e5F6g7H8i9J0k1L2"),
		rulebuilder.NoMatchComponent("too short", "AIK_CLIENT_ID=AIK_CLIENT_a1B2c3D4e5F6g7H8i9J0k1"),
	},
}.Rules()...)

var _ = rulebuilder.Add(config.Rule{
	ID:          "aikido-ci-token",
	Confidence:  "high",
	Description: "Detected an Aikido CI token, which may allow unauthorized CI scan integration activity in Aikido.",
	Regex:       `\b(AIK_CI_(?:[A-Za-z0-9]{20,44}|[A-Za-z0-9]{64}))\b`,
	Keywords:    []string{"aik_ci_"},
	FilterExpr:  `entropy(finding["secret"]) < 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", "AIKIDO_TOKEN=AIK_CI_a1B2c3D4e5F6g7H8i9J0k1L2", "AIK_CI_a1B2c3D4e5F6g7H8i9J0k1L2"),
		rulebuilder.NoMatch("false positive 1", "AIKIDO_TOKEN=AIK_CI_short"),
	},
	ValidateExpr: `let r = http.get("https://app.aikido.dev/api/integrations/continuous_integration/scan/repository?" + "scan_id=99999999", {"X-AIK-API-SECRET": finding["secret"]});
(r.status in [404] && (string(r.json?.reason_phrase ?? "") contains "Scan not found")) ? {"result": "valid"} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
})
