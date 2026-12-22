package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	linkedinTestClientID      = "5fbbd6p84oe7ut"
	linkedinTestClientSecret  = "5fbbd6p84oe7ut4q"
	linkedinTestClientSecret2 = "WPL_AP1.Zq7mK2xR9tLb4VnC.hT3p+w=="
)

// linkedinClientSecretValidateExpr is shared by both secret formats. It sends
// a client_credentials grant in the form body. Most apps aren't allowed
// application tokens, so LinkedIn authenticates them and refuses with
// access_denied; an app that is allowed gets a token, which is never returned.
// Valid: 200 with an access_token
//
//	401, `{"error":"access_denied","error_description":"This application is not allowed to create application tokens"}`
//
// Invalid: 401, `{"error":"invalid_client","error_description":"Client authentication failed"}`
//
//	400, `{"error":"invalid_client_id","error_description":"The passed in client_id is invalid \"...\""}`
//	401, `{"error":"disabled_client","error_description":"The application is disabled"}` (a deleted app, until it is removed)
const linkedinClientSecretValidateExpr = `let r = http.post("https://www.linkedin.com/oauth/v2/accessToken", {
  "Content-Type": "application/x-www-form-urlencoded",
  "Accept": "application/json"
}, "grant_type=client_credentials&client_id=" + strings.urlQueryEscape(client_id) + "&client_secret=" + strings.urlQueryEscape(client_secret));
let oauthError = type(r.json) == "map" ? string(r.json?.error ?? "") : "";
let description = type(r.json) == "map" ? string(r.json?.error_description ?? "") : "";
r.status == 200 && type(r.json) == "map" && type(r.json?.access_token) == "string" && r.json.access_token != "" ? {"result": "valid", "reason": "Client ID and secret accepted"} :
r.status == 401 && oauthError == "access_denied" && description == "This application is not allowed to create application tokens" ? {"result": "valid", "reason": "Client ID and secret accepted; the app can't create application tokens"} :
r.status == 401 && oauthError == "invalid_client" ? {"result": "invalid", "reason": "Client secret rejected"} :
r.status == 400 && oauthError == "invalid_client_id" ? {"result": "invalid", "reason": "Client ID rejected"} :
r.status == 401 && oauthError == "disabled_client" ? {"result": "invalid", "reason": "The application is disabled; it was likely deleted"} :
validate.unknown(r)`

var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords: []string{"linkedin", "linked in"},
	ClientID: rulebuilder.OAuthValue{ID: "linkedin-client-id", Pattern: `(?i)[a-z0-9]{14}`},
	ClientSecret: rulebuilder.OAuthValue{
		ID:      "linkedin-client-secret",
		Pattern: `(?i)[a-z0-9]{16}`,
		// 16 characters rarely reach the default entropy of 3.5.
		FilterExpr: rulebuilder.MinEntropyAndTokenEfficiency,
	},
	ValidateExpr: linkedinClientSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "LINKEDIN_CLIENT_ID="+linkedinTestClientID+"\nLINKEDIN_CLIENT_SECRET="+linkedinTestClientSecret, linkedinTestClientID, linkedinTestClientSecret),
		rulebuilder.Pair("separated name", "linked_in.client_id = \""+linkedinTestClientID+"\"\nlinked-in.client-secret = \""+linkedinTestClientSecret+"\"", linkedinTestClientID, linkedinTestClientSecret),
		rulebuilder.Match("secret alone", "LINKEDIN_CLIENT_SECRET="+linkedinTestClientSecret, linkedinTestClientSecret),
		// The legacy developer console's "Secret Key".
		rulebuilder.Match("secret key", "LINKEDIN_SECRET_KEY="+linkedinTestClientSecret, linkedinTestClientSecret),
		rulebuilder.NoMatch("token field", `linkedinToken = "`+linkedinTestClientSecret+`"`),
		rulebuilder.NoMatchComponent("token field", `linkedinToken = "`+linkedinTestClientID+`"`),
	},
}.Rules()...)

// Newer LinkedIn apps get a prefixed secret: WPL_AP1., 16 letters and digits,
// a dot, and base64 of four bytes (six characters and ==). The prefix makes
// it recognizable anywhere. Client IDs keep the old format.
var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords: []string{"linkedin", "linked in"},
	ClientID: rulebuilder.OAuthValue{ID: "linkedin-client-id.2", Pattern: `(?i)[a-z0-9]{14}`},
	ClientSecret: rulebuilder.OAuthValue{
		ID:             "linkedin-client-secret.2",
		Pattern:        `WPL_AP[0-9]\.[A-Za-z0-9]{16}\.[A-Za-z0-9+/]{6}==`,
		PrefixKeywords: []string{"WPL_AP"},
	},
	ValidateExpr: linkedinClientSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "LINKEDIN_CLIENT_ID="+linkedinTestClientID+"\nLINKEDIN_CLIENT_SECRET="+linkedinTestClientSecret2, linkedinTestClientID, linkedinTestClientSecret2),
		rulebuilder.Match("secret alone", "LINKEDIN_CLIENT_SECRET="+linkedinTestClientSecret2, linkedinTestClientSecret2),
		rulebuilder.Match("no label", `secret: "WPL_AP1.c8RfY1uNa5Wd0JkE./Gm4Qx=="`, "WPL_AP1.c8RfY1uNa5Wd0JkE./Gm4Qx=="),
		rulebuilder.NoMatch("short middle", "LINKEDIN_CLIENT_SECRET=WPL_AP1.Zq7mK2xR9tLb4Vn.hT3p+w=="),
		rulebuilder.NoMatch("no padding", "LINKEDIN_CLIENT_SECRET=WPL_AP1.Zq7mK2xR9tLb4VnC.hT3p+w"),
		rulebuilder.NoMatchComponent("token field", `linkedinToken = "`+linkedinTestClientID+`"`),
	},
}.Rules()...)
