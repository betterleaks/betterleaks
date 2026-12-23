package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	facebookTestAppID     = "911602140448729"
	facebookTestAppSecret = "6dca6432e45d933e13650d1882bd5e69"
)

// facebookAppSecretValidateExpr reads the app's ID and name, passing the app
// ID and secret as the access token (app_id|app_secret), so no token is
// issued: https://developers.facebook.com/docs/facebook-login/guides/access-tokens/#apptokens
// Valid: 200, `{"id":"...","name":"test"}`
// Invalid: 400, `{"error":{"message":"Invalid OAuth access token signature.","code":190,"type":"OAuthException","fbtrace_id":"..."}}`
//
//	400, `{"error":{"message":"Error validating application. Cannot get application info due to a system error.","code":190,"type":"OAuthException","fbtrace_id":"..."}}`
//	400, `{"error":{"message":"Unsupported get request. Object with ID '...' does not exist, ...","type":"GraphMethodException","code":100,"error_subcode":33,"fbtrace_id":"..."}}`
const facebookAppSecretValidateExpr = `let r = http.get("https://graph.facebook.com/" + strings.urlQueryEscape(client_id) + "?fields=id,name&access_token=" + strings.urlQueryEscape(client_id + "|" + client_secret), {
  "Accept": "application/json"
});
let fbError = type(r.json) == "map" && type(r.json?.error) == "map" ? r.json.error : {};
let code = fbError?.code != nil ? string(fbError.code) : "";
let subcode = fbError?.error_subcode != nil ? string(fbError.error_subcode) : "";
r.status == 200 && type(r.json) == "map" && string(r.json?.id ?? "") == client_id ? {
  "result": "valid",
  "reason": "App ID and secret accepted",
  "metadata": {"app_name": type(r.json?.name) == "string" ? r.json.name : ""}
} :
r.status == 400 && (fbError?.type ?? "") == "OAuthException" && code == "190" ? {"result": "invalid", "reason": "App ID or secret rejected"} :
r.status == 400 && (fbError?.type ?? "") == "GraphMethodException" && code == "100" && subcode == "33" ? {"result": "invalid", "reason": "App ID not found"} :
validate.unknown(r)`

// The secret rule also covers the app's Client Token, which has the same
// shape and is likewise used with the app ID (app_id|client_token).
var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords: []string{"facebook", "fb"},
	ClientID: rulebuilder.OAuthValue{
		ID:          "facebook-client-id",
		Pattern:     `[0-9]{15,16}`,
		ExtraFields: []string{"key"},
	},
	ClientSecret: rulebuilder.OAuthValue{
		ID:          "facebook-secret",
		Pattern:     `(?i)[a-f0-9]{32}`,
		ExtraFields: []string{"client token", "client access token", "secret"},
		FilterExpr:  rulebuilder.MinEntropyAndTokenEfficiency,
	},
	ValidateExpr: facebookAppSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "FACEBOOK_APP_ID="+facebookTestAppID+"\nFACEBOOK_APP_SECRET="+facebookTestAppSecret, facebookTestAppID, facebookTestAppSecret),
		rulebuilder.Pair("short name", "FB_APP_ID="+facebookTestAppID+"\nFB_APP_SECRET="+facebookTestAppSecret, facebookTestAppID, facebookTestAppSecret),
		// The short name in each spelling, with no facebook keyword nearby.
		rulebuilder.Pair("short name, camel case", "fbAppId = \""+facebookTestAppID+"\"\nfbAppSecret = \""+facebookTestAppSecret+"\"", facebookTestAppID, facebookTestAppSecret),
		rulebuilder.Match("short name, dotted", `fb.client_secret = "`+facebookTestAppSecret+`"`, facebookTestAppSecret),
		rulebuilder.Match("short name, hyphenated", "fb-app-secret: "+facebookTestAppSecret, facebookTestAppSecret),
		rulebuilder.Match("short name, ASP.NET key", `"Fb:AppSecret": "`+facebookTestAppSecret+`"`, facebookTestAppSecret),
		rulebuilder.Match("secret alone", `facebook_app_secret = "`+facebookTestAppSecret+`"`, facebookTestAppSecret),
		rulebuilder.Match("secret key", "FACEBOOK_SECRET_KEY="+facebookTestAppSecret, facebookTestAppSecret),
		rulebuilder.Match("client token", "facebook_client_access_token: 26f5fd13099f2c1331aafb86f6489692", "26f5fd13099f2c1331aafb86f6489692"),
		rulebuilder.NoMatch("token field", `facebookToken = "1f7b169c846f218ab552fa82fbf86758"`),
	},
}.Rules()...)

// https://developers.facebook.com/docs/facebook-login/guides/access-tokens/#apptokens
var _ = rulebuilder.Add(config.Rule{
	ID:          "facebook-access-token",
	Confidence:  "high",
	Description: "Discovered a Facebook Access Token, posing a risk of unauthorized access to Facebook accounts and personal data exposure.",
	Regex:       rulebuilder.Token(`(?i)\d{15,16}(\||%)[0-9a-z\-_]{27,40}`),
	Keywords:    []string{"facebook"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", `{"facebook access_token":"911602140448729|AY-lRJZq9BoDLobvAiP25L7RcMg","token_type":"bearer"}`, "911602140448729|AY-lRJZq9BoDLobvAiP25L7RcMg"),
		rulebuilder.Match("true positive 2", "facebook 1308742762612587|rhoK1cbv0DOU_RTX_87O4MkX7AI", "1308742762612587|rhoK1cbv0DOU_RTX_87O4MkX7AI"),
		rulebuilder.Match("true positive 3", "facebook 1477036645700765|wRPf2v3mt2JfMqCLK8n7oltrEmc", "1477036645700765|wRPf2v3mt2JfMqCLK8n7oltrEmc"),
	},
})

// https://developers.facebook.com/docs/facebook-login/guides/access-tokens/#pagetokens
var _ = rulebuilder.Add(config.Rule{
	ID:          "facebook-page-access-token",
	Confidence:  "high",
	Description: "Discovered a Facebook Page Access Token, posing a risk of unauthorized access to Facebook accounts and personal data exposure.",
	Regex:       rulebuilder.Token("EAA[MC](?i)[a-z0-9]{100,}"),
	Keywords:    []string{"eaam", "eaac"},
	FilterExpr:  `entropy(finding["secret"]) < 4.0 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("bare secret", "EAAM9GOnCB9kBO2frzOAWGN2zMnZClQshlWydZCrBNdodesbwimx1mfVJgqZBP5RSpMfUzWhtjTTXHG5I1UlvlwRZCgjm3ZBVGeTYiqAAoxyED6HaUdhpGVNoPUwAuAWWFsi9OvyYBQt22DGLqMIgD7VktuCTTZCWKasz81Q822FPhMTB9VFFyClNzQ0NLZClt9zxpsMMrUZCo1VU1rL3CKavir5QTfBjfCEzHNlWAUDUV2YZD", "EAAM9GOnCB9kBO2frzOAWGN2zMnZClQshlWydZCrBNdodesbwimx1mfVJgqZBP5RSpMfUzWhtjTTXHG5I1UlvlwRZCgjm3ZBVGeTYiqAAoxyED6HaUdhpGVNoPUwAuAWWFsi9OvyYBQt22DGLqMIgD7VktuCTTZCWKasz81Q822FPhMTB9VFFyClNzQ0NLZClt9zxpsMMrUZCo1VU1rL3CKavir5QTfBjfCEzHNlWAUDUV2YZD"),
		rulebuilder.Match("bare secret 2", "EAAM9GOnCB9kBO2zXpAtRBmCrsPPjdA3KeBl4tqsEpcYd09cpjm9MZCBIklZBjIQBKGIJgFwm8IE17G5pipsfRBRBEHMWxvJsL7iHLUouiprxKRQfAagw8BEEDucceqxTiDhVW2IZAQNNbf0d1JhcapAGntx5S1Csm4j0GgZB3DuUfI2HJ9aViTtdfH2vjBy0wtpXm2iamevohGfoF4NgyRHusDLjqy91uYMkfrkc", "EAAM9GOnCB9kBO2zXpAtRBmCrsPPjdA3KeBl4tqsEpcYd09cpjm9MZCBIklZBjIQBKGIJgFwm8IE17G5pipsfRBRBEHMWxvJsL7iHLUouiprxKRQfAagw8BEEDucceqxTiDhVW2IZAQNNbf0d1JhcapAGntx5S1Csm4j0GgZB3DuUfI2HJ9aViTtdfH2vjBy0wtpXm2iamevohGfoF4NgyRHusDLjqy91uYMkfrkc"),
		rulebuilder.Match("true positive 1", "- name: FACEBOOK_TOKEN\n\t\tvalue: \"EAACEdEose0cBA1bad3afsf286JZCOV1XmV4NobAXqUXZA7U9F1UaaOdQZABvz73030MJoC3gGoQrE8IEoMl4gFA6MmQadlJQBqtRsgIcIhtelIJOJaew\"", "EAACEdEose0cBA1bad3afsf286JZCOV1XmV4NobAXqUXZA7U9F1UaaOdQZABvz73030MJoC3gGoQrE8IEoMl4gFA6MmQadlJQBqtRsgIcIhtelIJOJaew"),
		rulebuilder.NoMatch("false positive 1", "eaaaC0b75a9329fded2ffa9a02b47e0117831b82"),
		rulebuilder.NoMatch("false positive 2", "\"strict-uri-encode@npm:^2.0.0\":\n  version: 2.0.0\n  resolution: \"strict-uri-encode@npm:2.0.0\"\n  checksum: eaac4cf978b6fbd480f1092cab8b233c9b949bcabfc9b598dd79a758f7243c28765ef7639c876fa72940dac687181b35486ea01ff7df3e65ce3848c64822c581\n  languageName: node\n  linkType: hard"),
	},
})
