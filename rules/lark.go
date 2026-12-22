package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	larkTestAppID     = "cli_AbCdEfGhIjKlMnOp"
	larkTestAppSecret = "5fbbd6p84oe7ut4qrttebiwar77s63do"
)

// larkAppSecretValidateExpr requests a tenant access token for the app.
// Lark returns code 10014 for several outcomes, so msg tells them apart. A
// code of 0 issues a tenant access token, which is never returned.
// Valid: 200, `{"code":0,"msg":"ok","tenant_access_token":"...","expire":7200}`
//
//	200, `{"code":10014,"msg":"app unauthorized"}`
//
// Invalid: 200, `{"code":10014,"msg":"app secret invalid"}`
//
//	200, `{"code":10014,"msg":"app id not exists"}`
//	200, `{"code":10217,"msg":"app has been deleted"}`
const larkAppSecretValidateExpr = `let r = http.post("https://open.larksuite.com/open-apis/auth/v3/tenant_access_token/internal", {
  "Content-Type": "application/json",
  "Accept": "application/json"
}, toJSON({"app_id": client_id, "app_secret": client_secret}));
let code = type(r.json) == "map" && r.json?.code != nil ? string(r.json.code) : "";
let msg = type(r.json) == "map" ? string(r.json?.msg ?? "") : "";
r.status == 200 && code == "0" ? {"result": "valid", "reason": "App ID and secret accepted"} :
r.status == 200 && code == "10014" && msg == "app unauthorized" ? {"result": "valid", "reason": "App ID and secret accepted; the app isn't authorized"} :
r.status == 200 && code == "10014" && msg == "app secret invalid" ? {"result": "invalid", "reason": "App secret rejected"} :
r.status == 200 && code == "10014" && msg == "app id not exists" ? {"result": "invalid", "reason": "App ID not found"} :
r.status == 200 && code == "10217" && msg == "app has been deleted" ? {"result": "invalid", "reason": "App deleted"} :
validate.unknown(r)`

var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords:     []string{"lark", "larksuite"},
	ClientID:     rulebuilder.OAuthValue{ID: "lark-app-id", Pattern: `cli_[A-Za-z0-9]{16}`, PrefixKeywords: []string{"cli_"}},
	ClientSecret: rulebuilder.OAuthValue{ID: "lark-app-secret", Pattern: `[A-Za-z0-9]{32}`},
	ValidateExpr: larkAppSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "LARK_APP_SECRET="+larkTestAppSecret+"\nLARK_APP_ID="+larkTestAppID, larkTestAppID, larkTestAppSecret),
		rulebuilder.Match("secret alone", "LARK_APP_SECRET="+larkTestAppSecret, larkTestAppSecret),
		rulebuilder.NoMatch("too short", "LARK_APP_SECRET=short"),
		rulebuilder.NoMatch("no provider", "OTHER_APP_SECRET=AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
		rulebuilder.NoMatchComponent("too short", "LARK_APP_ID=cli_short"),
	},
}.Rules()...)
