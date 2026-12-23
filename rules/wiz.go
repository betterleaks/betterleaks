package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	wizTestClientID     = "RFbD56TI2smTyVsGd5Xav0yu99ZAMPTA7z7s575klKiz9pyKl17ltLSv"
	wizTestClientSecret = "RFbD56TI2smTyVsGd5Xav0yu99ZAMPTA7z7s575klKiz9pyKl17ltLSvQmntzYlk"
)

// wizClientSecretValidateExpr requests a Wiz API token with a
// client_credentials grant. It is the validator from before OAuthApp, kept
// unchanged because no credentials were available to find a request that
// can't issue a token; a 200 mints one, which is never returned.
// Valid: 200 with an access_token
// Invalid: 401
const wizClientSecretValidateExpr = `let r = http.post("https://auth.app.wiz.io/oauth/token", {
    "Accept": "application/json",
    "Content-Type": "application/x-www-form-urlencoded"
  }, "grant_type=client_credentials" +
    "&audience=wiz-api" +
    "&client_id=" + strings.urlQueryEscape(client_id) +
    "&client_secret=" + strings.urlQueryEscape(client_secret));
  r.status == 200 && type(r.json) == "map" && (r.json?.access_token ?? "") != "" ? {
    "result": "valid"
  } : r.status == 401 ? {
    "result": "invalid",
    "reason": "Unauthorized"
  } : validate.unknown(r)`

var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords: []string{"wiz"},
	ClientID: rulebuilder.OAuthValue{ID: "wiz-client-id.1", Pattern: `[A-Za-z0-9]{53,56}`},
	ClientSecret: rulebuilder.OAuthValue{
		ID:         "wiz-client-secret.1",
		Pattern:    `[A-Za-z0-9]{64}`,
		FilterExpr: rulebuilder.MinEntropy(4.0),
	},
	ValidateExpr: wizClientSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "WIZ_CLIENT_SECRET="+wizTestClientSecret+"\nWIZ_CLIENT_ID="+wizTestClientID, wizTestClientID, wizTestClientSecret),
		rulebuilder.Match("secret alone", "WIZ_CLIENT_SECRET="+wizTestClientSecret, wizTestClientSecret),
		rulebuilder.NoMatch("no provider", "CLIENT_SECRET="+wizTestClientSecret),
		rulebuilder.NoMatch("too short", "WIZ_CLIENT_SECRET=short"),
		rulebuilder.NoMatch("low entropy", "WIZ_CLIENT_SECRET=0000000000000000000000000000000000000000000000000000000000000000"),
		rulebuilder.NoMatchComponent("no provider", "CLIENT_ID="+wizTestClientID),
		rulebuilder.NoMatchComponent("too short", "WIZ_CLIENT_ID=short"),
		rulebuilder.NoMatchComponent("low entropy", "WIZ_CLIENT_ID=00000000000000000000000000000000000000000000000000000000"),
	},
}.Rules()...)
