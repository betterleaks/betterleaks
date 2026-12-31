package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	asanaTestClientID     = "1779185060412984"
	asanaTestClientSecret = "5fbbd6p84oe7ut4qrttebiwar77s63do"
)

var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords: []string{"asana"},
	ClientID: rulebuilder.OAuthValue{
		ID:      "asana-client-id",
		Pattern: `[0-9]{16}`, // rename to Pattern or something
	},
	ClientSecret: rulebuilder.OAuthValue{
		ID:      "asana-client-secret",
		Pattern: `(?i)[a-z0-9]{32}`,
	},
	// Asana has no way to validate these without a valid authorization token or refresh token.
	//ValidateExpr: rulebuilder.OAuthTokenCheck(rulebuilder.ClientSecretBasic, "https://app.asana.com/-/oauth_token"),
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "ASANA_CLIENT_ID="+asanaTestClientID+"\nASANA_CLIENT_SECRET="+asanaTestClientSecret, asanaTestClientID, asanaTestClientSecret),
		rulebuilder.Match("secret alone", "ASANA_CLIENT_SECRET="+asanaTestClientSecret, asanaTestClientSecret),
		rulebuilder.NoMatch("token field", `asanaToken = "`+asanaTestClientSecret+`"`),
		rulebuilder.NoMatchComponent("token field", `asanaToken = "`+asanaTestClientID+`"`),
	},
}.Rules()...)
