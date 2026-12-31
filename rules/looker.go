package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	lookerTestClientID     = "5fbbd6p84oe7ut4qrtte"
	lookerTestClientSecret = "5fbbd6p84oe7ut4qrttebiwa"
)

// Looker API credentials authenticate at each instance's own /api/4.0/login,
// whose host can't be pinned, so there is no validation.
var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords:     []string{"looker"},
	ClientID:     rulebuilder.OAuthValue{ID: "looker-client-id", Pattern: `(?i)[a-z0-9]{20}`},
	ClientSecret: rulebuilder.OAuthValue{ID: "looker-client-secret", Pattern: `(?i)[a-z0-9]{24}`, FilterExpr: rulebuilder.MinEntropyAndTokenEfficiency},
	Tests: []config.RuleTest{
		rulebuilder.Pair("looker.ini", "[Looker]\nbase_url=https://example.cloud.looker.com\nclient_id="+lookerTestClientID+"\nclient_secret="+lookerTestClientSecret, lookerTestClientID, lookerTestClientSecret),
		rulebuilder.Pair("SDK env", "LOOKERSDK_CLIENT_ID="+lookerTestClientID+"\nLOOKERSDK_CLIENT_SECRET="+lookerTestClientSecret, lookerTestClientID, lookerTestClientSecret),
		rulebuilder.Match("secret alone", "LOOKER_CLIENT_SECRET="+lookerTestClientSecret, lookerTestClientSecret),
		rulebuilder.NoMatch("token field", `lookerToken = "`+lookerTestClientSecret+`"`),
		rulebuilder.NoMatchComponent("token field", `lookerToken = "`+lookerTestClientID+`"`),
	},
}.Rules()...)
