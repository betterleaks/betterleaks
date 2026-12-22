package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	ebayTestAppID    = "MyApp-MyApp-PRD-1a2b3c4d-567890ab"
	ebayTestCertID   = "PRD-1f7b169c-1f7b-1f7b-1f7b-1f7b169c"
	ebaySandboxCerts = "SBX-1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b"
)

// eBay labels the pair "App ID (Client ID)" and "Cert ID (Client Secret)".
// Production values contain PRD-; sandbox values SBX-, which aren't matched.
// PRD- isn't unique to eBay, so the secret needs an eBay name, not
// PrefixKeywords; the name and the PRD- shape together keep it high
// confidence, as before.
var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	// ebay-oauth-python-client's config file keys the pair by API host:
	// "api.ebay.com:".
	Keywords: []string{"ebay", "api ebay com"},
	ClientID: rulebuilder.OAuthValue{ID: "ebay-client-id", Pattern: `[a-zA-Z0-9_-]+-[a-zA-Z0-9_-]+-PRD-[a-f0-9]{8,12}-[a-f0-9]{8,12}`},
	ClientSecret: rulebuilder.OAuthValue{
		ID:          "ebay-client-secret",
		Description: "eBay OAuth client secret, which may allow OAuth client authentication.",
		Confidence:  "high",
		Pattern:     `PRD-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4,12}`,
		ExtraFields: []string{"cert id"},
		FilterExpr:  rulebuilder.MinEntropy(3.0),
	},
	// eBay's docs weren't reachable (403); the previous validator used Basic and
	// recognized invalid_client.
	ValidateExpr: rulebuilder.OAuthTokenCheck(rulebuilder.ClientSecretBasic, "https://api.ebay.com/identity/v1/oauth2/token"),
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "EBAY_CLIENT_SECRET="+ebayTestCertID+"\nEBAY_CLIENT_ID="+ebayTestAppID, ebayTestAppID, ebayTestCertID),
		rulebuilder.Pair("ebay-oauth-python-client", "api.ebay.com:\n    appid: "+ebayTestAppID+"\n    certid: "+ebayTestCertID, ebayTestAppID, ebayTestCertID),
		rulebuilder.Match("secret alone", "EBAY_CERT_ID="+ebayTestCertID, ebayTestCertID),
		rulebuilder.NoMatch("no provider", "deploy_ref: "+ebayTestCertID),
		rulebuilder.NoMatch("sandbox secret", "EBAY_CLIENT_SECRET="+ebaySandboxCerts+"\nEBAY_CLIENT_ID="+ebayTestAppID),
		rulebuilder.NoMatchComponent("sandbox client ID", "EBAY_CLIENT_ID=MyApp-MyApp-SBX-1a2b3c4d-567890ab"),
	},
}.Rules()...)
