package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	adobeTestClientID     = "b4a9e4c3dbe30ec976f961dc597b77bc"
	adobeTestClientSecret = "p8e-1f7b169c846_218ab552fa82fbf86758"
)

// Adobe calls the client ID an API key in the Developer Console and in its
// x-api-key header. PDF Services samples use PDF_SERVICES_CLIENT_ID.
var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords: []string{"adobe"},
	ClientID: rulebuilder.OAuthValue{
		ID:          "adobe-client-secret-identifier",
		Pattern:     `[a-f0-9]{32}`,
		ExtraFields: []string{"api key"},
		Aliases: []string{"pdf services client id"},
	},
	ClientSecret: rulebuilder.OAuthValue{
		ID:             "adobe-client-secret",
		Pattern:        `p8e-[a-zA-Z0-9-_]{32}`,
		PrefixKeywords: []string{"p8e-"},
		FilterExpr:     rulebuilder.MinEntropy(3.0),
	},
	// Valid: `{"error":"unauthorized_client"}`
	// Invalid: `{"error":"invalid_client","error_description":"invalid client_secret parameter"}`
	//          `{"error":"invalid_client","error_description":"invalid client_id parameter"}`
	ValidateExpr: rulebuilder.OAuthTokenCheck(rulebuilder.ClientSecretPost, "https://ims-na1.adobelogin.com/ims/token/v3"),
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "ADOBE_CLIENT_ID="+adobeTestClientID+"\nADOBE_CLIENT_SECRET="+adobeTestClientSecret, adobeTestClientID, adobeTestClientSecret),
		rulebuilder.Pair("PDF Services credentials", `{"client_credentials": {"client_id": "`+adobeTestClientID+`", "client_secret": "`+adobeTestClientSecret+`"}}`, adobeTestClientID, adobeTestClientSecret),
		rulebuilder.Pair("PDF Services env", "PDF_SERVICES_CLIENT_ID="+adobeTestClientID+"\nPDF_SERVICES_CLIENT_SECRET="+adobeTestClientSecret, adobeTestClientID, adobeTestClientSecret),
		rulebuilder.Match("anywhere", `adobeClient := "`+adobeTestClientSecret+`"`, adobeTestClientSecret),
		rulebuilder.MatchComponent("API key", `adobe_api_key = "`+adobeTestClientID+`"`, adobeTestClientID),
		rulebuilder.NoMatchComponent("near miss 1", `adobe_client_id = "20fe07de67bc1efee1ba507da79f7b9"`),
		rulebuilder.NoMatchComponent("near miss 2", `adobe_client_id = "7df6a8dc0bb3eeb75dbf6cec9ecaedfaa"`),
	},
}.Rules()...)
