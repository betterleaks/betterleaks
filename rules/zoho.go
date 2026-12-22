package rules

import (
	"strconv"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

// Access and refresh tokens share this format, and both types are
// data-center-specific. The fixed US CRM check can prove a matching access
// token valid, but every non-success remains unknown rather than incorrectly
// rejecting a refresh token or a credential issued in another region.
var _ = rulebuilder.Add(config.Rule{
	ID:          "zoho-oauth-token.1",
	Confidence:  "high",
	Description: "Zoho OAuth access or refresh token, which may allow access to Zoho APIs or minting of new access tokens.",
	Regex:       rulebuilder.ProviderAssignment([]string{"zoho"}, `(?i)1000\.[a-f0-9]{32}\.[a-f0-9]{32}`),
	Keywords:    []string{"zoho"},
	ValidateExpr: `let r = http.get("https://www.zohoapis.com/crm/v8/users?type=CurrentUser", {
    "Authorization": "Zoho-oauthtoken " + finding["secret"],
    "Accept": "application/json"
  }); r.status == 200 && (r.body contains "\"users\"") ? {
    "result": "valid"
  } : validate.unknown(r)`,
	FilterExpr: rulebuilder.MinEntropy(3.5),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `zoho_oauthToken = "1000.bf5c97d2d2a313e4f95957818a7b3edc.bf5c97d2d2a313e4f95957818a7b3edc"`, "1000.bf5c97d2d2a313e4f95957818a7b3edc.bf5c97d2d2a313e4f95957818a7b3edc"),
		rulebuilder.Match("true positive 1", "ZOHO_ACCESS_TOKEN=1000.bf5c97d2d2a313e4f95957818a7b3edc.bf5c97d2d2a313e4f95957818a7b3edc", "1000.bf5c97d2d2a313e4f95957818a7b3edc.bf5c97d2d2a313e4f95957818a7b3edc"),
		rulebuilder.Match("true positive 2", `zoho-refresh-token: "1000.bf5c97d2d2a313e4f95957818a7b3edc.bf5c97d2d2a313e4f95957818a7b3edc"`, "1000.bf5c97d2d2a313e4f95957818a7b3edc.bf5c97d2d2a313e4f95957818a7b3edc"),
		rulebuilder.NoMatch("false positive 1", "ACCESS_TOKEN=1000.0123456789abcdef0123456789abcdef.fedcba9876543210fedcba9876543210"),
		rulebuilder.NoMatch("false positive 2", "ZOHO_ACCESS_TOKEN=1000.24baa4103269e50e.41fa7dd2b88dd4d4"),
		rulebuilder.NoMatch("false positive 3", "ZOHO_CLIENT_ID=1000.9A2N2IKWOJB2F0BZGTJLYAK930GZJG"),
		rulebuilder.NoMatch("false positive 4", "ZOHO_ACCESS_TOKEN=1000.00000000000000000000000000000000.00000000000000000000000000000000"),
	},
})

const (
	zohoTestClientID     = "1000.RFbD56TI2smTyVsGd5Xav0yu99ZAMP"
	zohoTestClientSecret = "1f7b169c846f218ab552fa82fbf86758bf5c97d2d2"
)

// zohoDataCenters are the accounts servers, from Zoho's "Multi DC" guide.
// The Canadian one is accounts.zohocloud.ca.
var zohoDataCenters = []string{"zoho.com", "zoho.eu", "zoho.ae", "zoho.com.au", "zoho.sg", "zoho.in", "zoho.jp", "zoho.uk", "zohocloud.ca", "zoho.sa"}

// zohoClientSecretValidateExpr sends a client_credentials grant with no
// scope, which Zoho refuses with invalid_scope after authenticating the
// client, so no token is issued. Data centers that don't host the app answer
// invalid_client or invalid_client_secret inconsistently (an accounts.zoho.sa
// pair got invalid_client_secret from three and invalid_client from
// Australia), and an app can have a different secret per data center, so each
// one is tried until one accepts the pair. It is invalid only if every one
// rejects it; an unexpected answer from any of them makes it unknown.
// Payload: `grant_type=client_credentials&client_id=1000.<>&client_secret=<>`
// Valid: 200, `{"error":"invalid_scope"}`
// Rejected (tries the next data center): 200, `{"error":"invalid_client"}`
//
//	200, `{"error":"invalid_client_secret"}`
func zohoClientSecretValidateExpr() string {
	last := "u" + strconv.Itoa(len(zohoDataCenters)-1)
	expr := last + ` ? {"result": "unknown", "reason": "no Zoho data center accepted the client ID and secret, and at least one gave an unexpected response"} :
{"result": "invalid", "reason": "every Zoho data center rejected the client ID and secret"}`
	for i := len(zohoDataCenters) - 1; i >= 0; i-- {
		r, u := "r"+strconv.Itoa(i), "u"+strconv.Itoa(i)
		previous := "false"
		if i > 0 {
			previous = "u" + strconv.Itoa(i-1)
		}
		host := "accounts." + zohoDataCenters[i]
		// u records whether this or an earlier data center gave an
		// unexpected answer.
		expr = `(let ` + r + ` = http.post("https://` + host + `/oauth/v2/token", {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, body);
let ` + r + `error = type(` + r + `.json) == "map" ? string(` + r + `.json?.error ?? "") : "";
` + r + `.status == 200 && ` + r + `error == "invalid_scope" ? {"result": "valid", "reason": "` + host + ` accepted the client ID and secret"} : (
let ` + u + ` = ` + previous + ` || !(` + r + `.status == 200 && ` + r + `error in ["invalid_client", "invalid_client_secret"]);
` + expr + `))`
	}
	return `let body = "grant_type=client_credentials&client_id=" + strings.urlQueryEscape(client_id) + "&client_secret=" + strings.urlQueryEscape(client_secret);
` + expr
}

// Zoho client IDs start with 1000., which its tokens also use, so the ID
// has no PrefixKeywords. Product SDKs and samples name the product too:
// ZOHO_CRM_CLIENT_ID, ZohoBooks.
var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords:     []string{"zoho", "zoho crm", "zoho books", "zoho desk"},
	ClientID:     rulebuilder.OAuthValue{ID: "zoho-client-id.1", Pattern: `(?i)1000\.[a-z0-9]{30}`},
	ClientSecret: rulebuilder.OAuthValue{ID: "zoho-client-secret.1", Pattern: `(?i)[a-f0-9]{42}`},
	ValidateExpr: zohoClientSecretValidateExpr(),
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "ZOHO_CLIENT_SECRET="+zohoTestClientSecret+"\nZOHO_CLIENT_ID="+zohoTestClientID, zohoTestClientID, zohoTestClientSecret),
		rulebuilder.Pair("spaced provider name", "zoho client_secret: \""+zohoTestClientSecret+"\"\nZOHO_CLIENT_ID="+zohoTestClientID, zohoTestClientID, zohoTestClientSecret),
		rulebuilder.Match("secret alone", "ZOHO_CLIENT_SECRET="+zohoTestClientSecret, zohoTestClientSecret),
		rulebuilder.Pair("CRM env", "ZOHO_CRM_CLIENT_ID="+zohoTestClientID+"\nZOHO_CRM_CLIENT_SECRET="+zohoTestClientSecret, zohoTestClientID, zohoTestClientSecret),
		rulebuilder.Match("Books", "ZOHO_BOOKS_CLIENT_SECRET="+zohoTestClientSecret, zohoTestClientSecret),
		rulebuilder.Match("Desk", "ZOHO_DESK_CLIENT_SECRET="+zohoTestClientSecret, zohoTestClientSecret),
		rulebuilder.Match("joined product name", "ZOHOCRM_CLIENT_SECRET="+zohoTestClientSecret, zohoTestClientSecret),
		rulebuilder.Match("environment suffix", "ZOHO_CLIENT_SECRET_PROD="+zohoTestClientSecret, zohoTestClientSecret),
		rulebuilder.NoMatch("no provider", "CLIENT_SECRET="+zohoTestClientSecret),
		rulebuilder.NoMatch("too short", "ZOHO_CLIENT_SECRET=ec8970658937efb63d126f73b57b0aa47bf4f2d7d"),
		rulebuilder.NoMatch("low entropy", "ZOHO_CLIENT_SECRET=000000000000000000000000000000000000000000"),
		rulebuilder.MatchComponent("YAML", `zoho.client_id: "`+zohoTestClientID+`"`, zohoTestClientID),
		rulebuilder.MatchComponent("query string", "response_type=code&zoho_client_id="+zohoTestClientID, zohoTestClientID),
		rulebuilder.NoMatchComponent("no provider", "CLIENT_ID="+zohoTestClientID),
		rulebuilder.NoMatchComponent("too short", "ZOHO_CLIENT_ID=1000.short"),
		rulebuilder.NoMatchComponent("access token", "ZOHO_ACCESS_TOKEN=1000.1fa6966eafbb115624baa4103269e50e.e57d155232227b4e41fa7dd2b88dd4d4"),
		rulebuilder.NoMatchComponent("low entropy", "ZOHO_CLIENT_ID=1000.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
	},
}.Rules()...)

// ZAPI keys authorize a particular Zoho function or webhook. Validation
// requires that function's provider-owned URL, which cannot be reconstructed
// safely from the key alone.
var _ = rulebuilder.Add(config.Rule{
	ID:          "zoho-zapi-key.1",
	Confidence:  "high",
	Description: "Zoho ZAPI key, which may authorize CRM functions, extensions, webhooks, or other Zoho APIs.",
	Regex: rulebuilder.ProviderAssignment(
		[]string{"zoho"},
		`(?i)(?:1001\.[a-f0-9]{32}\.[a-f0-9]{32}(?:-d)?|1003\.[a-f0-9]{32,64})`,
	),
	Keywords:   []string{"zoho"},
	FilterExpr: rulebuilder.MinEntropy(3.5),
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", "ZOHO_ZAPI_KEY=1001.bf5c97d2d2a313e4f95957818a7b3edc.bf5c97d2d2a313e4f95957818a7b3edc", "1001.bf5c97d2d2a313e4f95957818a7b3edc.bf5c97d2d2a313e4f95957818a7b3edc"),
		rulebuilder.Match("true positive 2", "Zoho-zapikey=1001.bf5c97d2d2a313e4f95957818a7b3edc.bf5c97d2d2a313e4f95957818a7b3edc-d", "1001.bf5c97d2d2a313e4f95957818a7b3edc.bf5c97d2d2a313e4f95957818a7b3edc-d"),
		rulebuilder.Match("true positive 3", "ZOHO_ZAPI_KEY=1003.1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4", "1003.1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4"),
		rulebuilder.NoMatch("false positive 1", "ZAPI_KEY=1001.bf5c97d2d2a313e4f95957818a7b3edc.bf5c97d2d2a313e4f95957818a7b3edc"),
		rulebuilder.NoMatch("false positive 2", "ZOHO_ZAPI_KEY=1001.short"),
		rulebuilder.NoMatch("false positive 3", "ZOHO_ZAPI_KEY=1000.1fa6966eafbb115624baa4103269e50e.e57d155232227b4e41fa7dd2b88dd4d4"),
		rulebuilder.NoMatch("false positive 4", "ZOHO_ZAPI_KEY=1001.00000000000000000000000000000000.00000000000000000000000000000000"),
	},
})
