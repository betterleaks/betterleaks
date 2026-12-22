package rules

import (
	"net/url"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "auth0-domain.1",
	Confidence:  "high",
	Description: "Auth0 tenant domain, used as a component of the Auth0 client-secret composite rule.",
	Regex:       rulebuilder.Token(`(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+auth0\.com`),
	Keywords:    []string{"auth0.com"},
	SkipReport:  true,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("true positive 1", "AUTH0_DOMAIN=example-tenant.us.auth0.com", "example-tenant.us.auth0.com"),
		rulebuilder.MatchComponent("true positive 2", `auth0_domain: "example.eu.auth0.com"`, "example.eu.auth0.com"),
		rulebuilder.NoMatchComponent("false positive 1", "AUTH0_DOMAIN=auth0.com"),
		rulebuilder.NoMatchComponent("false positive 2", "AUTH0_DOMAIN=example-auth0.com"),
		rulebuilder.NoMatchComponent("false positive 3", "AUTH0_DOMAIN=example.auth0.com.evil.example"),
	},
})

const (
	auth0TestClientID     = "WE6v05tg7Z5jXlNPAK_XEPcHzfjsqrps"
	auth0TestClientSecret = "WE6v05tg7Z5jXlNPAK_XEPcHzfjsqrpsQE_BdrxHCH92lITZzOK8pMcG7ubf2TxR"
	auth0TestDomain       = "example-tenant.us.auth0.com"
)

// auth0ProbeAudience is an API identifier no tenant registers: .invalid is
// reserved (RFC 2606). Auth0 issues a client_credentials token only for an
// API registered in the tenant, so a request for this audience can't mint one.
const auth0ProbeAudience = "https://betterleaks.invalid/no-api"

// auth0ClientSecretValidateExpr sends a client_credentials grant for
// auth0ProbeAudience to the tenant's token endpoint. The tenant domain must be
// beside the secret, and end in .auth0.com, so a scanned file can't choose
// where the secret goes.
// Valid: 403 `{"error":"unauthorized_client","error_description":"Grant type 'client_credentials' not allowed for the client."}`
//
//	403 `{"error":"access_denied","error_description":"Service not enabled within domain: https://betterleaks.invalid/no-api"}`
//
// Invalid: 401 `{"error":"access_denied","error_description":"Unauthorized"}`
// Anything else is unknown: an allowlist or other tenant policy may be
// blocking the request.
var auth0ClientSecretValidateExpr = `let domain = components["auth0-domain.1"]?.secret ?? "";
domain == "" ? {"result": "needs_validation", "reason": "validation needs the auth0-domain.1 value set beside the secret"} :
!(domain matches "^[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)*\\.auth0\\.com$") ? {"result": "needs_validation", "reason": "the auth0-domain.1 value is not an auth0.com host name"} : (
let r = http.post("https://" + domain + "/oauth/token", {
  "Content-Type": "application/x-www-form-urlencoded",
  "Accept": "application/json"
}, "grant_type=client_credentials&audience=` + url.QueryEscape(auth0ProbeAudience) + `&client_id=" + strings.urlQueryEscape(client_id) + "&client_secret=" + strings.urlQueryEscape(client_secret));
let oauthError = type(r.json) == "map" ? string(r.json?.error ?? "") : "";
let description = type(r.json) == "map" ? string(r.json?.error_description ?? "") : "";
r.status == 403 && oauthError == "unauthorized_client" && description startsWith "Grant type 'client_credentials' not allowed" ? {"result": "valid", "reason": "Client ID and secret accepted"} :
r.status == 403 && oauthError == "access_denied" && description == "Service not enabled within domain: ` + auth0ProbeAudience + `" ? {"result": "valid", "reason": "Client ID and secret accepted"} :
r.status == 401 && oauthError == "access_denied" && description == "Unauthorized" ? {"result": "invalid", "reason": "Client ID and secret rejected"} :
validate.unknown(r))`

var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords: []string{"auth0"},
	ClientID: rulebuilder.OAuthValue{ID: "auth0-client-id.1", Pattern: `[A-Za-z0-9_-]{26,60}`},
	ClientSecret: rulebuilder.OAuthValue{
		ID:      "auth0-client-secret.1",
		Pattern: `[A-Za-z0-9_-]{64,128}`,
		// nextjs-auth0 reads AUTH0_SECRET as its session cookie key: 32 bytes,
		// hex-encoded (https://github.com/auth0/nextjs-auth0).
		FilterExpr: rulebuilder.MinEntropy(3.5) + ` || matchesAny(finding["secret"], ["^[0-9a-f]{64}$"])`,
	},
	// https://{tenant}.auth0.com/.well-known/openid-configuration: client_secret_basic,
	// client_secret_post.
	ValidateExpr: auth0ClientSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "AUTH0_CLIENT_SECRET="+auth0TestClientSecret+"\nAUTH0_CLIENT_ID="+auth0TestClientID, auth0TestClientID, auth0TestClientSecret),
		{
			Name:  "with tenant domain",
			Input: "AUTH0_CLIENT_SECRET=" + auth0TestClientSecret + "\nAUTH0_CLIENT_ID=" + auth0TestClientID + "\nAUTH0_DOMAIN=" + auth0TestDomain,
			Expect: []config.ExpectedFinding{{Secret: auth0TestClientSecret, ComponentSets: []map[string]string{
				{"auth0-client-id.1": auth0TestClientID, "auth0-domain.1": auth0TestDomain},
			}}},
		},
		rulebuilder.Pair("YAML", "auth0.client_secret: \""+auth0TestClientSecret+"\"\nAUTH0_CLIENT_ID="+auth0TestClientID, auth0TestClientID, auth0TestClientSecret),
		rulebuilder.Match("secret alone", "AUTH0_CLIENT_SECRET="+auth0TestClientSecret, auth0TestClientSecret),
		rulebuilder.NoMatch("no provider", "CLIENT_SECRET="+auth0TestClientSecret),
		rulebuilder.NoMatch("too short", "AUTH0_CLIENT_SECRET=short"),
		rulebuilder.NoMatch("low entropy", "AUTH0_CLIENT_SECRET=0000000000000000000000000000000000000000000000000000000000000000"),
		rulebuilder.NoMatch("nextjs-auth0 session secret",
			"AUTH0_CLIENT_ID="+auth0TestClientID+"\nAUTH0_SECRET=4f9d2c7a1b8e3f6d0a5c9e2b7d4f1a8c3e6b9d2f5a8c1e4b7d0a3f6c9e2b5d8a"),
		rulebuilder.MatchComponent("YAML ID", `auth0.client_id: "`+auth0TestClientID+`"`, auth0TestClientID),
		rulebuilder.NoMatchComponent("no provider", "CLIENT_ID="+auth0TestClientID),
		rulebuilder.NoMatchComponent("too short", "AUTH0_CLIENT_ID=short"),
		rulebuilder.NoMatchComponent("low entropy", "AUTH0_CLIENT_ID=00000000000000000000000000000000"),
	},
}.Rules()...)
