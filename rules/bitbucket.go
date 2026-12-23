package rules

import (
	"strconv"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	bitbucketTestClientID     = "5fbbd6p84oe7ut4qrttebiwar77s63do"
	bitbucketTestClientSecret = "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1rysjl9p9f4p8u7nz6lc"
)

// bitbucketClientSecretValidateExpr sends OAuthProbeBody, which can't issue a
// token. Bitbucket doesn't follow RFC 6749 section 5.2 here: it reports a
// rejected consumer as unauthorized_client, and both outcomes can come back
// as invalid_request, told apart only by error_description.
// Valid: `{"error": "unsupported_grant_type", "error_description": "grant_type is not enabled for client"}`
//
//	`{"error": "invalid_request", "error_description": "host must match configured redirect uri"}`
//
// Invalid: `{"error": "unauthorized_client", "error_description": "Invalid OAuth client credentials"}`
//
//	`{"error": "invalid_request", "error_description": "authorization_code is invalid"}`
var bitbucketClientSecretValidateExpr = `let r = http.post("https://bitbucket.org/site/oauth2/access_token", {
  "Authorization": "Basic " + base64.encode(bytes(strings.urlQueryEscape(client_id) + ":" + strings.urlQueryEscape(client_secret))),
  "Content-Type": "application/x-www-form-urlencoded",
  "Accept": "application/json"
}, ` + strconv.Quote(rulebuilder.OAuthProbeBody) + `);
let oauthError = type(r.json) == "map" ? string(r.json?.error ?? "") : "";
let description = type(r.json) == "map" ? string(r.json?.error_description ?? "") : "";
r.status == 429 || r.status >= 500 ? validate.unknown(r) :
oauthError == "unsupported_grant_type" || (oauthError == "invalid_request" && description == "host must match configured redirect uri") ? {"result": "valid", "reason": "Client ID and secret accepted"} :
oauthError == "unauthorized_client" || (oauthError == "invalid_request" && description == "authorization_code is invalid") ? {"result": "invalid", "reason": "Client ID and secret rejected"} :
validate.unknown(r)`

// Bitbucket labels an OAuth consumer's pair "Key" and "Secret".
var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords:     []string{"bitbucket"},
	ClientID:     rulebuilder.OAuthValue{ID: "bitbucket-client-id", Pattern: `[a-zA-Z0-9]{32}`, ExtraFields: []string{"key"}},
	ClientSecret: rulebuilder.OAuthValue{ID: "bitbucket-client-secret", Pattern: `[A-Za-z0-9=_-]{64}(?:[A-Za-z0-9=_-]{12})?`},
	ValidateExpr: bitbucketClientSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "BITBUCKET_CLIENT_ID="+bitbucketTestClientID+"\nBITBUCKET_CLIENT_SECRET="+bitbucketTestClientSecret, bitbucketTestClientID, bitbucketTestClientSecret),
		rulebuilder.Pair("consumer key", "BITBUCKET_KEY="+bitbucketTestClientID+"\nBITBUCKET_SECRET="+bitbucketTestClientSecret, bitbucketTestClientID, bitbucketTestClientSecret),
		rulebuilder.Match("secret alone", "BITBUCKET_CLIENT_SECRET="+bitbucketTestClientSecret, bitbucketTestClientSecret),
		rulebuilder.NoMatch("token field", `bitbucketToken = "`+bitbucketTestClientSecret+`"`),
		rulebuilder.NoMatchComponent("token field", `bitbucketToken = "`+bitbucketTestClientID+`"`),
	},
}.Rules()...)

// BBDC- prefix, then base64 of "<token id>:<random bytes>"
var _ = rulebuilder.Add(config.Rule{
	Description: "Discovered a Bitbucket Data Center HTTP access token, risking unauthorized repository and project access.",
	ID:          "bitbucket-data-center-token",
	Confidence:  "high",
	Regex:       rulebuilder.Token(`BBDC-[A-Za-z0-9+/=]{32,}`),
	Keywords:    []string{"bbdc"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", `BITBUCKET_TOKEN = "BBDC-XiYBmtb+ICzrn7j7hg5cgcUAx5xKq3DAscLSJSbcKb2F"`, "BBDC-XiYBmtb+ICzrn7j7hg5cgcUAx5xKq3DAscLSJSbcKb2F"),
		rulebuilder.Match("true positive 2", "token=BBDC-XiYBmtb+ICzrn7j7hg5cgcUAx5xKq3DAscLSJSbcKb2FFEF7kPYDa7bbPFAv", "BBDC-XiYBmtb+ICzrn7j7hg5cgcUAx5xKq3DAscLSJSbcKb2FFEF7kPYDa7bbPFAv"),
		rulebuilder.Match("bare secret", "BBDC-ODU3MDkzMTU4MDk1OiKqsM8HOsW1XhaMu33mVB6bLJea", "BBDC-ODU3MDkzMTU4MDk1OiKqsM8HOsW1XhaMu33mVB6bLJea"),
		rulebuilder.NoMatch("false positive 1", `BITBUCKET_TOKEN = "BBDC-XiYBmtb+ICzrn7j7hg5c"`),
		rulebuilder.NoMatch("false positive 2", `bbdc-config-name = "staging"`),
	},
})
