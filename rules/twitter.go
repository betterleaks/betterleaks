package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	twitterTestAPIKey          = "5fbbd6p84oe7ut4qrttebiwar"
	twitterTestAPISecret       = "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1rysjl"
	twitterTestOAuth2ClientID  = "Wk9tSFhDbm5sT0hXU2ZhR3BzVnc6MTpjaQ"
	twitterTestOAuth2ClientSec = "q8Zr-3KfLm2vT9xWb_4NcYp7HdJs1QaEu6Rg0VtBnMk5PwXo2L"
)

// twitterAPISecretValidateExpr requests the app-only Bearer Token with the
// API key and secret in a Basic header. X returns the app's one outstanding
// token, the same on every request until it is invalidated, so this issues no
// new credential; the token is never returned in the result. X also answers
// requests sent too often with 403 code 99, so a rejection needs the
// credentials message too.
// https://docs.x.com/resources/fundamentals/authentication/api-reference#post-oauth2-token
// Valid: 200, `{"token_type":"bearer","access_token":"AAAAAAAAAA..."}`
// Invalid: 403, `{"errors":[{"code":99,"message":"Unable to verify your credentials","label":"authenticity_token_error"}]}`
const twitterAPISecretValidateExpr = `let r = http.post("https://api.x.com/oauth2/token", {
  "Authorization": "Basic " + base64.encode(bytes(strings.urlQueryEscape(client_id) + ":" + strings.urlQueryEscape(client_secret))),
  "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
  "Accept": "application/json"
}, "grant_type=client_credentials");
let errors = type(r.json) == "map" && type(r.json?.errors) == "array" ? r.json.errors : [];
let rejected = any(errors, {type(#) == "map" && string(#?.code ?? "") == "99" && (#?.message ?? "") == "Unable to verify your credentials"});
r.status == 200 && type(r.json) == "map" && (r.json?.token_type ?? "") == "bearer" && type(r.json?.access_token) == "string" && r.json.access_token != "" ? {"result": "valid", "reason": "API key and secret accepted"} :
r.status == 403 && rejected ? {"result": "invalid", "reason": "API key and secret rejected"} :
validate.unknown(r)`

// OAuth App for X's OAuth 1.0a authentication flow.
// Depending where you look, these creds will be called:
// - "API Key" and "API Secret"
// - "Client ID" and "Client Secret"
// - "Consumer Key" and "Consumer Secret"
var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	// tweepy is the most used Python client: tweepy.Client(consumer_key=...).
	Keywords:     []string{"twitter", "tweepy"},
	ClientID:     rulebuilder.OAuthValue{ID: "twitter-api-key", Pattern: `(?i)[a-z0-9]{25}`, ExtraFields: []string{"api key"}},
	ClientSecret: rulebuilder.OAuthValue{ID: "twitter-api-secret", Pattern: `(?i)[a-z0-9]{50}`},
	ValidateExpr: twitterAPISecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "TWITTER_API_KEY="+twitterTestAPIKey+"\nTWITTER_API_SECRET="+twitterTestAPISecret, twitterTestAPIKey, twitterTestAPISecret),
		rulebuilder.Pair("tweepy", "tweepy.Client(\n    consumer_key=\""+twitterTestAPIKey+"\",\n    consumer_secret=\""+twitterTestAPISecret+"\",\n)", twitterTestAPIKey, twitterTestAPISecret),
		rulebuilder.Pair("API key secret", "TWITTER_API_KEY="+twitterTestAPIKey+"\nTWITTER_API_KEY_SECRET="+twitterTestAPISecret, twitterTestAPIKey, twitterTestAPISecret),
		rulebuilder.Match("secret alone", "TWITTER_CONSUMER_SECRET="+twitterTestAPISecret, twitterTestAPISecret),
		// The developer portal's older label.
		rulebuilder.Match("API secret key", "TWITTER_API_SECRET_KEY="+twitterTestAPISecret, twitterTestAPISecret),
		rulebuilder.NoMatch("token field", `twitterToken = "`+twitterTestAPISecret+`"`),
		rulebuilder.NoMatchComponent("token field", `twitterToken = "`+twitterTestAPIKey+`"`),
	},
}.Rules()...)

// twitterOAuth2ClientSecretValidateExpr sends a refresh_token grant with a
// refresh token that can't exist, so no token is issued, to the OAuth 2.0
// token endpoint with the client ID and secret in a Basic header.
// https://docs.x.com/resources/fundamentals/authentication/oauth-2-0/user-access-token
// X mostly doesn't use RFC 6749's error codes here: it rejects a bad secret
// with unauthorized_client and, once the client authenticates, the refresh
// token with invalid_request. These codes have other causes, so each needs its
// description too.
// Valid: `{"error":"invalid_request","error_description":"Value passed for the token was invalid."}`
// Invalid: `{"error":"unauthorized_client","error_description":"Missing valid authorization header"}`
//
//	400, `{"error":"invalid_client","error_description":"Value passed for the client id was invalid."}`
//
// Unknown (the app was likely deleted): `{"error":"unauthorized_client","error_description":"Client application is not allowed for this operation."}`
const twitterOAuth2ClientSecretValidateExpr = `let r = http.post("https://api.x.com/2/oauth2/token", {
  "Authorization": "Basic " + base64.encode(bytes(strings.urlQueryEscape(client_id) + ":" + strings.urlQueryEscape(client_secret))),
  "Content-Type": "application/x-www-form-urlencoded",
  "Accept": "application/json"
}, "grant_type=refresh_token&refresh_token=betterleaks-invalid-refresh-token");
let oauthError = type(r.json) == "map" ? string(r.json?.error ?? "") : "";
let description = type(r.json) == "map" ? string(r.json?.error_description ?? "") : "";
r.status == 429 || r.status >= 500 ? validate.unknown(r) :
oauthError == "invalid_request" && description == "Value passed for the token was invalid." ? {"result": "valid", "reason": "Client ID and secret accepted"} :
oauthError == "unauthorized_client" && description == "Missing valid authorization header" ? {"result": "invalid", "reason": "Client ID and secret rejected"} :
oauthError == "unauthorized_client" && description == "Client application is not allowed for this operation." ? {"result": "unknown", "reason": "Client application not allowed (app was likely deleted)"} :
r.status == 400 && oauthError == "invalid_client" && description == "Value passed for the client id was invalid." ? {"result": "invalid", "reason": "Client ID rejected"} :
validate.unknown(r)`

// OAuth App for X's OAuth 2.0 flow, the newer format. New apps can't enable
// OAuth 1.0a, so they get this pair instead: a 34-character Client ID and a
// 50-character Client Secret, which can contain - and _.
var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords: []string{"twitter", "tweepy"},
	ClientID: rulebuilder.OAuthValue{ID: "twitter-oauth2-client-id", Pattern: `[A-Za-z0-9_-]{34}`},
	ClientSecret: rulebuilder.OAuthValue{
		ID:          "twitter-oauth2-client-secret",
		Description: "Twitter OAuth 2.0 client secret, which may allow OAuth client authentication.",
		Pattern:     `[A-Za-z0-9_-]{50}`,
	},
	ValidateExpr: twitterOAuth2ClientSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "TWITTER_CLIENT_ID="+twitterTestOAuth2ClientID+"\nTWITTER_CLIENT_SECRET="+twitterTestOAuth2ClientSec, twitterTestOAuth2ClientID, twitterTestOAuth2ClientSec),
		rulebuilder.Pair("tweepy", "tweepy.OAuth2UserHandler(\n    client_id=\""+twitterTestOAuth2ClientID+"\",\n    client_secret=\""+twitterTestOAuth2ClientSec+"\",\n)", twitterTestOAuth2ClientID, twitterTestOAuth2ClientSec),
		rulebuilder.Match("secret alone", "TWITTER_CLIENT_SECRET="+twitterTestOAuth2ClientSec, twitterTestOAuth2ClientSec),
		rulebuilder.NoMatch("token field", `twitterToken = "`+twitterTestOAuth2ClientSec+`"`),
		rulebuilder.NoMatch("too short", "TWITTER_CLIENT_SECRET="+twitterTestOAuth2ClientSec[:49]),
		rulebuilder.NoMatchComponent("too long", "TWITTER_CLIENT_ID="+twitterTestOAuth2ClientID+"x"),
	},
}.Rules()...)

var _ = rulebuilder.Add(config.Rule{
	Description: "Discovered a Twitter Bearer Token, potentially compromising API access and data retrieval from Twitter.",
	ID:          "twitter-bearer-token",
	Confidence:  "high",
	Regex:       rulebuilder.ProviderAssignment([]string{"twitter"}, "(?i)A{22}[a-zA-Z0-9%]{80,100}"),
	Keywords:    []string{"twitter"},
	FilterExpr:  `entropy(finding["secret"]) < 3.0 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `twitterToken = "AAAAAAAAAAAAAAAAAAAAAAeoStCxpP3EVXcbLq%Jt4b8wsZpgsxTmNeV2zf6BHXUs%sZgjscQ6rfLOh2yePfu2IqY7410%7MNHRmXP"`, "AAAAAAAAAAAAAAAAAAAAAAeoStCxpP3EVXcbLq%Jt4b8wsZpgsxTmNeV2zf6BHXUs%sZgjscQ6rfLOh2yePfu2IqY7410%7MNHRmXP"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	Description: "Detected a Twitter Access Token, posing a risk of unauthorized account operations and social media data exposure.",
	ID:          "twitter-access-token",
	Confidence:  "high",
	Regex:       rulebuilder.ProviderAssignment([]string{"twitter"}, "(?i)[0-9]{15,25}-[a-zA-Z0-9]{20,40}"),
	Keywords:    []string{"twitter"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `twitterToken = "177918506041298-Gd5Xav0yu99ZAMPTA7z7"`, "177918506041298-Gd5Xav0yu99ZAMPTA7z7"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	Description: "Uncovered a Twitter Access Secret, potentially risking unauthorized Twitter integrations and data breaches.",
	ID:          "twitter-access-secret",
	Confidence:  "high",
	Regex:       rulebuilder.ProviderAssignment([]string{"twitter"}, `(?i)[a-z0-9]{45}`),
	Keywords:    []string{"twitter"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `twitterToken = "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1"`, "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1"),
	},
})
