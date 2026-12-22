package rules

import (
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/exprruntime"
	"github.com/betterleaks/betterleaks/v2/internal/provider"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

// oauthResponse is one fake token endpoint response. url, if set, is the
// request URL it expects.
type oauthResponse struct {
	status int
	body   string
	url    string
}

// oauthClientCredentials lists the secret rules allowed to send a
// client_credentials grant, with the form fields each request must carry to
// stop a token being issued. A rule with no fields mints a token because its
// provider rejects every request that can't issue one; it must never return
// the token.
var oauthClientCredentials = map[string]map[string]string{
	"aikido-client-secret":  nil,
	"auth0-client-secret.1": {"audience": auth0ProbeAudience},
	// X returns the app's one outstanding Bearer Token, not a new one.
	"twitter-api-secret": nil,
	// LinkedIn: most apps can't get application tokens; one that can gets one.
	"linkedin-client-secret":   nil,
	"linkedin-client-secret.2": nil,
	// PayPal and Wiz: no request that can't issue a token has been confirmed.
	"paypal-client-secret.1": nil,
	"wiz-client-secret.1":    nil,
	// Zoho refuses a grant with no scope.
	"zoho-client-secret.1": {"scope": ""},
}

type oauthTransport func(*http.Request) (*http.Response, error)

func (f oauthTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// runOAuthValidation evaluates rule's ValidateExpr for the first Pair's
// values plus extra components, answering requests with responses in order.
func runOAuthValidation(t *testing.T, rule config.Rule, set rulebuilder.OAuthRuleSet, withID bool, extra map[string]string, responses []oauthResponse) *provider.Result {
	t.Helper()
	var requests []*http.Request
	runtime, err := exprruntime.New(&http.Client{Transport: oauthTransport(func(r *http.Request) (*http.Response, error) {
		require.Less(t, len(requests), len(responses), "unexpected request %s %s", r.Method, r.URL)
		response := responses[len(requests)]
		requests = append(requests, r)
		if response.url != "" {
			assert.Equal(t, response.url, r.URL.String())
		}
		form := r.URL.Query()
		if r.Body != nil {
			body, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			if values, err := url.ParseQuery(string(body)); err == nil {
				for key, value := range values {
					form[key] = append(form[key], value...)
				}
			}
		}
		// Validation must never be able to mint a token, whether the grant is
		// in the body or the query.
		if slices.Contains(form["grant_type"], "client_credentials") {
			safeguards, allowed := oauthClientCredentials[rule.ID]
			assert.True(t, allowed, "%s sends a client_credentials grant", rule.ID)
			for field, want := range safeguards {
				assert.Equal(t, want, form.Get(field), "%s client_credentials %s", rule.ID, field)
			}
		}
		return &http.Response{StatusCode: response.status, Body: io.NopCloser(strings.NewReader(response.body)), Header: http.Header{}}, nil
	})})
	require.NoError(t, err)
	program, err := runtime.CompileValidation(rule.ValidateExpr)
	require.NoError(t, err, rule.ValidateExpr)
	components := map[string]any{}
	if withID {
		components[set.ClientIDRule] = map[string]any{"secret": set.ClientID}
	}
	for id, value := range extra {
		components[id] = map[string]any{"secret": value}
	}
	value, err := runtime.EvalValidationWithComponents(t.Context(), program, map[string]string{"rule_id": rule.ID, "secret": set.ClientSecret}, nil, components, nil, exprruntime.EvalOptions{})
	require.NoError(t, err)
	assert.Len(t, requests, len(responses), "requests sent")
	return provider.ParseResult(value.Value)
}

// TestOAuthValidation checks that every OAuthApp validator compiles and
// needs the client ID, and runs each custom validator against the
// provider's documented responses. OAuthTokenCheck itself is tested in
// internal/rulebuilder.
func TestOAuthValidation(t *testing.T) {
	rules := map[string]config.Rule{}
	for _, rule := range fixtureConfig.Rules {
		rules[rule.ID] = rule
	}
	sets := map[string]rulebuilder.OAuthRuleSet{}
	for _, set := range rulebuilder.OAuthRuleSets() {
		sets[set.ClientSecretRule] = set
		rule := rules[set.ClientSecretRule]
		if rule.ValidateExpr == "" {
			continue
		}
		t.Run(set.ClientSecretRule+"/no client ID", func(t *testing.T) {
			result := runOAuthValidation(t, rule, set, false, nil, nil)
			assert.Equal(t, "needs_validation", string(result.Status), result.Reason)
		})
	}

	const (
		invalidClient      = `{"error": "invalid_client"}`
		invalidGrant       = `{"error": "invalid_grant"}`
		auth0Domain        = "example-tenant.us.auth0.com"
		rampInvalidGrant   = `{"error_v2": {"message": "The provided authorization grant or refresh token is invalid.", "notes": "", "error_code": "DEVELOPER_7012", "additional_info": {}, "error_id": "1069c5d6"}}`
		linkedinNotAllowed = `{"error": "access_denied", "error_description": "This application is not allowed to create application tokens"}`
		rampIPNotAllowed   = `{"error_v2": {"message": "IP address not allowed", "notes": "", "error_code": "DEVELOPER_7108", "additional_info": {}, "error_id": "491d37b0"}, "error": {"message": "IP address not allowed", "details": {}}}`
		rampRejected       = `{"error_v2": {"message": "Client credentials not found or malformed in authorization header or request form.", "notes": "", "error_code": "5001", "additional_info": {}, "error_id": "f8c5a14f"}, "error": {"message": "Client credentials not found or malformed in authorization header or request form.", "details": {}}}`
		paypalToken        = `{"scope": "openid", "access_token": "A21AAtest", "token_type": "Bearer", "expires_in": 32400}`
		paypalRejected     = `{"error": "invalid_client", "error_description": "Client Authentication failed"}`
	)
	// zoho answers the first n Zoho data centers in order, each rejecting the
	// secret unless answers says otherwise, and checks each request's host.
	zohoAll := len(zohoDataCenters)
	zohoAccepted := oauthResponse{status: 200, body: `{"error": "invalid_scope"}`}
	zohoInvalidClient := oauthResponse{status: 200, body: invalidClient}
	zoho := func(n int, answers map[int]oauthResponse) []oauthResponse {
		responses := make([]oauthResponse, n)
		for i := range responses {
			responses[i] = oauthResponse{status: 200, body: `{"error": "invalid_client_secret"}`}
			if answer, ok := answers[i]; ok {
				responses[i] = answer
			}
			responses[i].url = "https://accounts." + zohoDataCenters[i] + "/oauth/v2/token"
		}
		return responses
	}
	for _, tc := range []struct {
		rule, name string
		extra      map[string]string
		responses  []oauthResponse
		want       string
	}{
		{"zoom-client-secret", "invalid authorization code", nil, []oauthResponse{
			{400, `{"reason": "Invalid authorization code", "error": "invalid_grant"}`, "https://zoom.us/oauth/token"},
		}, "valid"},
		{"zoom-client-secret", "app disabled", nil, []oauthResponse{
			{400, `{"reason": "The app has been disabled by the developer", "error": "invalid_client"}`, ""},
		}, "valid"},
		{"zoom-client-secret", "invalid client", nil, []oauthResponse{
			{400, `{"reason": "Invalid client_id or client_secret", "error": "invalid_client"}`, ""},
		}, "invalid"},
		{"zoom-client-secret", "other invalid_client", nil, []oauthResponse{{400, invalidClient, ""}}, "unknown"},
		{"zoom-client-secret", "server error", nil, []oauthResponse{{503, "", ""}}, "unknown"},

		{"linkedin-client-secret", "token issued", nil, []oauthResponse{
			{200, `{"access_token": "AQVtest", "expires_in": 1799}`, "https://www.linkedin.com/oauth/v2/accessToken"},
		}, "valid"},
		{"linkedin-client-secret", "application tokens not allowed", nil, []oauthResponse{{401, linkedinNotAllowed, ""}}, "valid"},
		{"linkedin-client-secret", "client authentication failed", nil, []oauthResponse{
			{401, `{"error": "invalid_client", "error_description": "Client authentication failed"}`, ""},
		}, "invalid"},
		{"linkedin-client-secret", "client ID invalid", nil, []oauthResponse{
			{400, `{"error": "invalid_client_id", "error_description": "The passed in client_id is invalid \"5fbbd6p84oe7ut\""}`, ""},
		}, "invalid"},
		{"linkedin-client-secret", "deleted app", nil, []oauthResponse{
			{401, `{"error": "disabled_client", "error_description": "The application is disabled"}`, ""},
		}, "invalid"},
		{"linkedin-client-secret", "other access_denied", nil, []oauthResponse{
			{401, `{"error": "access_denied", "error_description": "Not enough permissions"}`, ""},
		}, "unknown"},
		{"linkedin-client-secret", "200 without token", nil, []oauthResponse{{200, `{}`, ""}}, "unknown"},
		{"linkedin-client-secret", "server error", nil, []oauthResponse{{503, "", ""}}, "unknown"},
		{"linkedin-client-secret.2", "application tokens not allowed", nil, []oauthResponse{
			{401, linkedinNotAllowed, "https://www.linkedin.com/oauth/v2/accessToken"},
		}, "valid"},

		{"linear-client-secret", "authorization code invalid", nil, []oauthResponse{
			{400, `{"error": "invalid_grant", "error_description": "Invalid grant: authorization code is invalid"}`, "https://api.linear.app/oauth/token"},
		}, "valid"},
		{"linear-client-secret", "invalid client", nil, []oauthResponse{
			{400, `{"error": "invalid_client", "error_description": "Invalid client: client is invalid"}`, ""},
		}, "invalid"},
		{"linear-client-secret", "invalid secret", nil, []oauthResponse{
			{400, `{"error": "invalid_secret", "error_description": "Invalid secret"}`, ""},
		}, "invalid"},
		{"linear-client-secret", "rejection on another status", nil, []oauthResponse{{401, `{"error": "invalid_secret"}`, ""}}, "unknown"},
		{"linear-client-secret", "other error", nil, []oauthResponse{{400, `{"error": "invalid_request"}`, ""}}, "unknown"},
		{"linear-client-secret", "server error", nil, []oauthResponse{{503, "", ""}}, "unknown"},

		{"plaid-secret-key", "sandbox", nil, []oauthResponse{
			{400, `{"error_type": "INVALID_REQUEST", "error_code": "MISSING_FIELDS"}`, "https://sandbox.plaid.com/link/token/create"},
		}, "valid"},
		{"plaid-secret-key", "production", nil, []oauthResponse{
			{400, `{"error_type": "INVALID_INPUT", "error_code": "INVALID_API_KEYS"}`, "https://sandbox.plaid.com/link/token/create"},
			{400, `{"error_type": "INVALID_REQUEST", "error_code": "MISSING_FIELDS"}`, "https://production.plaid.com/link/token/create"},
		}, "valid"},
		{"plaid-secret-key", "both reject", nil, []oauthResponse{
			{400, `{"error_type": "INVALID_INPUT", "error_code": "INVALID_API_KEYS"}`, ""},
			{400, `{"error_type": "INVALID_INPUT", "error_code": "INVALID_API_KEYS"}`, ""},
		}, "invalid"},
		{"plaid-secret-key", "sandbox server error", nil, []oauthResponse{{500, `{"error_code": "INTERNAL_SERVER_ERROR"}`, ""}}, "unknown"},
		{"plaid-secret-key", "production server error", nil, []oauthResponse{
			{400, `{"error_code": "INVALID_API_KEYS"}`, ""},
			{500, `{"error_code": "INTERNAL_SERVER_ERROR"}`, ""},
		}, "unknown"},
		{"plaid-secret-key", "rejection on another status", nil, []oauthResponse{{401, `{"error_code": "INVALID_API_KEYS"}`, ""}}, "unknown"},

		{"twitter-api-secret", "accepted", nil, []oauthResponse{
			{200, `{"token_type": "bearer", "access_token": "AAAAAAAAAAAAAAAAAAAAAtest"}`, "https://api.x.com/oauth2/token"},
		}, "valid"},
		{"twitter-api-secret", "unable to verify credentials", nil, []oauthResponse{
			{403, `{"errors": [{"code": 99, "message": "Unable to verify your credentials", "label": "authenticity_token_error"}]}`, ""},
		}, "invalid"},
		// X also answers requests sent too often with 403 code 99.
		{"twitter-api-secret", "code 99 for another reason", nil, []oauthResponse{
			{403, `{"errors": [{"code": 99, "message": "Too many requests"}]}`, ""},
		}, "unknown"},
		{"twitter-api-secret", "200 without token", nil, []oauthResponse{{200, `{"token_type": "bearer"}`, ""}}, "unknown"},
		{"twitter-api-secret", "rate limited", nil, []oauthResponse{{429, "", ""}}, "unknown"},
		{"twitter-oauth2-client-secret", "refresh token rejected", nil, []oauthResponse{
			{400, `{"error": "invalid_request", "error_description": "Value passed for the token was invalid."}`, "https://api.x.com/2/oauth2/token"},
		}, "valid"},
		{"twitter-oauth2-client-secret", "client rejected", nil, []oauthResponse{
			{401, `{"error": "unauthorized_client", "error_description": "Missing valid authorization header"}`, ""},
		}, "invalid"},
		// Both codes have other causes.
		{"twitter-oauth2-client-secret", "other invalid_request", nil, []oauthResponse{
			{400, `{"error": "invalid_request", "error_description": "Missing required parameter [refresh_token]."}`, ""},
		}, "unknown"},
		{"twitter-oauth2-client-secret", "other unauthorized_client", nil, []oauthResponse{
			{400, `{"error": "unauthorized_client", "error_description": "Client is not allowed to use this grant"}`, ""},
		}, "unknown"},
		{"twitter-oauth2-client-secret", "client ID rejected", nil, []oauthResponse{
			{400, `{"error": "invalid_client", "error_description": "Value passed for the client id was invalid."}`, ""},
		}, "invalid"},
		// Likely a deleted app; not proof the secret is wrong.
		{"twitter-oauth2-client-secret", "client application not allowed", nil, []oauthResponse{
			{400, `{"error": "unauthorized_client", "error_description": "Client application is not allowed for this operation."}`, ""},
		}, "unknown"},
		{"twitter-oauth2-client-secret", "RFC invalid_client", nil, []oauthResponse{{401, invalidClient, ""}}, "unknown"},
		{"twitter-oauth2-client-secret", "server error", nil, []oauthResponse{{503, "", ""}}, "unknown"},

		{"wiz-client-secret.1", "accepted", nil, []oauthResponse{
			{200, `{"access_token": "wiz-test-token", "token_type": "Bearer"}`, "https://auth.app.wiz.io/oauth/token"},
		}, "valid"},
		{"wiz-client-secret.1", "rejected", nil, []oauthResponse{{401, `{"error": "access_denied"}`, ""}}, "invalid"},
		{"wiz-client-secret.1", "200 without token", nil, []oauthResponse{{200, `{}`, ""}}, "unknown"},
		{"wiz-client-secret.1", "server error", nil, []oauthResponse{{503, "", ""}}, "unknown"},

		{"zoho-client-secret.1", "US", nil, zoho(1, map[int]oauthResponse{0: zohoAccepted}), "valid"},
		{"zoho-client-secret.1", "EU", nil, zoho(2, map[int]oauthResponse{1: zohoAccepted}), "valid"},
		// Seen with an accounts.zoho.sa pair: Australia answered invalid_client.
		{"zoho-client-secret.1", "Saudi Arabia after mixed rejections", nil, zoho(zohoAll, map[int]oauthResponse{3: zohoInvalidClient, zohoAll - 1: zohoAccepted}), "valid"},
		{"zoho-client-secret.1", "invalid client goes on", nil, zoho(2, map[int]oauthResponse{0: zohoInvalidClient, 1: zohoAccepted}), "valid"},
		{"zoho-client-secret.1", "every data center rejects", nil, zoho(zohoAll, map[int]oauthResponse{0: zohoInvalidClient, 3: zohoInvalidClient}), "invalid"},
		{"zoho-client-secret.1", "every data center rejects the secret", nil, zoho(zohoAll, nil), "invalid"},
		{"zoho-client-secret.1", "server error goes on", nil, zoho(2, map[int]oauthResponse{0: {status: 503}, 1: zohoAccepted}), "valid"},
		// One data center that can't be read might be the app's.
		{"zoho-client-secret.1", "server error and rejections", nil, zoho(zohoAll, map[int]oauthResponse{2: {status: 503}}), "unknown"},
		{"zoho-client-secret.1", "valid error on another status", nil, zoho(zohoAll, map[int]oauthResponse{0: {status: 400, body: `{"error": "invalid_scope"}`}}), "unknown"},
		{"zoho-client-secret.1", "rejection on another status", nil, zoho(zohoAll, map[int]oauthResponse{0: {status: 400, body: invalidClient}}), "unknown"},

		{"paypal-client-secret.1", "live", nil, []oauthResponse{
			{200, paypalToken, "https://api-m.paypal.com/v1/oauth2/token"},
		}, "valid"},
		{"paypal-client-secret.1", "sandbox", nil, []oauthResponse{
			{401, paypalRejected, "https://api-m.paypal.com/v1/oauth2/token"},
			{200, paypalToken, "https://api-m.sandbox.paypal.com/v1/oauth2/token"},
		}, "valid"},
		{"paypal-client-secret.1", "both reject", nil, []oauthResponse{{401, paypalRejected, ""}, {401, paypalRejected, ""}}, "invalid"},
		{"paypal-client-secret.1", "200 without token", nil, []oauthResponse{{200, `{"scope": "openid"}`, ""}}, "unknown"},
		{"paypal-client-secret.1", "live server error", nil, []oauthResponse{{503, "", ""}}, "unknown"},
		{"paypal-client-secret.1", "sandbox server error", nil, []oauthResponse{{401, paypalRejected, ""}, {503, "", ""}}, "unknown"},

		{"auth0-client-secret.1", "no domain", nil, nil, "needs_validation"},
		{"auth0-client-secret.1", "domain that isn't auth0.com", map[string]string{"auth0-domain.1": "evil.example/x"}, nil, "needs_validation"},
		{"auth0-client-secret.1", "grant type not allowed", map[string]string{"auth0-domain.1": auth0Domain}, []oauthResponse{
			{403, `{"error": "unauthorized_client", "error_description": "Grant type 'client_credentials' not allowed for the client."}`, "https://" + auth0Domain + "/oauth/token"},
		}, "valid"},
		{"auth0-client-secret.1", "service not enabled", map[string]string{"auth0-domain.1": auth0Domain}, []oauthResponse{
			{403, `{"error": "access_denied", "error_description": "Service not enabled within domain: ` + auth0ProbeAudience + `"}`, ""},
		}, "valid"},
		{"auth0-client-secret.1", "unauthorized", map[string]string{"auth0-domain.1": auth0Domain}, []oauthResponse{
			{401, `{"error": "access_denied", "error_description": "Unauthorized"}`, ""},
		}, "invalid"},
		// Only the probe audience proves the client authenticated.
		{"auth0-client-secret.1", "service not enabled for another audience", map[string]string{"auth0-domain.1": auth0Domain}, []oauthResponse{
			{403, `{"error": "access_denied", "error_description": "Service not enabled within domain: test"}`, ""},
		}, "unknown"},
		// Tenant policy, such as an allowlist, can deny a pair that is valid.
		{"auth0-client-secret.1", "other access denied", map[string]string{"auth0-domain.1": auth0Domain}, []oauthResponse{
			{403, `{"error": "access_denied", "error_description": "IP address not allowed"}`, ""},
		}, "unknown"},
		{"auth0-client-secret.1", "unauthorized_client on 401", map[string]string{"auth0-domain.1": auth0Domain}, []oauthResponse{
			{401, `{"error": "unauthorized_client", "error_description": "Grant type 'client_credentials' not allowed for the client."}`, ""},
		}, "unknown"},
		{"auth0-client-secret.1", "server error", map[string]string{"auth0-domain.1": auth0Domain}, []oauthResponse{{503, "", ""}}, "unknown"},

		{"canva-client-secret", "invalid auth code", nil, []oauthResponse{
			{400, `{"error": "invalid_grant", "error_description": "Invalid auth code"}`, "https://api.canva.com/rest/v1/oauth/token"},
		}, "valid"},
		{"canva-client-secret", "grant type not supported", nil, []oauthResponse{
			{400, `{"error": "unauthorized_client", "error_description": "Client does not support this grant type"}`, ""},
		}, "valid"},
		{"canva-client-secret", "invalid client", nil, []oauthResponse{
			{400, `{"code": "invalid_client", "message": "Client secret is invalid for OC-AaKKmkfAPA5W"}`, ""},
		}, "invalid"},
		{"canva-client-secret", "invalid access token", nil, []oauthResponse{
			{401, `{"code": "invalid_access_token", "message": "Client secret is invalid for OC-AaKKmkfAPA5Z"}`, ""},
		}, "invalid"},
		{"canva-client-secret", "other invalid access token", nil, []oauthResponse{
			{401, `{"code": "invalid_access_token", "message": "Access token expired"}`, ""},
		}, "unknown"},
		{"canva-client-secret", "valid error on another status", nil, []oauthResponse{{403, invalidGrant, ""}}, "unknown"},
		{"canva-client-secret", "server error", nil, []oauthResponse{{503, "", ""}}, "unknown"},

		{"miro-client-secret", "accepted", nil, []oauthResponse{
			{401, `{"code": "oauthError", "message": "Unsupported grant type"}`, "https://api.miro.com/v1/oauth/token"},
		}, "valid"},
		{"miro-client-secret", "secret not found", nil, []oauthResponse{{401, `{"code": "secretKeyNotFound"}`, ""}}, "invalid"},
		{"miro-client-secret", "client not found", nil, []oauthResponse{{401, `{"code": "notFound", "message": "Client not found"}`, ""}}, "invalid"},
		{"miro-client-secret", "other oauthError", nil, []oauthResponse{{401, `{"code": "oauthError", "message": "Invalid refresh token"}`, ""}}, "unknown"},
		{"miro-client-secret", "other notFound", nil, []oauthResponse{{401, `{"code": "notFound", "message": "Board not found"}`, ""}}, "unknown"},
		{"miro-client-secret", "rejection on another status", nil, []oauthResponse{{400, `{"code": "secretKeyNotFound"}`, ""}}, "unknown"},
		{"miro-client-secret", "server error", nil, []oauthResponse{{503, "", ""}}, "unknown"},

		{"ramp-client-secret", "production, invalid grant", nil, []oauthResponse{
			{400, rampInvalidGrant, "https://api.ramp.com/developer/v1/token"},
		}, "valid"},
		{"ramp-client-secret", "production, grant type not allowed", nil, []oauthResponse{
			{400, `{"error_v2": {"message": "The authenticated client is not authorized to use this authorization grant type.", "notes": "", "error_code": "DEVELOPER_7012", "additional_info": {}, "error_id": "4931b20e"}}`, ""},
		}, "valid"},
		{"ramp-client-secret", "demo", nil, []oauthResponse{
			{401, rampRejected, "https://api.ramp.com/developer/v1/token"},
			{400, rampInvalidGrant, "https://demo-api.ramp.com/developer/v1/token"},
		}, "valid"},
		{"ramp-client-secret", "production, IP not allowed", nil, []oauthResponse{{403, rampIPNotAllowed, ""}}, "valid"},
		{"ramp-client-secret", "demo, IP not allowed", nil, []oauthResponse{{401, rampRejected, ""}, {403, rampIPNotAllowed, ""}}, "valid"},
		{"ramp-client-secret", "other 403", nil, []oauthResponse{{403, `{"error_v2": {"error_code": "DEVELOPER_7100"}}`, ""}}, "unknown"},
		{"ramp-client-secret", "both reject", nil, []oauthResponse{{401, rampRejected, ""}, {401, rampRejected, ""}}, "invalid"},
		{"ramp-client-secret", "other 400", nil, []oauthResponse{{400, `{"error_v2": {"error_code": "DEVELOPER_7001"}}`, ""}}, "unknown"},
		{"ramp-client-secret", "other 401", nil, []oauthResponse{{401, `{"error_v2": {"error_code": "9999"}}`, ""}}, "unknown"},
		{"ramp-client-secret", "demo server error", nil, []oauthResponse{{401, rampRejected, ""}, {503, "", ""}}, "unknown"},

		{"bitbucket-client-secret", "grant type not enabled", nil, []oauthResponse{
			{400, `{"error": "unsupported_grant_type", "error_description": "grant_type is not enabled for client"}`, "https://bitbucket.org/site/oauth2/access_token"},
		}, "valid"},
		{"bitbucket-client-secret", "redirect URI mismatch", nil, []oauthResponse{
			{400, `{"error": "invalid_request", "error_description": "host must match configured redirect uri"}`, ""},
		}, "valid"},
		{"bitbucket-client-secret", "invalid credentials", nil, []oauthResponse{
			{400, `{"error": "unauthorized_client", "error_description": "Invalid OAuth client credentials"}`, ""},
		}, "invalid"},
		{"bitbucket-client-secret", "invalid authorization code", nil, []oauthResponse{
			{400, `{"error": "invalid_request", "error_description": "authorization_code is invalid"}`, ""},
		}, "invalid"},
		{"bitbucket-client-secret", "other invalid_request", nil, []oauthResponse{
			{400, `{"error": "invalid_request", "error_description": "something else"}`, ""},
		}, "unknown"},
		{"bitbucket-client-secret", "server error", nil, []oauthResponse{{503, "", ""}}, "unknown"},

		{"aikido-client-secret", "accepted", nil, []oauthResponse{
			{200, `{"access_token": "aikido-test-token", "token_type": "bearer", "expires_in": 3600}`, "https://app.aikido.dev/api/oauth/token"},
		}, "valid"},
		{"aikido-client-secret", "rejected", nil, []oauthResponse{
			{401, `{"error": "invalid_client", "error_description": "The provided credentials are invalid"}`, ""},
		}, "invalid"},
		{"aikido-client-secret", "200 without token", nil, []oauthResponse{{200, `{"token_type": "bearer"}`, ""}}, "unknown"},
		{"aikido-client-secret", "other invalid_client", nil, []oauthResponse{
			{401, `{"error": "invalid_client", "error_description": "The Authorization header is missing the client_id or client_secret"}`, ""},
		}, "unknown"},
		{"aikido-client-secret", "rejection on another status", nil, []oauthResponse{
			{400, `{"error": "invalid_client", "error_description": "The provided credentials are invalid"}`, ""},
		}, "unknown"},
		{"aikido-client-secret", "rate limited", nil, []oauthResponse{{429, "", ""}}, "unknown"},
		{"aikido-client-secret", "server error", nil, []oauthResponse{{503, "", ""}}, "unknown"},

		{"dropbox-api-token", "code expired", nil, []oauthResponse{
			{400, `{"error": "invalid_grant", "error_description": "code doesn't exist or has expired"}`, "https://api.dropboxapi.com/oauth2/token"},
		}, "valid"},
		{"dropbox-api-token", "invalid client", nil, []oauthResponse{
			{400, `{"error": "invalid_client: Invalid client_id or client_secret"}`, ""},
		}, "invalid"},
		{"dropbox-api-token", "app disabled", nil, []oauthResponse{
			{400, `{"error": "app is disabled"}`, ""},
		}, "invalid"},
		{"dropbox-api-token", "other error", nil, []oauthResponse{
			{400, `{"error": "invalid_client_metadata"}`, ""},
		}, "unknown"},
		{"dropbox-api-token", "valid error on another status", nil, []oauthResponse{{401, invalidGrant, ""}}, "unknown"},
		{"dropbox-api-token", "server error", nil, []oauthResponse{{503, "", ""}}, "unknown"},

		{"facebook-secret", "accepted", nil, []oauthResponse{
			{200, `{"id": "` + facebookTestAppID + `", "name": "test"}`, "https://graph.facebook.com/" + facebookTestAppID + "?fields=id,name&access_token=" + facebookTestAppID + "%7C" + facebookTestAppSecret},
		}, "valid"},
		{"facebook-secret", "another app", nil, []oauthResponse{{200, `{"id": "1182894684324119", "name": "test"}`, ""}}, "unknown"},
		{"facebook-secret", "invalid signature", nil, []oauthResponse{
			{400, `{"error": {"message": "Invalid OAuth access token signature.", "code": 190, "type": "OAuthException", "fbtrace_id": "ADfiCeSFK3n8jdbvxpg0G4S"}}`, ""},
		}, "invalid"},
		{"facebook-secret", "error validating application", nil, []oauthResponse{
			{400, `{"error": {"message": "Error validating application. Cannot get application info due to a system error.", "code": 190, "type": "OAuthException", "fbtrace_id": "A8NQGc2ijWhok7Khtszq-ru"}}`, ""},
		}, "invalid"},
		{"facebook-secret", "app not found", nil, []oauthResponse{
			{400, `{"error": {"message": "Unsupported get request. Object with ID '` + facebookTestAppID + `' does not exist, cannot be loaded due to missing permissions, or does not support this operation.", "type": "GraphMethodException", "code": 100, "error_subcode": 33, "fbtrace_id": "AhomQ1ARBEnBUjdcIQ1gKTe"}}`, ""},
		}, "invalid"},
		{"facebook-secret", "other GraphMethodException", nil, []oauthResponse{
			{400, `{"error": {"message": "Unsupported get request.", "type": "GraphMethodException", "code": 100}}`, ""},
		}, "unknown"},
		{"facebook-secret", "rate limited", nil, []oauthResponse{
			{400, `{"error": {"message": "Application request limit reached", "type": "OAuthException", "code": 4}}`, ""},
		}, "unknown"},
		{"facebook-secret", "server error", nil, []oauthResponse{{500, "", ""}}, "unknown"},

		{"finicity-client-secret", "no App Key", nil, nil, "needs_validation"},
		{"finicity-client-secret", "accepted", map[string]string{"finicity-app-key": finicityTestAppKey}, []oauthResponse{
			{200, `{"token": "` + finicityTestAppToken + `"}`, "https://api.finicity.com/aggregation/v2/partners/authentication"},
		}, "valid"},
		{"finicity-client-secret", "no token", map[string]string{"finicity-app-key": finicityTestAppKey}, []oauthResponse{{200, `{}`, ""}}, "unknown"},
		{"finicity-client-secret", "invalid credentials", map[string]string{"finicity-app-key": finicityTestAppKey}, []oauthResponse{
			{401, `{"code": 10001, "message": "Invalid credentials"}`, ""},
		}, "invalid"},
		{"finicity-client-secret", "invalid App Key", map[string]string{"finicity-app-key": finicityTestAppKey}, []oauthResponse{{401, "Invalid (Finicity-App-Key)", ""}}, "invalid"},
		{"finicity-client-secret", "partner not found", map[string]string{"finicity-app-key": finicityTestAppKey}, []oauthResponse{
			{404, `{"code": 12401, "message": "partner not found"}`, ""},
		}, "invalid"},
		{"finicity-client-secret", "other 401", map[string]string{"finicity-app-key": finicityTestAppKey}, []oauthResponse{{401, `{"code": 99999}`, ""}}, "unknown"},
		{"finicity-client-secret", "other 404", map[string]string{"finicity-app-key": finicityTestAppKey}, []oauthResponse{{404, "", ""}}, "unknown"},
		{"finicity-client-secret", "server error", map[string]string{"finicity-app-key": finicityTestAppKey}, []oauthResponse{{503, "", ""}}, "unknown"},

		{"github-app-client-secret", "accepted", nil, []oauthResponse{
			{404, `{"message": "Not Found", "documentation_url": "https://docs.github.com/rest/apps/oauth-applications#check-a-token"}`, ""},
		}, "valid"},
		{"github-app-client-secret", "rejected", nil, []oauthResponse{{401, `{"message": "Bad credentials"}`, ""}}, "invalid"},

		{"lark-app-secret", "token issued", nil, []oauthResponse{
			{200, `{"code": 0, "msg": "ok", "tenant_access_token": "t-test", "expire": 7200}`, "https://open.larksuite.com/open-apis/auth/v3/tenant_access_token/internal"},
		}, "valid"},
		{"lark-app-secret", "app unauthorized", nil, []oauthResponse{{200, `{"code": 10014, "msg": "app unauthorized"}`, ""}}, "valid"},
		{"lark-app-secret", "app secret invalid", nil, []oauthResponse{{200, `{"code": 10014, "msg": "app secret invalid"}`, ""}}, "invalid"},
		{"lark-app-secret", "app id not exists", nil, []oauthResponse{{200, `{"code": 10014, "msg": "app id not exists"}`, ""}}, "invalid"},
		{"lark-app-secret", "app deleted", nil, []oauthResponse{{200, `{"code": 10217, "msg": "app has been deleted"}`, ""}}, "invalid"},
		{"lark-app-secret", "other 10014", nil, []oauthResponse{{200, `{"code": 10014, "msg": "something else"}`, ""}}, "unknown"},
		{"lark-app-secret", "10014 on another status", nil, []oauthResponse{{400, `{"code": 10014, "msg": "app secret invalid"}`, ""}}, "unknown"},
		{"lark-app-secret", "server error", nil, []oauthResponse{{500, `{"code": 20050}`, ""}}, "unknown"},
	} {
		t.Run(tc.rule+"/"+tc.name, func(t *testing.T) {
			set, ok := sets[tc.rule]
			require.True(t, ok, "%s is not an OAuthApp secret rule", tc.rule)
			result := runOAuthValidation(t, rules[tc.rule], set, true, tc.extra, tc.responses)
			assert.Equal(t, tc.want, string(result.Status), result.Reason)
		})
	}
}

// TestFinicityAppTokenValidation checks the token that partner
// authentication issues against the applications endpoint, which needs the
// App Key beside it.
func TestFinicityAppTokenValidation(t *testing.T) {
	rule := testRule(t, "finicity-app-token")
	for _, tc := range []struct {
		name     string
		appKey   string
		response *oauthResponse
		want     string
	}{
		{"no App Key", "", nil, "needs_validation"},
		{"accepted", finicityTestAppKey, &oauthResponse{status: 200, body: `{"applications": []}`}, "valid"},
		{"invalid token", finicityTestAppKey, &oauthResponse{status: 401, body: `{"code":"10022","status":"401","message":"Invalid (Finicity-App-Token)"}`}, "invalid"},
		{"invalid App Key", finicityTestAppKey, &oauthResponse{status: 401, body: "Invalid (Finicity-App-Key)"}, "invalid"},
		{"other 401", finicityTestAppKey, &oauthResponse{status: 401, body: `{"code":"99999"}`}, "unknown"},
		{"server error", finicityTestAppKey, &oauthResponse{status: 503}, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			runtime, err := exprruntime.New(&http.Client{Transport: oauthTransport(func(r *http.Request) (*http.Response, error) {
				requests++
				require.NotNil(t, tc.response, "unexpected request %s %s", r.Method, r.URL)
				assert.Equal(t, http.MethodGet, r.Method)
				assert.Equal(t, "https://api.finicity.com/applications", r.URL.String())
				assert.Equal(t, tc.appKey, r.Header.Get("Finicity-App-Key"))
				assert.Equal(t, finicityTestAppToken, r.Header.Get("Finicity-App-Token"))
				return &http.Response{StatusCode: tc.response.status, Body: io.NopCloser(strings.NewReader(tc.response.body)), Header: http.Header{}}, nil
			})})
			require.NoError(t, err)
			program, err := runtime.CompileValidation(rule.ValidateExpr)
			require.NoError(t, err)
			components := map[string]any{}
			if tc.appKey != "" {
				components["finicity-app-key"] = map[string]any{"secret": tc.appKey}
			}
			value, err := runtime.EvalValidationWithComponents(t.Context(), program, map[string]string{"rule_id": rule.ID, "secret": finicityTestAppToken}, nil, components, nil, exprruntime.EvalOptions{})
			require.NoError(t, err)
			result := provider.ParseResult(value.Value)
			assert.Equal(t, tc.want, string(result.Status), result.Reason)
			if tc.response == nil {
				assert.Zero(t, requests)
			} else {
				assert.Equal(t, 1, requests)
			}
		})
	}
}
