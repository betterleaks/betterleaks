package rulebuilder

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// OAuthAuth is an RFC 6749 section 2.3.1 client authentication method, as a
// discovery document's token_endpoint_auth_methods_supported names it.
type OAuthAuth int

const (
	_ OAuthAuth = iota
	// ClientSecretBasic sends the client ID and secret in an Authorization:
	// Basic header.
	ClientSecretBasic
	// ClientSecretPost sends them as client_id and client_secret form fields.
	ClientSecretPost
)

// OAuthProbeBody is a token request body that can't issue a token: the
// authorization code is certain to be invalid, and a confidential client is
// authenticated before the code is checked. code_verifier satisfies endpoints
// that require PKCE. Custom validation can send it too, adding the client
// credentials.
const OAuthProbeBody = "grant_type=authorization_code&code=betterleaks-invalid-code&redirect_uri=https%3A%2F%2Fexample.com%2Fbetterleaks&code_verifier=betterleaks-invalid-code-verifier-0000000000000000"

const (
	oauthValid   = `{"result": "valid", "reason": "Client ID and secret accepted"}`
	oauthInvalid = `{"result": "invalid", "reason": "Client ID and secret rejected"}`
)

// oauthTokenChecks records each expression OAuthTokenCheck returned, so
// OAuthApp can tell standard validation from custom validation.
var oauthTokenChecks = map[string]bool{}

// OAuthTokenCheck is the standard ValidateExpr for an OAuthApp whose token
// endpoint follows RFC 6749 section 5.2: it authenticates the client before
// checking the code. tokenURL is the token_endpoint, and auth the method its
// discovery document or token endpoint reference documents. The rule's
// author confirms the endpoint behaves this way.
//
// It sends one request, with OAuthProbeBody, so no token is issued. A 429 or
// 5xx response is unknown, whatever its body. Otherwise the pair is valid if
// the endpoint answers "error": "invalid_grant" (the client authenticated;
// the code didn't) or "unauthorized_client" (the authenticated client may
// not use this grant), invalid if it answers "error": "invalid_client", and
// unknown otherwise.
//
// For a provider that can be self-managed, pass WithBaseURLEnv so the user
// running the scan can point the request at their instance.
//
// A provider that reports rejection another way, needs several endpoints or
// builds the URL from a scanned value needs a custom ValidateExpr. A custom
// expression may combine OAuthTokenCheck results, trying one endpoint when
// another rejects the pair.
func OAuthTokenCheck(auth OAuthAuth, tokenURL string, opts ...OAuthTokenCheckOption) string {
	fail := func(format string, args ...any) {
		panic(fmt.Sprintf("rulebuilder.OAuthTokenCheck(%q): ", tokenURL) + fmt.Sprintf(format, args...))
	}
	if err := checkTokenURL(tokenURL); err != nil {
		fail("%v", err)
	}
	var settings oauthTokenCheckSettings
	for _, opt := range opts {
		opt(&settings)
	}
	urlExpr := strconv.Quote(tokenURL)
	if settings.baseURLEnv != "" {
		if !envVarPattern.MatchString(settings.baseURLEnv) {
			fail("WithBaseURLEnv(%q): must be an environment variable name such as GITLAB_BASE_URL", settings.baseURLEnv)
		}
		u, _ := url.Parse(tokenURL)
		base := u.Scheme + "://" + u.Host
		urlExpr = `env.getOrDefault(` + strconv.Quote(settings.baseURLEnv) + `, ` + strconv.Quote(base) + `) + ` + strconv.Quote(strings.TrimPrefix(tokenURL, base))
	}
	var post bool
	switch auth {
	case ClientSecretBasic:
	case ClientSecretPost:
		post = true
	default:
		fail("auth must be ClientSecretBasic or ClientSecretPost; copy it from token_endpoint_auth_methods_supported in the provider's discovery document, or its token endpoint docs")
	}

	// The block keeps r local, so a custom expression can combine several
	// checks: Expr can't redeclare a variable that is in scope.
	expr := `(let r = ` + oauthRequest(urlExpr, post) + `;` + "\n" +
		`let oauthError = type(r.json) == "map" ? string(r.json?.error ?? "") : "";` + "\n" +
		`r.status == 429 || r.status >= 500 ? validate.unknown(r) :` + "\n" +
		`oauthError == "invalid_client" ? ` + oauthInvalid + ` :` + "\n" +
		`oauthError in ["invalid_grant", "unauthorized_client"] ? ` + oauthValid + ` :` + "\n" +
		`validate.unknown(r))`
	oauthTokenChecks[expr] = true
	return expr
}

// OAuthTokenCheckOption changes how OAuthTokenCheck builds its request.
type OAuthTokenCheckOption func(*oauthTokenCheckSettings)

type oauthTokenCheckSettings struct {
	baseURLEnv string
}

// WithBaseURLEnv sends the request to a self-managed instance: the scheme and
// host of tokenURL are replaced by the value of the environment variable
// name, when the user allows it with --provider-env-vars. Its path is kept, so
// "https://gitlab.com/oauth/token" with GITLAB_BASE_URL set to
// https://gitlab.example.com goes to https://gitlab.example.com/oauth/token.
// Only the user running the scan sets it, never a scanned value. Use the
// variable the provider's other rules read, so it is set once.
func WithBaseURLEnv(name string) OAuthTokenCheckOption {
	return func(s *oauthTokenCheckSettings) { s.baseURLEnv = name }
}

var envVarPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// oauthRequest is the http.post call to urlExpr, an Expr string expression.
// RFC 6749 section 2.3.1 form-encodes the ID and secret before joining them
// for Basic; strings.urlQueryEscape is that encoding. The RFC forbids sending
// both methods in one request.
func oauthRequest(urlExpr string, post bool) string {
	headers := `{"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}`
	body := strconv.Quote(OAuthProbeBody)
	if post {
		body += ` + "&client_id=" + strings.urlQueryEscape(client_id) + "&client_secret=" + strings.urlQueryEscape(client_secret)`
	} else {
		headers = `{"Authorization": "Basic " + base64.encode(bytes(strings.urlQueryEscape(client_id) + ":" + strings.urlQueryEscape(client_secret))), "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}`
	}
	return `http.post(` + urlExpr + `, ` + headers + `, ` + body + `)`
}

// checkTokenURL requires a fixed https URL, so a scanned value can never
// choose where a secret is sent. WithBaseURLEnv lets the user running the
// scan change its host.
func checkTokenURL(raw string) error {
	if !strings.HasPrefix(raw, "https://") {
		return fmt.Errorf("must start with https://")
	}
	if strings.ContainsAny(raw, "{}") {
		return fmt.Errorf("must be a fixed URL; a URL built from another value, such as a tenant domain, needs a custom ValidateExpr")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("is not a URL with a host")
	}
	return nil
}

// OAuthValidateExpr makes expr the ValidateExpr of a client secret rule with
// clientIDRule as a component. expr can use client_id, the ID beside the
// secret, and client_secret. Without an ID the result is needs_validation.
// OAuthApp uses it; call it directly only for a rule OAuthApp can't build.
func OAuthValidateExpr(clientIDRule, expr string) string {
	return `let client_id = components[` + strconv.Quote(clientIDRule) + `]?.secret ?? "";` + "\n" +
		`let client_secret = finding["secret"];` + "\n" +
		`client_id == "" ? ` + oauthNeedsValue(clientIDRule) + ` :` + "\n" +
		"(\n" + expr + "\n)"
}

func oauthNeedsValue(ruleID string) string {
	return `{"result": "needs_validation", "reason": ` + strconv.Quote("validation needs the "+ruleID+" value set beside the secret") + `}`
}

var (
	// oauthBindingDeclaration finds a custom expression declaring a variable
	// OAuthValidateExpr already declares.
	oauthBindingDeclaration = regexp.MustCompile(`\blet\s+(client_id|client_secret)\b`)
	// oauthComponentRef finds the other rules a custom expression reads.
	oauthComponentRef = regexp.MustCompile(`\bcomponents\[\s*"([^"]+)"\s*\]`)
)

func validRuleID(id string) bool {
	return ruleIDPattern.MatchString(id)
}

var ruleIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`)
