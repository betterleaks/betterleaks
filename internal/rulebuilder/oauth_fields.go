package rulebuilder

// The OAuth client field vocabulary, shared by every OAuthApp. Names use the
// WithFields word syntax: "client id" also matches clientId, CLIENT_ID,
// client-id and client.id. See
// .github/CONTRIBUTING.md#oauthvalue-fields.

// oauthQualifiers may come before a multi-word field, up to two: after the
// provider (ZOOM_OAUTH_CLIENT_ID), inside its scope (oauth_client_id: in a
// zoom: block) and with no name (OAUTH_CLIENT_ID beside a prefixed secret),
// so the fields below don't repeat them. They never come before a bare id or secret, because
// {P}_SSO_SECRET, {P}_AUTH_SECRET and {P}_LOGIN_ID usually mean something
// else. Never add webhook, signing, session, state, account, tenant or
// public: they would let trap names in.
var oauthQualifiers = []string{
	"oauth", "oauth2", "app", "api", "sdk", "s2s", "connect", "sso", "oidc", "login", "auth", "web",
}

// oauthEnvironments name a deployment. One may come before any field, a bare
// id or secret too (PLAID_SANDBOX_SECRET, PAYPAL_LIVE_CLIENT_ID), and one
// after it (PAYPAL_CLIENT_SECRET_SANDBOX, GITHUB_CLIENT_ID_PROD).
var oauthEnvironments = []string{
	"sandbox", "live", "prod", "production", "dev", "development", "staging", "stage", "test",
}

var oauthIDFields = []string{
	"client id",
	"app id", "application id", "app key", "consumer key", "client key",
}

// oauthIDDirectFields only follow a provider name: GITHUB_ID, AUTH_GITHUB_ID.
var oauthIDDirectFields = []string{"id"}

var oauthSecretFields = []string{
	"client secret",
	"app secret", "application secret", "consumer secret",
	"api secret", "api key secret", "secret key", "client credential",
}

// oauthSecretDirectFields only follow a provider name: PLAID_SECRET,
// AUTH_GITHUB_SECRET.
var oauthSecretDirectFields = []string{"secret"}
