package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	plaidTestClientID = "RFbD56TI2smTyVsGd5Xav0yu"
	plaidTestSecret   = "5fbbd6p84oe7ut4qrttebiwar77s63"
)

// plaidSecretValidateExpr calls /link/token/create with only the client ID and
// secret. Plaid checks the keys before the request's other required fields,
// so a valid pair gets MISSING_FIELDS and no link token is created. Each
// environment has its own secret, so a secret sandbox rejects is tried on
// production; it is invalid only if both reject it.
// Valid: 400, `{"error_code": "MISSING_FIELDS", ...}`
// Invalid: 400, `{"error_code": "INVALID_API_KEYS", ...}`
const plaidSecretValidateExpr = `let body = toJSON({"client_id": client_id, "secret": client_secret});
let headers = {"Content-Type": "application/json", "Accept": "application/json"};
let sandbox = http.post("https://sandbox.plaid.com/link/token/create", headers, body);
let sandboxCode = type(sandbox.json) == "map" ? string(sandbox.json?.error_code ?? "") : "";
sandbox.status == 400 && sandboxCode == "MISSING_FIELDS" ? {"result": "valid", "reason": "Sandbox accepted the client ID and secret"} :
!(sandbox.status == 400 && sandboxCode == "INVALID_API_KEYS") ? validate.unknown(sandbox) : (
let production = http.post("https://production.plaid.com/link/token/create", headers, body);
let productionCode = type(production.json) == "map" ? string(production.json?.error_code ?? "") : "";
production.status == 400 && productionCode == "MISSING_FIELDS" ? {"result": "valid", "reason": "Production accepted the client ID and secret"} :
production.status == 400 && productionCode == "INVALID_API_KEYS" ? {"result": "invalid", "reason": "Sandbox and production rejected the client ID and secret"} :
validate.unknown(production))`

// Plaid credentials go in API request bodies, not to an OAuth token endpoint,
// so validation is custom. They are still built as an OAuthApp because they
// are structured as a client ID and secret pair.
var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords: []string{"plaid"},
	ClientID: rulebuilder.OAuthValue{ID: "plaid-client-id", Pattern: `(?i)[a-z0-9]{24}`},
	// plaid-python: api_key={'clientId': ..., 'secret': ...}.
	ClientSecret: rulebuilder.OAuthValue{ID: "plaid-secret-key", Pattern: `(?i)[a-z0-9]{30}`, ExtraFields: []string{"secret"}},
	ValidateExpr: plaidSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "PLAID_CLIENT_ID="+plaidTestClientID+"\nPLAID_SECRET="+plaidTestSecret, plaidTestClientID, plaidTestSecret),
		rulebuilder.Pair("Python client", `plaid.Configuration(host=plaid.Environment.Sandbox, api_key={"clientId": "`+plaidTestClientID+`", "secret": "`+plaidTestSecret+`"})`, plaidTestClientID, plaidTestSecret),
		rulebuilder.Match("secret alone", "PLAID_SECRET="+plaidTestSecret, plaidTestSecret),
		rulebuilder.Pair("sandbox env", "PLAID_CLIENT_ID="+plaidTestClientID+"\nPLAID_SANDBOX_SECRET="+plaidTestSecret, plaidTestClientID, plaidTestSecret),
		rulebuilder.Match("production secret", "PLAID_PRODUCTION_SECRET="+plaidTestSecret, plaidTestSecret),
		rulebuilder.Match("environment suffix", "PLAID_SECRET_SANDBOX="+plaidTestSecret, plaidTestSecret),
		rulebuilder.NoMatch("token field", `plaidToken = "`+plaidTestSecret+`"`),
		rulebuilder.NoMatchComponent("token field", `plaidToken = "`+plaidTestClientID+`"`),
	},
}.Rules()...)

var _ = rulebuilder.Add(config.Rule{
	ID:          "plaid-api-token",
	Confidence:  "high",
	Description: "Discovered a Plaid API Token, potentially compromising financial data aggregation and banking services.",
	Regex: rulebuilder.ProviderAssignment(
		[]string{"plaid"},
		`(?i)access-(?:sandbox|development|production)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`,
	),
	Keywords: []string{
		"plaid",
	},
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `plaidToken = "access-production-f7b169c8-46f2-18ab-552f-a82fbf86758b"`, "access-production-f7b169c8-46f2-18ab-552f-a82fbf86758b"),
	},
})
