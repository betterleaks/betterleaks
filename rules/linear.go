package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

// https://linear.app/developers/graphql
const linearValidateExpr = `let r = http.post("https://api.linear.app/graphql", {"Authorization": finding["secret"], "Content-Type": "application/json"}, "{\"query\":\"query { viewer { id name email } }\"}");
r.status == 200 && type(r.json) == "map" && type(r.json?.data) == "map" && type(r.json?.data?.viewer) == "map" && (r.json?.data?.viewer?.id ?? "") != "" && len(r.json?.errors ?? []) == 0 ? {
  "result": "valid",
  "analysis": {
    "identity": {
      "id": string(r.json?.data?.viewer?.id ?? ""),
      "name": string(r.json?.data?.viewer?.name ?? ""),
      "email": string(r.json?.data?.viewer?.email ?? "")
    }
  }
} : r.status == 401 ? {
  "result": "invalid", "reason": "Unauthorized"
} : validate.unknown(r)`

const linearAnalyzeExpr = rulebuilder.IdentityOnlyAnalyzeExpr

var _ = rulebuilder.Add(config.Rule{
	ID:           "linear-api-key",
	Confidence:   "high",
	Description:  "Detected a Linear API Token, posing a risk to project management tools and sensitive task data.",
	Regex:        `lin_api_(?i)[a-z0-9]{40}`,
	Keywords:     []string{"lin_api_"},
	ValidateExpr: linearValidateExpr,
	AnalyzeExpr:  linearAnalyzeExpr,
	FilterExpr:   `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `linearToken = "lin_api_5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7li"`, "lin_api_5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7li"),
	},
})

const (
	linearTestClientID     = "a82fbf86758bf5c97d2d2a313e4f9595"
	linearTestClientSecret = "1f7b169c846f218ab552fa82fbf86758"
)

// linearClientSecretValidateExpr sends rulebuilder.OAuthProbeBody, which can't
// issue a token, with the client ID and secret in the form body, as
// https://linear.app/developers/oauth-2-0-authentication shows. Linear reports
// a wrong secret as invalid_secret, which isn't an RFC 6749 error code.
// Valid: 400, `{"error":"invalid_grant","error_description":"Invalid grant: authorization code is invalid"}`
// Invalid: 400, `{"error":"invalid_client","error_description":"Invalid client: client is invalid"}`
//
//	400, `{"error":"invalid_secret","error_description":"Invalid secret"}`
const linearClientSecretValidateExpr = `let r = http.post("https://api.linear.app/oauth/token", {
  "Content-Type": "application/x-www-form-urlencoded",
  "Accept": "application/json"
}, "` + rulebuilder.OAuthProbeBody + `&client_id=" + strings.urlQueryEscape(client_id) + "&client_secret=" + strings.urlQueryEscape(client_secret));
let oauthError = type(r.json) == "map" ? string(r.json?.error ?? "") : "";
r.status == 400 && oauthError == "invalid_grant" ? {"result": "valid", "reason": "Client ID and secret accepted"} :
r.status == 400 && oauthError == "invalid_client" ? {"result": "invalid", "reason": "Client ID rejected"} :
r.status == 400 && oauthError == "invalid_secret" ? {"result": "invalid", "reason": "Client secret rejected"} :
validate.unknown(r)`

// Linear client IDs and secrets are both 32 hex characters, so only the field
// name tells them apart.
var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords: []string{"linear"},
	ClientID: rulebuilder.OAuthValue{ID: "linear-client-id", Pattern: `(?i)[a-f0-9]{32}`},
	ClientSecret: rulebuilder.OAuthValue{
		ID:         "linear-client-secret",
		Pattern:    `(?i)[a-f0-9]{32}`,
		FilterExpr: `entropy(finding["secret"]) < 3.3 || tokenRatio(finding["secret"]) >= 2.5`,
	},
	ValidateExpr: linearClientSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "LINEAR_CLIENT_ID="+linearTestClientID+"\nLINEAR_CLIENT_SECRET="+linearTestClientSecret, linearTestClientID, linearTestClientSecret),
		rulebuilder.Match("secret alone", "LINEAR_CLIENT_SECRET="+linearTestClientSecret, linearTestClientSecret),
		rulebuilder.NoMatch("token field", `linearToken = "`+linearTestClientSecret+`"`),
		rulebuilder.NoMatch("PyTorch layer", `nn.Linear(in_features=`+linearTestClientSecret+`)`),
	},
}.Rules()...)
