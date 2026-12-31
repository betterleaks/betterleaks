package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

// https://developers.miro.com/reference/get-access-token-context
// https://developers.miro.com/reference/scopes
// Web SDK-only scopes do not establish REST API grants.
const miroValidateExpr = `let r = http.get("https://api.miro.com/v1/oauth-token", {
  "Authorization": "Bearer " + finding["secret"],
  "Accept": "application/json"
});
r.status == 200 && type(r.json) == "map" && type(r.json?.user) == "map" && (r.json?.user?.id ?? "") != "" ? {
  "result": "valid",
  "analysis": {
    "user_id": string(r.json?.user?.id ?? ""),
    "user_name": string(r.json?.user?.name ?? ""),
    "team_id": string(r.json?.team?.id ?? ""),
    "team_name": string(r.json?.team?.name ?? ""),
    "organization_id": string(r.json?.organization?.id ?? ""),
    "organization_name": string(r.json?.organization?.name ?? ""),
    "scopes": type(r.json?.scopes) == "array" ? filter(r.json.scopes, {type(#) == "string"}) : []
  }
} : r.status in [400, 401] ? {"result": "invalid", "reason": "Unauthorized"} : validate.unknown(r)`

const miroAnalyzeExpr = `let input = validation.analysis;
let scopes = input["scopes"] ?? [];
let capabilities = analysis.capabilities({
  "read": any(scopes, {# in ["boards:read", "projects:read", "auditlogs:read", "organizations:read", "organizations:teams:read", "organizations:groups:read", "contentlogs:export", "boards:export", "organizations:cases:management"]}),
  "write": any(scopes, {# in ["boards:write", "projects:write", "organizations:teams:write", "organizations:groups:write"]}),
  "manage_users": any(scopes, {# in ["organizations:teams:write", "organizations:groups:write", "sessions:delete"]})
});
{
  "identity": {
    "id": input["user_id"] ?? "",
    "name": input["user_name"] ?? "",
    "account": (input["organization_id"] ?? "") != "" ? {
      "id": input["organization_id"], "name": input["organization_name"] ?? ""
    } : {"id": input["team_id"] ?? "", "name": input["team_name"] ?? ""}
  },
  "metadata": {"scopes": scopes},
  "capabilities": capabilities
}`

var _ = rulebuilder.Add(config.Rule{
	ID:           "miro-access-token",
	Confidence:   "high",
	Description:  "Detected a Miro OAuth access token, which may allow unauthorized access to Miro users, teams, boards, and content.",
	Regex:        rulebuilder.Token(`eyJtaXJv[A-Za-z0-9-]{10,64}_[A-Za-z0-9_-]{20,64}`),
	Keywords:     []string{"miro"},
	ValidateExpr: miroValidateExpr,
	AnalyzeExpr:  miroAnalyzeExpr,
	FilterExpr:   rulebuilder.MinEntropy(3.5),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `miroToken = "eyJtaXJveoStCxpP3EVXcbLq-Jt4b8ws_WE6v05tg7Z5jXlNPAK_XEPcHzfjsqrps"`, "eyJtaXJveoStCxpP3EVXcbLq-Jt4b8ws_WE6v05tg7Z5jXlNPAK_XEPcHzfjsqrps"),
		rulebuilder.Match("true positive 1", "Miro Authorization: Bearer eyJtaXJveoStCxpP3EVXcbLq-Jt4b8ws_WE6v05tg7Z5jXlNPAK_XEPcHzfjsqrps", "eyJtaXJveoStCxpP3EVXcbLq-Jt4b8ws_WE6v05tg7Z5jXlNPAK_XEPcHzfjsqrps"),
		rulebuilder.NoMatch("false positive 1", "ACCESS_TOKEN=eyJtaXJvLm9yaWdpbiI6ImV1MDEifQ_o-P91OccaII0A63CDSK--x21xiI"),
		rulebuilder.NoMatch("false positive 2", "MIRO_TOKEN=eyJtaXJv_short"),
	},
})

const (
	miroTestClientID     = "1779185060412984157"
	miroTestClientSecret = "RFbD56TI2smTyVsGd5Xav0yu99ZAMPTA"
)

// miroClientSecretValidateExpr sends a grant type Miro doesn't support, so no
// token is issued. Miro authenticates the client first.
// Valid: 401, `{"code":"oauthError","message":"Unsupported grant type"}`
// Invalid: 401, `{"code":"secretKeyNotFound",...}`
//
//	401, `{"code":"notFound","message":"Client not found"}`
const miroClientSecretValidateExpr = `let r = http.post("https://api.miro.com/v1/oauth/token", {
    "Content-Type": "application/x-www-form-urlencoded",
    "Accept": "application/json"
  }, "grant_type=test&client_id=" + strings.urlQueryEscape(client_id) + "&client_secret=" + strings.urlQueryEscape(client_secret));
r.status == 401 && (r.json?.code ?? "") == "oauthError" && (r.json?.message ?? "") == "Unsupported grant type" ? {
    "result": "valid"
  } : r.status == 401 && (
    (r.json?.code ?? "") == "secretKeyNotFound" ||
    ((r.json?.code ?? "") == "notFound" && (r.json?.message ?? "") == "Client not found")
  ) ? {
    "result": "invalid",
    "reason": (r.json?.message ?? "Invalid client credentials")
  } : validate.unknown(r)`

var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords:     []string{"miro"},
	ClientID:     rulebuilder.OAuthValue{ID: "miro-client-id", Pattern: `[0-9]{15,21}`},
	ClientSecret: rulebuilder.OAuthValue{ID: "miro-client-secret", Pattern: `(?i)[a-z0-9]{32}`},
	ValidateExpr: miroClientSecretValidateExpr,
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "MIRO_CLIENT_SECRET="+miroTestClientSecret+"\nMIRO_CLIENT_ID="+miroTestClientID, miroTestClientID, miroTestClientSecret),
		rulebuilder.Match("secret alone", "MIRO_CLIENT_SECRET="+miroTestClientSecret, miroTestClientSecret),
		rulebuilder.NoMatch("bare provider name", `miroToken = "`+miroTestClientSecret+`"`),
		rulebuilder.NoMatch("no provider", "CLIENT_SECRET=5VEWim0jDbaytgKXN7ReM7MkfpQ8Rm3d"),
		rulebuilder.NoMatch("too short", "MIRO_CLIENT_SECRET=5VEWim0jDbaytgKXN7ReM7MkfpQ8Rm3"),
		rulebuilder.NoMatchComponent("no provider", "CLIENT_ID=3458764668142796369"),
		rulebuilder.NoMatchComponent("too short", "MIRO_CLIENT_ID=34587646681427"),
		rulebuilder.NoMatchComponent("team ID", "MIRO_TEAM_ID=3458764668142796369"),
	},
}.Rules()...)
