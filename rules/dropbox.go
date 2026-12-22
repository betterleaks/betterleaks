package rules

import (
	"strings"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

// Dropbox app keys and app secrets share one shape, 15 lowercase alphanumeric
// characters, so only the field name tells them apart. Both rules list their
// fields explicitly; the default credential fields would accept app_key and
// report the public key as the secret.
const (
	dropboxTestKey    = "abc123xyz456def"
	dropboxTestSecret = "k8f2q9w4m1z7x3c"
)

// dropboxPair expects the app secret in input, paired with the app key.
func dropboxPair(name, input string) config.RuleTest {
	return config.RuleTest{Name: name, Input: input, Expect: []config.ExpectedFinding{
		{Secret: dropboxTestSecret, ComponentSets: []map[string]string{{"dropbox-api-token-identifier": dropboxTestKey}}},
	}}
}

var _ = rulebuilder.Add(config.Rule{
	Description: "Identified a Dropbox API secret, which could lead to unauthorized file access and data breaches in Dropbox storage. This format is also used by the new Agent Filesystem.",
	ID:          "dropbox-api-token",
	Confidence:  "medium",
	Regex: rulebuilder.ProviderAssignment(
		[]string{"dropbox"},
		`(?i)[a-z0-9]{15}`,
		rulebuilder.WithFields("app secret", "client secret", "consumer secret", "api secret", "secret", "token"),
		// Overlaps with databricks, but used sometimes. Consider adding in later.
		//rulebuilder.WithAssignmentAliases("dbx client secret"),
	),
	FilterExpr: rulebuilder.MinEntropyAndTokenEfficiency,
	Keywords:   []string{"dropbox"},
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `dropboxSecret = "`+dropboxTestSecret+`"`, dropboxTestSecret),
		rulebuilder.Match("env file", "DROPBOX_APP_SECRET="+dropboxTestSecret, dropboxTestSecret),
		rulebuilder.Match("Java property", "dropbox.app.secret="+dropboxTestSecret, dropboxTestSecret),
		rulebuilder.Match("rclone env", "RCLONE_DROPBOX_CLIENT_SECRET="+dropboxTestSecret, dropboxTestSecret),
		rulebuilder.Match("rclone flag", "rclone lsd dropbox: --dropbox-client-secret="+dropboxTestSecret, dropboxTestSecret),
		dropboxPair("env file pair", "DROPBOX_APP_KEY="+dropboxTestKey+"\nDROPBOX_APP_SECRET="+dropboxTestSecret),
		dropboxPair("Python client", `dbx = dropbox.Dropbox(oauth2_refresh_token=refresh_token, app_key="`+dropboxTestKey+`", app_secret="`+dropboxTestSecret+`")`),
		dropboxPair("Python OAuth flow", "auth_flow = DropboxOAuth2FlowNoRedirect(\n    consumer_key=\""+dropboxTestKey+"\",\n    consumer_secret=\""+dropboxTestSecret+"\",\n    token_access_type=\"offline\",\n)"),
		dropboxPair("JS client", `const dbx = new Dropbox({ clientId: '`+dropboxTestKey+`', clientSecret: '`+dropboxTestSecret+`' });`),
		dropboxPair("JS auth multiline", "const auth = new Dropbox.DropboxAuth({\n  clientId: '"+dropboxTestKey+"',\n  clientSecret: '"+dropboxTestSecret+"',\n});"),
		dropboxPair(".NET Web.config", "<appSettings>\n    <add key=\"DropboxAppKey\" value=\""+dropboxTestKey+"\" />\n    <add key=\"DropboxAppSecret\" value=\""+dropboxTestSecret+"\" />\n</appSettings>"),
		dropboxPair("rclone.conf", "[dropbox]\ntype = dropbox\nclient_id = "+dropboxTestKey+"\nclient_secret = "+dropboxTestSecret+"\n"),
		dropboxPair("legacy rclone.conf", "[dropbox]\ntype = dropbox\napp_key = "+dropboxTestKey+"\napp_secret = "+dropboxTestSecret+"\n"),
		dropboxPair("YAML", "dropbox:\n  app_key: "+dropboxTestKey+"\n  app_secret: "+dropboxTestSecret+"\n"),
		dropboxPair("Laravel filesystems", "'dropbox' => [\n    'driver' => 'dropbox',\n    'key' => '"+dropboxTestKey+"',\n    'secret' => '"+dropboxTestSecret+"',\n],"),
		rulebuilder.NoMatch("app key", "DROPBOX_APP_KEY="+dropboxTestKey),
		rulebuilder.NoMatch("app key in client", `dropbox.Dropbox(app_key="`+dropboxTestKey+`")`),
		rulebuilder.NoMatch("client ID in rclone.conf", "[dropbox]\ntype = dropbox\nclient_id = "+dropboxTestKey+"\n"),
		rulebuilder.NoMatch("app key in Web.config", `<add key="DropboxAppKey" value="`+dropboxTestKey+`" />`),
	},
	ValidateExpr: `(components["dropbox-api-token-identifier"]?.secret ?? "") == "" ? {"result": "needs_validation", "reason": "validation needs the dropbox-api-token-identifier value set beside the key"} : (
let r = http.post("https://api.dropboxapi.com/oauth2/token", {"Content-Type": "application/x-www-form-urlencoded"}, "grant_type=client_credentials&client_id=" + strings.urlQueryEscape((components["dropbox-api-token-identifier"]?.secret ?? "")) + "&client_secret=" + strings.urlQueryEscape(finding["secret"]));
(r.status in [200]) ? {"result": "valid"} :
(r.status in [400]) ? {"result": "invalid"} :
validate.unknown(r)
)`,
	Components: []config.Component{{RuleID: "dropbox-api-token-identifier", Optional: true, Within: "5L"}},
})

// dropboxAccessTokenValidateExpr checks a Dropbox access token against the
// read-only get_current_account endpoint. Dropbox's RPC endpoints take a JSON
// body, which is null for endpoints without arguments. A team token is valid
// but rejected by this user endpoint with a 400. A token still inside its
// four-hour lifetime is unusable once its app is deleted or disabled, and
// Dropbox reports that with a 400. The response is a FullAccount:
// https://github.com/dropbox/dropbox-api-spec/blob/master/users.stone
const dropboxAccessTokenValidateExpr = `let r = http.post("https://api.dropboxapi.com/2/users/get_current_account", {
    "Authorization": "Bearer " + finding["secret"],
    "Content-Type": "application/json"
  }, "null");
let account = type(r.json) == "map" ? r.json : nil;
let team = type(account?.team) == "map" ? account?.team : nil;
let accountType = type(account?.account_type) == "map" ? account?.account_type : nil;
r.status == 200 && account != nil && (account?.account_id ?? "") != "" ? {
    "result": "valid",
    "analysis": {
      "identity": {
        "id": string(account?.account_id ?? ""),
        "name": type(account?.name) == "map" ? string(account?.name?.display_name ?? "") : "",
        "email": string(account?.email ?? ""),
        "account": team != nil ? {
          "id": string(team?.id ?? ""),
          "name": string(team?.name ?? "")
        } : {}
      },
      "metadata": {"account_type": accountType != nil ? string(accountType[".tag"] ?? "") : ""}
    }
  } : r.status == 400 && (r.body contains "entire Dropbox Business team") ? {
    "result": "valid",
    "reason": "Team token; get_current_account only accepts user tokens"
  } : r.status == 400 && (r.body contains "This app is currently disabled") ? {
    "result": "invalid",
    "reason": "App disabled or deleted"
  } : r.status == 401 ? {
    "result": "invalid",
    "reason": (r.body contains "expired_access_token") ? "Expired" : "Unauthorized"
  } : validate.unknown(r)`

// get_current_account identifies the token's owner but not what its scopes
// allow, so analysis reports identity without claiming capabilities.
const dropboxAccessTokenAnalyzeExpr = rulebuilder.IdentityOnlyAnalyzeExpr

var _ = rulebuilder.Add(config.Rule{
	ID:          "dropbox-short-lived-api-token",
	Confidence:  "high",
	Description: "Discovered a Dropbox short-lived API token, posing a risk of temporary but potentially harmful data access and manipulation.",
	// Consider making this rule with .Token() instead (sl.) is relatively unique
	Regex:        rulebuilder.ProviderAssignment([]string{"dropbox"}, `(?i)sl\.[a-z0-9\-=_]{130,}`),
	Keywords:     []string{"dropbox"},
	FilterExpr:   `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	ValidateExpr: dropboxAccessTokenValidateExpr,
	AnalyzeExpr:  dropboxAccessTokenAnalyzeExpr,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `DROPBOX_TOKEN = "sl.5fbbd6p84oe7ut4qrttebiwar77s63do1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edcki=bm50nvcz3-wjwuth1tchax6992fd-41l48so"`, "sl.5fbbd6p84oe7ut4qrttebiwar77s63do1f7b169c846f218ab552fa82fbf86758bf5c97d2d2a313e4f95957818a7b3edcki=bm50nvcz3-wjwuth1tchax6992fd-41l48so"),
	},
})

// dropboxTestShortLivedToken2 is a synthetic sl.u. token: a URL-safe base64
// body of about 1,200 characters, in the observed 1,150-1,500 range.
var dropboxTestShortLivedToken2 = "sl.u.AF" + strings.Repeat("Xk9_bQ2-mZ7vT4cR8nW1pL6yH3sJ0dG5fA", 36)

// Current short-lived tokens are sl.u. followed by unpadded URL-safe base64
// whose first byte decodes to 0x01, so the body starts with A. Observed bodies
// run 1,155-1,496 characters and grow with the token's scopes; the bounds
// allow 1,000-2,000. RE2 caps a single repeat at 1,000, so the body is split.
var _ = rulebuilder.Add(config.Rule{
	ID:           "dropbox-short-lived-api-token.2",
	Confidence:   "high",
	Description:  "Discovered a Dropbox short-lived API token (sl.u. format), posing a risk of temporary but potentially harmful data access and manipulation.",
	Regex:        rulebuilder.Token(`sl\.u\.A[A-Za-z0-9_-]{999}[A-Za-z0-9_-]{0,1000}`),
	Keywords:     []string{"sl.u.a"},
	FilterExpr:   rulebuilder.MinEntropy(3.5),
	ValidateExpr: dropboxAccessTokenValidateExpr,
	AnalyzeExpr:  dropboxAccessTokenAnalyzeExpr,
	Tests: []config.RuleTest{
		rulebuilder.Match("env file", "DROPBOX_ACCESS_TOKEN="+dropboxTestShortLivedToken2, dropboxTestShortLivedToken2),
		rulebuilder.Match("Python client", `dbx = dropbox.Dropbox("`+dropboxTestShortLivedToken2+`")`, dropboxTestShortLivedToken2),
		rulebuilder.Match("bearer header", "curl -H 'Authorization: Bearer "+dropboxTestShortLivedToken2+"' https://api.dropboxapi.com/2/users/get_current_account", dropboxTestShortLivedToken2),
		rulebuilder.Match("JSON without provider name", `{"access_token": "`+dropboxTestShortLivedToken2+`", "token_type": "bearer"}`, dropboxTestShortLivedToken2),
		rulebuilder.NoMatch("truncated", "DROPBOX_ACCESS_TOKEN="+dropboxTestShortLivedToken2[:500]),
		rulebuilder.NoMatch("low entropy", "DROPBOX_ACCESS_TOKEN=sl.u.A"+strings.Repeat("a", 1200)),
		rulebuilder.NoMatch("legacy prefix only", "DROPBOX_ACCESS_TOKEN=sl.AF"+strings.Repeat("Xk9_bQ2-mZ7vT4cR8nW1pL6yH3sJ0dG5fA", 36)),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "dropbox-long-lived-api-token",
	Confidence:  "high",
	Description: "Found a Dropbox long-lived API token, risking prolonged unauthorized access to cloud storage and sensitive data.",
	Regex:       rulebuilder.ProviderAssignment([]string{"dropbox"}, `(?i)[a-z0-9]{11}(AAAAAAAAAA)[a-z0-9\-_=]{43}`),
	Keywords:    []string{"dropbox"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `DROPBOX_TOKEN = "5fbbd6p84oeAAAAAAAAAA7ut4qrttebiwar77s63do1f7b169c846f218ab552fa"`, "5fbbd6p84oeAAAAAAAAAA7ut4qrttebiwar77s63do1f7b169c846f218ab552fa"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "dropbox-api-token-identifier",
	Confidence:  "high",
	Description: "Dropbox App Key (client_id)",
	Regex: rulebuilder.ProviderAssignment(
		[]string{"dropbox"},
		`(?i)[a-z0-9]{15}`,
		rulebuilder.WithFields("app key", "client id", "consumer key", "api key", "key"),
		// Overlaps with databricks, but used sometimes. Consider adding in later.
		//rulebuilder.WithAssignmentAliases("dbx client id"),
	),
	Keywords:   []string{"dropbox", "dbx"},
	SkipReport: true,
	FilterExpr: `entropy(finding["secret"]) <= 0.0`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("shape 1", `dropbox_app_key = "MAUprNugjR5s066"`, `MAUprNugjR5s066`),
		rulebuilder.MatchComponent("client ID", "DROPBOX_CLIENT_ID="+dropboxTestKey, dropboxTestKey),
		rulebuilder.MatchComponent("short name", "DROPBOX_KEY="+dropboxTestKey, dropboxTestKey),
		rulebuilder.MatchComponent("camel case", `dropboxAppKey: "`+dropboxTestKey+`"`, dropboxTestKey),
		rulebuilder.MatchComponent("rclone env", "RCLONE_DROPBOX_CLIENT_ID="+dropboxTestKey, dropboxTestKey),
		rulebuilder.MatchComponent("Python client", `dropbox.Dropbox(oauth2_refresh_token=refresh_token, app_key="`+dropboxTestKey+`")`, dropboxTestKey),
		rulebuilder.MatchComponent("JS PKCE client", `new Dropbox.DropboxAuth({ clientId: '`+dropboxTestKey+`' })`, dropboxTestKey),
		rulebuilder.MatchComponent(".NET Web.config", `<add key="DropboxAppKey" value="`+dropboxTestKey+`" />`, dropboxTestKey),
		rulebuilder.MatchComponent("rclone.conf", "[dropbox]\ntype = dropbox\nclient_id = "+dropboxTestKey+"\n", dropboxTestKey),
		rulebuilder.NoMatchComponent("app secret", "DROPBOX_APP_SECRET="+dropboxTestSecret),
		rulebuilder.NoMatchComponent("secret key", "DROPBOX_SECRET_KEY="+dropboxTestSecret),
		rulebuilder.NoMatchComponent("near miss 1", `dropbox_app_key = "B27HPf6tG1Bhiw"`),
		rulebuilder.NoMatchComponent("near miss 2", `dropbox_app_key = "njqswNE9HvTkona1"`),
	},
})
