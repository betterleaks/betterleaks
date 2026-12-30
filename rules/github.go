package rules

import (
	"fmt"
	"strings"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const githubTokenExpr = `let base_url = env.getOrDefault("GITHUB_BASE_URL", "https://api.github.com"); (let r = http.get(base_url + "/user", {
      "Accept": "application/vnd.github+json",
      "Authorization": "token " + finding["secret"]
    }); r.status == 200 && (r.json?.login ?? "") != "" ? {
      "result": "valid",
      "analysis": {
        "id": r.json?.id != nil ? string(int(r.json.id)) : "",
        "username": (r.json?.login ?? ""),
        "name": (r.json?.name ?? ""),
        "email": (r.json?.email ?? ""),
        "url": (r.json?.html_url ?? ""),
        "account_type": (r.json?.type ?? ""),
        "site_admin": r.json?.site_admin,
        "company": (r.json?.company ?? ""),
        "location": (r.json?.location ?? ""),
        "ldap_dn": (r.json?.ldap_dn ?? ""),
        "expires_at": (r.headers["github-authentication-token-expiration"] ?? ""),
        "scopes": strings.splitTrim((r.headers["x-oauth-scopes"] ?? ""), ","),
        "sso": (r.headers["x-github-sso"] ?? "")
      }
    } : r.status in [401, 403] ? {
      "result": "invalid",
      "reason": "Unauthorized"
    } : validate.unknown(r))`

// Profile attributes describe the owner, not the token's effective permissions.
// Preserve an absent site_admin as nil so it is omitted from reports.
const githubTokenAnalyzeExpr = `let input = validation.analysis;
let scopes = input["scopes"] ?? [];
{
  "metadata": {
    "scopes": scopes,
    "sso": input["sso"] ?? "",
    "url": input["url"] ?? "",
    "account_type": input["account_type"] ?? "",
    "site_admin": input["site_admin"],
    "company": input["company"] ?? "",
    "location": input["location"] ?? "",
    "ldap_dn": input["ldap_dn"] ?? "",
    "expires_at": input["expires_at"] ?? ""
  },
  "identity": {
    "id": input["id"] ?? "",
    "username": input["username"] ?? "",
    "name": input["name"] ?? "",
    "email": input["email"] ?? ""
  },
  "capabilities": analysis.capabilities({
    "read": matchesAny(scopes, [
      "^read:",
      "^(?:gist|notifications|project|public_repo|repo(?::status)?|repo_deployment|security_events|user(?::email)?)$"
    ]),
    "write": matchesAny(scopes, [
      "^write:",
      "^delete:packages$",
      "^(?:gist|notifications|project|public_repo|repo(?::status)?|repo_deployment|workflow)$"
    ]),
    "create_credentials": matchesAny(scopes, ["^admin:(?:gpg_key|public_key|ssh_signing_key)$"])
  })
}`

var githubPathFilter = "matchesAny(attributes[\"path\"], [`(?:^|/)@octokit/auth-token/README\\.md$`])"

// This endpoint rejects authenticated requests. A 202 acknowledges submission,
// but does not confirm completed revocation for an individual token.
// https://docs.github.com/en/rest/credentials/revoke
const githubRevokeExpr = `let base_url = env.getOrDefault("GITHUB_BASE_URL", "https://api.github.com");
let r = http.post(base_url + "/credentials/revoke", {
  "Accept": "application/vnd.github+json",
  "Content-Type": "application/json",
  "X-GitHub-Api-Version": "2026-03-10"
}, toJSON({"credentials": [finding["secret"]]}));
r.status == 202 ? {
  "result": "unknown",
  "reason": "GitHub accepted the revocation request; completion is unconfirmed",
  "metadata": {"submitted": true}
} : revoke.unknown(r)`

var _ = rulebuilder.Add(config.Rule{
	ID:           "github-pat",
	Confidence:   "high",
	Description:  "Uncovered a GitHub Personal Access Token, potentially leading to unauthorized repository access and sensitive content exposure.",
	Regex:        `ghp_[0-9a-zA-Z]{36}`,
	Keywords:     []string{"ghp_"},
	ValidateExpr: githubTokenExpr,
	AnalyzeExpr:  githubTokenAnalyzeExpr,
	RevokeExpr:   githubRevokeExpr,
	FilterExpr: `entropy(finding["secret"]) <= 3.0
|| ` + githubPathFilter,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `githubToken = "ghp_5fbbd6p84oe7ut4qrttebiwar77s63donnl8"`, "ghp_5fbbd6p84oe7ut4qrttebiwar77s63donnl8"),
		rulebuilder.NoMatch("false positive 1", "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:           "github-fine-grained-pat",
	Confidence:   "high",
	Description:  "Found a GitHub Fine-Grained Personal Access Token, risking unauthorized repository access and code manipulation.",
	Regex:        `github_pat_\w{82}`,
	Keywords:     []string{"github_pat_"},
	ValidateExpr: githubTokenExpr,
	AnalyzeExpr:  githubTokenAnalyzeExpr,
	RevokeExpr:   githubRevokeExpr,
	FilterExpr:   `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `githubToken = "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"`, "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"),
		rulebuilder.NoMatch("false positive 1", "github_pat_xxxxxxxxxxxxxxxxxxxxxx_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:           "github-oauth",
	Confidence:   "high",
	Description:  "Discovered a GitHub OAuth Access Token, posing a risk of compromised GitHub account integrations and data leaks.",
	Regex:        `gho_[0-9a-zA-Z]{36}`,
	Keywords:     []string{"gho_"},
	ValidateExpr: githubTokenExpr,
	AnalyzeExpr:  githubTokenAnalyzeExpr,
	RevokeExpr:   githubRevokeExpr,
	FilterExpr:   `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `githubToken = "gho_5fbbd6p84oe7ut4qrttebiwar77s63donnl8"`, "gho_5fbbd6p84oe7ut4qrttebiwar77s63donnl8"),
		rulebuilder.NoMatch("false positive 1", "gho_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
	},
})

// TODO add permissions once the config schema has a stable place for them.
const githubAppTokenExpr = `let base_url = env.getOrDefault("GITHUB_BASE_URL", "https://api.github.com"); (let r = http.get(base_url + "/app", {
      "Accept": "application/vnd.github+json",
      "Authorization": "Bearer " + finding["secret"]
    }); r.status == 200 && (r.json?.slug ?? "") != "" ? {
      "result": "valid",
      "metadata": {"slug": (r.json?.slug ?? ""), "name": (r.json?.name ?? ""), "html_url": (r.json?.html_url ?? ""), "external_url": (r.json?.external_url ?? "")}
    } : r.status in [401, 403] ? {
      "result": "invalid",
      "reason": "Unauthorized"
    } : validate.unknown(r))`

// Installation tokens are either the legacy 40-character form or
// ghs_<app id>_<JWT>. The JWT branch comes first so a 36-digit app id is not
// truncated by the legacy {36} alternative. Header and payload start with eyJ
// because they are base64url-encoded JSON objects.
const githubAppTokenRegex = `(?:ghs_[0-9]+_eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}|(?:ghu|ghs)_[0-9a-zA-Z]{36})`

// Split fixtures so the source never contains a contiguous ghs_<id>_<JWT>
// string. GitHub push protection treats that shape as a live installation token.
const (
	githubAppJWTHeader       = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9"
	githubAppJWTPayload      = "eyJhdWQiOiIxODQ3MjkiLCJjdHgiOiJyZXBvOmJldHRlcmxlYWtzL2JldHRlcmxlYWtzOnJlZjpyZWZzL2hlYWRzL21haW46d29ya2Zsb3c6Y2k6am9iOnNjYW46cnVuOjE4NDcyOTAwMTphdHRlbXB0OjE6c2hhOjljMWE0ZWZjYjJkMzgwYTdlNjUxZGY0YUZlZEU4ZDBCQmMzN0EwMmZEZUZiN2ZCRTk3OTI5NDJGY0JkQ2U5IiwiZXhwIjoxNzY3MjI1NjAwLCJpYXQiOjE3NjcyMjIwMDAsImlzcyI6ImdpdGh1YiIsImp0aSI6IjhmM2MxYTJiLTRkNWUtNjc4OS1hYmNkLWVmMDEyMzQ1Njc4OSIsInZlciI6M30"
	githubAppJWTPayloadShort = "eyJhdWQiOiI5OSIsImN0eCI6Im9yZzphY21lIiwiZXhwIjoxNzY3MjI1NjAwLCJpYXQiOjE3NjcyMjIwMDAsImlzcyI6ImdpdGh1YiIsImp0aSI6ImFhYWFhYWFhLWJiYmItY2NjYy1kZGRkLWVlZWVlZWVlZWVlZSIsInZlciI6M30"
	githubAppJWTSignature    = "CzBVep_E6Q4zWH2ix-wRNluApcrvFDleg6jN8hc8YYar0PUaP2SJrtP4HUJnjLHW-yBFao-02f4jSG2St9wBJg"
	githubAppJWTBody         = githubAppJWTHeader + "." + githubAppJWTPayload + "." + githubAppJWTSignature
	githubAppJWTBodyShort    = githubAppJWTHeader + "." + githubAppJWTPayloadShort + "." + githubAppJWTSignature
)

// Synthetic ghs_APPID_JWT fixture: ES256 header, GitHub-shaped claims, ~520 chars.
const githubAppInstallationJWT = "ghs_" + "184729_" + githubAppJWTBody

// Same JWT body with a shorter app id and payload, covering variable length.
const githubAppInstallationJWTShort = "ghs_" + "99_" + githubAppJWTBodyShort

// 36-digit app id: the legacy alternative would otherwise consume ghs_ plus 36 digits.
const githubAppInstallationJWTLongID = "ghs_" + "111111111111111111111111111111111111_" + githubAppJWTBody

var _ = rulebuilder.Add(config.Rule{
	ID:           "github-app-token",
	Confidence:   "high",
	Description:  "Identified a GitHub App Token, which may compromise GitHub application integrations and source code security.",
	Regex:        githubAppTokenRegex,
	Keywords:     []string{"ghu_", "ghs_"},
	ValidateExpr: githubAppTokenExpr,
	FilterExpr: `entropy(finding["secret"]) <= 3.0
|| ` + githubPathFilter,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `githubToken = "ghs_5fbbd6p84oe7ut4qrttebiwar77s63donnl8"`, "ghs_5fbbd6p84oe7ut4qrttebiwar77s63donnl8"),
		rulebuilder.Match("github assignment 2", `githubToken = "ghu_5fbbd6p84oe7ut4qrttebiwar77s63donnl8"`, "ghu_5fbbd6p84oe7ut4qrttebiwar77s63donnl8"),
		rulebuilder.Match("legacy url userinfo", "git fetch https://x-access-token:ghs_5fbbd6p84oe7ut4qrttebiwar77s63donnl8@github.com/betterleaks/betterleaks.git", "ghs_5fbbd6p84oe7ut4qrttebiwar77s63donnl8"),
		rulebuilder.Match("jwt format assignment", `githubToken = "`+githubAppInstallationJWT+`"`, githubAppInstallationJWT),
		rulebuilder.Match("jwt format url userinfo", "git fetch https://x-access-token:"+githubAppInstallationJWT+"@github.com/betterleaks/betterleaks.git", githubAppInstallationJWT),
		rulebuilder.Match("jwt format short", `GITHUB_TOKEN=`+githubAppInstallationJWTShort, githubAppInstallationJWTShort),
		rulebuilder.Match("jwt format 36-digit app id", githubAppInstallationJWTLongID, githubAppInstallationJWTLongID),
		rulebuilder.NoMatch("false positive 1", "ghu_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
		rulebuilder.NoMatch("false positive 2", "ghs_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
		rulebuilder.NoMatch("jwt placeholder", "ghs_"+"123456_"+"eyJxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.eyJxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
		rulebuilder.NoMatch("jwt missing signature", "ghs_"+"184729_"+githubAppJWTHeader+".eyJhdWQiOiIxODQ3MjkiLCJpc3MiOiJnaXRodWIifQ"),
		rulebuilder.NoMatch("jwt missing payload", "ghs_"+"184729_"+githubAppJWTHeader+"."+githubAppJWTSignature),
		rulebuilder.NoMatch("jwt non-numeric app id", "ghs_"+"abc123_"+githubAppJWTHeader+".eyJhdWQiOiIxODQ3MjkiLCJpc3MiOiJnaXRodWIifQ."+githubAppJWTSignature),
		rulebuilder.NoMatch("ghu jwt format", "ghu_"+"184729_"+githubAppJWTBody),
		rulebuilder.NoMatch("jwt standard base64", "ghs_"+"184729_"+githubAppJWTHeader+".eyJhdWQiOiIxODQ3MjkiLCJpc3MiOiJnaXRodWIifQ.abc+def/ghi+jklmnopqrstuvwxyz0123456789ABC"),
		rulebuilder.NoMatch("jwt too short segments", "ghs_"+"184729_"+"eyJhbGciOi.eyJhdWQiOi.shortsig"),
		rulebuilder.NoMatch("legacy too short", "ghs_5fbbd6p84oe7ut4qrttebiwar77s63donnl"),
		rulebuilder.NoMatch("jwt missing app id separator", "ghs_"+"99eyJhbGciOi.eyJhdWQiOiI5OSIsImlzcyI6ImdpdGh1YiJ9.CzBVep_E6Q4zWH2ix-wRNluApcrvFDleg6jN8hc8YYar0PUaP2SJrtP4HUJnjLHW"),
		rulebuilder.NoMatch("jwt empty app id", "ghs_"+"_eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiIxODQ3MjkiLCJpc3MiOiJnaXRodWIifQ."+githubAppJWTSignature),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:           "github-refresh-token",
	Confidence:   "high",
	Description:  "Detected a GitHub Refresh Token, which could allow prolonged unauthorized access to GitHub services.",
	Regex:        `ghr_[0-9a-zA-Z]{36}`,
	Keywords:     []string{"ghr_"},
	ValidateExpr: githubTokenExpr,
	RevokeExpr:   githubRevokeExpr,
	FilterExpr:   `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `githubToken = "ghr_5fbbd6p84oe7ut4qrttebiwar77s63donnl8"`, "ghr_5fbbd6p84oe7ut4qrttebiwar77s63donnl8"),
		rulebuilder.NoMatch("false positive 1", "ghr_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "github-app-client-id",
	Confidence:  "medium",
	Description: "Detected a GitHub Client ID, used to identify New GitHub OAuth or New/Legacy GitHub App integrations.",
	Regex:       rulebuilder.Token(`(?i)(?:Iv1\.[0-9a-f]{16}|[IO]v23[A-Za-z0-9]{16})`),
	Keywords:    []string{"iv1.", "iv23", "ov23"},
	SkipReport:  true,
	FilterExpr:  `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("shape 1", `github = "Iv1.CBA68C7Eaa57cFE2"`, `Iv1.CBA68C7Eaa57cFE2`),
		rulebuilder.MatchComponent("shape 2", `github = "Iv23CBA68C7Eaa57cFE2"`, `Iv23CBA68C7Eaa57cFE2`),
		rulebuilder.MatchComponent("shape 3", `github = "Ov23CBA68C7Eaa57cFE2"`, `Ov23CBA68C7Eaa57cFE2`),
		rulebuilder.NoMatchComponent("near miss 1", `github = "Iv1.1E911dc2BF4EdCe"`),
		rulebuilder.NoMatchComponent("near miss 2", `github = "Iv23.1E911dc2BF4EdCe"`),
		rulebuilder.NoMatchComponent("near miss 3", `github = "Ov231E911dc2BF4EdCe"`),
	},
})

func githubClientSecretValidateExpr(clientIDRule string) string {
	return fmt.Sprintf(`let base_url = env.getOrDefault("GITHUB_BASE_URL", "https://api.github.com");
let client_id = components[%q]?.secret ?? "";
let r = http.post(base_url + "/applications/" + client_id + "/token", {"Accept": "application/vnd.github+json", "Content-Type": "application/json", "Authorization": "Basic " + base64.encode(bytes(client_id + ":" + finding["secret"]))}, "{\"access_token\":\"gho_dummy000000000000000000000000000000\"}");
(r.status == 404 && r.json?.message == "Not Found" && string(r.json?.documentation_url ?? "") contains "oauth-applications#check-a-token") ? {"result": "valid"} :
(r.status == 401 && r.json?.message == "Bad credentials") ? {"result": "invalid"} :
validate.unknown(r)`, clientIDRule)
}

var _ = rulebuilder.Add(config.Rule{
	ID:           "github-app-client-secret",
	Confidence:   "medium",
	Description:  "Detected a GitHub Client Secret, which may compromise GitHub New OAuth or New/Legacy GitHub App integrations.",
	Regex:        rulebuilder.Assignment([]string{"(?:client)?[_.-]?(?:token|key|secret|password)"}, `[0-9a-fA-F]{40}`),
	Keywords:     []string{"iv1.", "iv23", "ov23"},
	Components:   []config.Component{{RuleID: "github-app-client-id", Optional: false, Within: "5L"}},
	ValidateExpr: githubClientSecretValidateExpr("github-app-client-id"),
	FilterExpr:   `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		{
			Name:   "shape 1",
			Input:  "github_client_secret = \"4aFedE8d0BBc37A02fDeFb7fBE9792942FcBdCe9\"\ngithub_client_id = \"Iv1.CBA68C7Eaa57cFE2\"",
			Expect: []config.ExpectedFinding{{Secret: "4aFedE8d0BBc37A02fDeFb7fBE9792942FcBdCe9", ComponentSets: []map[string]string{{"github-app-client-id": "Iv1.CBA68C7Eaa57cFE2"}}}},
		},
		{
			Name:   "modern id in GitHub client id field",
			Input:  "GH_CLIENT_ID = \"Iv23CBA68C7Eaa57cFE2\"\nclient_secret = \"4aFedE8d0BBc37A02fDeFb7fBE9792942FcBdCe9\"",
			Expect: []config.ExpectedFinding{{Secret: "4aFedE8d0BBc37A02fDeFb7fBE9792942FcBdCe9", ComponentSets: []map[string]string{{"github-app-client-id": "Iv23CBA68C7Eaa57cFE2"}}}},
		},
		rulebuilder.NoMatch("near miss 1", `client_secret = "4aFedE8d0BBc37A02fDeFb7fBE9792942FcBdCe9"`),
	},
})

const (
	githubLegacyOAuthIDRule = "github-legacy-oauth-client-id"
	githubProvider          = `(?:github|gh)`
	githubFieldPrefix       = `(?:[a-z0-9]+[_.-]+)*` + githubProvider + `[a-z0-9_.-]*`
	githubIDRoles           = `(?:client|id|app|key)`
	githubSecretRoles       = `(?:secret|token)`
	githubGenericID         = `client[_.-]*id`
	githubGenericSecret     = `client[_.-]*` + githubSecretRoles
	githubQualifiedID       = githubFieldPrefix + githubIDRoles + `[a-z0-9_.-]*`
	githubQualifiedSecret   = githubFieldPrefix + githubSecretRoles + `[a-z0-9_.-]*`
	githubOAuthContext      = `(?i)(?:\bgithub\.com/login/oauth/|(?:^|[^\w.-])(?:` + githubProvider + `|` + githubQualifiedID + `|` + githubQualifiedSecret + `)(?:$|[^\w.-]))`
	githubOAuthAssignmentOp = `(?:\?=|:{1,3}=|=>|\|\||[=:>,])`
)

// Generic fields need provider context within 300 bytes of their assignment.
// Qualified fields already carry that context in their name.
func githubOAuthContextFilter(genericField string) string {
	return `matchesAny(finding["match"], [` + "`(?i)^[^\\w]?" + genericField + `["'\x60]?[ \t]*` + githubOAuthAssignmentOp + "`" + `]) && (
  let raw = finding["fragment_raw"];
  let nearby = raw[max(finding["match_start_idx"] - 300, 0):min(finding["match_end_idx"] + 300, len(raw))];
  !matchesAny(nearby, [` + "`" + githubOAuthContext + "`" + `])
)`
}

// Legacy OAuth values are plain hex, so match the whole field name and require
// quoted values to end immediately after the hex. The scanner extracts the
// first participating value capture.
func githubLegacyOAuthAssignment(fields, value string) string {
	value = `(` + value + `)`
	return `(?im)(?:^|[^\w.\-\r\n])(?:` + fields + `)["'\x60]?[ \t]*` + githubOAuthAssignmentOp + `[ \t]*` +
		`(?:` + rulebuilder.PythonBytesPrefix + `?(?:"{3}` + value + `"{3}|'{3}` + value + `'{3}|"` + value + `"|'` + value + `')|\x60` + value + `\x60|` + value + `(?:[\s,;)}\]]|$))`
}

var _ = rulebuilder.Add(config.Rule{
	ID:          githubLegacyOAuthIDRule,
	Confidence:  "medium",
	Description: "Detected a legacy GitHub OAuth app client ID.",
	Regex:       githubLegacyOAuthAssignment(githubQualifiedID+`|`+githubGenericID, `[0-9a-f]{20}`),
	Keywords:    []string{"github"},
	SkipReport:  true,
	FilterExpr:  githubOAuthContextFilter(githubGenericID),
	Tests: []config.RuleTest{
		rulebuilder.NoMatchComponent("longer hex value", `GITHUB_ID = 9c1a4efcb2d380a7e651df`),
		rulebuilder.NoMatchComponent("shorter hex value", `GITHUB_ID = 9c1a4efcb2d380a7e65`),
		rulebuilder.NoMatchComponent("modern id", `GITHUB_ID = Iv23CBA68C7Eaa57cFE2`),
		rulebuilder.NoMatchComponent("embedded short keyword", `searchid = 9c1a4efcb2d380a7e651`),
		rulebuilder.NoMatchComponent("unrelated field", `GH_VERSION = 9c1a4efcb2d380a7e651`),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:           "github-legacy-oauth-client-secret",
	Confidence:   "medium",
	Description:  "Detected a legacy GitHub OAuth app client secret paired with a nearby client ID.",
	Regex:        githubLegacyOAuthAssignment(githubQualifiedSecret+`|`+githubGenericSecret, `[0-9a-f]{40}`),
	Keywords:     []string{"github"},
	FilterExpr:   githubOAuthContextFilter(githubGenericSecret),
	Components:   []config.Component{{RuleID: githubLegacyOAuthIDRule, Optional: false, Within: "5L"}},
	ValidateExpr: githubClientSecretValidateExpr(githubLegacyOAuthIDRule),
	Tests:        githubLegacyOAuthTests(),
})

func githubLegacyOAuthTests() []config.RuleTest {
	const (
		id         = "9c1a4efcb2d380a7e651"
		otherID    = "ae738d59bf24c6081e7a"
		secret     = "e508db37ac14f6b290ed718ca025f4b3786c9dea"
		idLine     = `GITHUB_APP2_KEY = "` + id + `"`
		secretLine = `GITHUB_APP2_SECRET = "` + secret + `"`
	)
	// Each pair test expects one secret finding. Each supplied client ID must
	// appear in its own component set on that finding.
	pair := func(name, input string, ids ...string) config.RuleTest {
		finding := config.ExpectedFinding{Secret: secret}
		for _, id := range ids {
			finding.ComponentSets = append(finding.ComponentSets, map[string]string{githubLegacyOAuthIDRule: id})
		}
		return config.RuleTest{Name: name, Input: input, Expect: []config.ExpectedFinding{finding}}
	}

	// These cases exercise same-line and multi-line pairing and provider context
	// for generic fields.
	tests := []config.RuleTest{
		pair("same-line JSON", `{"GITHUB_APP_KEY":"`+id+`","clientSecret":"`+secret+`"}`, id),
		pair("numbered app within four lines", idLine+"\n\n\n\n"+secretLine, id),
		// Proximity allows both IDs when numbered slots are adjacent.
		pair("adjacent numbered app candidates", `GITHUB_APP_KEY = `+otherID+"\n"+idLine+"\n"+secretLine, id, otherID),
		pair("generic fields under GitHub provider", "github:\n  client_id: "+id+"\n  client_secret: "+secret, id),
		pair("generic fields in GitHub JSON block", `{"github":{"client_id":"`+id+`","client_secret":"`+secret+`"}}`, id),
		pair("generic fields before GitHub OAuth URL", "client_secret = "+secret+"\nclient_id = "+id+"\nurl = https://github.com/login/oauth/authorize", id),
		pair("Makefile conditional assignment", "GITHUB_CLIENT_ID = "+id+"\nGITHUB_CLIENT_SECRET ?= "+secret, id),
		pair("Makefile generic fields with provider context", "# GitHub\nclient_id ::= "+id+"\nclient_secret ?= "+secret, id),
		pair("Python byte strings", `GITHUB_CLIENT_ID = b"`+id+"\"\nGITHUB_CLIENT_SECRET = rb'"+secret+"'", id),
		pair("Python triple-quoted byte strings", `GITHUB_CLIENT_ID = b"""`+id+"\"\"\"\nGITHUB_CLIENT_SECRET = rb'''"+secret+"'''", id),
	}
	for _, example := range []struct{ name, input string }{
		{"id alone", idLine},
		{"secret alone", secretLine},
		{"outside window", secretLine + "\n\n\n\n\n" + idLine},
		{"bare hex", idLine + "\n" + secret},
		{"commit SHA", idLine + "\nGITHUB_SHA = " + secret},
		{"secret-like SHA field", idLine + "\nclient_secret_sha = " + secret},
		{"unrelated secret field", idLine + "\nother-client_secret = " + secret},
		{"longer hex secret", idLine + "\nclient_secret = " + secret + "f"},
		{"shorter hex secret", idLine + "\nclient_secret = " + secret[:39]},
		{"hex prefix of quoted value", idLine + `
client_secret = "` + secret + ` extra"`},
		{"embedded short anchor", "searchid = " + id + "\nclient_secret = " + secret},
		// A repository link does not identify the OAuth provider. A standalone
		// GitHub mention or a github.com/login/oauth/ URL does count as context.
		{"generic fields without provider marker", "# See https://github.com/example/project\nclient_id = " + id + "\nclient_secret = " + secret},
		{"embedded gh is not a provider marker", "# search history\nclient_id = " + id + "\nclient_secret = " + secret},
		{"Makefile generic secret outside provider context", idLine + "\n# " + strings.Repeat("x", 301) + "\nclient_secret ?= " + secret},
		{"short provider names do not trigger scanning", "GH_ID = " + id + "\nGH_TOKEN = " + secret},
		{"short provider hint does not trigger scanning", "# gh\nclient-id = " + id + "\nclient.secret = " + secret},
		{"generic id too far from provider", "github:\n# " + strings.Repeat("x", 301) + "\nclient_id = " + id + "\nclient_secret = " + secret},
		{"generic secret too far from provider", idLine + "\n# " + strings.Repeat("x", 301) + "\nclient_secret = " + secret},
		{"21 character generic client id", "github:\n  client_id: " + id + "f\n  client_secret: " + secret},
		{"21 character GitHub-qualified id", `githubclient_id = "` + id + `f"` + "\nclient_secret = " + secret},
		{"modern id with legacy keyword", "GITHUB_CLIENT_ID = Iv23CBA68C7Eaa57cFE2\nclient_secret = " + secret},
	} {
		tests = append(tests, rulebuilder.NoMatch(example.name, example.input))
	}
	// Each row is an ID field, a secret field, and any nearby provider hint.
	for _, fields := range []struct{ id, secret, context string }{
		{"GITHUB_APP_KEY", "GITHUB_SECRET", ""},
		{"GITHUB_APP2_KEY", "GITHUB_APP2_SECRET", ""},
		{"GitHubApp2Key", "GitHubApp2Secret", ""},
		{"GITHUB_ID", "client_secret", ""},
		{"GitHubID", "clientSecret", ""},
		{"github_client_id", "client_token", ""},
		{"githubClientID", "clientToken", ""},
		{"GH_APP_2_KEY", "GH_APP_2_TOKEN", "# GitHub\n"},
		{"GHAppKey", "GitHubAppSecret", ""},
		{"GITHUB_ID", "gh_token", ""},
		{"GHID", "ghSecret", "# GitHub\n"},
		{"GH_CLIENT-ID", "GH_CLIENT-TOKEN", "# GitHub\n"},
		{"ghClientID", "GitHubClientSecret", ""},
		{"GITHUB_APP1234_KEY", "GITHUB_APP1234_SECRET", ""},
		{"GitHubAppBlue42Key", "GitHubAppBlue42Token", ""},
		{"GITHUB-APP3-KEY", "GITHUB-APP3-SECRET", ""},
		{"GITHUB-ID", "GITHUB-TOKEN", ""},
		{"GitHub_ID_HASH", "GitHub_APP_TOKEN", ""},
		{"MY_GITHUB_CLIENT_ID", "MY_GITHUB_CLIENT_SECRET", ""},
		{"githubClientIdentifier", "githubClientSecret", ""},
		{"github_client__id", "github_client__secret", ""},
		{"GH_APP_PUBLIC_KEY", "GH_APP_PRIVATE_TOKEN", "# GitHub\n"},
		{"GH_APP_2__KEY", "GH_APP_2__TOKEN", "# GitHub\n"},
		{"new_github_app_id", "new_github_app_token", ""},
		{"ghClientPublicKey", "ghClientPrivateSecret", "# GitHub\n"},
		{"clientId", "clientToken", "# GitHub\n"},
		{"client-id", "client.secret", "# gh\n# See https://github.com/example/project\n"},
		{"client__id", "client__secret", "# github\n"},
		{"client_id", "ghClientToken", "# See https://github.com/example/project\n"},
	} {
		idAssignment := fields.id + ` = "` + id + `"`
		secretAssignment := fields.secret + ` = "` + secret + `"`
		tests = append(tests,
			pair(fields.id+" before "+fields.secret, fields.context+idAssignment+"\n"+secretAssignment, id),
			pair(fields.id+" after "+fields.secret, fields.context+secretAssignment+"\n"+idAssignment, id),
		)
	}
	return tests
}
