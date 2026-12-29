package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const cloudflareAPITokenValidateExpr = `let account_token = finding["secret"] startsWith "cfat_";
let account_id = components["cloudflare-account-id.1"]?.secret ?? "";
account_token && account_id == "" ? {
  "result": "needs_validation",
  "reason": "Cloudflare account token verification requires an account ID"
} : (
  let r = http.get("https://api.cloudflare.com/client/v4" + (account_token ? "/accounts/" + account_id : "/user") + "/tokens/verify", {
    "Accept": "application/json",
    "Authorization": "Bearer " + finding["secret"]
  });
  let provider_result = r.json?.result ?? {};
  let token_status = provider_result["status"] ?? "";
  r.status == 200 && (r.json?.success ?? false) && token_status == "active" && (provider_result["id"] ?? "") != "" ? {
    "result": "valid",
    "analysis": {
      "token_id": provider_result["id"] ?? "",
      "token_type": account_token ? "account" : "user",
      "account_id": account_id,
      "not_before": provider_result["not_before"] ?? "",
      "expires_on": provider_result["expires_on"] ?? ""
    }
  } : r.status == 200 && token_status in ["disabled", "expired"] ? {
    "result": "revoked",
    "reason": token_status == "expired" ? "Token expired" : "Token disabled"
  } : r.status in [401, 403] ? {
    "result": "invalid",
    "reason": "Unauthorized"
  } : validate.unknown(r)
)`

// Token details expose the allowed policy names when the credential can read
// its own token record. Unknown names remain metadata and grant no capability.
// https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/get/
// https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/methods/get/
const cloudflareAPITokenAnalyzeExpr = `let input = validation.analysis;
let token_id = input["token_id"] ?? "";
let token_type = input["token_type"] ?? "user";
let account_id = input["account_id"] ?? "";
let details_prefix = token_type == "account" ? "/accounts/" + account_id : "/user";
let details = http.get("https://api.cloudflare.com/client/v4" + details_prefix + "/tokens/" + token_id, {
  "Accept": "application/json",
  "Authorization": "Bearer " + finding["secret"]
});
let details_ok = details.status == 200 && (details.json?.success ?? false);
let token = details_ok ? (details.json?.result ?? {}) : {};
let policies = token["policies"] ?? [];
let permission_groups = flatten(map(policies, {#.effect == "allow" ? (#.permission_groups ?? []) : []}));
let permissions = map(permission_groups, {#.name ?? ""});
let can_crud = matchesAny(permissions, ["(?: Write| Edit)$"]);
let can_write = can_crud || matchesAny(permissions, ["(?: Revoke| Send)$", "^Cache Purge$"]);
{
  "identity": token_type == "account" && account_id != "" ? {
    "account": {"id": account_id}
  } : {},
  "metadata": {
    "notes": !details_ok ? ["Cloudflare token policy details could not be retrieved"] : [],
    "token_id": token_id,
    "token_type": token_type,
    "token_name": token["name"] ?? "",
    "permissions": permissions,
    "policy_count": len(policies),
    "not_before": input["not_before"] ?? "",
    "expires_on": input["expires_on"] ?? ""
  },
  "capabilities": analysis.capabilities({
    "read": can_crud || matchesAny(permissions, [" Read$"]),
    "write": can_write,
    "create_credentials": matchesAny(permissions, [
      "^(?:Account )?API Tokens (?:Write|Edit)$",
      "^Access: (?:Keys|Service Tokens) (?:Write|Edit)$"
    ]),
    "manage_users": matchesAny(permissions, [
      "^(?:User )?Memberships (?:Write|Edit)$",
      "^Account Settings (?:Write|Edit)$"
    ])
  })
}`

var cloudflareIdentifiers = []string{"cloudflare"}

// R2 S3 credentials are signed with SigV4 against the account's endpoint.
// ListBuckets needs an account-scoped (Admin) token; a bucket-scoped token
// authenticates but is denied, which still proves the key pair is live.
// https://developers.cloudflare.com/r2/api/tokens/
// https://developers.cloudflare.com/r2/api/s3/api/
const cloudflareR2ValidateExpr = `let secret = components["cloudflare-r2-secret-access-key"]?.secret ?? "";
let account = components["cloudflare-r2-endpoint"]?.secret ?? (components["cloudflare-account-id.1"]?.secret ?? "");
secret == "" ? {
  "result": "needs_validation",
  "reason": "R2 validation needs the secret access key set beside the access key ID"
} : account == "" ? {
  "result": "needs_validation",
  "reason": "R2 validation needs the Cloudflare account ID or R2 endpoint set beside the access key ID"
} : (
  let r = cloudflare.validateR2(finding["secret"], secret, account);
  r.status == 200 ? {
    "result": "valid",
    "analysis": {"account_id": r.account_id, "can_list_buckets": true, "buckets": r.buckets ?? []}
  } : r.status == 403 && r.error_code == "AccessDenied" ? {
    "result": "valid",
    "analysis": {"account_id": r.account_id, "can_list_buckets": false, "buckets": []}
  } : r.status in [401, 403] && r.error_code in ["InvalidAccessKeyId", "SignatureDoesNotMatch", "Unauthorized"] ? {
    "result": "invalid",
    "metadata": {"error_code": r.error_code, "error_message": r.error_message}
  } : r.status == 400 && r.error_code == "invalid_r2_account" ? {
    "result": "needs_validation",
    "reason": "R2 validation needs a Cloudflare account ID or *.r2.cloudflarestorage.com endpoint"
  } : r.status == 0 && (r.error_message ?? "") != "" ? {
    "result": "unknown",
    "reason": r.error_message
  } : validate.unknown(r)
)`

// Analysis reuses the ListBuckets response and makes no further requests.
const cloudflareR2AnalyzeExpr = `let input = validation.analysis ?? {};
let can_list = input["can_list_buckets"] ?? false;
{
  "identity": {"account": {"id": input["account_id"] ?? ""}},
  "capabilities": can_list ? ["read"] : [],
  "metadata": {
    "buckets": input["buckets"] ?? [],
    "notes": can_list ? [] : ["R2 credentials authenticated but cannot list buckets; they are likely scoped to specific buckets"]
  }
}`

// r2Keywords cover R2_* variables, r2: and [r2] sections, and Cloudflare-named
// settings and endpoints. The config generator does not escape quotes, so a
// JSON "r2" key is only covered when another keyword appears.
var r2Keywords = []string{"r2_", "r2-", "r2:", "r2.", "r2]", "cloudflare"}

var _ = rulebuilder.Add(config.Rule{
	ID:          "cloudflare-account-id.1",
	Confidence:  "high",
	Description: "Detected a Cloudflare account ID, used as a component of Cloudflare API key validation.",
	Regex:       rulebuilder.Assignment([]string{`account[_. -]*id`}, `[a-f0-9]{32}`),
	Keywords:    []string{"account_id", "account-id", "account id", "accountid"},
	SkipReport:  true,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("true positive 1", "account_id=00000000000000000000000000000000", "00000000000000000000000000000000"),
		rulebuilder.MatchComponent("true positive 2", "CLOUDFLARE_ACCOUNT_ID=11111111111111111111111111111111", "11111111111111111111111111111111"),
		rulebuilder.MatchComponent("true positive 3", `accountId: "22222222222222222222222222222222"`, "22222222222222222222222222222222"),
		rulebuilder.NoMatchComponent("false positive 1", "cloudflare_access_key_id=33333333333333333333333333333333"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "cloudflare-global-api-key",
	Confidence:  "high",
	Description: "Detected a Cloudflare Global API Key, potentially compromising cloud application deployments and operational security.",
	Regex: rulebuilder.ProviderAssignment(
		cloudflareIdentifiers,
		`(?i)[a-f0-9]{37}`,
		rulebuilder.WithAssignmentAliases("cf api key", "x auth key", "cloudflare:api key"),
	),
	Keywords:   []string{"cloudflare", "cf_api_key", "cf-api-key", "x-auth-key"},
	FilterExpr: `entropy(finding["secret"]) < 3.3 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("legacy CF_ env var", "CF_API_KEY=d3d1443e0adc9c24564c6c5676d679d47e2ca", "d3d1443e0adc9c24564c6c5676d679d47e2ca"),
		{
			Name:  "auth header with email",
			Input: `curl -H "X-Auth-Email: ops@acme.io" -H "X-Auth-Key: d3d1443e0adc9c24564c6c5676d679d47e2ca"`,
			Expect: []config.ExpectedFinding{
				{Secret: "d3d1443e0adc9c24564c6c5676d679d47e2ca", ComponentSets: []map[string]string{{"cloudflare-account-email": "ops@acme.io"}}},
			},
		},
		{
			Name:  "TypeScript SDK with email",
			Input: `new Cloudflare({ apiEmail: 'ops@acme.io', apiKey: 'd3d1443e0adc9c24564c6c5676d679d47e2ca' })`,
			Expect: []config.ExpectedFinding{
				{Secret: "d3d1443e0adc9c24564c6c5676d679d47e2ca", ComponentSets: []map[string]string{{"cloudflare-account-email": "ops@acme.io"}}},
			},
		},
		{
			Name:  "Python SDK with email",
			Input: `client = Cloudflare(api_email="ops@acme.io", api_key="d3d1443e0adc9c24564c6c5676d679d47e2ca")`,
			Expect: []config.ExpectedFinding{
				{Secret: "d3d1443e0adc9c24564c6c5676d679d47e2ca", ComponentSets: []map[string]string{{"cloudflare-account-email": "ops@acme.io"}}},
			},
		},
		{
			Name:  "Terraform provider with email",
			Input: "provider \"cloudflare\" {\n  api_email = \"ops@acme.io\"\n  api_key   = \"d3d1443e0adc9c24564c6c5676d679d47e2ca\"\n}",
			Expect: []config.ExpectedFinding{
				{Secret: "d3d1443e0adc9c24564c6c5676d679d47e2ca", ComponentSets: []map[string]string{{"cloudflare-account-email": "ops@acme.io"}}},
			},
		},
		rulebuilder.Match("Pulumi stack config", "cloudflare:apiKey: d3d1443e0adc9c24564c6c5676d679d47e2ca", "d3d1443e0adc9c24564c6c5676d679d47e2ca"),
		{
			Name:  "YAML block with email",
			Input: "cloudflare:\n  email: ops@acme.io\n  api_key: d3d1443e0adc9c24564c6c5676d679d47e2ca\n",
			Expect: []config.ExpectedFinding{
				{Secret: "d3d1443e0adc9c24564c6c5676d679d47e2ca", ComponentSets: []map[string]string{{"cloudflare-account-email": "ops@acme.io"}}},
			},
		},
		rulebuilder.NoMatch("header too long", `-H "X-Auth-Key: d3d1443e0adc9c24564c6c5676d679d47e2ca0"`),
		rulebuilder.NoMatch("non-hex value", "CF_API_KEY=z3d1443e0adc9c24564c6c5676d679d47e2ca"),
		rulebuilder.NoMatch("other provider's key", "SENDGRID_API_KEY=d3d1443e0adc9c24564c6c5676d679d47e2ca"),
		rulebuilder.Match("assignment", `cloudflareToken = "1f7b169c846f218ab552fa82fbf86758bf5c9"`, "1f7b169c846f218ab552fa82fbf86758bf5c9"),
		rulebuilder.Match("true positive 1", `cloudflare_global_api_key = "d3d1443e0adc9c24564c6c5676d679d47e2ca"`, "d3d1443e0adc9c24564c6c5676d679d47e2ca"),
		rulebuilder.Match("true positive 2", "CLOUDFLARE_GLOBAL_API_KEY: 674538c7ecac77d064958a04a83d9e9db068c", "674538c7ecac77d064958a04a83d9e9db068c"),
		rulebuilder.Match("true positive 3", `cloudflare: "0574b9f43978174cc2cb9a1068681225433c4"`, "0574b9f43978174cc2cb9a1068681225433c4"),
		rulebuilder.NoMatch("false positive 1", `cloudflare_api_key = "Bu0rrK-lerk6y0Suqo1qSqlDDajOk61wZchCkje4"`),
		rulebuilder.NoMatch("false positive 2", "CLOUDFLARE_API_KEY: 5oK0U90ME14yU6CVxV90crvfqVlNH2wRKBwcLWDc"),
		rulebuilder.NoMatch("false positive 3", `cloudflare: "oj9Yoyq0zmOyWmPPob1aoY5YSNNuJ0fbZSOURBlX"`),
		rulebuilder.NoMatch("false positive 4", "CLOUDFLARE_ORIGIN_CA: v1.0-aaa334dc886f30631ba0a610-0d98ef66290d7e50aac7c27b5986c99e6f3f1084c881d8ac0eae5de1d1aa0644076ff57022069b3237d19afe60ad045f207ef2b16387ee37b749441b2ae2e9ebe5b4606e846475d4a5"),
		rulebuilder.NoMatch("false positive 5", "CLOUDFLARE_ORIGIN_CA: v1.0-15d20c7fccb4234ac5cdd756-d5c2630d1b606535cf9320ae7456b090e0896cec64169a92fae4e931ab0f72f111b2e4ffed5b2bb40f6fba6b2214df23b188a23693d59ce3fb0d28f7e89a2206d98271b002dac695ed"),
	},
	ValidateExpr: `(components["cloudflare-account-email"]?.secret ?? "") == "" ? {"result": "needs_validation", "reason": "validation needs the cloudflare-account-email value set beside the key"} : (
let r = http.get("https://api.cloudflare.com/client/v4/user", {"X-Auth-Key": finding["secret"], "X-Auth-Email": (components["cloudflare-account-email"]?.secret ?? "")});
(r.status in [200]) ? {
  "result": "valid",
  "analysis": {
    "id": reduce(["result", "id"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "email": reduce(["result", "email"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "username": reduce(["result", "username"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json)
  }
} :
(r.status in [400, 401, 403]) ? {"result": "invalid"} :
validate.unknown(r)
)`,
	AnalyzeExpr: `let input = validation.analysis ?? {};
{
  "identity": {
    "id": type(input["id"]) == "string" ? input["id"] : type(input["id"]) in ["int", "float"] ? toJSON(input["id"]) : "",
    "username": type(input["username"]) == "string" ? input["username"] : "",
    "email": type(input["email"]) == "string" ? input["email"] : ""
  }
}`,
	Components: []config.Component{{RuleID: "cloudflare-account-email", Optional: true, Within: "5L"}},
})

var _ = rulebuilder.Add(config.Rule{
	ID:           "cloudflare-api-key.1",
	Confidence:   "high",
	Description:  "Detected a Cloudflare API key version 1 (legacy format), potentially compromising cloud application deployments and operational security.",
	Regex:        rulebuilder.ProviderAssignment(cloudflareIdentifiers, `(?i)[a-z0-9_-]{40}`),
	Keywords:     cloudflareIdentifiers,
	ValidateExpr: cloudflareAPITokenValidateExpr,
	AnalyzeExpr:  cloudflareAPITokenAnalyzeExpr,
	FilterExpr:   `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `cloudflareToken = "4v8l67z---wfu0y1vd_3l1cmfzxoud8et6xy88z3"`, "4v8l67z---wfu0y1vd_3l1cmfzxoud8et6xy88z3"),
		rulebuilder.Match("legacy token in Python SDK", `Cloudflare(api_token="4v8l67z---wfu0y1vd_3l1cmfzxoud8et6xy88z3")`, "4v8l67z---wfu0y1vd_3l1cmfzxoud8et6xy88z3"),
		rulebuilder.Match("true positive 1", `cloudflare_api_key = "Bu0rrK-lerk6y0Suqo1qSqlDDajOk61wZchCkje4"`, "Bu0rrK-lerk6y0Suqo1qSqlDDajOk61wZchCkje4"),
		rulebuilder.Match("true positive 2", "CLOUDFLARE_API_KEY: 5oK0U90ME14yU6CVxV90crvfqVlNH2wRKBwcLWDc", "5oK0U90ME14yU6CVxV90crvfqVlNH2wRKBwcLWDc"),
		rulebuilder.Match("true positive 3", `cloudflare: "oj9Yoyq0zmOyWmPPob1aoY5YSNNuJ0fbZSOURBlX"`, "oj9Yoyq0zmOyWmPPob1aoY5YSNNuJ0fbZSOURBlX"),
		rulebuilder.NoMatch("false positive 1", `cloudflare_global_api_key = "d3d1443e0adc9c24564c6c5676d679d47e2ca"`),
		rulebuilder.NoMatch("false positive 2", "CLOUDFLARE_GLOBAL_API_KEY: 674538c7ecac77d064958a04a83d9e9db068c"),
		rulebuilder.NoMatch("false positive 3", `cloudflare: "0574b9f43978174cc2cb9a1068681225433c4"`),
		rulebuilder.NoMatch("false positive 4", "CLOUDFLARE_ORIGIN_CA: v1.0-aaa334dc886f30631ba0a610-0d98ef66290d7e50aac7c27b5986c99e6f3f1084c881d8ac0eae5de1d1aa0644076ff57022069b3237d19afe60ad045f207ef2b16387ee37b749441b2ae2e9ebe5b4606e846475d4a5"),
		rulebuilder.NoMatch("false positive 5", "CLOUDFLARE_ORIGIN_CA: v1.0-15d20c7fccb4234ac5cdd756-d5c2630d1b606535cf9320ae7456b090e0896cec64169a92fae4e931ab0f72f111b2e4ffed5b2bb40f6fba6b2214df23b188a23693d59ce3fb0d28f7e89a2206d98271b002dac695ed"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "cloudflare-api-key.2",
	Confidence:  "high",
	Description: "Detected a Cloudflare API key version 2 (cfut/cfat format), potentially granting access to Cloudflare account and service resources.",
	Regex:       rulebuilder.Token(`cf[ua]t_[A-Za-z0-9]{40}[a-f0-9]{8}`),
	Keywords:    []string{"cfut_", "cfat_"},
	Components: []config.Component{
		{RuleID: "cloudflare-account-id.1", Optional: true, Within: "5L"},
	},
	ValidateExpr: cloudflareAPITokenValidateExpr,
	AnalyzeExpr:  cloudflareAPITokenAnalyzeExpr,
	FilterExpr:   `entropy(finding["secret"]) < 3.0 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("bare secret", "cfut_5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7li1f7b169c", "cfut_5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7li1f7b169c"),
		rulebuilder.Match("bare secret 2", "cfat_5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7li1f7b169c", "cfat_5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7li1f7b169c"),
		rulebuilder.NoMatch("false positive 1", "cfut_5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7l1f7b169c"),
		rulebuilder.NoMatch("false positive 2", "cfat_5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7liFDFFBABC"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	Description: "Detected a Cloudflare Origin CA Key, potentially compromising cloud application deployments and operational security.",
	ID:          "cloudflare-origin-ca-key",
	Confidence:  "high",
	Regex:       rulebuilder.Token(`v1\.0-[a-f0-9]{24}-[a-f0-9]{146}`),
	Keywords:    []string{"cloudflare", "v1.0-"},
	FilterExpr:  `entropy(finding["secret"]) < 3.3 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `cloudflareToken = "v1.0-aaa334dc886f30631ba0a610-0d98ef66290d7e50aac7c27b5986c99e6f3f1084c881d8ac0eae5de1d1aa0644076ff57022069b3237d19afe60ad045f207ef2b16387ee37b749441b2ae2e9ebe5b4606e846475d4a5"`, "v1.0-aaa334dc886f30631ba0a610-0d98ef66290d7e50aac7c27b5986c99e6f3f1084c881d8ac0eae5de1d1aa0644076ff57022069b3237d19afe60ad045f207ef2b16387ee37b749441b2ae2e9ebe5b4606e846475d4a5"),
		rulebuilder.Match("true positive 1", "CLOUDFLARE_ORIGIN_CA: v1.0-aaa334dc886f30631ba0a610-0d98ef66290d7e50aac7c27b5986c99e6f3f1084c881d8ac0eae5de1d1aa0644076ff57022069b3237d19afe60ad045f207ef2b16387ee37b749441b2ae2e9ebe5b4606e846475d4a5", "v1.0-aaa334dc886f30631ba0a610-0d98ef66290d7e50aac7c27b5986c99e6f3f1084c881d8ac0eae5de1d1aa0644076ff57022069b3237d19afe60ad045f207ef2b16387ee37b749441b2ae2e9ebe5b4606e846475d4a5"),
		rulebuilder.Match("true positive 2", "CLOUDFLARE_ORIGIN_CA: v1.0-15d20c7fccb4234ac5cdd756-d5c2630d1b606535cf9320ae7456b090e0896cec64169a92fae4e931ab0f72f111b2e4ffed5b2bb40f6fba6b2214df23b188a23693d59ce3fb0d28f7e89a2206d98271b002dac695ed", "v1.0-15d20c7fccb4234ac5cdd756-d5c2630d1b606535cf9320ae7456b090e0896cec64169a92fae4e931ab0f72f111b2e4ffed5b2bb40f6fba6b2214df23b188a23693d59ce3fb0d28f7e89a2206d98271b002dac695ed"),
		rulebuilder.NoMatch("false positive 1", `cloudflare_global_api_key = "d3d1443e0adc9c24564c6c5676d679d47e2ca"`),
		rulebuilder.NoMatch("false positive 2", "CLOUDFLARE_GLOBAL_API_KEY: 674538c7ecac77d064958a04a83d9e9db068c"),
		rulebuilder.NoMatch("false positive 3", `cloudflare: "0574b9f43978174cc2cb9a1068681225433c4"`),
		rulebuilder.NoMatch("false positive 4", `cloudflare_api_key = "Bu0rrK-lerk6y0Suqo1qSqlDDajOk61wZchCkje4"`),
		rulebuilder.NoMatch("false positive 5", "CLOUDFLARE_API_KEY: 5oK0U90ME14yU6CVxV90crvfqVlNH2wRKBwcLWDc"),
		rulebuilder.NoMatch("false positive 6", `cloudflare: "oj9Yoyq0zmOyWmPPob1aoY5YSNNuJ0fbZSOURBlX"`),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "cloudflare-account-email",
	Confidence:  "high",
	Description: "Cloudflare account email address companion for Global API Key validation",
	Regex: rulebuilder.ProviderAssignment(
		cloudflareIdentifiers,
		`(?i)[a-z0-9._%+-]{1,64}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]{2,24}`,
		rulebuilder.WithFields("email", "api email", "auth email"),
		rulebuilder.WithAssignmentAliases("cf api email", "cf email", "cf auth email", "x auth email"),
	),
	Keywords:   []string{"cloudflare", "cf_api_email", "cf_email", "cf_auth_email", "x-auth-email"},
	SkipReport: true,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("env var", "CLOUDFLARE_EMAIL=dev.ops+cf@acme-corp.co.uk", "dev.ops+cf@acme-corp.co.uk"),
		rulebuilder.MatchComponent("api email env var", `CLOUDFLARE_API_EMAIL="ops@acme.io"`, "ops@acme.io"),
		rulebuilder.MatchComponent("legacy CF_ env var", "CF_API_EMAIL=ops@acme.io", "ops@acme.io"),
		rulebuilder.MatchComponent("wrangler v1 env var", "CF_EMAIL=ops@acme.io wrangler publish", "ops@acme.io"),
		rulebuilder.MatchComponent("auth header", `curl -H "X-Auth-Email: ops@acme.io" -H "X-Auth-Key: $KEY"`, "ops@acme.io"),
		rulebuilder.MatchComponent("TypeScript SDK", `new Cloudflare({ apiEmail: 'ops@acme.io', apiKey: key })`, "ops@acme.io"),
		rulebuilder.MatchComponent("Python SDK", `client = Cloudflare(api_email="ops@acme.io", api_key=key)`, "ops@acme.io"),
		rulebuilder.MatchComponent("Terraform provider", "provider \"cloudflare\" {\n  api_key   = var.key\n  api_email = \"ops@acme.io\"\n}", "ops@acme.io"),
		rulebuilder.MatchComponent("Terraform provider legacy field", "provider \"cloudflare\" {\n  email = \"ops@acme.io\"\n}", "ops@acme.io"),
		rulebuilder.MatchComponent("Pulumi stack config", "cloudflare:email: ops@acme.io", "ops@acme.io"),
		rulebuilder.MatchComponent("YAML block", "cloudflare:\n  email: ops@acme.io\n", "ops@acme.io"),
		rulebuilder.NoMatchComponent("unrelated email field", "SUPPORT_EMAIL=ops@acme.io"),
		rulebuilder.NoMatchComponent("other field in Cloudflare scope", `Cloudflare(api_email=email, contact="ops@acme.io")`),
		rulebuilder.NoMatchComponent("not an email", "CLOUDFLARE_EMAIL=${CF_EMAIL}"),
		rulebuilder.NoMatchComponent("missing TLD", "CLOUDFLARE_EMAIL=ops@localhost"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "cloudflare-global-api-key-prefixed",
	Confidence:  "high",
	Description: "Detected a Cloudflare Global API Key, potentially compromising cloud application deployments and operational security.",
	Regex:       rulebuilder.Token(`cfk_[A-Za-z0-9]{48}`),
	Keywords:    []string{"cfk_"},
	Components:  []config.Component{{RuleID: "cloudflare-account-email", Optional: true, Within: "5L"}},
	ValidateExpr: `(components["cloudflare-account-email"]?.secret ?? "") == "" ? {"result": "needs_validation", "reason": "validation needs the cloudflare-account-email value set beside the key"} : (
let r = http.get("https://api.cloudflare.com/client/v4/user", {"X-Auth-Key": finding["secret"], "X-Auth-Email": (components["cloudflare-account-email"]?.secret ?? "")});
(r.status in [200]) ? {
  "result": "valid",
  "analysis": {
    "id": reduce(["result", "id"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "email": reduce(["result", "email"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "username": reduce(["result", "username"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json)
  }
} :
(r.status in [400, 401, 403]) ? {"result": "invalid"} :
validate.unknown(r)
)`,
	AnalyzeExpr: `let input = validation.analysis ?? {};
{
  "identity": {
    "id": type(input["id"]) == "string" ? input["id"] : type(input["id"]) in ["int", "float"] ? toJSON(input["id"]) : "",
    "username": type(input["username"]) == "string" ? input["username"] : "",
    "email": type(input["email"]) == "string" ? input["email"] : ""
  }
}`,
	Tests: []config.RuleTest{
		{
			Name:   "shape 1",
			Input:  "token = \"cfk_AP1rxm80fMhYWJorKfsIh8OwoivfHRLBE9hvxdyROrxBg1RF\"\ncloudflare_email = \"dev.ops+cf@acme-corp.co.uk\"",
			Expect: []config.ExpectedFinding{{Secret: "cfk_AP1rxm80fMhYWJorKfsIh8OwoivfHRLBE9hvxdyROrxBg1RF", ComponentSets: []map[string]string{{"cloudflare-account-email": "dev.ops+cf@acme-corp.co.uk"}}}},
		},
		rulebuilder.Match("shape 1 alone", `token = "cfk_AP1rxm80fMhYWJorKfsIh8OwoivfHRLBE9hvxdyROrxBg1RF"`, `cfk_AP1rxm80fMhYWJorKfsIh8OwoivfHRLBE9hvxdyROrxBg1RF`),
		rulebuilder.NoMatch("near miss 1", `token = "cfk_reNhTZoLPQs7j3JtPs6Qj19sPUWgIRB85ylbOYnBrzjVFBD"`),
	},
})

// R2 access key IDs are 32 hex characters with no prefix, so they are only
// matched when named for R2 or Cloudflare, or as an S3 SDK field (boto3's
// aws_access_key_id, or accessKeyId in the JavaScript SDK's S3Client) in a file that
// mentions R2 (an AWS access key ID of this shape is not an AWS key).
var _ = rulebuilder.Add(config.Rule{
	ID:          "cloudflare-r2-access-key-id",
	Confidence:  "high",
	Description: "Detected a Cloudflare R2 access key ID, which with its secret grants S3-compatible access to R2 object storage.",
	Regex: rulebuilder.ProviderAssignment(
		[]string{"r2", "cloudflare"},
		`(?i)[a-f0-9]{32}`,
		rulebuilder.WithFields("access key id", "access key"),
		rulebuilder.WithAssignmentAliases("aws access key id", "accessKeyId"),
	),
	Keywords:   r2Keywords,
	FilterExpr: `entropy(finding["secret"]) < 3.0`,
	Components: []config.Component{
		{RuleID: "cloudflare-r2-secret-access-key", Optional: true, Within: "5L"},
		{RuleID: "cloudflare-r2-endpoint", Optional: true, Within: "5L"},
		{RuleID: "cloudflare-account-id.1", Optional: true, Within: "5L"},
	},
	ValidateExpr: cloudflareR2ValidateExpr,
	AnalyzeExpr:  cloudflareR2AnalyzeExpr,
	Tests: []config.RuleTest{
		{
			Name:  "env vars",
			Input: "R2_ACCOUNT_ID=52c62a33673be67db1c44e6ea3e2cd4e\nR2_ACCESS_KEY_ID=0650dd45bb052bf2b39dcb189f96c0fd\nR2_SECRET_ACCESS_KEY=6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113\n",
			Expect: []config.ExpectedFinding{{
				Secret: "0650dd45bb052bf2b39dcb189f96c0fd",
				ComponentSets: []map[string]string{{
					"cloudflare-r2-secret-access-key": "6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113",
					"cloudflare-account-id.1":         "52c62a33673be67db1c44e6ea3e2cd4e",
				}},
			}},
		},
		{
			Name:  "boto3 client",
			Input: "s3 = boto3.client(\n    \"s3\",\n    endpoint_url=\"https://52c62a33673be67db1c44e6ea3e2cd4e.r2.cloudflarestorage.com\",\n    aws_access_key_id=\"0650dd45bb052bf2b39dcb189f96c0fd\",\n    aws_secret_access_key=\"6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113\",\n    region_name=\"auto\",\n)",
			Expect: []config.ExpectedFinding{{
				Secret: "0650dd45bb052bf2b39dcb189f96c0fd",
				ComponentSets: []map[string]string{{
					"cloudflare-r2-secret-access-key": "6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113",
					"cloudflare-r2-endpoint":          "52c62a33673be67db1c44e6ea3e2cd4e.r2.cloudflarestorage.com",
				}},
			}},
		},
		{
			Name:  "AWS SDK for JavaScript S3Client",
			Input: "const s3 = new S3Client({\n  region: \"auto\",\n  endpoint: \"https://52c62a33673be67db1c44e6ea3e2cd4e.r2.cloudflarestorage.com\",\n  credentials: {\n    accessKeyId: \"0650dd45bb052bf2b39dcb189f96c0fd\",\n    secretAccessKey: \"6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113\",\n  },\n});",
			Expect: []config.ExpectedFinding{{
				Secret: "0650dd45bb052bf2b39dcb189f96c0fd",
				ComponentSets: []map[string]string{{
					"cloudflare-r2-secret-access-key": "6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113",
					"cloudflare-r2-endpoint":          "52c62a33673be67db1c44e6ea3e2cd4e.r2.cloudflarestorage.com",
				}},
			}},
		},

		{
			Name:  "rclone remote",
			Input: "[r2]\ntype = s3\nprovider = Cloudflare\naccess_key_id = eccb940462dddfe1c7dcd4d14f904dc2\nsecret_access_key = 4d4082925ed5b98ef074e247de2084f7dd0f44754428ec320d9a7cb304c9e7f8\nendpoint = https://52c62a33673be67db1c44e6ea3e2cd4e.eu.r2.cloudflarestorage.com\n",
			Expect: []config.ExpectedFinding{{
				Secret: "eccb940462dddfe1c7dcd4d14f904dc2",
				ComponentSets: []map[string]string{{
					"cloudflare-r2-secret-access-key": "4d4082925ed5b98ef074e247de2084f7dd0f44754428ec320d9a7cb304c9e7f8",
					"cloudflare-r2-endpoint":          "52c62a33673be67db1c44e6ea3e2cd4e.eu.r2.cloudflarestorage.com",
				}},
			}},
		},
		{
			Name:  "YAML block",
			Input: "r2:\n  access_key_id: eccb940462dddfe1c7dcd4d14f904dc2\n  secret_access_key: 4d4082925ed5b98ef074e247de2084f7dd0f44754428ec320d9a7cb304c9e7f8\n",
			Expect: []config.ExpectedFinding{{
				Secret:        "eccb940462dddfe1c7dcd4d14f904dc2",
				ComponentSets: []map[string]string{{"cloudflare-r2-secret-access-key": "4d4082925ed5b98ef074e247de2084f7dd0f44754428ec320d9a7cb304c9e7f8"}},
			}},
		},
		rulebuilder.Match("Cloudflare-prefixed env var", "CLOUDFLARE_R2_ACCESS_KEY_ID=0650dd45bb052bf2b39dcb189f96c0fd", "0650dd45bb052bf2b39dcb189f96c0fd"),
		rulebuilder.Match("Cloudflare access key", `cloudflare_access_key_id = "0650dd45bb052bf2b39dcb189f96c0fd"`, "0650dd45bb052bf2b39dcb189f96c0fd"),
		rulebuilder.NoMatch("AWS field without R2 context", `aws_access_key_id = "0650dd45bb052bf2b39dcb189f96c0fd"`),
		rulebuilder.NoMatch("S3Client field without R2 context", `credentials: { accessKeyId: "0650dd45bb052bf2b39dcb189f96c0fd" }`),
		rulebuilder.NoMatch("too long", "R2_ACCESS_KEY_ID=0650dd45bb052bf2b39dcb189f96c0fd0"),
		rulebuilder.NoMatch("non-hex", "R2_ACCESS_KEY_ID=z650dd45bb052bf2b39dcb189f96c0fd"),
		rulebuilder.NoMatch("secret is not an access key ID", "R2_SECRET_ACCESS_KEY=6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113"),
		rulebuilder.NoMatch("account ID", "CLOUDFLARE_ACCOUNT_ID=52c62a33673be67db1c44e6ea3e2cd4e"),
		rulebuilder.NoMatch("low entropy", "R2_ACCESS_KEY_ID=00000000000000000000000000000000"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "cloudflare-r2-secret-access-key",
	Confidence:  "high",
	Description: "Detected a Cloudflare R2 secret access key, used as a component of the cloudflare-r2-access-key-id rule.",
	Regex: rulebuilder.ProviderAssignment(
		[]string{"r2", "cloudflare"},
		`(?i)[a-f0-9]{64}`,
		rulebuilder.WithFields("secret access key", "secret key", "secret"),
		rulebuilder.WithAssignmentAliases("aws secret access key", "secretAccessKey"),
	),
	Keywords:   r2Keywords,
	SkipReport: true,
	FilterExpr: `entropy(finding["secret"]) < 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("env var", "R2_SECRET_ACCESS_KEY=6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113", "6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113"),
		rulebuilder.MatchComponent("Cloudflare-prefixed env var", "CLOUDFLARE_R2_SECRET_ACCESS_KEY=6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113", "6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113"),
		rulebuilder.MatchComponent("YAML block", "r2:\n  secret_access_key: 4d4082925ed5b98ef074e247de2084f7dd0f44754428ec320d9a7cb304c9e7f8\n", "4d4082925ed5b98ef074e247de2084f7dd0f44754428ec320d9a7cb304c9e7f8"),
		rulebuilder.NoMatchComponent("AWS secret", "R2_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG+bPxRfiCYzEXAMPLEKEY"),
		rulebuilder.NoMatchComponent("too short", "R2_SECRET_ACCESS_KEY=6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e2411"),
		rulebuilder.NoMatchComponent("AWS field without R2 context", `aws_secret_access_key = "6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113"`),
		rulebuilder.MatchComponent("S3Client field in R2 config", `endpoint: "https://52c62a33673be67db1c44e6ea3e2cd4e.r2.cloudflarestorage.com", credentials: { secretAccessKey: "6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113" }`, "6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113"),
		rulebuilder.NoMatchComponent("S3Client field without R2 context", `credentials: { secretAccessKey: "6942f9da4454af6ee2d3b754365f3baf13c6623526869b8102809de6d0e24113" }`),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "cloudflare-r2-endpoint",
	Confidence:  "high",
	Description: "Cloudflare R2 S3 endpoint, used as a component of the cloudflare-r2-access-key-id rule to identify the account.",
	Regex:       `(?i)\b([a-f0-9]{32}(?:\.(?:eu|fedramp))?\.r2\.cloudflarestorage\.com)(?:[^a-z0-9.-]|$)`,
	Keywords:    []string{"cloudflarestorage"},
	SkipReport:  true,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("endpoint URL", `endpoint_url="https://52c62a33673be67db1c44e6ea3e2cd4e.r2.cloudflarestorage.com"`, "52c62a33673be67db1c44e6ea3e2cd4e.r2.cloudflarestorage.com"),
		rulebuilder.MatchComponent("EU jurisdiction", "endpoint = https://52c62a33673be67db1c44e6ea3e2cd4e.eu.r2.cloudflarestorage.com", "52c62a33673be67db1c44e6ea3e2cd4e.eu.r2.cloudflarestorage.com"),
		rulebuilder.MatchComponent("path-style bucket", "https://52c62a33673be67db1c44e6ea3e2cd4e.r2.cloudflarestorage.com/assets/logo.png", "52c62a33673be67db1c44e6ea3e2cd4e.r2.cloudflarestorage.com"),
		rulebuilder.NoMatchComponent("lookalike host", "https://52c62a33673be67db1c44e6ea3e2cd4e.r2.cloudflarestorage.com.evil.example"),
		rulebuilder.NoMatchComponent("short account ID", "https://52c62a33673be67db1c44e6ea3e2cd4.r2.cloudflarestorage.com"),
	},
})
