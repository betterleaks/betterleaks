package generic

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "bearer-auth-header",
	Confidence:  "medium",
	Description: "Detected a bearer token in an Authorization header, which may expose access to the referenced service.",
	// Reject CLI long flags (--...) so an empty token before another flag in an
	// argv-joined command is not reported as the secret, as in curl-auth-header.
	Regex:       `(?i)\bauthorization(?:["'][ \t]*\][ \t]*[:=][ \t]*["']?|["'][ \t]*,[ \t]*["']|["']?[ \t]*[:=][ \t]*["']?)bearer[ \t]+(-[\w=~@.+/][\w=~@.+/-]{18,}|[\w=~@.+/][\w=~@.+/-]{19,})`,
	ValueGroup:  1,
	Keywords:    []string{"bearer"},
	// Defer to curl and provider-specific rules, ahead of generic assignments.
	Specificity: -50,
	FilterExpr: "entropy(finding[\"secret\"]) <= 2.75\n" +
		"|| matchesAny(finding[\"secret\"], [\n" +
		"  `(?i)^your[a-z0-9_-]*(?:key|token)[a-z0-9_-]*$`,\n" +
		"  `(?i)^(?:change[ _-]?me|replace[ _-]?me|placeholder)[a-z0-9_-]*$`\n" +
		"])",
	Tests: []config.RuleTest{
		rulebuilder.Match("debug log", `> Authorization: Bearer k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE`, "k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE"),
		rulebuilder.Match("JSON dump", `"Authorization": "Bearer k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE"`, "k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE"),
		rulebuilder.Match("config fixture", `headers = {"Authorization": "Bearer k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE"}`, "k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE"),
		rulebuilder.Match("equals assignment", `authorization = "Bearer k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE"`, "k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE"),
		rulebuilder.Match("headers index assignment", `headers["Authorization"] = "Bearer k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE"`, "k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE"),
		rulebuilder.Match("header set call", `req.Header.Set("Authorization", "Bearer k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE")`, "k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE"),
		rulebuilder.Match("lowercase", `authorization: bearer k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE`, "k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE"),
		rulebuilder.Match("single quotes and tabs", "'Authorization'\t=\t'Bearer\tk7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE'", "k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE"),
		rulebuilder.Match("minimum length", `Authorization: Bearer k7Nq2Vm9Rx4Tp8Wd3Hs6`, "k7Nq2Vm9Rx4Tp8Wd3Hs6"),
		rulebuilder.Match("token symbols", `Authorization: Bearer k7Nq_2Vm~9Rx@4Tp.8Wd+3Hs/6Jc-5Fy=`, "k7Nq_2Vm~9Rx@4Tp.8Wd+3Hs/6Jc-5Fy="),
		rulebuilder.Match("curl overlap", `curl -H "Authorization: Bearer k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE" https://example.com`, "k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE"),
		rulebuilder.Match("slash-leading token", `Authorization: Bearer /k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE`, "/k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE"),
		rulebuilder.Match("dash-slash-leading token", `Authorization: Bearer -/k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE`, "-/k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE"),
		rulebuilder.NoMatch("your token placeholder", `Authorization: Bearer YOUR_TOKEN_HERE_PLEASE_REPLACE`),
		rulebuilder.NoMatch("your key placeholder", `Authorization: Bearer your-service-api-key-here`),
		rulebuilder.NoMatch("changeme placeholder", `Authorization: Bearer changeme_before_using_this_service`),
		rulebuilder.NoMatch("replace me placeholder", `Authorization: Bearer replace_me_with_a_real_token`),
		rulebuilder.NoMatch("low entropy", `Authorization: Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`),
		rulebuilder.NoMatch("short token", `Authorization: Bearer k7Nq2Vm9Rx4Tp8Wd3Hs`),
		rulebuilder.NoMatch("basic auth", `Authorization: Basic k7Nq2Vm9Rx4Tp8Wd3Hs6Jc5Fy1Bz0LaE`),
		rulebuilder.NoMatch("environment variable", `Authorization: Bearer $API_TOKEN`),
		rulebuilder.NoMatch("braced environment variable", `Authorization: Bearer ${API_TOKEN}`),
		rulebuilder.NoMatch("angle bracket placeholder", `Authorization: Bearer <insert_your_token_here>`),
		rulebuilder.NoMatch("flag after empty bearer", `curl -H Authorization: Bearer <redacted> https://example.com`),
		rulebuilder.NoMatch("long flag after empty bearer", `Authorization: Bearer <redacted>`),
		rulebuilder.NoMatch("prose", `Use bearer authorization to authenticate requests.`),
	},
})
