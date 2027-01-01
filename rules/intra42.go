package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	intra42TestUID    = "u-s4t2ud-f690efc20ad91c558a2ba6b246f3eb68f490d47f6033d28c432252d5bed84003"
	intra42TestSecret = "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"
)

// The 42 intranet labels an application's pair "UID" and "SECRET", with
// u-s4t2ud- and s-s4t2ud- prefixes (s4t2af for older applications).
var _ = rulebuilder.Add(rulebuilder.OAuthApp{
	Keywords: []string{"intra42"},
	ClientID: rulebuilder.OAuthValue{ID: "intra42-client-id", Pattern: `u-s4t2(?:ud|af)-[a-f0-9]{64}`, PrefixKeywords: []string{"u-s4t2ud-", "u-s4t2af-"}},
	ClientSecret: rulebuilder.OAuthValue{
		ID:             "intra42-client-secret",
		Pattern:        `s-s4t2(?:ud|af)-(?i)[a-f0-9]{64}`,
		PrefixKeywords: []string{"s-s4t2ud-", "s-s4t2af-"},
		FilterExpr:     `entropy(finding["secret"]) <= 3.0`,
	},
	// https://api.intra.42.fr/apidoc/guides/web_application_flow shows
	// client_id and client_secret in the form body. Need to confirm with real creds.
	//ValidateExpr: rulebuilder.OAuthTokenCheck(rulebuilder.ClientSecretPost, "https://api.intra.42.fr/oauth/token"),
	Tests: []config.RuleTest{
		rulebuilder.Pair("env file", "UID="+intra42TestUID+"\nSECRET="+intra42TestSecret, intra42TestUID, intra42TestSecret),
		rulebuilder.Match("assignment", `clientSecret := "`+intra42TestSecret+`"`, intra42TestSecret),
		rulebuilder.Match("older prefix", `clientSecret := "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"`, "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"),
		rulebuilder.Match("bare secret", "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", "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"),
	},
}.Rules()...)
