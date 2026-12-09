package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	Description: "Identified a Twitter API Key, which may compromise Twitter application integrations and user data security.",
	ID:          "twitter-api-key",
	Confidence:  "high",
	Keywords:    []string{"twitter"},
	FilterExpr:  `entropy(finding["secret"]) < 3.0 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `twitterToken = "5fbbd6p84oe7ut4qrttebiwar"`, "5fbbd6p84oe7ut4qrttebiwar"),
	},
}, rulebuilder.Scope{
	Names:   []string{"twitter"},
	Fields:  []string{"api_key", "consumer_key", "app_key"},
	Pattern: `(?i)[a-z0-9]{25}`,
}))

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	Description: "Found a Twitter API Secret, risking the security of Twitter app integrations and sensitive data access.",
	ID:          "twitter-api-secret",
	Confidence:  "high",
	Keywords:    []string{"twitter"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `twitterToken = "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1rysjl"`, "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1rysjl"),
	},
}, rulebuilder.Scope{
	Names:   []string{"twitter"},
	Fields:  []string{"api_secret", "consumer_secret", "app_secret"},
	Pattern: `(?i)[a-z0-9]{50}`,
}))

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	Description: "Discovered a Twitter Bearer Token, potentially compromising API access and data retrieval from Twitter.",
	ID:          "twitter-bearer-token",
	Confidence:  "high",
	Keywords:    []string{"twitter"},
	FilterExpr:  `entropy(finding["secret"]) < 3.0 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `twitterToken = "AAAAAAAAAAAAAAAAAAAAAAeoStCxpP3EVXcbLq%Jt4b8wsZpgsxTmNeV2zf6BHXUs%sZgjscQ6rfLOh2yePfu2IqY7410%7MNHRmXP"`, "AAAAAAAAAAAAAAAAAAAAAAeoStCxpP3EVXcbLq%Jt4b8wsZpgsxTmNeV2zf6BHXUs%sZgjscQ6rfLOh2yePfu2IqY7410%7MNHRmXP"),
	},
}, rulebuilder.Scope{
	Names:   []string{"twitter"},
	Fields:  []string{"bearer_token", "token"},
	Pattern: "(?i)A{22}[a-zA-Z0-9%]{80,100}",
}))

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	Description: "Detected a Twitter Access Token, posing a risk of unauthorized account operations and social media data exposure.",
	ID:          "twitter-access-token",
	Confidence:  "high",
	Keywords:    []string{"twitter"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `twitterToken = "177918506041298-Gd5Xav0yu99ZAMPTA7z7"`, "177918506041298-Gd5Xav0yu99ZAMPTA7z7"),
	},
}, rulebuilder.Scope{
	Names:   []string{"twitter"},
	Fields:  []string{"access_token", "oauth_token"},
	Pattern: "(?i)[0-9]{15,25}-[a-zA-Z0-9]{20,40}",
}))

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	Description: "Uncovered a Twitter Access Secret, potentially risking unauthorized Twitter integrations and data breaches.",
	ID:          "twitter-access-secret",
	Confidence:  "high",
	Keywords:    []string{"twitter"},
	FilterExpr:  `entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `twitterToken = "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1"`, "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1"),
	},
}, rulebuilder.Scope{
	Names:   []string{"twitter"},
	Fields:  []string{"access_token_secret", "access_secret", "oauth_token_secret"},
	Pattern: `(?i)[a-z0-9]{45}`,
}))
