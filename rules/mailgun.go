package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "mailgun-private-api-token",
	Confidence:  "high",
	Description: "Found a Mailgun private API token, risking unauthorized email service operations and data breaches.",
	Keywords: []string{
		"mailgun",
	},
	ValidateExpr: `let r = http.get("https://api.mailgun.net/v3/domains", {
    "Accept": "application/json",
    "Authorization": "Basic " + base64.encode(bytes("api:" + finding["secret"]))
  }); r.status == 200 ? {
    "result": "valid"
  } : r.status in [401, 403] ? {
    "result": "invalid",
    "reason": "Unauthorized"
  } : validate.unknown(r)`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `mailgunToken = "key-1f7b169c846f218ab552fa82fbf86758"`, "key-1f7b169c846f218ab552fa82fbf86758"),
	},
}, rulebuilder.Scope{
	Names:   []string{"mailgun"},
	Fields:  []string{"api_key", "key", "token"},
	Pattern: `(?i)key-[a-f0-9]{32}`,
}))

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "mailgun-pub-key",
	Confidence:  "high",
	Description: "Discovered a Mailgun public validation key, which could expose email verification processes and associated data.",
	Keywords: []string{
		"mailgun",
	},
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `mailgunToken = "pubkey-1f7b169c846f218ab552fa82fbf86758"`, "pubkey-1f7b169c846f218ab552fa82fbf86758"),
	},
}, rulebuilder.Scope{
	Names:   []string{"mailgun"},
	Fields:  []string{"public_api_key", "pub_key", "public_key", "api_key", "key"},
	Pattern: `(?i)pubkey-[a-f0-9]{32}`,
}))

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "mailgun-signing-key",
	Confidence:  "high",
	Description: "Uncovered a Mailgun webhook signing key, potentially compromising email automation and data integrity.",
	Keywords: []string{
		"mailgun",
	},
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `mailgunToken = "1f7b169c846f218ab552fa82fbf86758-00001111-22223333"`, "1f7b169c846f218ab552fa82fbf86758-00001111-22223333"),
	},
}, rulebuilder.Scope{
	Names:   []string{"mailgun"},
	Fields:  []string{"signing_key", "webhook_signing_key", "api_key", "key"},
	Pattern: `(?i)[a-h0-9]{32}-[a-h0-9]{8}-[a-h0-9]{8}`,
}))
