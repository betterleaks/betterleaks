package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "polymarket-api-secret",
	Confidence:  "medium",
	Description: "Discovered a Polymarket API secret, which could be used to sign authenticated requests to the Polymarket L2 API.",
	Regex:       rulebuilder.ScopedAssignment([]string{"poly.{0,20}secret"}, []string{"poly", "polymarket"}, []string{"api_secret", "secret"}, `[a-zA-Z0-9+/]{40,}={0,2}`),
	Keywords:    []string{"poly", "polymarket"},
	SkipReport:  true,
	FilterExpr:  rulebuilder.InScopeFilter([]string{"poly", "polymarket"}, []string{"api_secret", "secret"}, `entropy(finding["secret"]) <= 3.0`),
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("assignment", `poly_secretToken = "VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxG"`, "VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxG"),
		rulebuilder.MatchComponent("poly_secret assignment 2", `poly_secretToken = "VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxGBG81=="`, "VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxGBG81=="),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "polymarket-passphrase",
	Confidence:  "medium",
	Description: "Found a Polymarket API passphrase, used as a component of authenticated Polymarket API requests.",
	Regex:       rulebuilder.ScopedAssignment([]string{"poly.{0,20}passphrase"}, []string{"poly", "polymarket"}, []string{"api_passphrase", "passphrase"}, `[a-zA-Z0-9_]{8,128}`),
	Keywords:    []string{"poly", "polymarket"},
	FilterExpr:  rulebuilder.InScopeFilter([]string{"poly", "polymarket"}, []string{"api_passphrase", "passphrase"}, ""),
	SkipReport:  true,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("assignment", `poly_passphraseToken = "eoTtDxpQ4FWY"`, "eoTtDxpQ4FWY"),
		rulebuilder.MatchComponent("poly_passphrase assignment 2", `poly_passphraseToken = "eoTtDxpQ4FWYcbMq0Kt5b9ws_pgsxUmOeW3zf7CIYVs0s_gjscR7rfMPh3yeQfu3"`, "eoTtDxpQ4FWYcbMq0Kt5b9ws_pgsxUmOeW3zf7CIYVs0s_gjscR7rfMPh3yeQfu3"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "polymarket-address",
	Confidence:  "medium",
	Description: "Found a Polymarket wallet address, used as a component of authenticated Polymarket API requests.",
	Regex:       rulebuilder.ScopedAssignment([]string{"poly.{0,20}address"}, []string{"poly", "polymarket"}, []string{"address", "wallet_address", "funder"}, `0x[a-fA-F0-9]{40}`),
	Keywords:    []string{"poly", "polymarket"},
	FilterExpr:  rulebuilder.InScopeFilter([]string{"poly", "polymarket"}, []string{"address", "wallet_address", "funder"}, ""),
	SkipReport:  true,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("assignment", `poly_addressToken = "0x1193D476664BABC675dad0AA9B5629Bc51d01b14"`, "0x1193D476664BABC675dad0AA9B5629Bc51d01b14"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "polymarket-api-key",
	Confidence:  "high",
	Description: "Identified a Polymarket API key, potentially compromising access to the Polymarket trading platform.",
	Regex:       rulebuilder.ScopedAssignment([]string{"poly.{0,20}key"}, []string{"poly", "polymarket"}, []string{"api_key", "key"}, `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`),
	Keywords:    []string{"poly", "polymarket"},
	Components: []config.Component{
		{
			RuleID: "polymarket-api-secret",
			Within: "20L",
		},
		{
			RuleID: "polymarket-passphrase",
			Within: "20L",
		},
	},
	ValidateExpr: `let ts = time.nowUnix(); (let sig = crypto.hmacSha256(
      base64.decode((components["polymarket-api-secret"]?.secret ?? "")),
      bytes(ts + "GET" + "/data/orders")
    ); (let r = http.get("https://clob.polymarket.com/data/orders", {
        "POLY_BUILDER_API_KEY": finding["secret"],
        "POLY_BUILDER_PASSPHRASE": (components["polymarket-passphrase"]?.secret ?? ""),
        "POLY_BUILDER_TIMESTAMP": ts,
        "POLY_BUILDER_SIGNATURE": replace(replace(base64.encode(sig), "+", "-"), "/", "_")
      }); r.status == 200 ? {
        "result": "valid"
      } : r.status in [401, 403] ? {
        "result": "invalid",
        "reason": "Unauthorized"
      } : validate.unknown(r)))`,
	FilterExpr: rulebuilder.InScopeFilter([]string{"poly", "polymarket"}, []string{"api_key", "key"}, `entropy(finding["secret"]) <= 3.0`),
	Tests: []config.RuleTest{
		{
			Name:  "assignment",
			Input: "poly_keyToken = \"1f7b169c-846f-218a-b552-fa82fbf86758\"\npoly_secretToken = \"VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxG\"\npoly_passphraseToken = \"eoTtDxpQ4FWY\"",
			Expect: []config.ExpectedFinding{
				{Secret: "1f7b169c-846f-218a-b552-fa82fbf86758", ComponentSets: []map[string]string{{"polymarket-api-secret": "VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxG", "polymarket-passphrase": "eoTtDxpQ4FWY"}}},
			},
		},
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "polymarket-private-key",
	Confidence:  "medium",
	Description: "Discovered a Polymarket private key, which could allow unauthorized trading and fund transfers.",
	Regex:       rulebuilder.ScopedAssignment([]string{"poly.{0,20}private.{0,20}key"}, []string{"poly", "polymarket"}, []string{"private_key"}, `0x[a-fA-F0-9]{64}`),
	Keywords:    []string{"poly", "polymarket"},
	FilterExpr:  rulebuilder.InScopeFilter([]string{"poly", "polymarket"}, []string{"private_key"}, `entropy(finding["secret"]) <= 3.5`),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `poly_private_keyToken = "0x1193D476664BABC675dad0AA9B5629Bc51d01b14b6aFDFa05FF7d5c72AB1F452"`, "0x1193D476664BABC675dad0AA9B5629Bc51d01b14b6aFDFa05FF7d5c72AB1F452"),
	},
})
