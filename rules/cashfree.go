package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

// Cashfree client IDs are not secret on their own. They are only needed to
// check the client secret found beside them.
var _ = rulebuilder.Add(config.Rule{
	ID:          "cashfree-client-id",
	Confidence:  "medium",
	Description: "Cashfree client ID, used as a component of the Cashfree client-secret composite rule.",
	Regex: rulebuilder.Assignment(
		[]string{`(?:client|app)[_.-]?id`},
		`(?:TEST[a-f0-9]{36}|CF[A-Za-z0-9]{26,28}|[a-f0-9]{30,34})`,
	),
	Keywords:   []string{"client", "app"},
	SkipReport: true,
	FilterExpr: rulebuilder.MinEntropy(3.0),
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("test client ID", "CASHFREE_CLIENT_ID=TEST4f1c8a2e7b3d9056e1f4a8c2b7d3960e5f1a", "TEST4f1c8a2e7b3d9056e1f4a8c2b7d3960e5f1a"),
		rulebuilder.MatchComponent("production app ID", `appId: "7c2e9a4f1b8d3065e7a1c4f9b2d8063e5a"`, "7c2e9a4f1b8d3065e7a1c4f9b2d8063e5a"),
		rulebuilder.MatchComponent("request header", `'x-client-id': '7c2e9a4f1b8d3065e7a1c4f9b2d8063e5a'`, "7c2e9a4f1b8d3065e7a1c4f9b2d8063e5a"),
		rulebuilder.NoMatchComponent("placeholder", "CASHFREE_CLIENT_ID=your_client_id_goes_right_here_1234"),
		rulebuilder.NoMatchComponent("low entropy", "CASHFREE_CLIENT_ID=TEST000000000000000000000000000000000000"),
		rulebuilder.NoMatch("hidden when scanned alone", "CASHFREE_CLIENT_ID=TEST4f1c8a2e7b3d9056e1f4a8c2b7d3960e5f1a"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "cashfree-client-secret",
	Confidence:  "high",
	Description: "Detected a Cashfree client secret, which may expose orders, customer details, and payment operations when paired with its client ID.",
	Regex:       rulebuilder.Token(`cfsk_ma_(?:test|prod)_[a-f0-9]{32}_[a-f0-9]{8}`),
	Keywords:    []string{"cfsk_ma_"},
	Components: []config.Component{
		{RuleID: "cashfree-client-id", Optional: true, Within: "5L"},
	},
	// Get Order is read-only. Cashfree documents 404 order_not_found for an order
	// that does not exist, which only an accepted key can reach. It also answers
	// 401 when a key belongs to another product, such as Payouts, so a 401 does
	// not prove the key is dead.
	// https://www.cashfree.com/docs/api-reference/authentication
	ValidateExpr: `let clientID = components["cashfree-client-id"]?.secret ?? "";
let host = finding["secret"] startsWith "cfsk_ma_test_" ? "sandbox.cashfree.com" : "api.cashfree.com";
clientID == "" ? {
  "result": "needs_validation",
  "reason": "Cashfree client ID not found nearby"
} : (
  let r = http.get("https://" + host + "/pg/orders/betterleaks_validation_no_such_order", {
    "x-client-id": clientID,
    "x-client-secret": finding["secret"],
    "x-api-version": "2025-01-01",
    "Accept": "application/json"
  });
  let code = type(r.json) == "map" ? (r.json?.code ?? "") : "";
  r.status == 404 && code == "order_not_found" ? {
    "result": "valid"
  } : r.status == 401 ? {
    "result": "unknown",
    "reason": "Rejected by the Payments API; may be revoked or belong to another Cashfree product"
  } : validate.unknown(r)
)`,
	FilterExpr: rulebuilder.MinEntropy(3.0),
	Tests: []config.RuleTest{
		{
			Name:  "secret with client ID",
			Input: "CASHFREE_CLIENT_ID=TEST4f1c8a2e7b3d9056e1f4a8c2b7d3960e5f1a\nCASHFREE_CLIENT_SECRET=cfsk_ma_test_9b3e7f1a4c8d2065b9e3f7a1c4d8206e_5a1c9e3f",
			Expect: []config.ExpectedFinding{
				{Secret: "cfsk_ma_test_9b3e7f1a4c8d2065b9e3f7a1c4d8206e_5a1c9e3f", ComponentSets: []map[string]string{{"cashfree-client-id": "TEST4f1c8a2e7b3d9056e1f4a8c2b7d3960e5f1a"}}},
			},
		},
		rulebuilder.Match("production secret alone", `secretKey: "cfsk_ma_prod_2d8f4b6a1e9c3075d2f8b4a6e1c9037d_c4e8a2f6"`, "cfsk_ma_prod_2d8f4b6a1e9c3075d2f8b4a6e1c9037d_c4e8a2f6"),
		rulebuilder.NoMatch("missing suffix", "CASHFREE_CLIENT_SECRET=cfsk_ma_test_9b3e7f1a4c8d2065b9e3f7a1c4d8206e"),
		rulebuilder.NoMatch("unknown environment", "CASHFREE_CLIENT_SECRET=cfsk_ma_demo_9b3e7f1a4c8d2065b9e3f7a1c4d8206e_5a1c9e3f"),
		rulebuilder.NoMatch("placeholder", "CASHFREE_CLIENT_SECRET=cfsk_ma_prod_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx_xxxxxxxx"),
		rulebuilder.NoMatch("low entropy", "CASHFREE_CLIENT_SECRET=cfsk_ma_prod_00000000000000000000000000000000_00000000"),
	},
})
