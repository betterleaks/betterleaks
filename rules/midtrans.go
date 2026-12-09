package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(rulebuilder.Scoped(config.Rule{
	ID:          "midtrans-production-server-client-key",
	Confidence:  "high",
	Description: "Midtrans production server or client key.",
	Keywords:    []string{"mid-server-", "mid-client-", "midtrans"},
	ValidateExpr: `let r = http.get("https://api.midtrans.com/v2/betterleaks-validation-nonexistent/status", {
    "Authorization": "Basic " + base64.encode(bytes(finding["secret"] + ":")),
    "Accept": "application/json"
  }); r.status == 200 || (r.status == 404
    && (r.json?.status_code ?? "") == "404"
    && (r.json?.status_message ?? "") == "The requested resource is not found") ? {
    "result": "valid"
  } : r.status in [401, 403] ? {
    "result": "invalid",
    "reason": "Unauthorized"
  } : validate.unknown(r)`,
	FilterExpr: rulebuilder.MinEntropy(2.8),
	Tests: []config.RuleTest{
		rulebuilder.Match("true positive 1", "MIDTRANS_SERVER_KEY=Mid-server-eoTtDxpQ4FWYcbMq", "Mid-server-eoTtDxpQ4FWYcbMq"),
		rulebuilder.Match("true positive 2", "midtrans.client_key='Mid-client-eoTtDxpQ4FWYcbMq'", "Mid-client-eoTtDxpQ4FWYcbMq"),
		rulebuilder.NoMatch("false positive 1", "MIDTRANS_SERVER_KEY=Mid-server-short"),
		rulebuilder.NoMatch("false positive 2", "MIDTRANS_CLIENT_KEY=SB-Mid-client-Xk93PcDP8pMKfhY2"),
	},
}, rulebuilder.Scope{
	Names:   []string{`midtrans`, `mid[_-]?`},
	Owners:  []string{"midtrans", "mid"},
	Fields:  []string{"server_key", "client_key", "api_key", "key"},
	Pattern: `(?i)Mid-(?:server|client)-[A-Za-z0-9_]{10,20}`,
}))
