package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

// https://docs.cadence.ci/en/console/keys#format
// Cadence.CI tokens are cad_<kind>_<random>_<checksum>, where kind is 1 or 2
// lowercase letters, random is 48 base62 characters and checksum is the CRC32
// (IEEE) of the rest as 6 base62 digits.

// https://docs.cadence.ci/en/console/keys#checking-a-token
// GET /token/check answers 200 {"kind": ...} for a live token and 401 otherwise;
// only a 401 proves the token is refused.
const cadenceValidateExpr = `let r = http.get("https://api.melodium.tech/0.1/token/check", {
    "Authorization": "Bearer " + finding["secret"],
    "Accept": "application/json"
  });
r.status == 200 && (r.json?.kind ?? "") != "" ? {
    "result": "valid"
  } : r.status == 401 ? {
    "result": "invalid",
    "reason": "Unauthorized"
  } : validate.unknown(r)`

// https://docs.cadence.ci/en/console/keys#when-a-token-leaks
// POST /token/revoke answers 202 whether or not the token existed, so the
// revocation is confirmed by /token/check refusing the token afterwards.
const cadenceRevokeExpr = `let revoked = http.post("https://api.melodium.tech/0.1/token/revoke", {
  "Content-Type": "application/json"
}, toJSON({"tokens": [finding["secret"]]}));
revoked.status != 202 ? revoke.unknown(revoked) : (
  let check = http.get("https://api.melodium.tech/0.1/token/check", {
    "Authorization": "Bearer " + finding["secret"],
    "Accept": "application/json"
  });
  check.status == 401 ? {
    "result": "revoked",
    "reason": "Cadence.CI no longer accepts the token"
  } : check.status == 200 ? {
    "result": "unknown",
    "reason": "Cadence.CI still accepts the token"
  } : revoke.unknown(check)
)`

var _ = rulebuilder.Add(config.Rule{
	ID:           "cadence-ci-token",
	Confidence:   "high",
	Description:  "Detected a Cadence.CI token, which may give access to an organization's runs, machines, clusters or artifacts.",
	Regex:        rulebuilder.Token(`cad_[a-z]{1,2}_[0-9A-Za-z]{48}_[0-9A-Za-z]{6}`),
	Keywords:     []string{"cad_"},
	ValidateExpr: cadenceValidateExpr,
	RevokeExpr:   cadenceRevokeExpr,
	Tests: []config.RuleTest{
		rulebuilder.Match("bare token", "cad_r_Hl8AIen6RBIWm6qyyEkVTcFQDCoeW60ZcSpRdNdmiL0rCHoE_LwAThq", "cad_r_Hl8AIen6RBIWm6qyyEkVTcFQDCoeW60ZcSpRdNdmiL0rCHoE_LwAThq"),
		rulebuilder.Match("two letter kind", `CADENCE_TOKEN="cad_cs_X1qM9BqFxY3t8PKDN4aFflBqGRfScPXCpU1trlx8o5QDpZxP_epBl8b"`, "cad_cs_X1qM9BqFxY3t8PKDN4aFflBqGRfScPXCpU1trlx8o5QDpZxP_epBl8b"),
		rulebuilder.NoMatch("placeholder", "cad_r_<random>_<checksum>"),
		rulebuilder.NoMatch("three letter kind", "cad_abc_Hl8AIen6RBIWm6qyyEkVTcFQDCoeW60ZcSpRdNdmiL0rCHoE_LwAThq"),
		rulebuilder.NoMatch("uppercase kind", "cad_R_Hl8AIen6RBIWm6qyyEkVTcFQDCoeW60ZcSpRdNdmiL0rCHoE_LwAThq"),
		rulebuilder.NoMatch("short random part", "cad_r_Hl8AIen6RBIWm6qyyEkVTcFQDCoeW60ZcSpRdNdmiL0rCHo_LwAThq"),
		rulebuilder.NoMatch("long checksum", "cad_r_Hl8AIen6RBIWm6qyyEkVTcFQDCoeW60ZcSpRdNdmiL0rCHoE_LwAThqX"),
	},
})
