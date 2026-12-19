package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

// Format: https://stackradar.com/docs/api-tokens
// sr_api_, then 37 random base62 characters and a 6-character checksum: the
// CRC32 of the random part in base62 (0-9A-Za-z), left-padded with 0.
//
// Validation lists the caller's organizations, one per page: 200 for a live
// token, 401 for an unknown, expired or revoked one. A live token whose owner
// has not verified their email gets 403, so 403 stays unknown.
var _ = rulebuilder.Add(config.Rule{
	ID:          "stackradar-api-token",
	Confidence:  "high",
	Description: "Detected a StackRadar API token, which can read the data of every StackRadar organization its owner belongs to.",
	Regex:       rulebuilder.Token(`sr_api_[0-9A-Za-z]{43}`),
	Keywords:    []string{"sr_api_"},
	FilterExpr:  rulebuilder.MinEntropy(3.5),
	ValidateExpr: `let r = http.get("https://stackradar.com/api/v1/organizations?per_page=1", {
    "Authorization": "Bearer " + finding["secret"],
    "Accept": "application/json"
  });
r.status == 200 && type(r.json) == "map" && type(r.json?.data) == "array" ? {
    "result": "valid"
  } : r.status == 401 ? {
    "result": "invalid",
    "reason": "Unauthorized"
  } : validate.unknown(r)`,
	// https://stackradar.com/docs/api/auth/sign-out/
	// Revokes only the calling token, with 204 No Content.
	RevokeExpr: `let r = http.post("https://stackradar.com/api/v1/auth/logout", {
    "Authorization": "Bearer " + finding["secret"],
    "Accept": "application/json"
  }, "");
r.status == 204 ? {
    "result": "revoked"
  } : revoke.unknown(r)`,
	Tests: []config.RuleTest{
		rulebuilder.Match("bare token", "sr_api_Wk3qT9vLmZp2RxYb7HcNfD4sJgU8eA6tKoV1i4XCDKN", "sr_api_Wk3qT9vLmZp2RxYb7HcNfD4sJgU8eA6tKoV1i4XCDKN"),
		rulebuilder.Match("environment variable", "STACKRADAR_API_TOKEN=sr_api_fdDqmcNDnPvSHtnKRSvQL4i5Mz36vhk0VzSQH2J5vFe", "sr_api_fdDqmcNDnPvSHtnKRSvQL4i5Mz36vhk0VzSQH2J5vFe"),
		rulebuilder.Match("authorization header", `curl -H "Authorization: Bearer sr_api_Wk3qT9vLmZp2RxYb7HcNfD4sJgU8eA6tKoV1i4XCDKN" https://stackradar.com/api/v1/organizations`, "sr_api_Wk3qT9vLmZp2RxYb7HcNfD4sJgU8eA6tKoV1i4XCDKN"),
		rulebuilder.NoMatch("one character short", "sr_api_Wk3qT9vLmZp2RxYb7HcNfD4sJgU8eA6tKoV1i4XCDK"),
		rulebuilder.NoMatch("one character long", "sr_api_Wk3qT9vLmZp2RxYb7HcNfD4sJgU8eA6tKoV1i4XCDKNx"),
		rulebuilder.NoMatch("character outside base62", "sr_api_Wk3qT9vLmZp2RxYb7HcNfD4sJgU8eA6tKoV1i4XCD-N"),
		rulebuilder.NoMatch("placeholder", "sr_api_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
		rulebuilder.NoMatch("inside a longer identifier", "my_sr_api_Wk3qT9vLmZp2RxYb7HcNfD4sJgU8eA6tKoV1i4XCDKN"),
	},
})
