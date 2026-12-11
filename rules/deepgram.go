package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "deepgram-api-key",
	Confidence:  "high",
	Description: "Detected a Deepgram API Key, which may expose speech recognition services and audio data to unauthorized access.",
	Regex:       rulebuilder.Assignment([]string{"deepgram"}, `(?i)[a-f0-9]{40}`),
	Keywords:    []string{"deepgram"},
	FilterExpr:  `entropy(finding["secret"]) < 3.3 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `deepgramToken = "1f7b169c846f218ab552fa82fbf86758bf5c97d2"`, "1f7b169c846f218ab552fa82fbf86758bf5c97d2"),
		rulebuilder.NoMatch("Too short", "deepgram_key = 948c19ecde2818a1a357fffb14d2fc2a"),
		rulebuilder.NoMatch("All zeros (low entropy)", "deepgram_key = 0000000000000000000000000000000000000000"),
	},
	ValidateExpr: `let r = http.get("https://api.deepgram.com/v1/auth/token", {"Authorization": "Token " + finding["secret"]});
(r.status in [200]) ? {
  "result": "valid",
  "analysis": {
    "id": reduce(["subject"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "email": reduce(["email"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json),
    "scopes": reduce(["scopes"], {type(#acc) == "map" ? get(#acc, #) : nil}, r.json)
  }
} :
(r.status in [401]) ? {"result": "invalid"} :
validate.unknown(r)`,
	AnalyzeExpr: `let input = validation.analysis ?? {};
{
  "identity": {
    "id": type(input["id"]) == "string" ? input["id"] : type(input["id"]) in ["int", "float"] ? toJSON(input["id"]) : "",
    "email": type(input["email"]) == "string" ? input["email"] : ""
  },
  "metadata": fromPairs(filter(toPairs({
    "scopes": input["scopes"]
  }), {#[1] != nil && (type(#[1]) != "string" || trim(#[1]) != "") && #[1] != [] && #[1] != {}}))
}`,
})
