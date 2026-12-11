package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "deepgram-api-key",
	Confidence:  "high",
	Description: "Detected a Deepgram API Key, which may expose speech recognition services and audio data to unauthorized access.",
	Regex:       rulebuilder.ProviderAssignment([]string{"deepgram"}, `(?i)[a-f0-9]{40}`),
	Keywords:    []string{"deepgram"},
	FilterExpr:  `entropy(finding["secret"]) < 3.3 || tokenRatio(finding["secret"]) >= 2.5`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `deepgramToken = "1f7b169c846f218ab552fa82fbf86758bf5c97d2"`, "1f7b169c846f218ab552fa82fbf86758bf5c97d2"),
		rulebuilder.NoMatch("Too short", "deepgram_key = 948c19ecde2818a1a357fffb14d2fc2a"),
		rulebuilder.NoMatch("All zeros (low entropy)", "deepgram_key = 0000000000000000000000000000000000000000"),
		rulebuilder.Match("direct", `DEEPGRAM = "1f7b169c846f218ab552fa82fbf86758bf5c97d2"`, "1f7b169c846f218ab552fa82fbf86758bf5c97d2"),
		rulebuilder.Match("multiline client call", `DeepgramClient(
    logger=get_logger("dg"),
    trace_id="9a3c4e5f60718293a4b5c6d7e8f90123456789ab",
    api_key="1f7b169c846f218ab552fa82fbf86758bf5c97d2",
)`, "1f7b169c846f218ab552fa82fbf86758bf5c97d2"),
		// Matches cannot overlap, so a second field in the same call is left
		// to the generic rule.
		rulebuilder.Match("first of two fields", `DeepgramClient(key="1f7b169c846f218ab552fa82fbf86758bf5c97d2", token="9a3c4e5f60718293a4b5c6d7e8f90123456789ab")`, "1f7b169c846f218ab552fa82fbf86758bf5c97d2"),
		rulebuilder.Match("call ends at semicolon", `DeepgramClient(api_key="1f7b169c846f218ab552fa82fbf86758bf5c97d2"); OtherClient(api_key="9a3c4e5f60718293a4b5c6d7e8f90123456789ab")`, "1f7b169c846f218ab552fa82fbf86758bf5c97d2"),
		rulebuilder.Match("quoted paren before field", `DeepgramClient(note="unbalanced ) inside string", api_key="1f7b169c846f218ab552fa82fbf86758bf5c97d2")`, "1f7b169c846f218ab552fa82fbf86758bf5c97d2"),
		rulebuilder.NoMatch("field with underscore prefix", `DeepgramClient(other_api_key="1f7b169c846f218ab552fa82fbf86758bf5c97d2")`),
		rulebuilder.NoMatch("field with hyphen prefix", `DeepgramClient(other-api-key="1f7b169c846f218ab552fa82fbf86758bf5c97d2")`),
		rulebuilder.NoMatch("field of another object", `DeepgramClient(other.api_key="1f7b169c846f218ab552fa82fbf86758bf5c97d2")`),
		rulebuilder.NoMatch("field of a nested call", `DeepgramClient(other=OtherClient(api_key="1f7b169c846f218ab552fa82fbf86758bf5c97d2"))`),
		rulebuilder.NoMatch("comparison", `DeepgramClient(api_key == "1f7b169c846f218ab552fa82fbf86758bf5c97d2")`),
		rulebuilder.NoMatch("too long", `DeepgramClient(api_key="1f7b169c846f218ab552fa82fbf86758bf5c97d2extra")`),
		rulebuilder.NoMatch("low entropy in call", `DeepgramClient(api_key="0000000000000000000000000000000000000000")`),
		rulebuilder.Match("method call", `deepgram.transcribe(api_key="1f7b169c846f218ab552fa82fbf86758bf5c97d2")`, "1f7b169c846f218ab552fa82fbf86758bf5c97d2"),
		rulebuilder.NoMatch("prefixed class name", `MockDeepgramClient(api_key="1f7b169c846f218ab552fa82fbf86758bf5c97d2")`),
		rulebuilder.Match("commented call", `# DeepgramClient(api_key="1f7b169c846f218ab552fa82fbf86758bf5c97d2")`, "1f7b169c846f218ab552fa82fbf86758bf5c97d2"),
		rulebuilder.Match("yaml wrapper, not a foreign child or sibling", `services:
  deepgram:
    auth:
      api-key: "1f7b169c846f218ab552fa82fbf86758bf5c97d2"
    other_service:
      api_key: "9a3c4e5f60718293a4b5c6d7e8f90123456789ab"
  other:
    api_key: "9a3c4e5f60718293a4b5c6d7e8f90123456789ab"`, "1f7b169c846f218ab552fa82fbf86758bf5c97d2"),
		rulebuilder.NoMatch("comparison block", `if name == "deepgram" {
  api_key = "9a3c4e5f60718293a4b5c6d7e8f90123456789ab"
}`),
		rulebuilder.Match("hcl provider block", `provider "deepgram" {
  api_key = "1f7b169c846f218ab552fa82fbf86758bf5c97d2"
}`, "1f7b169c846f218ab552fa82fbf86758bf5c97d2"),
	},
})
