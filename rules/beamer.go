package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	Description: "Detected a Beamer API token, potentially compromising content management and exposing sensitive notifications and updates.",
	ID:          "beamer-api-token",
	Confidence:  "medium",
	Regex:       rulebuilder.ScopedAssignment([]string{"beamer"}, []string{"beamer"}, []string{"api_key", "api_token", "token"}, `(?i)b_[a-z0-9=_\-]{44}`),
	Keywords:    []string{"beamer"},
	FilterExpr:  rulebuilder.InScopeFilter([]string{"beamer"}, []string{"api_key", "api_token", "token"}, ""),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `beamerToken = "b_ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc903f"`, "b_ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc903f"),
		rulebuilder.NoMatch("firmware file name in a directory tree", "│\u00a0\u00a0 ├── R21A-A-V010SP13RC181024R16900-CN-B_250K-Release-OTA-97B6C6C59241976086FABDC41472150C.bfu"),
	},
})
