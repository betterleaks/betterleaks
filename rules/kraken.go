package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "kraken-access-token",
	Confidence:  "medium",
	Description: "Identified a Kraken Access Token, potentially compromising cryptocurrency trading accounts and financial security.",
	Regex:       rulebuilder.ScopedAssignment([]string{"kraken"}, []string{"kraken"}, []string{"api_secret", "private_key", "secret_key", "access_token", "token"}, `(?i)[a-z0-9\/=_\+\-]{80,90}`),
	Keywords: []string{
		"kraken",
	},
	FilterExpr: rulebuilder.InScopeFilter([]string{"kraken"}, []string{"api_secret", "private_key", "secret_key", "access_token", "token"}, `entropy(finding["secret"]) < 4.0 || tokenRatio(finding["secret"]) >= 2.5`),
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `krakenToken = "wrte4fspg1n/1+o3ned81p0j9g+_bikz102/gqjcar1ovuik4sdzjvqx8cqhn2kn68qc1v+x9+wf6=kj"`, "wrte4fspg1n/1+o3ned81p0j9g+_bikz102/gqjcar1ovuik4sdzjvqx8cqhn2kn68qc1v+x9+wf6=kj"),
	},
})
