package provider

import (
	"testing"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/stretchr/testify/require"
)

func TestLocalChecksUnavailableHelpers(t *testing.T) {
	for _, expr := range []string{"http", "env", "aws", "azure", "gcp", "ctx", "__runtime", "revoke"} {
		t.Run(expr, func(t *testing.T) {
			var rule config.Rule
			rule.ID = "fixture"
			rule.ValidateExpr = expr
			var cfg config.Config
			cfg.Rules = []config.Rule{rule}
			checks := NewLocalChecks(&cfg, true)
			var f report.Finding
			f.RuleID = rule.ID
			require.NoError(t, checks.Apply(t.Context(), &f))
			require.Equal(t, report.ValidationStatusNeedsValidation, f.Analysis.Status)
		})
	}
}

func TestLocalChecksComponents(t *testing.T) {
	var rule config.Rule
	rule.ID = "fixture"
	rule.ValidateExpr = `{"result": components.part.secret == "example" ? "valid" : "invalid"}`
	rule.AnalyzeExpr = `{"capabilities":["read"]}`
	var cfg config.Config
	cfg.Rules = []config.Rule{rule}
	var f report.Finding
	f.RuleID = rule.ID
	for _, v := range []string{"other", "example"} {
		var part report.ComponentFinding
		part.RuleID = "part"
		part.Match.Value = v
		var set report.ComponentSet
		set.Components = []report.ComponentFinding{part}
		f.ComponentSets = append(f.ComponentSets, set)
	}
	require.NoError(t, NewLocalChecks(&cfg, true).Apply(t.Context(), &f))
	require.Equal(t, report.ValidationStatusInvalid, f.ComponentSets[0].Analysis.Status)
	require.Equal(t, report.ValidationStatusValid, f.ComponentSets[1].Analysis.Status)
	require.Equal(t, report.SeverityMedium, f.Analysis.Severity)
}
