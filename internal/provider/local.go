package provider

import (
	"context"
	"slices"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/analyze"
	"github.com/betterleaks/betterleaks/v2/internal/exprruntime"
	"github.com/betterleaks/betterleaks/v2/report"
)

// LocalChecks holds immutable, offline rule programs. An unavailable program
// is distinct from an absent rule and never falls back to a provider runtime.
type LocalChecks map[string]localRule

type localRule struct {
	validate            *exprruntime.LocalCheck
	analyze             *exprruntime.LocalCheck
	analysisUnavailable bool
}

// NewLocalChecks compiles the local expressions once per scanner.
func NewLocalChecks(cfg *config.Config, analysis bool) LocalChecks {
	checks := make(LocalChecks)
	for _, r := range cfg.Rules {
		if r.ValidateExpr == "" {
			continue
		}
		var rule localRule
		var err error
		rule.validate, err = exprruntime.CompileLocalCheck(r.ValidateExpr, false)
		if err != nil {
			checks[r.ID] = rule
			continue
		}
		if analysis && r.AnalyzeExpr != "" {
			rule.analyze, err = exprruntime.CompileLocalCheck(r.AnalyzeExpr, true)
			rule.analysisUnavailable = err != nil
		}
		checks[r.ID] = rule
	}
	return checks
}

// Apply evaluates only the current finding. Keep each component combination's
// evidence together and expose the same status rollup as other reports.
func (checks LocalChecks) Apply(ctx context.Context, f *report.Finding) error {
	rule, ok := checks[f.RuleID]
	if !ok {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	finding := map[string]any{"rule_id": f.RuleID, "secret": f.Match.Value, "captures": f.Match.Captures}
	secrets := f.CredentialValues()
	if len(f.ComponentSets) == 0 {
		f.Analysis = report.SanitizeAnalysis(rule.evaluate(finding, nil), secrets)
		return nil
	}
	f.ComponentSets = slices.Clone(f.ComponentSets)
	for i := range f.ComponentSets {
		if err := ctx.Err(); err != nil {
			return err
		}
		set := &f.ComponentSets[i]
		components := make(map[string]any, len(set.Components))
		for _, c := range set.Components {
			components[c.RuleID] = map[string]any{"secret": c.Match.Value, "captures": c.Match.Captures}
		}
		set.Analysis = report.SanitizeAnalysis(rule.evaluate(finding, components), secrets)
		if betterAnalysis(f.Analysis, set.Analysis) {
			f.Analysis = set.Analysis
		}
	}
	if f.ComponentSetsTruncated && f.Analysis.Status != report.ValidationStatusValid {
		f.Analysis.Status = report.ValidationStatusNeedsValidation
		f.Analysis.StatusReason = "component combination limit reached"
	}
	return nil
}

func (rule localRule) evaluate(finding, components map[string]any) report.Analysis {
	var result report.Analysis
	if rule.validate == nil {
		result.Status = report.ValidationStatusNeedsValidation
		result.StatusReason = "validation expression unavailable in local mode"
		return result
	}
	value, err := rule.validate.Eval(finding, components, nil)
	if err != nil {
		result.Status = report.ValidationStatusError
		result.StatusReason = "local validation failed"
		return result
	}
	validation := ParseResult(value)
	if validation.Status == report.ValidationStatusValid {
		switch {
		case rule.analysisUnavailable:
			result.Metadata = map[string]any{"analysis_error": "analysis expression unavailable in local mode"}
		case rule.analyze != nil:
			private := map[string]any{"status": string(validation.Status), "reason": validation.Reason, "metadata": validation.Metadata, "analysis": validation.Analysis}
			value, err := rule.analyze.Eval(finding, components, private)
			if err == nil {
				result, err = analyze.ParseResult(value)
			}
			if err != nil {
				result.Metadata = map[string]any{"analysis_error": "local analysis failed"}
			}
		}
	}
	return combineAnalysis(validation, result)
}
