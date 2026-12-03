package scan_test

import (
	"testing"

	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	_ "github.com/betterleaks/betterleaks/v2/rules"
	_ "github.com/betterleaks/betterleaks/v2/rules/generic"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/stretchr/testify/require"
)

// The default rule fixtures carry the expected values independently of the
// scanner. Every reported value, including every component, needs a raw span.
func TestDefaultCaptureSpans(t *testing.T) {
	cfg, err := rulebuilder.Config()
	require.NoError(t, err)
	s, err := scan.New(cfg, scan.WithRegexEngine(re2.RE2{}))
	require.NoError(t, err)
	count := 0
	for _, rule := range cfg.Rules {
		for _, tc := range rule.Tests {
			if len(tc.Expect) == 0 || tc.Mode == "match" || rule.Regex == "" {
				continue // standalone component probes and path findings have no public value
			}
			spans, err := s.ScanSpans(t.Context(), sources.Fragment{Raw: tc.Input, Attributes: tc.Attributes})
			require.NoError(t, err, "%s/%s", rule.ID, tc.Name)
			values := make(map[string]bool)
			for _, span := range spans {
				values[tc.Input[span.Start:span.End]] = true
			}
			for _, want := range tc.Expect {
				if want.Secret != "" && !values[want.Secret] {
					t.Errorf("%s/%s: missing primary span", rule.ID, tc.Name)
				}
				for _, set := range want.ComponentSets {
					for id, value := range set {
						if value != "" && !values[value] {
							t.Errorf("%s/%s: missing %s span", rule.ID, tc.Name, id)
						}
					}
				}
			}
			count++
		}
	}
	t.Logf("checked %d positive content fixtures", count)
}
