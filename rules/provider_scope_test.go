package rules

import (
	"regexp/syntax"
	"slices"
	"strings"
	"testing"

	"github.com/lucasjones/reggen"
	"github.com/stretchr/testify/require"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
)

// TestProviderScopes passes each positive test's secret to an SDK call named
// for the provider of every rule built with ProviderAssignment. With every
// rule active, the rule must report it, and no rule may report it that does
// not also report the test's own input: a sibling rule that also claimed the
// field would share the same shape, and should stay an Assignment.
func TestProviderScopes(t *testing.T) {
	cfg, err := rulebuilder.Config()
	require.NoError(t, err)
	scanner, err := scan.New(cfg, scan.WithWorkers(1))
	require.NoError(t, err)
	scoped := 0
	for _, rule := range cfg.Rules {
		names := rulebuilder.ProviderNames(rule.Regex)
		if names == nil {
			continue
		}
		scoped++
		t.Run(rule.ID, func(t *testing.T) {
			provider := providerName(t, names)
			probed := 0
			for _, test := range rule.Tests {
				if len(test.Expect) != 1 || test.Expect[0].Secret == "" {
					continue
				}
				secret := test.Expect[0].Secret
				want := reporters(t, scanner, test.Input, secret)
				if !slices.Contains(want, rule.ID) {
					continue // A more specific rule reports this test's secret.
				}
				probed++
				input := provider + `Client(api_key="` + secret + `")`
				got := reporters(t, scanner, input, secret)
				if !slices.Contains(got, rule.ID) || slices.ContainsFunc(got, func(id string) bool { return !slices.Contains(want, id) }) {
					t.Errorf("%s: %s reported by %v, want %s and at most %v as for %q", rulebuilder.File(rule.ID), input, got, rule.ID, want, test.Input)
				}
			}
			if probed == 0 {
				t.Errorf("%s: no positive test reports %s with every rule active", rulebuilder.File(rule.ID), rule.ID)
			}
		})
	}
	require.NotZero(t, scoped, "no rule uses ProviderAssignment")
}

// providerName returns a literal name, or a sample of the first name when
// every name is a pattern.
func providerName(t *testing.T, names []string) string {
	t.Helper()
	for _, name := range names {
		if re, err := syntax.Parse(name, syntax.Perl); err == nil && re.Op == syntax.OpLiteral {
			return name
		}
	}
	generator, err := reggen.NewGenerator(names[0])
	require.NoError(t, err)
	generator.SetSeed(1)
	return generator.Generate(1)
}

// reporters returns the sorted rule IDs that report secret in input.
func reporters(t *testing.T, scanner *scan.Scanner, input, secret string) []string {
	t.Helper()
	var ids []string
	_, err := scanner.Scan(t.Context(), testFragment(config.RuleTest{Input: input}), func(f report.Finding) error {
		if strings.Contains(f.Match.Value, secret) || strings.Contains(secret, f.Match.Value) {
			ids = append(ids, f.RuleID)
		}
		return nil
	})
	require.NoError(t, err)
	slices.Sort(ids)
	return slices.Compact(ids)
}
