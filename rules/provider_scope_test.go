package rules

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
)

// TestProviderScopes passes each positive test's secret to an SDK call named
// for the rule's provider. With every rule active, a rule built with
// ProviderAssignment must report it, and no rule may report it that does not
// also report the test's own input: a sibling rule that also claimed the
// field would share the same shape, and should stay an Assignment.
func TestProviderScopes(t *testing.T) {
	cfg, err := rulebuilder.Config()
	require.NoError(t, err)
	scanner, err := scan.New(cfg, scan.WithWorkers(1))
	require.NoError(t, err)
	scoped := 0
	for _, rule := range cfg.Rules {
		if rule.SkipReport || len(rule.Components) > 0 || len(rule.Keywords) == 0 {
			continue
		}
		re := regexp.MustCompile(rule.Regex)
		for _, test := range rule.Tests {
			if len(test.Expect) != 1 || test.Expect[0].Secret == "" {
				continue
			}
			secret := test.Expect[0].Secret
			input := rule.Keywords[0] + `Client(api_key="` + secret + `")`
			if !captures(re, input, secret) || captures(re, `OtherClient(api_key="`+secret+`")`, secret) {
				continue // The rule does not attribute fields to a provider.
			}
			want := reporters(t, scanner, test.Input, secret)
			if !slices.Contains(want, rule.ID) {
				continue // A component, reported only with its parent.
			}
			scoped++
			t.Run(rule.ID+"/"+test.Name, func(t *testing.T) {
				got := reporters(t, scanner, input, secret)
				if !slices.Contains(got, rule.ID) || slices.ContainsFunc(got, func(id string) bool { return !slices.Contains(want, id) }) {
					t.Errorf("%s: %s reported by %v, want %s and at most %v as for %q", rulebuilder.File(rule.ID), input, got, rule.ID, want, test.Input)
				}
			})
		}
	}
	require.NotZero(t, scoped, "no rule matched a provider-scoped call")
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

func captures(re *regexp.Regexp, input, secret string) bool {
	m := re.FindStringSubmatch(input)
	return len(m) > 1 && slices.Contains(m[1:], secret)
}
