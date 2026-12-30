package rules

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
	"github.com/betterleaks/betterleaks/v2/internal/ruletest"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
)

// oauthConventionSkips lists provider-specific conflicts, keyed
// "{secret rule ID}/{convention or trap}", with the reason. Try a FilterExpr
// on the value's format first (.github/CONTRIBUTING.md#oauthvalue-fields), so
// the convention keeps being tested. A skip that is no longer needed fails
// the test. Adding one needs review.
var oauthConventionSkips = map[string]string{
	// "{rule ID}/{convention}": "reason",
}

// TestOAuthConventions tests every OAuthApp against the shared framework
// conventions and traps (.github/CONTRIBUTING.md#testing-the-pair). Focus on
// one provider with:
//
//	go test ./rules -run TestOAuthConventions/zoom
func TestOAuthConventions(t *testing.T) {
	t.Parallel()
	sets := rulebuilder.OAuthRuleSets()
	require.NotEmpty(t, sets, "no rule uses rulebuilder.OAuthApp")
	scanners := make([]*scan.Scanner, len(engines))
	runners := make([]*ruletest.Runner, len(engines))
	for i, engine := range engines {
		var err error
		scanners[i], err = scan.New(fixtureConfig, scan.WithRegexEngine(engine))
		require.NoError(t, err)
		runners[i], err = ruletest.New(fixtureConfig, engine)
		require.NoError(t, err)
	}
	var usedMu sync.Mutex
	used := map[string]bool{}
	t.Cleanup(func() {
		usedMu.Lock()
		defer usedMu.Unlock()
		for _, key := range sortedNames(oauthConventionSkips) {
			if !used[key] {
				t.Errorf("oauthConventionSkips[%q] names no OAuthApp case; remove it", key)
			}
		}
	})
	for _, set := range sets {
		t.Run(set.ClientSecretRule, func(t *testing.T) {
			t.Parallel()
			render := strings.NewReplacer("{p}", set.Keywords[0], "{id}", set.ClientID, "{secret}", set.ClientSecret).Replace
			// failed reports a failure unless it is a listed skip, and
			// records that a skip is still needed.
			check := func(name, input string, problems []string) {
				key := set.ClientSecretRule + "/" + name
				if reason, skipped := oauthConventionSkips[key]; skipped {
					usedMu.Lock()
					used[key] = true
					usedMu.Unlock()
					if len(problems) == 0 {
						t.Errorf("%s: skip %q is no longer needed (%s); remove it from oauthConventionSkips", rulebuilder.File(set.ClientSecretRule), key, reason)
					}
					return
				}
				if len(problems) != 0 {
					t.Errorf("%s: %s / %s: %s\ninput:\n%s\nfix: if no other provider fails this case, compare this provider's Regex, ExtraFields and sample values with the input; otherwise it's an engine gap (Layer 0).",
						rulebuilder.File(set.ClientSecretRule), set.ClientSecretRule, name, strings.Join(problems, "; "), indent(input))
				}
			}

			for i, engine := range engines {
				want := oauthReporters(t, scanners[i], set.PairInput, set.ClientSecret)

				for _, name := range sortedNames(rulebuilder.OAuthConventions) {
					input := render(rulebuilder.OAuthConventions[name])
					check(name, input, conventionProblems(t, scanners[i], set, input, want, engine.Version()))
				}

				// The secret is reported without its ID.
				if alone, ok := withoutLines(set.PairInput, set.ClientID, set.ClientSecret); ok {
					var problems []string
					findings := oauthFindings(t, scanners[i], alone)
					if !slices.ContainsFunc(findings, func(f report.Finding) bool {
						return f.RuleID == set.ClientSecretRule && f.Match.Value == set.ClientSecret && len(f.ComponentSets) == 0
					}) {
						problems = append(problems, engine.Version()+": secret not reported without its client ID")
					}
					check("secret without its ID", alone, problems)
				}

				for _, name := range sortedNames(rulebuilder.OAuthTraps) {
					template := rulebuilder.OAuthTraps[name]
					input := render(template)
					var problems []string
					for _, side := range []struct {
						placeholder, rule string
						skip              bool
					}{
						{"{secret}", set.ClientSecretRule, set.ClientSecretPrefixed},
						// An ID next to a prefixed secret matches bare client ID fields.
						{"{id}", set.ClientIDRule, set.ClientIDPrefixed || set.ClientSecretPrefixed && strings.Contains(template, "{secret}")},
					} {
						if side.skip || !strings.Contains(template, side.placeholder) {
							continue
						}
						rule, ok := fixtureConfig.Rule(side.rule)
						require.True(t, ok)
						found, err := runners[i].Findings(t.Context(), rule, config.RuleTest{Name: name, Mode: "match", Input: input})
						require.NoError(t, err)
						for _, finding := range found {
							problems = append(problems, fmt.Sprintf("%s: %s matched %q", engine.Version(), side.rule, finding.Secret))
						}
					}
					check("trap "+name, input, problems)
				}
			}
		})
	}
}

// conventionProblems checks that the secret rule reports the secret with
// its ID attached, and that any other rule reporting the secret also reports
// it in the provider's own Pair input.
func conventionProblems(t *testing.T, scanner *scan.Scanner, set rulebuilder.OAuthRuleSet, input string, want []string, engine string) []string {
	t.Helper()
	var problems []string
	findings := oauthFindings(t, scanner, input)
	var reported, paired bool
	for _, f := range findings {
		if f.RuleID != set.ClientSecretRule || f.Match.Value != set.ClientSecret {
			continue
		}
		reported = true
		for _, components := range f.ComponentSets {
			for _, component := range components.Components {
				paired = paired || component.RuleID == set.ClientIDRule && component.Match.Value == set.ClientID
			}
		}
	}
	switch {
	case !reported:
		problems = append(problems, engine+": secret not reported")
	case !paired:
		problems = append(problems, engine+": secret reported without the client ID attached")
	}
	got := oauthReporters(t, scanner, input, set.ClientSecret)
	for _, id := range got {
		if id != set.ClientSecretRule && !slices.Contains(want, id) {
			problems = append(problems, fmt.Sprintf("%s: %s also reports the secret, but not in the Pair input (reported by %v)", engine, id, want))
		}
	}
	return problems
}

func oauthFindings(t *testing.T, scanner *scan.Scanner, input string) []report.Finding {
	t.Helper()
	var findings []report.Finding
	_, err := scanner.Scan(t.Context(), testFragment(config.RuleTest{Input: input}), func(f report.Finding) error {
		findings = append(findings, f)
		return nil
	})
	require.NoError(t, err)
	return findings
}

// oauthReporters is reporters for an exact value.
func oauthReporters(t *testing.T, scanner *scan.Scanner, input, value string) []string {
	t.Helper()
	var ids []string
	for _, f := range oauthFindings(t, scanner, input) {
		if f.Match.Value == value {
			ids = append(ids, f.RuleID)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// withoutLines removes the lines with the ID but not the secret.
func withoutLines(input, id, secret string) (string, bool) {
	var kept []string
	removed := false
	for _, line := range strings.Split(input, "\n") {
		if strings.Contains(line, id) && !strings.Contains(line, secret) {
			removed = true
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n"), removed
}

func sortedNames(m map[string]string) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func indent(s string) string {
	return "  " + strings.ReplaceAll(s, "\n", "\n  ")
}
