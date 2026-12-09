package rules

import (
	"context"
	"fmt"
	"os"
	stdregexp "regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/betterleaks/betterleaks/v2/analyze"
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/exprruntime"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
	"github.com/betterleaks/betterleaks/v2/internal/ruletest"
	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
)

var engines = []regexp.Engine{regexp.Stdlib{}, re2.RE2{}}

// TestMain reports an invalid rule, such as an unfinished make newrule
// scaffold, once instead of in every test that loads the rules.
func TestMain(m *testing.M) {
	if _, err := rulebuilder.Config(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// TestRules runs every rule's tests. Focus on one provider with:
//
//	go test ./rules -run TestRules/acme
func TestRules(t *testing.T) {
	cfg, err := rulebuilder.Config()
	require.NoError(t, err)
	runners := make([]*ruletest.Runner, len(engines))
	for i, engine := range engines {
		runners[i], err = ruletest.New(cfg, engine)
		require.NoError(t, err)
	}
	for _, rule := range cfg.Rules {
		t.Run(rule.ID, func(t *testing.T) {
			for i, engine := range engines {
				failures, err := runners[i].Run(t.Context(), rule)
				require.NoError(t, err)
				for _, failure := range failures {
					t.Errorf("%s: %s test %q: %v", rulebuilder.File(rule.ID), engine.Version(), failure.Test, failure.Err)
				}
			}
		})
	}
}

// TestDefaultConfigPrecedence runs each positive test with every rule active,
// so a new rule cannot silently hide an existing one through overlap or
// specificity. TestRules isolates each rule and cannot see this.
func TestDefaultConfigPrecedence(t *testing.T) {
	cfg, err := rulebuilder.Config()
	require.NoError(t, err)
	scanners := make([]*scan.Scanner, len(engines))
	for i, engine := range engines {
		scanners[i], err = scan.New(cfg, scan.WithRegexEngine(engine), scan.WithWorkers(1))
		require.NoError(t, err)
	}
	for _, rule := range cfg.Rules {
		if rule.SkipReport {
			continue // Components only report through their parents.
		}
		t.Run(rule.ID, func(t *testing.T) {
			for _, test := range rule.Tests {
				if len(test.Expect) == 0 {
					continue
				}
				want := rule.ID
				if winner, ok := intendedOverrides[rule.ID+"/"+test.Name]; ok {
					want = winner
				}
				for i, engine := range engines {
					var got []string
					_, err := scanners[i].Scan(t.Context(), testFragment(test), func(f report.Finding) error {
						got = append(got, f.RuleID)
						return nil
					})
					require.NoError(t, err)
					if !slices.Contains(got, want) {
						t.Errorf("%s: %s test %q: no %s finding with every rule active; got %v",
							rulebuilder.File(rule.ID), engine.Version(), test.Name, want, got)
					}
				}
			}
		})
	}
}

// intendedOverrides lists positive tests whose secret another, more specific
// rule reports in the full config, keyed by "rule/test" and valued by the
// winning rule.
var intendedOverrides = map[string]string{
	"generic-api-key/assignment":             "clojars-api-token",
	"generic-credential-uri/true positive 8": "mongodb-connection-string",
	// Specificity -50 defers to the dedicated token rule.
	"gitlab-incoming-mail-address-token/true positive 4": "gitlab-incoming-mail-token",
}

// testFragment scans a rule test's input as a single file.
type testFragment config.RuleTest

func (f testFragment) Fragments(_ context.Context, yield sources.FragmentsFunc) error {
	return yield(sources.Fragment{Raw: f.Input, Attributes: f.Attributes, StartLine: 1}, nil)
}

// TestCompile checks every regex and provider expression, including rules
// without tests.
func TestCompile(t *testing.T) {
	cfg, err := rulebuilder.Config()
	require.NoError(t, err)
	for _, engine := range engines {
		_, err := scan.New(cfg, scan.WithRegexEngine(engine), scan.WithPrecompile())
		require.NoError(t, err, engine.Version())
	}
	_, err = analyze.New(cfg, analyze.WithPrecompile())
	require.NoError(t, err)
	runtime, err := exprruntime.New(nil)
	require.NoError(t, err)
	for _, rule := range cfg.Rules {
		if rule.RevokeExpr != "" {
			_, err := runtime.CompileRevocation(rule.RevokeExpr)
			require.NoError(t, err, rule.ID)
		}
	}
}

// testConfig returns the default config narrowed to the rules ids, in order.
func testConfig(t testing.TB, ids ...string) *config.Config {
	t.Helper()
	cfg, err := rulebuilder.Config()
	require.NoError(t, err)
	rules := cfg.Rules
	cfg.Rules = nil
	for _, id := range ids {
		i := slices.IndexFunc(rules, func(rule config.Rule) bool { return rule.ID == id })
		require.NotEqual(t, -1, i, "no registered rule %q", id)
		cfg.Rules = append(cfg.Rules, rules[i])
	}
	return cfg
}

// testRule returns a copy of a registered rule.
func testRule(t testing.TB, id string) *config.Rule {
	t.Helper()
	return &testConfig(t, id).Rules[0]
}

var (
	inScopeOwnersRE   = stdregexp.MustCompile(`inScope\(finding,\s*\[([^\]]+)\]\)`)
	secondaryFieldsRE = stdregexp.MustCompile(`\[\^\\w\.-\]\(\?i:\(\?:([^)]+)\)\)`)
)

func extractInScopeOwners(filterExpr string) []string {
	m := inScopeOwnersRE.FindStringSubmatch(filterExpr)
	if len(m) < 2 {
		return nil
	}
	var out []string
	for _, part := range strings.Split(m[1], ",") {
		part = strings.TrimSpace(part)
		part = strings.Trim(part, `"`)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func extractFirstSecondaryField(regex string) string {
	m := secondaryFieldsRE.FindStringSubmatch(regex)
	if len(m) < 2 {
		return ""
	}
	first := strings.Split(m[1], "|")[0]
	return strings.ReplaceAll(first, `[_.-]?`, "_")
}

// TestScopedRegexFilterCatalog verifies every default rule using inScope(...)
// against the full 504-rule scanner: positive scoped YAML and SDK call matching
// (including composite components) and negative isolation under an unrelated
// scope owner.
func TestScopedRegexFilterCatalog(t *testing.T) {
	cfg, err := rulebuilder.Config()
	require.NoError(t, err)

	byID := make(map[string]config.Rule, len(cfg.Rules))
	for _, r := range cfg.Rules {
		byID[r.ID] = r
	}

	scanners := make([]*scan.Scanner, len(engines))
	for i, engine := range engines {
		scanners[i], err = scan.New(cfg, scan.WithRegexEngine(engine), scan.WithWorkers(1))
		require.NoError(t, err)
	}

	scopedCount := 0
	verifiedCount := 0

	for _, rule := range cfg.Rules {
		owners := extractInScopeOwners(rule.FilterExpr)
		if len(owners) == 0 {
			continue
		}
		scopedCount++

		field := extractFirstSecondaryField(rule.Regex)
		require.NotEmpty(t, field, "rule %q uses inScope but regex has no secondary field branch", rule.ID)

		// Pick the longest owner name (preferring clean brand names over prefixes).
		owner := ""
		for _, o := range owners {
			if len(o) > len(owner) {
				owner = o
			}
		}
		require.NotEmpty(t, owner, "rule %q has empty inScope owners", rule.ID)

		if rule.SkipReport {
			continue
		}

		var sample *config.RuleTest
		for idx := range rule.Tests {
			rt := &rule.Tests[idx]
			if len(rt.Expect) == 0 || rt.Expect[0].Secret == "" {
				continue
			}
			if len(rt.Attributes) > 0 {
				continue
			}
			if _, overridden := intendedOverrides[rule.ID+"/"+rt.Name]; overridden {
				continue
			}
			sample = rt
			break
		}
		if sample == nil {
			continue
		}
		verifiedCount++

		secret := sample.Expect[0].Secret

		var compYAMLLines []string
		var compCallArgs []string
		if len(sample.Expect[0].ComponentSets) > 0 {
			compIDs := make([]string, 0, len(sample.Expect[0].ComponentSets[0]))
			for cid := range sample.Expect[0].ComponentSets[0] {
				compIDs = append(compIDs, cid)
			}
			slices.Sort(compIDs)
			for idx, cid := range compIDs {
				csec := sample.Expect[0].ComponentSets[0][cid]
				cfield := fmt.Sprintf("extra_%d", idx)
				if cr, ok := byID[cid]; ok {
					if cf := extractFirstSecondaryField(cr.Regex); cf != "" {
						cfield = cf
					}
				}
				compYAMLLines = append(compYAMLLines, fmt.Sprintf("  %s: %q\n", cfield, csec))
				compCallArgs = append(compCallArgs, fmt.Sprintf("%s=%q", cfield, csec))
			}
		}

		yamlInput := fmt.Sprintf("%s:\n  %s: %q\n%s", owner, field, secret, strings.Join(compYAMLLines, ""))
		negInput := fmt.Sprintf("completely_unrelated_service:\n  %s: %q\n%s", field, secret, strings.Join(compYAMLLines, ""))

		var callInput string
		if !strings.ContainsAny(owner, "-_.") {
			callee := owner + "Client"
			if strings.HasSuffix(owner, "client") || strings.HasSuffix(owner, "sdk") {
				callee = owner
			}
			args := append([]string{fmt.Sprintf("%s=%q", field, secret)}, compCallArgs...)
			callInput = fmt.Sprintf("%s(%s)", callee, strings.Join(args, ", "))
		}

		t.Run(rule.ID, func(t *testing.T) {
			for i, engine := range engines {
				gotYAML := scanners[i].ScanString(yamlInput)
				foundYAML := false
				for _, f := range gotYAML {
					if f.RuleID == rule.ID && f.Match.Value == secret {
						foundYAML = true
						break
					}
				}
				if !foundYAML {
					var ids []string
					for _, f := range gotYAML {
						ids = append(ids, f.RuleID)
					}
					t.Errorf("%s YAML scoped input did not match %s; got %v\ninput:\n%s", engine.Version(), rule.ID, ids, yamlInput)
				}

				if callInput != "" {
					gotCall := scanners[i].ScanString(callInput)
					foundCall := false
					for _, f := range gotCall {
						if f.RuleID == rule.ID && f.Match.Value == secret {
							foundCall = true
							break
						}
					}
					if !foundCall {
						var ids []string
						for _, f := range gotCall {
							ids = append(ids, f.RuleID)
						}
						t.Errorf("%s SDK call scoped input did not match %s; got %v\ninput:\n%s", engine.Version(), rule.ID, ids, callInput)
					}
				}

				gotNeg := scanners[i].ScanString(negInput)
				for _, f := range gotNeg {
					if f.RuleID == rule.ID {
						t.Errorf("%s unrelated owner unexpectedly matched %s\ninput:\n%s", engine.Version(), rule.ID, negInput)
					}
				}
			}
		})
	}

	require.GreaterOrEqual(t, scopedCount, 200, "expected full catalog rollout of scoped rules")
	require.GreaterOrEqual(t, verifiedCount, 175, "expected broad automated catalog verification")
}
