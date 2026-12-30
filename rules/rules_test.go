package rules

import (
	"context"
	"fmt"
	"os"
	"slices"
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

// Keep the validated registry read-only for individual provider fixtures.
var fixtureConfig *config.Config

// TestMain reports an invalid rule, such as an unfinished make newrule
// scaffold, once instead of in every test that loads the rules.
func TestMain(m *testing.M) {
	cfg, err := rulebuilder.Config()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fixtureConfig = cfg
	os.Exit(m.Run())
}

// sharedValidationTests run on every rule that has Validation tests. A rate
// limit or an outage alone says nothing about the credential.
var sharedValidationTests = []config.RuleTest{
	rulebuilder.Validation("every rule: 429 with no body", rulebuilder.MockResponse{Status: 429}, rulebuilder.Unknown),
	rulebuilder.Validation("every rule: 500 with no body", rulebuilder.MockResponse{Status: 500}, rulebuilder.Unknown),
}

// TestRules runs every rule's tests, and sharedValidationTests. Focus on one
// provider with:
//
//	go test ./rules -run TestRules/acme
func TestRules(t *testing.T) {
	t.Parallel()
	runners := make([]*ruletest.Runner, len(engines))
	for i, engine := range engines {
		var err error
		runners[i], err = ruletest.New(fixtureConfig, engine)
		require.NoError(t, err)
	}
	for _, rule := range fixtureConfig.Rules {
		if slices.ContainsFunc(rule.Tests, func(test config.RuleTest) bool { return test.Validation != nil }) {
			rule.Tests = slices.Concat(rule.Tests, sharedValidationTests)
		}
		t.Run(rule.ID, func(t *testing.T) {
			t.Parallel()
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
	t.Parallel()
	scanners := make([]*scan.Scanner, len(engines))
	for i, engine := range engines {
		var err error
		scanners[i], err = scan.New(fixtureConfig, scan.WithRegexEngine(engine))
		require.NoError(t, err)
	}
	for _, rule := range fixtureConfig.Rules {
		if rule.SkipReport {
			continue // Components only report through their parents.
		}
		t.Run(rule.ID, func(t *testing.T) {
			t.Parallel()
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
	t.Parallel()
	for _, engine := range engines {
		t.Run(engine.Version(), func(t *testing.T) {
			t.Parallel()
			_, err := scan.New(fixtureConfig, scan.WithRegexEngine(engine), scan.WithPrecompile())
			require.NoError(t, err, engine.Version())
		})
	}
	t.Run("analyze", func(t *testing.T) {
		t.Parallel()
		_, err := analyze.New(fixtureConfig, analyze.WithPrecompile())
		require.NoError(t, err)
	})
	t.Run("revoke", func(t *testing.T) {
		t.Parallel()
		runtime, err := exprruntime.New(nil)
		require.NoError(t, err)
		for _, rule := range fixtureConfig.Rules {
			if rule.RevokeExpr != "" {
				_, err := runtime.CompileRevocation(rule.RevokeExpr)
				require.NoError(t, err, rule.ID)
			}
		}
	})
}

// testRule returns a copy of a registered rule.
func testRule(t testing.TB, id string) *config.Rule {
	t.Helper()
	rule, ok := fixtureConfig.Rule(id)
	require.True(t, ok, "no registered rule %q", id)
	return &rule
}
