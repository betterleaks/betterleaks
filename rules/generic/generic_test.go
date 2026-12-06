package generic

import (
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/stretchr/testify/require"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

// TestMain reports an invalid rule, such as an unfinished make newrule
// scaffold, once instead of in every test that loads the rules.
func TestMain(m *testing.M) {
	if _, err := rulebuilder.Config(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// testConfig returns the global policy with the generic rules ids, in order.
// Only this package's rules are registered in its tests.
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

func TestGenericRulesDetectEscapedJSONSecrets(t *testing.T) {
	const token = "Zf3D0LXCM3EIMbgJpUNnkRtOfOueHznB"

	cases := []struct {
		input string
		rule  string
	}{
		{fmt.Sprintf("{\"password\":\"%s\"}", token), "generic-password"},
		{fmt.Sprintf("{\"content\":\"{\\\"password\\\":\\\"%s\\\"}\"}", token), "generic-password"},
		{fmt.Sprintf("{\"content\":\"{\\n  \\\"password\\\": \\\"%s\\\"\\n}\"}", token), "generic-password"},
		{fmt.Sprintf("{\"api_key\":\"%s\"}", token), "generic-api-key"},
		{fmt.Sprintf("{\"content\":\"{\\\"api_key\\\":\\\"%s\\\"}\"}", token), "generic-api-key"},
		{fmt.Sprintf("{\"content\":\"password = '%s'\"}", token), "generic-password"},
		{fmt.Sprintf("{\"content\":\"password = '%s'\\nnext\"}", token), "generic-password"},
	}
	negativeInputs := []string{
		"{\"password\":\"tiny\"}",
		"{\"content\":\"{\\\"password\\\":\\\"tiny\\\"}\"}",
		"{\"api_key\":\"aaaaaaaaaaaaaaaa\"}",
		"{\"content\":\"{\\\"api_key\\\":\\\"YOUR_API_KEY\\\"}\"}",
	}

	for _, engine := range []regexp.Engine{regexp.Stdlib{}, re2.RE2{}} {
		cfg := testConfig(t, "generic-api-key", "generic-password", "generic-username")
		scanner, err := scan.New(cfg, scan.WithRegexEngine(engine))
		require.NoError(t, err)

		for i, tc := range cases {
			findings := scanner.ScanString(tc.input)
			if len(findings) != 1 {
				t.Fatalf("expected one finding for engine %s, form %d, input %q, got %d", engine.Version(), i+1, tc.input, len(findings))
			}
			require.Equal(t, tc.rule, findings[0].RuleID, "engine %s, form %d", engine.Version(), i+1)
			require.Equal(t, token, findings[0].Match.Value, "engine %s, form %d", engine.Version(), i+1)
		}
		for _, input := range negativeInputs {
			require.Empty(t, scanner.ScanString(input), "engine %s, input %q", engine.Version(), input)
		}
	}
}
