package generic

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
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
		input  string
		rule   string
		secret string
	}{
		{fmt.Sprintf("{\"password\":\"%s\"}", token), "generic-password", token},
		{fmt.Sprintf("{\"content\":\"{\\\"password\\\":\\\"%s\\\"}\"}", token), "generic-password", token},
		{fmt.Sprintf("{\"content\":\"{\\n  \\\"password\\\": \\\"%s\\\"\\n}\"}", token), "generic-password", token},
		{`{"content":"{\"password\":\"hunter\\\"2secret\"}"}`, "generic-password", `hunter\\\"2secret`},
		{`{"content":"{\"password\":\"hunter2\",\"role\":\"admin\"}"}`, "generic-password", "hunter2"},
		{`{"content":"{\"password\":\"hunter\\\"2secret\",\"role\":\"admin\"}"}`, "generic-password", `hunter\\\"2secret`},
		{fmt.Sprintf("{\"api_key\":\"%s\"}", token), "generic-api-key", token},
		{fmt.Sprintf("{\"content\":\"{\\\"api_key\\\":\\\"%s\\\"}\"}", token), "generic-api-key", token},
		{fmt.Sprintf("{\"content\":\"password = '%s'\"}", token), "generic-password", token},
		{fmt.Sprintf("{\"content\":\"password = '%s'\\nnext\"}", token), "generic-password", token},
	}
	negativeInputs := []string{
		"{\"password\":\"tiny\"}",
		"{\"content\":\"{\\\"password\\\":\\\"tiny\\\"}\"}",
		`{"content":"{\"password\":\"tiny\",\"role\":\"admin\"}"}`,
		`{"content":"password = false"}`,
		`{"content":"password = undefined"}`,
		`{"content":"password = null"}`,
		`{"content":"password = true"}`,
		`{"content":"password = process.env.PASSWORD"}`,
		`{"content":"password = config.password"}`,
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
				t.Errorf("expected one finding for engine %s, form %d, input %q, got %d", engine.Version(), i+1, tc.input, len(findings))
				continue
			}
			require.Equal(t, tc.rule, findings[0].RuleID, "engine %s, form %d", engine.Version(), i+1)
			require.Equal(t, tc.secret, findings[0].Match.Value, "engine %s, form %d", engine.Version(), i+1)
		}
		for _, input := range negativeInputs {
			require.Empty(t, scanner.ScanString(input), "engine %s, input %q", engine.Version(), input)
		}
	}
}

func TestGenericPasswordShortEscapedJSONDoesNotConsumeFollowingField(t *testing.T) {
	const input = `{"content":"{\"password\":\"tiny\",\"role\":\"admin\"}"}`
	for _, engine := range []regexp.Engine{regexp.Stdlib{}, re2.RE2{}} {
		t.Run(engine.Version(), func(t *testing.T) {
			scanner, err := scan.New(testConfig(t, "generic-password", "generic-username"), scan.WithRegexEngine(engine))
			require.NoError(t, err)
			require.Empty(t, scanner.ScanString(input))
		})
	}
}

func TestGenericAPIKeyEscapedJSONDoesNotConsumeFollowingField(t *testing.T) {
	const token = "Zf3D0LXCM3EIMbgJpUNnkRtOfOueHznB"
	const input = `{"content":"{\"api_key\":\"Zf3D0LXCM3EIMbgJpUNnkRtOfOueHznB\",\"role\":\"admin\"}"}`
	for _, engine := range []regexp.Engine{regexp.Stdlib{}, re2.RE2{}} {
		t.Run(engine.Version(), func(t *testing.T) {
			scanner, err := scan.New(testConfig(t, "generic-api-key"), scan.WithRegexEngine(engine))
			require.NoError(t, err)
			findings := scanner.ScanString(input)
			require.Len(t, findings, 1)
			require.Equal(t, "generic-api-key", findings[0].RuleID)
			require.Equal(t, token, findings[0].Match.Value)
		})
	}
}

func TestGenericPasswordEscapedJSONInSourceFile(t *testing.T) {
	for _, engine := range []regexp.Engine{regexp.Stdlib{}, re2.RE2{}} {
		t.Run(engine.Version(), func(t *testing.T) {
			scanner, err := scan.New(testConfig(t, "generic-password", "generic-username"), scan.WithRegexEngine(engine))
			require.NoError(t, err)

			source := &sources.Reader{
				Content:    strings.NewReader(`"{\"password\":\"hunter\\\"2secret\",\"role\":\"admin\"}"`),
				Attributes: map[string]string{sources.AttrPath: "app.js"},
			}
			var findings []report.Finding
			summary, err := scanner.Scan(t.Context(), source, func(finding report.Finding) error {
				findings = append(findings, finding)
				return nil
			})
			require.NoError(t, err)
			require.Equal(t, 1, summary.Findings)
			require.Len(t, findings, 1)
			require.Equal(t, `hunter\\\"2secret`, findings[0].Match.Value)
		})
	}
}
