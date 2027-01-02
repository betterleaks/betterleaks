package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRuleValidateRechecksCurrentData(t *testing.T) {
	rule := Rule{ID: "test", Regex: `secret`}
	require.NoError(t, rule.Validate())

	rule.ID = ""
	require.ErrorContains(t, rule.Validate(), "|id| is missing or empty")
}

func TestRuleValidateAssertsRuleIsNotNil(t *testing.T) {
	var rule *Rule
	require.ErrorContains(t, rule.Validate(), "rule is required")
}

func TestRuleValidateBuildsHelpfulErrorWhenMissingID(t *testing.T) {
	rule := Rule{Description: "test-description", Regex: "test-regex", Path: "test-path"}
	err := rule.Validate()
	require.ErrorContains(t, err, "description: test-description")
	require.ErrorContains(t, err, "regex: test-regex")
	require.ErrorContains(t, err, "path: test-path")
}

func TestRuleValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule Rule
		want string
	}{
		{"negative group", Rule{ID: "test", Regex: `(secret)`, ValueGroup: -1}, "must be non-negative"},
		{"group without regex", Rule{ID: "test", Path: `\.env$`, ValueGroup: 1}, "requires a regex"},
		{"capture overflow", Rule{ID: "test", Regex: `(?P<secret>secret)`, ValueGroup: 2}, "max regex value group 1"},
		{"invalid regex", Rule{ID: "test", Regex: `(`}, "invalid regex"},
		{"invalid path", Rule{ID: "test", Path: `[`}, "invalid path regex"},
		{"analysis without validation", Rule{ID: "test", Regex: `secret`, AnalyzeExpr: `{}`}, "analyze expression requires a validate expression"},
		{"analysis with validation", Rule{ID: "test", Regex: `secret`, ValidateExpr: `{"result":"valid"}`, AnalyzeExpr: `{}`}, ""},
		{"path validation", Rule{ID: "path", Path: `\.env$`, ValidateExpr: `{"result":"valid"}`}, "path-only rules cannot"},
		{"path components", Rule{ID: "path", Path: `\.env$`, Components: []Component{{RuleID: "part"}}}, "path-only rules cannot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := tc.rule
			err := tc.rule.Validate()
			if tc.want == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.want)
			}
			require.Equal(t, original, tc.rule, "validation must not mutate the rule")
		})
	}
}

func TestConfigValidateRejectsAmbiguousRuleGraph(t *testing.T) {
	validRegex := `secret`
	tests := []struct {
		name  string
		rules []Rule
		want  string
	}{
		{
			name: "nested components",
			rules: []Rule{
				{ID: "a", Regex: "AAA", Components: []Component{{RuleID: "b"}}},
				{ID: "b", Regex: "BBB", Components: []Component{{RuleID: "c"}}},
				{ID: "c", Regex: "CCC"},
			},
			want: "must not itself have components",
		},
		{
			name: "component cycle",
			rules: []Rule{
				{ID: "a", Regex: "AAA", Components: []Component{{RuleID: "b"}}},
				{ID: "b", Regex: "BBB", Components: []Component{{RuleID: "c"}}},
				{ID: "c", Regex: "CCC", Components: []Component{{RuleID: "a"}}},
			},
			want: "must not itself have components",
		},
		{
			name: "path-only component",
			rules: []Rule{
				{ID: "primary", Regex: "TOKEN", Components: []Component{{RuleID: "path"}}},
				{ID: "path", Path: `\.env$`},
			},
			want: "cannot be a credential component",
		},
		{
			name: "duplicate rule ID",
			rules: []Rule{
				{ID: "duplicate", Regex: validRegex},
				{ID: "duplicate", Regex: validRegex},
			},
			want: `duplicate rule ID "duplicate"`,
		},
		{
			name: "missing component",
			rules: []Rule{
				{ID: "primary", Regex: validRegex, Components: []Component{{RuleID: "missing"}}},
			},
			want: `component rule ID "missing" does not exist`,
		},
		{
			name: "self component",
			rules: []Rule{
				{ID: "primary", Regex: validRegex, Components: []Component{{RuleID: "primary"}}},
			},
			want: "cannot reference itself",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := Config{Rules: test.rules}
			require.ErrorContains(t, cfg.Validate(), test.want)
		})
	}
}

func TestParseRejectsInvalidRules(t *testing.T) {
	for _, tc := range []struct{ name, input, want string }{
		{"duplicate ID", `[[rules]]
id = "duplicate"
description = "first"
regex = "first"
[[rules]]
id = "duplicate"
description = "second"
regex = "second"
`, `duplicate rule ID "duplicate"`},
		{"invalid pattern", `[[rules]]
id = "invalid"
regex = "("
[[rules]]
id = "valid"
regex = "valid"
`, "invalid regex"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseTOMLString(tc.input, "")
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestRuleValidationTestSchema(t *testing.T) {
	ok := ValidationTest{Response: MockResponse{Status: 200, Headers: nil, Body: ""}, Result: "valid", Reason: ""}
	for _, tc := range []struct {
		name   string
		change func(*Rule)
		want   string
	}{
		{"valid", func(*Rule) {}, ""},
		{"no validate expression", func(r *Rule) { r.ValidateExpr = "" }, "needs the rule to have a validate expression"},
		{"input", func(r *Rule) { r.Tests[0].Input = "TOKEN" }, "can't set mode, input, attributes or expect"},
		{"expect", func(r *Rule) { r.Tests[0].Expect = []ExpectedFinding{} }, "can't set mode, input, attributes or expect"},
		{"status", func(r *Rule) { r.Tests[0].Validation.Response.Status = 0 }, "0 is not an HTTP status"},
		{"result", func(r *Rule) { r.Tests[0].Validation.Result = "" }, "needs an expected result"},
		{"duplicate name", func(r *Rule) { r.Tests = append(r.Tests, r.Tests[0]) }, "nonempty and unique"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			validation := ok
			rule := Rule{ID: "key", Regex: "TOKEN", ValidateExpr: `{"result": "valid"}`, Tests: []RuleTest{{Name: "active key", Validation: &validation}}}
			tc.change(&rule)
			err := rule.Validate()
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestRuleTestSchema(t *testing.T) {
	const rule = "[[rules]]\nid='key'\nregex='TOKEN'\n"
	const otherRule = "\n[[rules]]\nid='otherRule'\nregex='OTHER'\n"
	for _, tc := range []struct{ name, ruleFields, test, want string }{
		{"negative", "", "name='negative'\ninput=''\nexpect=[]", ""},
		{"positive", "", "name='positive'\ninput='TOKEN'\nexpect=[{secret='TOKEN'}]", ""},
		{"missing name", "", "expect=[]", "nonempty and unique"},
		{"blank name", "", "name=' '\nexpect=[]", "nonempty and unique"},
		{"duplicate name", "", "name='same'\nexpect=[]\n[[rules.tests]]\nname='same'\nexpect=[]", "nonempty and unique"},
		{"missing expect", "", "name='missing'", "expect is required"},
		{"unknown mode", "", "name='mode'\nmode='regex'\nexpect=[]", "unknown mode"},
		{"visible match", "", "name='mode'\nmode='match'\nexpect=[]", "skipReport leaf"},
		{"hidden match", "skipReport=true\n", "name='mode'\nmode='match'\nexpect=[]", ""},
		{"different rule", "", "name='owner'\nexpect=[{rule='other',secret='TOKEN'}]", "expected rule must be"},
		{"known component", "components=[{id='otherRule'}]\n", "name='known component'\nexpect=[{secret='TOKEN',componentSets=[{otherRule='2'}]}]", ""},
		{"unknown component", "", "name='component'\nexpect=[{secret='TOKEN',componentSets=[{other='VALUE'}]}]", "unknown expected component"},
		{"unknown field", "", "name='typo'\nexpect=[]\ninpt='TOKEN'", "rules.tests.inpt"},
		{"unknown expected field", "", "name='typo'\nexpect=[{secrt='TOKEN'}]", "rules.tests.expect.secrt"},
		{"validation", "", "name='validation'\nexpect=[]\nvalidation={result='valid'}", "rules.tests.validation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseTOMLString(rule+tc.ruleFields+"[[rules.tests]]\n"+tc.test+otherRule, "fixtures.toml")
			if tc.want != "" {
				require.ErrorContains(t, err, tc.want)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, cfg.Rules[0].Tests[0].Expect)
		})
	}
}
