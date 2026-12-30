package rulebuilder

import (
	"net/http"
	"strconv"

	"github.com/betterleaks/betterleaks/v2/config"
)

// Match is a test whose input must produce exactly one finding, secret.
func Match(name, input, secret string) config.RuleTest {
	return config.RuleTest{Name: name, Input: input, Expect: []config.ExpectedFinding{{Secret: secret}}}
}

// NoMatch is a test whose input must produce no findings.
func NoMatch(name, input string) config.RuleTest {
	return config.RuleTest{Name: name, Input: input, Expect: []config.ExpectedFinding{}}
}

// MockResponse is the provider's response in a Validation test.
type MockResponse = config.MockResponse

// Validation is a test of the rule's ValidateExpr: given response, it must
// return exactly want, including the reason. Unknown alone expects the reason
// validate.unknown gives that status. The secret and any components are
// placeholders, and nothing is sent to the provider.
func Validation(name string, response MockResponse, want Outcome) config.RuleTest {
	if want == Unknown {
		want.reason = "HTTP " + strconv.Itoa(response.Status)
		if response.Status == http.StatusTooManyRequests {
			want.reason = "rate limited"
		}
	}
	return config.RuleTest{Name: name, Validation: &config.ValidationTest{Response: response, Result: want.result, Reason: want.reason}}
}

// MatchComponent is Match for a skipReport component rule: its standalone
// match, which is never reported on its own, must be exactly secret.
func MatchComponent(name, input, secret string) config.RuleTest {
	test := Match(name, input, secret)
	test.Mode = "match"
	return test
}

// NoMatchComponent is NoMatch for a skipReport component rule: it must not
// match input, even standalone.
func NoMatchComponent(name, input string) config.RuleTest {
	test := NoMatch(name, input)
	test.Mode = "match"
	return test
}
