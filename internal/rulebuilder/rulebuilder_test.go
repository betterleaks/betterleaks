package rulebuilder

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/exprruntime"
	"github.com/betterleaks/betterleaks/v2/internal/provider"
	"github.com/betterleaks/betterleaks/v2/internal/ruletest"
	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
)

var engines = []regexp.Engine{regexp.Stdlib{}, re2.RE2{}}

func TestConfigRequiresRules(t *testing.T) {
	// This package's tests don't import the rules package.
	_, err := Config()
	require.ErrorContains(t, err, "no rules registered")
}

func TestConfigRejectsDuplicateRegex(t *testing.T) {
	t.Cleanup(func() { registered = nil })
	rule := func(id, path string) config.Rule {
		return config.Rule{ID: id, Description: "Acme key", Regex: Assignment([]string{"acme"}, `[a-z0-9]{32}`), Path: path, Keywords: []string{"acme"}}
	}
	registered = []registration{{rule: rule("acme-key", ""), file: "rules/acme.go"}, {rule: rule("acme-env-key", `\.env$`), file: "rules/acme.go"}}
	_, err := Config()
	require.NoError(t, err, "a different path makes a different rule")
	registered = append(registered, registration{rule: rule("acme-secret", ""), file: "rules/acme.go"})
	_, err = Config()
	require.ErrorContains(t, err, `rule "acme-secret" has the same regex and path as rule "acme-key"`)
}

func TestCheckRule(t *testing.T) {
	require.NoError(t, checkRule(config.Rule{ID: "acme", Description: "Acme API key", Keywords: []string{"acme", "acme_"}}))
	require.ErrorContains(t, checkRule(config.Rule{ID: "acme", Description: "TODO: Detected a ..."}), "description still starts with TODO")
	require.ErrorContains(t, checkRule(config.Rule{ID: "acme", Keywords: []string{"ACME"}}), `keyword "ACME" must be lowercase`)
	require.ErrorContains(t, checkRule(config.Rule{ID: "acme", Keywords: []string{"acme", "acme"}}), `duplicate keyword "acme"`)

	paired := config.Rule{ID: "acme", ValidateExpr: HTTPCheck(Check{
		URL: "https://acme.example/me", BasicAuth: "{acme-user}:{secret}", Responses: Responses{200: Valid},
	})}
	require.ErrorContains(t, checkRule(paired), "placeholder {acme-user}, but Components doesn't list that rule")
	paired.Components = []config.Component{{RuleID: "acme-user"}}
	require.NoError(t, checkRule(paired))
}

// runHTTPCheck evaluates check against one canned response. It returns the
// result and the request, which is nil if none was sent.
func runHTTPCheck(t *testing.T, check Check, components map[string]string, status int, body string) (*provider.Result, *http.Request) {
	t.Helper()
	var sent *http.Request
	runtime, err := exprruntime.New(&http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		require.Nil(t, sent, "more than one request")
		sent = r
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{"X-Plan": {"pro"}}}, nil
	})})
	require.NoError(t, err)
	expr := HTTPCheck(check)
	program, err := runtime.CompileValidation(expr)
	require.NoError(t, err, expr)
	inputs := map[string]any{}
	for id, value := range components {
		inputs[id] = map[string]any{"secret": value}
	}
	value, err := runtime.EvalValidationWithComponents(t.Context(), program, map[string]string{"rule_id": "acme-key", "secret": "s3 r+t/="}, nil, inputs, nil, exprruntime.EvalOptions{})
	require.NoError(t, err, expr)
	return provider.ParseResult(value.Value), sent
}

func TestHTTPCheckRequest(t *testing.T) {
	const url = "https://acme.example/v1/me?limit=1"
	for _, tc := range []struct {
		name       string
		check      Check
		components map[string]string
		wantURL    string
		want       map[string]string
	}{
		{name: "bearer", check: Check{URL: url, Headers: Headers{"Authorization": "Bearer {secret}"}},
			wantURL: url, want: map[string]string{"Authorization": "Bearer s3 r+t/=", "Accept": "application/json"}},
		{name: "custom header and accept", check: Check{URL: url, Headers: Headers{"X-Api-Key": "{secret}", "accept": "text/plain", "X-User": "u-{acme-user}-1"}},
			components: map[string]string{"acme-user": "bob"},
			wantURL:    url, want: map[string]string{"X-Api-Key": "s3 r+t/=", "Accept": "text/plain", "X-User": "u-bob-1", "Authorization": ""}},
		{name: "header with an underscore", check: Check{URL: url, Headers: Headers{"access_token": "{secret}"}},
			wantURL: url, want: map[string]string{"access_token": "s3 r+t/="}},
		{name: "accept in its usual case", check: Check{URL: url, Headers: Headers{"Authorization": "{secret}", "Accept": "text/plain"}},
			wantURL: url, want: map[string]string{"Accept": "text/plain"}},
		{name: "basic", check: Check{URL: url, BasicAuth: "{acme-user}:{secret}"},
			components: map[string]string{"acme-user": "bob"},
			wantURL:    url, want: map[string]string{"Authorization": "Basic Ym9iOnMzIHIrdC89"}},
		{name: "basic without a password", check: Check{URL: url, BasicAuth: "{secret}:"},
			wantURL: url, want: map[string]string{"Authorization": "Basic czMgcit0Lz06"}},
		{name: "url", check: Check{URL: "https://acme.example/{acme-user}/{secret}?a=1&key={secret}"},
			components: map[string]string{"acme-user": "../b"},
			wantURL:    "https://acme.example/..%2Fb/s3%20r%2Bt%2F%3D?a=1&key=s3+r%2Bt%2F%3D", want: map[string]string{"Authorization": ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.check.Responses = Responses{200: Valid}
			result, sent := runHTTPCheck(t, tc.check, tc.components, 200, "{}")
			assert.Equal(t, "valid", string(result.Status))
			require.NotNil(t, sent)
			assert.Equal(t, http.MethodGet, sent.Method)
			assert.Equal(t, tc.wantURL, sent.URL.String())
			for name, value := range tc.want {
				assert.Equal(t, value, sent.Header.Get(name), name)
			}

			if tc.components != nil {
				result, sent = runHTTPCheck(t, tc.check, nil, 200, "{}")
				assert.Equal(t, "needs_validation", string(result.Status))
				assert.Contains(t, result.Reason, "acme-user")
				assert.Nil(t, sent, "a request was sent without the component")
			}
		})
	}
}

func TestHTTPCheckResponses(t *testing.T) {
	check := func(responses Responses) Check {
		return Check{URL: "https://acme.example/me", Headers: Headers{"Authorization": "{secret}"}, Responses: responses}
	}
	const conflict = "Response matched conditions with different outcomes"
	plain := check(Responses{200: Valid, 401: Invalid, 403: Invalid, 410: Revoked.Because("Key deleted")})
	body := check(Responses{200: Conditions{BodyHas(`"id":`, `"na\me"`): Valid}})
	hasID := check(Responses{200: Conditions{JSONHas("user.id"): Valid}, 401: Invalid})
	hasBoth := check(Responses{200: Conditions{JSONHas("user.id", "user.key-name"): Valid}})
	number := check(Responses{200: Conditions{JSONEquals("code", 7): Valid, JSONEquals("code", "seven"): Invalid}})
	fallback := check(Responses{200: Valid, 403: Conditions{
		BodyHas("invalid API key"): Revoked,
		Otherwise:                  Valid.Because("Missing scope"),
	}})
	overlap := check(Responses{200: Conditions{
		JSONEquals("active", true):  Valid,
		JSONEquals("active", false): Invalid.Because("Inactive"),
		JSONEquals("deleted", true): Revoked,
		BodyHas("archived"):         Revoked,
	}})

	for _, tc := range []struct {
		name   string
		check  Check
		status int
		body   string
		want   string
		reason string
	}{
		{"status", plain, 200, "", "valid", ""},
		{"default reason", plain, 401, "", "invalid", "Unauthorized"},
		{"shared arm", plain, 403, "", "invalid", "Unauthorized"},
		{"custom reason", plain, 410, "", "revoked", "Key deleted"},
		{"unlisted status", plain, 500, "", "unknown", "HTTP 500"},
		{"rate limit", plain, 429, "", "unknown", "rate limited"},

		{"body has every text", body, 200, `"na\me" "id":`, "valid", ""},
		{"body has one text", body, 200, `"id":`, "unknown", "HTTP 200"},

		{"field set", hasID, 200, `{"user": {"id": "u1"}}`, "valid", ""},
		{"field is a number", hasID, 200, `{"user": {"id": 0}}`, "valid", ""},
		{"field is an object", hasID, 200, `{"user": {"id": {}}}`, "valid", ""},
		{"field is an empty list", hasID, 200, `{"user": {"id": []}}`, "valid", ""},
		{"field empty", hasID, 200, `{"user": {"id": ""}}`, "unknown", "HTTP 200"},
		{"field null", hasID, 200, `{"user": {"id": null}}`, "unknown", "HTTP 200"},
		{"field missing", hasID, 200, `{"user": {}}`, "unknown", "HTTP 200"},
		{"parent missing", hasID, 200, `{}`, "unknown", "HTTP 200"},
		{"parent is text", hasID, 200, `{"user": "bob"}`, "unknown", "HTTP 200"},
		{"parent is a list", hasID, 200, `{"user": [1]}`, "unknown", "HTTP 200"},
		{"list instead of an object", hasID, 200, `[1]`, "unknown", "HTTP 200"},
		{"text instead of an object", hasID, 200, `"hi"`, "unknown", "HTTP 200"},
		{"null", hasID, 200, `null`, "unknown", "HTTP 200"},
		{"html", hasID, 200, `<html>`, "unknown", "HTTP 200"},
		{"condition on another status", hasID, 401, `{"user": {"id": "u1"}}`, "invalid", "Unauthorized"},
		{"every field", hasBoth, 200, `{"user": {"id": "u1", "key-name": "k"}}`, "valid", ""},
		{"one of the fields", hasBoth, 200, `{"user": {"id": "u1"}}`, "unknown", "HTTP 200"},

		{"equal number", number, 200, `{"code": 7}`, "valid", ""},
		{"equal text", number, 200, `{"code": "seven"}`, "invalid", "Unauthorized"},
		{"number as text", number, 200, `{"code": "7"}`, "unknown", "HTTP 200"},
		{"compared field is an object", number, 200, `{"code": {}}`, "unknown", "HTTP 200"},
		{"compared field in a list", number, 200, `[7]`, "unknown", "HTTP 200"},

		{"condition over otherwise", fallback, 403, "invalid API key", "revoked", ""},
		{"otherwise", fallback, 403, "no index scope", "valid", "Missing scope"},
		{"otherwise on another status", fallback, 500, "", "unknown", "HTTP 500"},

		{"first of several", overlap, 200, `{"active": true}`, "valid", ""},
		{"second of several", overlap, 200, `{"active": false}`, "invalid", "Inactive"},
		{"conflict", overlap, 200, `{"active": true, "deleted": true}`, "unknown", conflict},
		{"conflict with a later condition", overlap, 200, `{"active": false, "note": "archived"}`, "unknown", conflict},
		{"same outcome twice", overlap, 200, `{"deleted": true, "note": "archived"}`, "revoked", ""},
		{"no condition", overlap, 200, `{}`, "unknown", "HTTP 200"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, _ := runHTTPCheck(t, tc.check, nil, tc.status, tc.body)
			assert.Equal(t, tc.want, string(result.Status))
			assert.Equal(t, tc.reason, result.Reason)
		})
	}

	for range 20 {
		require.Equal(t, HTTPCheck(overlap), HTTPCheck(overlap), "output must not depend on map order")
	}
}

func TestHTTPCheckArguments(t *testing.T) {
	const url = "https://acme.example/me"
	auth := Headers{"Authorization": "Bearer {secret}"}
	ok := Responses{200: Valid}
	for _, tc := range []struct {
		check Check
		want  string
	}{
		{Check{URL: "http://acme.example/me", Headers: auth, Responses: ok}, "URL must start with https://"},
		{Check{URL: "https://{acme-domain}/me", Headers: auth, Responses: ok}, "URL must have a fixed host"},
		{Check{URL: "https://acme.example{acme-domain}?a=b", Headers: auth, Responses: ok}, "URL must have a fixed host"},
		{Check{URL: "https://bob@acme.example/me", Headers: auth, Responses: ok}, "is not a URL with a host"},
		{Check{URL: url, Responses: ok}, "nothing sends the secret"},
		{Check{URL: url, Headers: Headers{"X-Api-Key": "{Secret}"}, Responses: ok}, "unknown placeholder {Secret}"},
		{Check{URL: url, Headers: Headers{"X-Api-Key": "{secret"}, Responses: ok}, "unmatched brace"},
		{Check{URL: url, Headers: Headers{"X-Api-Key:": "{secret}"}, Responses: ok}, `"X-Api-Key:" is not a header name`},
		{Check{URL: url, Headers: Headers{"X Api Key": "{secret}"}, Responses: ok}, `"X Api Key" is not a header name`},
		{Check{URL: url, Headers: Headers{"X-Api-Key": "{secret}", "x-api-key": "a"}, Responses: ok}, "are the same header"},
		{Check{URL: url, Headers: auth, BasicAuth: "a:{secret}", Responses: ok}, "BasicAuth sets the Authorization header"},
		{Check{URL: url, BasicAuth: "{secret}", Responses: ok}, `as in "{secret}:"`},
		{Check{URL: url, Headers: auth}, "no response is Valid"},
		{Check{URL: url, Headers: auth, Responses: Responses{401: Invalid}}, "no response is Valid"},
		{Check{URL: url, Headers: auth, Responses: Responses{20: Valid}}, "20 is not an HTTP status"},
		{Check{URL: url, Headers: auth, Responses: Responses{200: nil}}, "200 has no outcome"},
		{Check{URL: url, Headers: auth, Responses: Responses{200: Outcome{}}}, "200 has an empty Outcome"},
		{Check{URL: url, Headers: auth, Responses: Responses{200: Valid, 404: Unknown}}, "404 can't be Unknown; leave it out"},
		{Check{URL: url, Headers: auth, Responses: Responses{200: Conditions{JSONHas("id"): Valid, Otherwise: Unknown}}}, "200 can't be Unknown; leave it out"},
		{Check{URL: url, Headers: auth, Responses: Responses{200: Conditions{}}}, "200 has no conditions"},
		{Check{URL: url, Headers: auth, Responses: Responses{200: Conditions{Otherwise: Valid}}}, "200 has no conditions"},
		{Check{URL: url, Headers: auth, Responses: Responses{200: Conditions{nil: Valid}}}, "200 has a nil condition"},
		{Check{URL: url, Headers: auth, Responses: Responses{200: Conditions{JSONHas("id"): Valid, JSONHas("id"): Invalid}}}, "200 lists the same condition twice"},
	} {
		message := panicMessage(t, func() { HTTPCheck(tc.check) })
		assert.True(t, strings.HasPrefix(message, `rulebuilder.HTTPCheck("`+tc.check.URL+`"): `), message)
		assert.Contains(t, message, tc.want)
	}

	for want, build := range map[string]func(){
		"rulebuilder.BodyHas: needs text":                      func() { BodyHas() },
		"rulebuilder.BodyHas: needs text to look for":          func() { BodyHas("a", "") },
		"rulebuilder.JSONHas: needs a path":                    func() { JSONHas() },
		`rulebuilder.JSONHas: "data.0.id" is not a path`:       func() { JSONHas("data.0.id") },
		`rulebuilder.JSONEquals: "" is not a path`:             func() { JSONEquals("", true) },
		`rulebuilder.JSONEquals("id"): value must be a string`: func() { JSONEquals("id", nil) },
	} {
		assert.Contains(t, panicMessage(t, build), want)
	}
}

// TestValidation checks that a Validation test passes only for the exact result,
// and fails when its response isn't what decided it.
func TestValidation(t *testing.T) {
	get := `let r = http.get("https://acme.example/me", {"X-User": components["acme-user"].secret, "X-Key": finding["secret"]}); `
	headers := get + `{"result": "valid", "reason": r.headers["x-plan"] + " " + r.body}`
	check := HTTPCheck(Check{
		URL: "https://acme.example/me", BasicAuth: "{acme-user}:{secret}",
		Responses: Responses{200: Valid, 401: Invalid, 410: Revoked.Because("Key deleted")},
	})
	for _, tc := range []struct {
		name string
		expr string
		test config.RuleTest
		want string
	}{
		{"valid", check, Validation("test", MockResponse{Status: 200}, Valid), ""},
		{"default reason", check, Validation("test", MockResponse{Status: 401}, Invalid), ""},
		{"custom reason", check, Validation("test", MockResponse{Status: 410}, Revoked.Because("Key deleted")), ""},
		{"unlisted status", check, Validation("test", MockResponse{Status: 503}, Unknown), ""},
		{"rate limit", check, Validation("test", MockResponse{Status: 429}, Unknown), ""},
		{"custom unknown reason", get + `{"result": "unknown", "reason": "Try later"}`, Validation("test", MockResponse{Status: 200}, Unknown.Because("Try later")), ""},
		{"headers and body", headers, Validation("test", MockResponse{Status: 200, Headers: Headers{"X-Plan": "pro"}, Body: "not JSON"}, Valid.Because("pro not JSON")), ""},

		{"wrong result", check, Validation("test", MockResponse{Status: 401}, Valid),
			"differ for HTTP 401\n  want: valid with no reason\n   got: invalid because \"Unauthorized\""},
		{"wrong reason", check, Validation("test", MockResponse{Status: 410}, Revoked.Because("Expired")),
			"want: revoked because \"Expired\"\n   got: revoked because \"Key deleted\""},
		{"missing reason", check, Validation("test", MockResponse{Status: 410}, Revoked), "want: revoked with no reason\n   got: revoked because \"Key deleted\""},
		{"unexpected unknown reason", get + `{"result": "unknown", "reason": "Try later"}`, Validation("test", MockResponse{Status: 200}, Unknown),
			"want: unknown because \"HTTP 200\"\n   got: unknown because \"Try later\""},
		{"no request", `{"result": "valid"}`, Validation("test", MockResponse{Status: 200}, Valid), "sent no request"},
		{"several requests", get + `let s = http.get("https://acme.example/keys", {}); {"result": "valid"}`, Validation("test", MockResponse{Status: 200}, Valid),
			"sent 2 requests, but a validation test answers only one: GET https://acme.example/me, GET https://acme.example/keys"},
		{"expression error", get + `{"result": r.json.user.id}`, Validation("test", MockResponse{Status: 200, Body: `{"user": "bob"}`}, Valid), "validation failed: "},
		{"malformed result", get + `{"result": "ok"}`, Validation("test", MockResponse{Status: 200}, Valid), "got: error because \"validation result must be one of"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseConfig()
			cfg.Rules = []config.Rule{
				{ID: "acme-key", Regex: "acme_[a-z]{9}", ValidateExpr: tc.expr, Components: []config.Component{{RuleID: "acme-user"}}, Tests: []config.RuleTest{tc.test}},
				{ID: "acme-user", Regex: "user_[a-z]{9}", SkipReport: true},
			}
			require.NoError(t, cfg.Validate())
			for _, engine := range engines {
				runner, err := ruletest.New(cfg, engine)
				require.NoError(t, err)
				failures, err := runner.Run(t.Context(), cfg.Rules[0])
				require.NoError(t, err)
				if tc.want == "" {
					require.Empty(t, failures)
					continue
				}
				require.Len(t, failures, 1)
				require.ErrorContains(t, failures[0].Err, tc.want)
			}
		})
	}
}

// TestTokenContexts checks the shared regex wrappers once across common
// assignment syntaxes, so individual rules only need to test their format.
func TestTokenContexts(t *testing.T) {
	const secret = "tok_Zx8kQ2mP4vR7tY1wB5nC9dF3gH6jK0Lq"
	for _, tc := range []struct {
		name  string
		regex string
	}{
		{"Token", Token(`tok_[A-Za-z0-9]{32}`)},
		{"Assignment", Assignment([]string{"acme"}, `tok_[A-Za-z0-9]{32}`)},
		{"ProviderAssignment", ProviderAssignment([]string{"acme"}, `tok_[A-Za-z0-9]{32}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseConfig()
			cfg.Rules = []config.Rule{{ID: "wrapper", Regex: tc.regex, Keywords: []string{"tok_"}}}
			for _, engine := range engines {
				runner, err := ruletest.New(cfg, engine)
				require.NoError(t, err)
				for name, context := range assignmentContexts {
					input := strings.NewReplacer("{i}", "acme", "{I}", "ACME", "{s}", secret).Replace(context)
					cfg.Rules[0].Tests = append(cfg.Rules[0].Tests[:0], Match(name, input, secret))
					failures, err := runner.Run(t.Context(), cfg.Rules[0])
					require.NoError(t, err)
					for _, failure := range failures {
						t.Errorf("%s %s: %v\ninput: %s", engine.Version(), failure.Test, failure.Err, input)
					}
				}
			}
		})
	}
}

// assignmentContexts are common ways a credential is assigned to a name.
// See: https://github.com/gitleaks/gitleaks/issues/1222
var assignmentContexts = map[string]string{
	// Configuration
	// INI
	"ini - quoted1":   "{i}Token=\"{s}\"",
	"ini - quoted2":   "{i}Token = \"{s}\"",
	"ini - unquoted1": "{i}Token={s}",
	"ini - unquoted2": "{i}Token = {s}",
	// JSON
	"json - string": "{\n    \"{i}_token\": \"{s}\"\n}",
	// TODO: "json - escaped string": "\\{\n    \\\"{i}_token\\\": \\\"{s}\\\"\n\\}",
	// TODO: "json - string key/value": "{\n    \"name\": \"{i}_token\",\n    \"value\": \"{s}\"\n}",
	"json - escaped newline in string": `{"config.ini": "{I}_TOKEN={s}\nBACKUP_ENABLED=true"}`,
	// XML
	// TODO: "xml - element":           "<{i}Token>{s}</{i}Token>",
	"xml - element multiline": "<{i}Token>\n    {s}\n</{i}Token>",
	// TODO: "xml - attribute": "<entry name=\"{i}Token\" value=\"{s}\" />",
	// TODO: "xml - key/value elements": "<entry>\n  <name=\"{i}Token\" />\n  <value=\"{s}\" />\n</entry>",
	// YAML
	"yaml - singleline - unquoted":     "{i}_token: {s}",
	"yaml - singleline - single quote": "{i}_token: '{s}'",
	"yaml - singleline - double quote": "{i}_token: \"{s}\"",
	// TODO: "yaml - multiline - literal":       "{i}_token: |\n  {s}",
	// TODO: "yaml - multiline - folding":       "{i}_token: >\n  {s}",
	// "": "",

	// Programming Languages
	"C#":             `string {i}Token = "{s}";`,
	"go - normal":    `var {i}Token string = "{s}"`,
	"go - short":     `{i}Token := "{s}"`,
	"go - backticks": "{i}Token := `{s}`",
	"java":           "String {i}Token = \"{s}\";",
	// TODO: "java - escaped quotes": `config.put("sasl.jaas.config", "org.apache.kafka.common.security.plain.PlainLoginModule required username=\"JDOE35\" {i}Token=\"{s}\""`,
	// TODO:"kotlin - type":         "var {i}Token: string = \"{s}\"",
	"kotlin - notype":     "var {i}Token = \"{s}\"",
	"php - string concat": `${i}Token .= "{s}"`,
	// TODO: "php - null coalesce":   `${i}Token ??= "{s}"`,
	"python - single quote": "{i}Token = '{s}'",
	"python - double quote": `{i}Token = "{s}"`,
	// "": "",

	// Miscellaneous
	"string in a binary": "\x00{I}_TOKEN={s}\x00next\x00",
	// TODO: "url - basic auth":      `https://{i}:{s}@example.com/`,
	// TODO: "url - query parameter": "https://example.com?{i}Token={s}&fooBar=baz",
	// TODO: "comment - slash": "//{s} is the password",
	// TODO: "comment - slash multiline": "/*{s} is the password",
	// TODO: "comment - hashtag":     "#{s} is the password",
	// TODO: "comment - semicolon":     ";{s} is the password",
	// TODO: "csv - unquoted": `{i}Token,{s},`,
	"misc - comma operator": `System.setProperty("{I}_TOKEN", "{s}")`,
	// TODO: "misc - comma suffix": `environmentVariables = {PATH=/usr/local/bin, ENV=/etc/bashrc, {I}_PASSWORD={s}, LC_CTYPE=en_CA.UTF-8},`, // Spotted in `./Library/Logs/gradle-kotlin-dsl-resolver-xxxx.log`
	"logstash": "  \"{i}Token\" => \"{s}\"",
	// TODO: "sql - tabular":      "|{s}|",
	// TODO: "sql":      "",

	// Makefile
	// See: https://github.com/gitleaks/gitleaks/pull/1191
	"make - recursive assignment":       "{i}_TOKEN = \"{s}\"",
	"make - simple assignment":          "{i}_TOKEN := \"{s}\"",
	"make - shell assignment":           "{i}_TOKEN ::= \"{s}\"",
	"make - evaluated shell assignment": "{i}_TOKEN :::= \"{s}\"",
	"make - conditional assignment":     "{i}_TOKEN ?= \"{s}\"",
	// TODO: "make - append":                     "{i}_TOKEN += \"{s}\"",

	// "": "",
}
