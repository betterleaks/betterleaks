package rulebuilder

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/exprruntime"
	"github.com/betterleaks/betterleaks/v2/internal/provider"
	"github.com/betterleaks/betterleaks/v2/internal/ruletest"
	"github.com/betterleaks/betterleaks/v2/regexp"
)

// The acme ID and secret share one shape, so only the field names tell them
// apart, as for Dropbox.
const (
	acmeID      = "a1b2c3d4e5f6g7h8i9j0k1l2"
	acmeSecret  = "z9y8x7w6v5u4t3s2r1q0p9o8"
	acmePattern = `[a-z0-9]{24}`
)

func renderOAuth(template, p, id, secret string) string {
	return strings.NewReplacer("{p}", p, "{id}", id, "{secret}", secret).Replace(template)
}

func testNames(tests []config.RuleTest) []string {
	var names []string
	for _, test := range tests {
		names = append(names, test.Name)
	}
	return names
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// captures returns every value re captures in input.
func captures(re *regexp.Regexp, input string) []string {
	var values []string
	for _, m := range re.FindAllStringSubmatchIndex(input, -1) {
		values = append(values, input[m[2]:m[3]])
	}
	return values
}

// TestOAuthHelpers checks the shared vocabulary and scope extensions on a
// synthetic provider, in every engine, before any provider uses them.
func TestOAuthHelpers(t *testing.T) {
	idRegex := oauthValueRegex(oauthIDRole, []string{"acme"}, acmePattern, nil, nil, false)
	secretRegex := oauthValueRegex(oauthSecretRole, []string{"acme"}, acmePattern, nil, nil, false)
	for _, engine := range engines {
		t.Run(engine.Version(), func(t *testing.T) {
			id, secret := compileForEngine(t, engine, idRegex), compileForEngine(t, engine, secretRegex)
			require.Equal(t, 1, id.NumSubexp())
			require.Equal(t, 1, secret.NumSubexp())
			for _, name := range sortedKeys(OAuthConventions) {
				input := renderOAuth(OAuthConventions[name], "acme", acmeID, acmeSecret)
				assert.Equal(t, []string{acmeID}, captures(id, input), "%s: client ID\ninput:\n%s", name, input)
				assert.Equal(t, []string{acmeSecret}, captures(secret, input), "%s: client secret\ninput:\n%s", name, input)
			}
			for _, name := range sortedKeys(OAuthTraps) {
				input := renderOAuth(OAuthTraps[name], "acme", acmeID, acmeSecret)
				assert.Empty(t, captures(id, input), "trap %s: client ID\ninput:\n%s", name, input)
				assert.Empty(t, captures(secret, input), "trap %s: client secret\ninput:\n%s", name, input)
			}
			// A known gap is about the secret; an ID found there is harmless.
			for _, name := range sortedKeys(OAuthKnownGaps) {
				input := renderOAuth(OAuthKnownGaps[name], "acme", acmeID, acmeSecret)
				assert.Empty(t, captures(secret, input), "known gap %s: client secret\ninput:\n%s", name, input)
			}
		})
	}
}

func TestOAuthHelperNames(t *testing.T) {
	id := oauthValueRegex(oauthIDRole, []string{"acme", "linked_in", "ac"}, acmePattern, []string{"sdk key", "uid"}, nil, false)
	secret := oauthValueRegex(oauthSecretRole, []string{"acme"}, acmePattern, []string{"secret"}, nil, false)
	for _, engine := range engines {
		t.Run(engine.Version(), func(t *testing.T) {
			idRe, secretRe := compileForEngine(t, engine, id), compileForEngine(t, engine, secret)
			for _, input := range []string{
				"LINKEDIN_CLIENT_ID={id}", "linked-in.client.id={id}", "LINKED_IN_APP_ID={id}",
				"AC_CLIENT_ID={id}", "ac.client_id={id}",
				"ACME_SDK_KEY={id}", "acme.uid={id}", `AcmeClient(uid="{id}")`,
				"ACME_OAUTH_APP_CLIENT_ID={id}", "ACMESDK_CLIENT_ID={id}",
				// Environments come before any field and once after it.
				"ACME_SANDBOX_CLIENT_ID={id}", "ACME_PROD_ID={id}", "ACME_CLIENT_ID_PROD={id}",
				"ACME_LIVE_OAUTH_CLIENT_ID={id}", "acme.client_id.staging={id}",
				// Qualifiers and environments work inside a scope too.
				"acme:\n  app_client_id: {id}", `AcmeClient(oauth2ClientId="{id}")`, `acme({ sandbox_client_id: "{id}" })`,
			} {
				input = strings.ReplaceAll(input, "{id}", acmeID)
				assert.Equal(t, []string{acmeID}, captures(idRe, input), input)
			}
			for _, input := range []string{
				// Two-character names own no scope.
				`ac({ clientid: "{id}" })`,
				// Qualifiers only come before multi-word fields.
				"ACME_OAUTH_ID={id}", "ACME_SDK_UID={id}", `AcmeClient(sdk_uid="{id}")`,
				// A field inside a scope must start the key.
				"acme:\n  webhook_client_id: {id}",
				// Bare client ID fields need a prefixed secret.
				"CLIENT_ID={id}",
				// Only environments follow a field, and only once.
				"ACME_CLIENT_ID_OLD={id}", "ACME_CLIENT_ID_PROD_TEST={id}",
			} {
				input = strings.ReplaceAll(input, "{id}", acmeID)
				assert.Empty(t, captures(idRe, input), input)
			}
			// Listing "secret" opts in to a bare secret key inside a scope.
			for _, input := range []string{
				`"acme": {"app": {"client_id": "{id}", "secret": "{secret}"}}`,
				"'acme' => [\n  'secret' => '{secret}',\n],",
			} {
				input = renderOAuth(input, "acme", acmeID, acmeSecret)
				assert.Equal(t, []string{acmeSecret}, captures(secretRe, input), input)
			}
			for _, input := range []string{
				"ACME_SANDBOX_SECRET={secret}", "ACME_PRODUCTION_SECRET={secret}", "ACME_SECRET_SANDBOX={secret}",
				"ACME_CLIENT_SECRET_PROD={secret}", "ACME_SECRET_KEY={secret}", "ACME_API_SECRET_KEY={secret}",
				`acme({ secretKey: "{secret}" })`, "acme:\n  oauth_client_secret: {secret}",
			} {
				input = renderOAuth(input, "acme", acmeID, acmeSecret)
				assert.Equal(t, []string{acmeSecret}, captures(secretRe, input), input)
			}
			// Qualifiers other than environments never come before a bare secret.
			for _, input := range []string{"ACME_SSO_SECRET={secret}", "ACME_SANDBOX_WEBHOOK_SECRET={secret}", `acme({ sso_secret: "{secret}" })`} {
				input = renderOAuth(input, "acme", acmeID, acmeSecret)
				assert.Empty(t, captures(secretRe, input), input)
			}
		})
	}
}

// acmeApp is a valid declaration that tests change one setting of.
func acmeApp() OAuthApp {
	return OAuthApp{
		Keywords:     []string{"acme", "acme corp", "ac"},
		ClientID:     OAuthValue{ID: "acme-client-id.1", Pattern: acmePattern},
		ClientSecret: OAuthValue{ID: "acme-client-secret.1", Pattern: acmePattern},
		ValidateExpr: OAuthTokenCheck(ClientSecretBasic, "https://login.acme.example/oauth/token"),
		Tests: []config.RuleTest{
			Pair("env file", "ACME_CLIENT_ID="+acmeID+"\nACME_CLIENT_SECRET="+acmeSecret, acmeID, acmeSecret),
			NoMatch("webhook secret", "ACME_WEBHOOK_SECRET="+acmeSecret),
			NoMatchComponent("account id", "ACME_ACCOUNT_ID="+acmeID),
		},
	}
}

// runOAuthRules runs the rules' own tests through the rule test runner.
func runOAuthRules(t *testing.T, rules []config.Rule, extra ...config.Rule) {
	t.Helper()
	cfg := baseConfig()
	cfg.Rules = append(slices.Clone(rules), extra...)
	require.NoError(t, cfg.Validate())
	for _, rule := range cfg.Rules {
		require.NoError(t, checkRule(rule))
	}
	for _, engine := range engines {
		runner, err := ruletest.New(cfg, engine)
		require.NoError(t, err)
		for _, rule := range rules {
			failures, err := runner.Run(t.Context(), rule)
			require.NoError(t, err)
			for _, failure := range failures {
				t.Errorf("%s %s test %q: %v", engine.Version(), rule.ID, failure.Test, failure.Err)
			}
		}
	}
}

func TestOAuthAppRules(t *testing.T) {
	rules := acmeApp().Rules()
	require.Len(t, rules, 2)
	id, secret := rules[0], rules[1]

	assert.Equal(t, "acme-client-id.1", id.ID)
	assert.Equal(t, "acme-client-secret.1", secret.ID)
	assert.True(t, id.SkipReport)
	assert.False(t, secret.SkipReport)
	assert.Equal(t, "medium", id.Confidence)
	assert.Equal(t, "medium", secret.Confidence)
	assert.Equal(t, "Acme OAuth client ID, used as a component of the acme-client-secret.1 rule.", id.Description)
	assert.Equal(t, "Acme OAuth client secret, which may allow OAuth client authentication.", secret.Description)
	assert.Equal(t, MinEntropy(2.5), id.FilterExpr)
	assert.Equal(t, MinEntropy(3.5), secret.FilterExpr)
	// Spellings of acme corp contain acme, so they add nothing. The short
	// name ac is joined, by every separator, to each word that can follow it.
	assert.Equal(t, "acme", secret.Keywords[0])
	assert.NotContains(t, secret.Keywords, "acme corp")
	for _, sep := range []string{"", "__", " ", ":", "_", ".", "-"} {
		for _, word := range []string{"client", "app", "oauth", "sandbox"} {
			assert.Contains(t, secret.Keywords, "ac"+sep+word)
			assert.Contains(t, id.Keywords, "ac"+sep+word)
		}
		assert.Contains(t, secret.Keywords, "ac"+sep+"secret")
		assert.NotContains(t, id.Keywords, "ac"+sep+"secret")
		assert.Contains(t, id.Keywords, "ac"+sep+"id")
		assert.NotContains(t, secret.Keywords, "ac"+sep+"id")
	}
	// The short name alone, and words a shorter keyword covers, are left out.
	assert.NotContains(t, secret.Keywords, "ac_")
	assert.NotContains(t, secret.Keywords, "ac_oauth2")
	assert.NotContains(t, secret.Keywords, "acproduction")
	assert.Equal(t, []config.Component{{RuleID: "acme-client-id.1", Optional: true, Within: "5L"}}, secret.Components)
	assert.Equal(t, oauthValidateExpr("acme-client-id.1", acmeApp().ValidateExpr), secret.ValidateExpr)

	// A Pair goes to the secret rule with the ID attached, and to the ID rule.
	assert.Equal(t, []map[string]string{{"acme-client-id.1": acmeID}}, secret.Tests[0].Expect[0].ComponentSets)
	assert.Equal(t, MatchComponent("env file", secret.Tests[0].Input, acmeID), id.Tests[0])
	assert.Equal(t, "webhook secret", secret.Tests[1].Name)
	assert.Equal(t, "account id", id.Tests[1].Name)
	runOAuthRules(t, rules)

	// The secret is reported without its ID.
	alone := acmeApp()
	alone.Tests = append(alone.Tests, Match("secret alone", "ACME_CLIENT_SECRET="+acmeSecret, acmeSecret))
	runOAuthRules(t, alone.Rules())
}

// TestOAuthAppShortNameKeywords runs every spelling of a short name's field
// through the scanner with no long name anywhere in the input, so only the
// short name's keywords can let the rule run.
func TestOAuthAppShortNameKeywords(t *testing.T) {
	app := acmeApp()
	app.Tests = []config.RuleTest{app.Tests[0]}
	for _, input := range []string{
		"AC_CLIENT_SECRET={secret}",
		"ac.client_secret = \"{secret}\"",
		"ac-client-secret: {secret}",
		"acClientSecret = \"{secret}\"",
		"AcAppSecret = \"{secret}\"",
		`"Ac:ClientSecret": "{secret}"`,
		"Ac__ClientSecret={secret}",
		"AC_SANDBOX_SECRET={secret}",
		"acOauthClientSecret = \"{secret}\"",
		"acSecret = \"{secret}\"",
	} {
		app.Tests = append(app.Tests, Match(input, strings.ReplaceAll(input, "{secret}", acmeSecret), acmeSecret))
	}
	for _, input := range []string{
		"AC_CLIENT_ID={id}",
		"ac.client_id = \"{id}\"",
		"acClientId = \"{id}\"",
		`"Ac:AppId": "{id}"`,
		"Ac__ClientId={id}",
		"acId = \"{id}\"",
	} {
		app.Tests = append(app.Tests, MatchComponent(input, strings.ReplaceAll(input, "{id}", acmeID), acmeID))
	}
	rules := app.Rules()
	runOAuthRules(t, rules)

	// See oauthNameKeywords: a shorter search term slows down every rule.
	for _, rule := range rules {
		for _, keyword := range rule.Keywords {
			assert.GreaterOrEqual(t, len(strings.TrimRight(keyword, "_-.: ")), 3, "%s keyword %q is too short without its trailing punctuation", rule.ID, keyword)
		}
	}
}

func TestOAuthAppRuleSettings(t *testing.T) {
	app := acmeApp()
	app.ClientID.ID = "acme-app-key"
	app.ClientID.Description = "Acme app key."
	app.ClientSecret.Description = "Acme app secret."
	app.ClientSecret.Confidence = "high"
	app.ClientSecret.FilterExpr = MinEntropy(3.0)
	rules := app.Rules()
	assert.Equal(t, "acme-app-key", rules[0].ID)
	assert.Equal(t, "acme-app-key", rules[1].Components[0].RuleID)
	assert.Equal(t, "Acme app key.", rules[0].Description)
	assert.Equal(t, "Acme app secret.", rules[1].Description)
	assert.Equal(t, "medium", rules[0].Confidence)
	assert.Equal(t, "high", rules[1].Confidence)
	assert.Equal(t, MinEntropy(3.0), rules[1].FilterExpr)

	// The default descriptions capitalize the first keyword.
	app = acmeApp()
	app.Keywords = []string{"acmecorp"}
	rules = app.Rules()
	assert.Equal(t, "Acmecorp OAuth client ID, used as a component of the acme-client-secret.1 rule.", rules[0].Description)
	assert.Equal(t, "Acmecorp OAuth client secret, which may allow OAuth client authentication.", rules[1].Description)
	assert.Equal(t, []string{"acmecorp"}, rules[1].Keywords)
}

// TestOAuthAppPrefixKeywordRules checks the rules built for a value with
// PrefixKeywords; TestOAuthAppPrefixKeywords checks the setting itself.
func TestOAuthAppPrefixKeywordRules(t *testing.T) {
	const (
		prefixedID     = "Iv23aB3dE5fG7hJ9kL1mNp"
		prefixedSecret = "acs_Zx8kQ2mP4vR7tY1wB5nC9dF3gH6jK0Lq"
	)
	t.Run("secret", func(t *testing.T) {
		app := acmeApp()
		app.ClientSecret = OAuthValue{ID: "acme-client-secret.1", Pattern: `acs_[A-Za-z0-9]{32}`, PrefixKeywords: []string{"acs_"}}
		app.Tests = []config.RuleTest{
			Pair("no provider name", "client_id = \""+acmeID+"\"\nclient_secret = \""+prefixedSecret+"\"", acmeID, prefixedSecret),
			Pair("json", `{"web": {"client_id": "`+acmeID+`", "project_id": "x", "client_secret": "`+prefixedSecret+`"}}`, acmeID, prefixedSecret),
			Pair("qualified field with no provider name", "OAUTH_CLIENT_ID="+acmeID+"\nAPP_CLIENT_SECRET="+prefixedSecret, acmeID, prefixedSecret),
			Pair("provider named", "# Acme\nclient_id = \""+acmeID+"\"\nclient_secret = \""+prefixedSecret+"\"", acmeID, prefixedSecret),
			Match("anywhere", "token: "+prefixedSecret, prefixedSecret),
			NoMatchComponent("other client ID field", "other_client_id = \""+acmeID+"\""),
		}
		rules := app.Rules()
		assert.Equal(t, "medium", rules[0].Confidence)
		assert.Equal(t, "high", rules[1].Confidence)
		assert.Equal(t, []string{"acs_"}, rules[1].Keywords)
		// The secret's prefix is only the secret rule's keyword.
		assert.Equal(t, "acme", rules[0].Keywords[0])
		assert.NotContains(t, rules[0].Keywords, "acs_")
		// A component rule runs beside its secret whatever its keywords, so
		// every Pair attaches the ID. Only an input with an ID keyword also
		// tests the ID rule on its own.
		assert.Equal(t, []string{"provider named", "other client ID field"}, testNames(rules[0].Tests))
		runOAuthRules(t, rules)
	})
	t.Run("client ID", func(t *testing.T) {
		app := acmeApp()
		app.ClientID = OAuthValue{ID: "acme-client-id.1", Pattern: `Iv1\.[0-9a-f]{16}|Iv23[A-Za-z0-9]{18}|Ov23[A-Za-z0-9]{18}`, PrefixKeywords: []string{"Iv1.", "Iv23", "Ov23"}}
		app.Tests = []config.RuleTest{
			Pair("env file", "ACME_CLIENT_ID="+prefixedID+"\nACME_CLIENT_SECRET="+acmeSecret, prefixedID, acmeSecret),
			MatchComponent("anywhere", "id: "+prefixedID, prefixedID),
		}
		rules := app.Rules()
		assert.Equal(t, "medium", rules[1].Confidence)
		assert.Equal(t, []string{"iv1.", "iv23", "ov23"}, rules[0].Keywords)
		runOAuthRules(t, rules)
	})
}

// TestOAuthAppPrefixKeywords checks that each branch of the regex starts
// with a prefix keyword, however the regex groups its branches.
func TestOAuthAppPrefixKeywords(t *testing.T) {
	for _, tc := range []struct {
		regex    string
		keywords []string
		want     string // a panic message, or empty
	}{
		{`(?:abc|def)[a-z0-9]{29}`, []string{"abc", "def"}, ""},
		{`(?:abc)[a-z0-9]{29}|(?:def)[a-z0-9]{29}`, []string{"abc", "def"}, ""},
		{`Iv1\.[0-9a-f]{16}|Iv23[A-Za-z0-9]{16}`, []string{"Iv1.", "Iv23"}, ""},
		{`(?i)p8e-[a-z0-9-]{32}`, []string{"P8E-"}, ""},
		// A keyword may be shorter than the literal it starts.
		{`ramp_sec_[A-Za-z0-9]{48}`, []string{"ramp_"}, ""},
		{`(?:abc|def)[a-z0-9]{29}`, []string{"abc"}, `ClientSecret.PrefixKeywords has none that starts the ClientSecret.Pattern branch beginning "def"; add "def"`},
		{`[IO]v23[A-Za-z0-9]{18}`, []string{"Iv23"}, `write [IO]v23 as Iv23|Ov23`},
		{`(?:abc)?[a-z0-9]{29}`, []string{"abc"}, `has no literal prefix`},
		{`abc[a-z0-9]{29}`, []string{"abc", "xyz"}, `ClientSecret.PrefixKeywords[1] "xyz" doesn't start any branch`},
		{`ab[a-z0-9]{29}`, []string{"ab"}, `ClientSecret.PrefixKeywords[0] "ab" is shorter than 3 characters`},
		{`(abc|def)[a-z0-9]{29}`, []string{"abc", "def"}, `has a capture group; write (?:...) instead`},
	} {
		app := acmeApp()
		app.ClientSecret = OAuthValue{ID: "acme-client-secret.1", Pattern: tc.regex, PrefixKeywords: tc.keywords}
		if tc.want == "" {
			app.Tests = nil
			for _, s := range []string{"abc" + strings.Repeat("x", 29), "Iv1." + strings.Repeat("a", 16), "p8e-" + strings.Repeat("a", 32), "ramp_sec_" + strings.Repeat("a", 48)} {
				if fullMatch(tc.regex, s) {
					app.Tests = []config.RuleTest{Pair("pair", "ACME_CLIENT_ID="+acmeID+"\nACME_CLIENT_SECRET="+s, acmeID, s)}
				}
			}
			require.NotEmpty(t, app.Tests, tc.regex)
			assert.NotPanics(t, func() { app.Rules() }, tc.regex)
			continue
		}
		message := panicMessage(t, func() { app.Rules() })
		assert.Contains(t, message, tc.want, tc.regex)
	}
}

func TestOAuthAppAliases(t *testing.T) {
	app := acmeApp()
	app.Keywords = []string{"acme", "linked in"}
	app.Tests = slices.Clone(app.Tests)
	app.ClientID.Aliases = []string{"aclibrary client id"}
	app.ClientSecret.Aliases = []string{"aclibrary client secret"}
	app.Tests = append(app.Tests,
		Pair("aliases", "ACLIBRARY_CLIENT_ID="+acmeID+"\nACLIBRARY_CLIENT_SECRET="+acmeSecret, acmeID, acmeSecret),
		Pair("camel case aliases", "aclibraryClientId = \""+acmeID+"\"\naclibraryClientSecret = \""+acmeSecret+"\"", acmeID, acmeSecret),
		// An alias is one whole name: it takes no fields and owns no scope.
		NoMatch("alias with another field", "ACLIBRARY_APP_SECRET="+acmeSecret),
		NoMatch("alias as a scope", "aclibrary_client_secret:\n  client_secret: "+acmeSecret),
		NoMatchComponent("secret alias", "ACLIBRARY_CLIENT_SECRET="+acmeID),
	)
	rules := app.Rules()
	// Each separator spelling that doesn't contain another keyword.
	assert.Equal(t, []string{"acme", "linkedin", "linked_in", "linked-in", "linked.in", "linked in"}, rules[1].Keywords[:6])
	assert.Contains(t, rules[0].Keywords, "aclibrary_client_id")
	assert.Contains(t, rules[0].Keywords, "aclibraryclientid")
	assert.NotContains(t, rules[0].Keywords, "aclibrary_client_secret")
	assert.Contains(t, rules[1].Keywords, "aclibrary_client_secret")
	runOAuthRules(t, rules)
}

func TestOAuthAppCustomValidation(t *testing.T) {
	app := acmeApp()
	app.ValidateExpr = `let domain = components["acme-domain.1"]?.secret ?? "";
{"result": domain != "" && client_id != "" && client_secret != "" ? "valid" : "unknown"}`
	app.AnalyzeExpr = `{}`
	rules := app.Rules()
	assert.Equal(t, []config.Component{
		{RuleID: "acme-client-id.1", Optional: true, Within: "5L"},
		{RuleID: "acme-domain.1", Optional: true, Within: "5L"},
	}, rules[1].Components)

	runtime, err := exprruntime.New(&http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected request %s", r.URL)
		return nil, nil
	})})
	require.NoError(t, err)
	program, err := runtime.CompileValidation(rules[1].ValidateExpr)
	require.NoError(t, err, rules[1].ValidateExpr)
	for _, tc := range []struct {
		components map[string]any
		want       string
	}{
		{map[string]any{"acme-client-id.1": map[string]any{"secret": "id"}, "acme-domain.1": map[string]any{"secret": "t.acme.example"}}, "valid"},
		{map[string]any{"acme-client-id.1": map[string]any{"secret": "id"}}, "unknown"},
		{nil, "needs_validation"},
	} {
		value, err := runtime.EvalValidationWithComponents(t.Context(), program, map[string]string{"rule_id": "acme-client-secret.1", "secret": "s"}, nil, tc.components, nil, exprruntime.EvalOptions{})
		require.NoError(t, err)
		assert.Equal(t, tc.want, string(provider.ParseResult(value.Value).Status))
	}
}

func TestOAuthAppInvariants(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*OAuthApp)
		want   string
	}{
		{"scaffold", func(a *OAuthApp) { a.ClientID.Pattern = `TODO[A-Za-z0-9]{20}` }, `still has TODO placeholders`},
		{"no ID", func(a *OAuthApp) { a.ClientID.ID = "" }, `ClientID.ID "" must be set`},
		{"bad rule ID", func(a *OAuthApp) { a.ClientSecret.ID = "Acme_Secret" }, `ClientSecret.ID "Acme_Secret" must be set, in lowercase`},
		{"same rule ID", func(a *OAuthApp) { a.ClientID.ID = a.ClientSecret.ID }, `is also the client ID's rule ID`},
		{"bad confidence", func(a *OAuthApp) { a.ClientSecret.Confidence = "certain" }, `ClientSecret.Confidence "certain" must be low, medium or high`},
		{"client ID confidence", func(a *OAuthApp) { a.ClientID.Confidence = "high" }, `ClientID.Confidence has no effect: the client ID is never reported`},
		{"no keywords", func(a *OAuthApp) { a.Keywords = nil }, `Keywords must start with the provider's name`},
		{"provider name too short", func(a *OAuthApp) { a.Keywords = []string{"ac", "acme"} }, `Keywords must start with the provider's name`},
		{"provider name with a space", func(a *OAuthApp) { a.Keywords = []string{"acme corp"} }, `Keywords must start with the provider's name`},
		{"capitalized provider name", func(a *OAuthApp) { a.Keywords = []string{"Acme"} }, `Keywords must start with the provider's name, such as "paypal": one lowercase word`},
		{"keyword too short", func(a *OAuthApp) { a.Keywords = []string{"acme", "a"} }, `Keywords[1] "a" must be lowercase words`},
		{"capitalized keyword", func(a *OAuthApp) { a.Keywords = []string{"acme", "Acme Corp"} }, `Keywords[1] "Acme Corp" must be lowercase words of letters and digits separated by spaces, at least 2 long; write "acme corp"`},
		{"keyword with an underscore", func(a *OAuthApp) { a.Keywords = []string{"acme", "acme_corp"} }, `Keywords[1] "acme_corp" must be lowercase words of letters and digits separated by spaces, at least 2 long; write "acme corp"`},
		{"bad regex", func(a *OAuthApp) { a.ClientSecret.Pattern = `[a-z` }, `ClientSecret.Pattern doesn't compile`},
		{"capture group", func(a *OAuthApp) { a.ClientID.Pattern = `([a-z0-9]{24})` }, `ClientID.Pattern has a capture group; write (?:...) instead`},
		{"rulebuilder helper", func(a *OAuthApp) { a.ClientID.Pattern = Token(acmePattern) }, `don't use a rulebuilder helper`},
		{"overlapping fields", func(a *OAuthApp) { a.ClientSecret.ExtraFields = []string{"Client ID"} }, `"client id" is both a client ID and a client secret field`},
		{"trap field", func(a *OAuthApp) { a.ClientSecret.ExtraFields = []string{"api key"} }, `ClientSecret.ExtraFields "api key" is a trap name`},
		{"field with an underscore", func(a *OAuthApp) { a.ClientID.ExtraFields = []string{"sdk_key"} }, `ClientID.ExtraFields[0] "sdk_key" must be words of letters and digits separated by spaces; write "sdk key"`},
		{"alias with underscores", func(a *OAuthApp) { a.ClientID.Aliases = []string{"ACLIB_CLIENT_ID"} }, `ClientID.Aliases[0] "ACLIB_CLIENT_ID" must be two or more words of letters and digits separated by spaces`},
		{"one-word alias", func(a *OAuthApp) { a.ClientID.Aliases = []string{"aclibraryid"} }, `ClientID.Aliases[0] "aclibraryid" must be two or more words`},
		{"alias with a keyword", func(a *OAuthApp) { a.ClientID.Aliases = []string{"acme sdk key"} }, `starts with the keyword "acme", which already covers it; add "sdk key" to ExtraFields`},
		{"alias with a trap name", func(a *OAuthApp) { a.ClientSecret.Aliases = []string{"aclib webhook secret"} }, `contains the trap name "webhook secret"`},
		{"alias on a prefixed value", func(a *OAuthApp) {
			a.ClientSecret = OAuthValue{ID: "acme-client-secret.1", Pattern: `acs_[A-Za-z0-9]{32}`, PrefixKeywords: []string{"acs_"}, Aliases: []string{"aclib secret"}}
		}, `ClientSecret.Aliases has no effect`},
		{"extra field on a prefixed value", func(a *OAuthApp) {
			a.ClientSecret = OAuthValue{ID: "acme-client-secret.1", Pattern: `acs_[A-Za-z0-9]{32}`, PrefixKeywords: []string{"acs_"}, ExtraFields: []string{"cert id"}}
		}, `ClientSecret.ExtraFields has no effect`},
		{"shared alias", func(a *OAuthApp) {
			a.ClientID.Aliases, a.ClientSecret.Aliases = []string{"aclib key"}, []string{"aclib key"}
		}, `"aclib key" is also a client ID alias`},
		{"declared binding", func(a *OAuthApp) { a.ValidateExpr = `let client_id = "x"; {"result": "unknown"}` }, `ValidateExpr declares client_id`},
		{"analysis with the token check", func(a *OAuthApp) { a.AnalyzeExpr = "{}" }, `AnalyzeExpr needs a custom ValidateExpr`},
		{"analysis without validation", func(a *OAuthApp) { a.ValidateExpr, a.AnalyzeExpr = "", "{}" }, `AnalyzeExpr needs a custom ValidateExpr`},
		{"no pair", func(a *OAuthApp) { a.Tests = a.Tests[1:] }, `Tests has no rulebuilder.Pair`},
		{"pair doesn't match", func(a *OAuthApp) {
			a.Tests[0] = Pair("env file", "x", "short", acmeSecret)
		}, `client ID "short" doesn't match ClientID.Pattern`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := acmeApp()
			app.Tests = slices.Clone(app.Tests)
			tc.change(&app)
			message := panicMessage(t, func() { app.Rules() })
			assert.True(t, strings.HasPrefix(message, `rulebuilder.OAuthApp "`), message)
			assert.Contains(t, message, tc.want)
		})
	}
}

func TestOAuthTokenCheckArguments(t *testing.T) {
	for _, tc := range []struct {
		auth OAuthAuth
		url  string
		want string
	}{
		{0, "https://acme.example/oauth/token", `auth must be ClientSecretBasic or ClientSecretPost`},
		{ClientSecretBasic, "http://acme.example/oauth/token", `must start with https://`},
		{ClientSecretBasic, "https://{acme-domain.1}/oauth/token", `needs a custom ValidateExpr`},
		{ClientSecretBasic, "https://user@acme.example/oauth/token", `is not a URL with a host`},
	} {
		message := panicMessage(t, func() { OAuthTokenCheck(tc.auth, tc.url) })
		assert.True(t, strings.HasPrefix(message, `rulebuilder.OAuthTokenCheck("`+tc.url+`"): `), message)
		assert.Contains(t, message, tc.want)
	}
}

func panicMessage(t *testing.T, f func()) (message string) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			message, _ = r.(string)
		}
	}()
	f()
	t.Fatal("did not panic")
	return ""
}

// oauthProbeStep is one expected request and its response.
type oauthProbeStep struct {
	post    bool
	secret  string
	status  int
	body    string
	baseURL string
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// runOAuthProbe evaluates expr, allowing the environment variables in
// allowEnv as --provider-env-vars does.
func runOAuthProbe(t *testing.T, expr string, components map[string]string, allowEnv []string, steps []oauthProbeStep) *provider.Result {
	t.Helper()
	const clientID = "client+id/1"
	calls := 0
	runtime, err := exprruntime.New(&http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		require.Less(t, calls, len(steps), "unexpected request %s %s", r.Method, r.URL)
		step := steps[calls]
		calls++
		// RFC 6749 section 3.2: POST. Section 4.1.3: a form body.
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "application/x-www-form-urlencoded", r.Header.Get("Content-Type"))
		if step.baseURL != "" {
			assert.Equal(t, step.baseURL, r.URL.String())
		}
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		form, err := url.ParseQuery(string(body))
		require.NoError(t, err)
		assert.Equal(t, "authorization_code", form.Get("grant_type"))
		assert.Equal(t, "betterleaks-invalid-code", form.Get("code"))
		assert.NotEmpty(t, form.Get("code_verifier"))
		if step.post {
			assert.Empty(t, r.Header.Get("Authorization"))
			assert.Equal(t, clientID, form.Get("client_id"))
			assert.Equal(t, step.secret, form.Get("client_secret"))
		} else {
			assert.False(t, form.Has("client_secret"))
			// RFC 6749 section 2.3.1: form-encode, then join and Base64.
			want := url.QueryEscape(clientID) + ":" + url.QueryEscape(step.secret)
			assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte(want)), r.Header.Get("Authorization"))
		}
		return &http.Response{StatusCode: step.status, Body: io.NopCloser(strings.NewReader(step.body)), Header: http.Header{}}, nil
	})})
	require.NoError(t, err)
	if len(allowEnv) > 0 {
		runtime.AllowedEnv = map[string]struct{}{}
		for _, name := range allowEnv {
			runtime.AllowedEnv[name] = struct{}{}
		}
	}
	program, err := runtime.CompileValidation(expr)
	require.NoError(t, err, expr)
	inputs := map[string]any{}
	for id, value := range components {
		inputs[id] = map[string]any{"secret": value}
	}
	value, err := runtime.EvalValidationWithComponents(t.Context(), program, map[string]string{"rule_id": "acme-client-secret.1", "secret": "s3cr+t="}, nil, inputs, nil, exprruntime.EvalOptions{})
	require.NoError(t, err)
	assert.Equal(t, len(steps), calls, "requests sent")
	return provider.ParseResult(value.Value)
}

func TestOAuthTokenCheck(t *testing.T) {
	const (
		found    = "s3cr+t="
		rejected = `{"error": "invalid_client"}`
		grant    = `{"error": "invalid_grant"}`
		tokenURL = "https://acme.example/oauth/token"
		euURL    = "https://eu.acme.example/oauth/token"
	)
	ids := map[string]string{"acme-client-id.1": "client+id/1"}
	basic, post := OAuthTokenCheck(ClientSecretBasic, tokenURL), OAuthTokenCheck(ClientSecretPost, tokenURL)
	// Several endpoints combine checks in a custom expression.
	regions := `(let us = ` + basic + `;
us.result == "invalid" ? ` + OAuthTokenCheck(ClientSecretBasic, euURL) + ` : us)`
	selfManaged := OAuthTokenCheck(ClientSecretPost, tokenURL, WithBaseURLEnv("ACME_BASE_URL"))
	assert.Panics(t, func() { OAuthTokenCheck(ClientSecretPost, tokenURL, WithBaseURLEnv("acme base url")) })
	for _, tc := range []struct {
		name       string
		expr       string
		components map[string]string
		env        map[string]string
		allowEnv   []string
		steps      []oauthProbeStep
		want       string
		reason     string
	}{
		{"valid", basic, ids, nil, nil, []oauthProbeStep{
			{secret: found, status: 400, body: grant, baseURL: tokenURL},
		}, "valid", "Client ID and secret accepted"},
		// WithBaseURLEnv keeps tokenURL's path on the user's instance.
		{"self-managed instance", selfManaged, ids, map[string]string{"ACME_BASE_URL": "https://acme.internal:8443/sso"}, []string{"ACME_BASE_URL"}, []oauthProbeStep{
			{post: true, secret: found, status: 400, body: grant, baseURL: "https://acme.internal:8443/sso/oauth/token"},
		}, "valid", ""},
		{"self-managed instance unset", selfManaged, ids, nil, []string{"ACME_BASE_URL"}, []oauthProbeStep{
			{post: true, secret: found, status: 401, body: rejected, baseURL: tokenURL},
		}, "invalid", ""},
		// Without --provider-env-vars the variable is ignored.
		{"self-managed instance not allowed", selfManaged, ids, map[string]string{"ACME_BASE_URL": "https://acme.internal"}, nil, []oauthProbeStep{
			{post: true, secret: found, status: 400, body: grant, baseURL: tokenURL},
		}, "valid", ""},
		{"invalid", basic, ids, nil, nil, []oauthProbeStep{
			{secret: found, status: 401, body: rejected},
		}, "invalid", "Client ID and secret rejected"},
		// Section 5.2 permits 400 for invalid_client when the client didn't
		// authenticate with the Authorization header.
		{"invalid with post", post, ids, nil, nil, []oauthProbeStep{
			{post: true, secret: found, status: 400, body: rejected},
		}, "invalid", "Client ID and secret rejected"},
		// Not RFC 6749 (errors are 400 or 401), but some providers answer 200.
		{"invalid_client with non-RFC HTTP 200", basic, ids, nil, nil, []oauthProbeStep{
			{secret: found, status: 200, body: rejected},
		}, "invalid", ""},
		{"post", post, ids, nil, nil, []oauthProbeStep{
			{post: true, secret: found, status: 400, body: grant},
		}, "valid", ""},
		// Section 5.2: unauthorized_client comes from an authenticated client.
		{"unauthorized client", basic, ids, nil, nil, []oauthProbeStep{
			{secret: found, status: 400, body: `{"error": "unauthorized_client"}`},
		}, "valid", "Client ID and secret accepted"},
		{"other OAuth error", basic, ids, nil, nil, []oauthProbeStep{
			{secret: found, status: 400, body: `{"error": "invalid_request"}`},
		}, "unknown", ""},
		{"unrecognized rejection", basic, ids, nil, nil, []oauthProbeStep{
			{secret: found, status: 401, body: `{"message": "nope"}`},
		}, "unknown", ""},
		{"non-JSON body", basic, ids, nil, nil, []oauthProbeStep{
			{secret: found, status: 400, body: `<html>`},
		}, "unknown", ""},
		{"rate limited", basic, ids, nil, nil, []oauthProbeStep{
			{secret: found, status: 429, body: grant},
		}, "unknown", "rate limited"},
		{"server error", basic, ids, nil, nil, []oauthProbeStep{
			{secret: found, status: 503, body: grant},
		}, "unknown", "HTTP 503"},
		// An error object belongs in a 400 or 401; a failing or rate-limited
		// server's invalid_client is no rejection.
		{"rate limited invalid_client", basic, ids, nil, nil, []oauthProbeStep{
			{secret: found, status: 429, body: rejected},
		}, "unknown", "rate limited"},
		{"server error invalid_client", basic, ids, nil, nil, []oauthProbeStep{
			{secret: found, status: 503, body: rejected},
		}, "unknown", "HTTP 503"},
		{"no client ID", basic, nil, nil, nil, nil,
			"needs_validation", "validation needs the acme-client-id.1 value set beside the secret"},
		{"second region accepts", regions, ids, nil, nil, []oauthProbeStep{
			{secret: found, status: 401, body: rejected, baseURL: tokenURL},
			{secret: found, status: 400, body: grant, baseURL: euURL},
		}, "valid", ""},
		{"every region rejects", regions, ids, nil, nil, []oauthProbeStep{
			{secret: found, status: 401, body: rejected, baseURL: tokenURL},
			{secret: found, status: 401, body: rejected, baseURL: euURL},
		}, "invalid", ""},
		{"first region unknown", regions, ids, nil, nil, []oauthProbeStep{
			{secret: found, status: 503, baseURL: tokenURL},
		}, "unknown", "HTTP 503"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for name, value := range tc.env {
				t.Setenv(name, value)
			}
			result := runOAuthProbe(t, oauthValidateExpr("acme-client-id.1", tc.expr), tc.components, tc.allowEnv, tc.steps)
			assert.Equal(t, tc.want, string(result.Status), result.Reason)
			if tc.reason != "" {
				assert.Equal(t, tc.reason, result.Reason)
			}
		})
	}
}

// TestOAuthRegexSize keeps the generated regexes within a fixed budget.
func TestOAuthRegexSize(t *testing.T) {
	rules := acmeApp().Rules()
	for _, rule := range rules {
		assert.Less(t, len(rule.Regex), 8000, rule.ID)
		for _, engine := range engines {
			compileForEngine(t, engine, rule.Regex)
		}
	}
}
