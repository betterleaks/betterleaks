package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	configpkg "github.com/betterleaks/betterleaks/v2/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveConfigIgnoresImplicitAndLegacyConfigs(t *testing.T) {
	dir := t.TempDir()
	legacyConfig := filepath.Join(dir, ".gitleaks.toml")
	require.NoError(t, os.WriteFile(legacyConfig, []byte(`title = "legacy"`), 0o600))
	t.Chdir(dir)
	require.NoError(t, os.WriteFile(".betterleaks.toml", []byte("invalid TOML ["), 0o600))
	t.Setenv("BETTERLEAKS_CONFIG", "")
	t.Setenv("BETTERLEAKS_CONFIG_TOML", "")
	t.Setenv("GITLEAKS_CONFIG", legacyConfig)
	t.Setenv("GITLEAKS_CONFIG_TOML", `title = "legacy environment"`)

	resolved, err := resolveConfig(&commandRuntime{stderr: io.Discard}, "", "")
	require.NoError(t, err)
	assert.Equal(t, "default", resolved.source)
}

func TestConfigCheckBuiltin(t *testing.T) {
	// Exercise the same expression and regex compilation as CI.
	for _, engine := range []string{"re2", "stdlib"} {
		t.Run(engine, func(t *testing.T) {
			root, _ := newTestCLI(t)
			root.SetArgs([]string{"--regex-engine", engine, "config", "check", "../config/betterleaks.toml"})
			require.NoError(t, root.Execute())
		})
	}
}

func TestConfigHash(t *testing.T) {
	t.Setenv("BETTERLEAKS_CONFIG", "")
	t.Setenv("BETTERLEAKS_CONFIG_TOML", "")
	const component = "[[rules]]\nid='part'\nregex='COMPONENT'\nskipReport=true\n"
	const primary = "[[rules]]\nid='token'\nregex='PRIMARY'\ncomponents=[{id='part'}]\nvalidate='missingFunction()'\nanalyze='missingFunction()'\n"
	custom := writeTestConfig(t, component+primary)
	base := writeTestConfig(t, component)
	inherited := writeTestConfig(t, fmt.Sprintf("[extend]\npath='%s'\n%s", filepath.ToSlash(base), primary))
	invalid := writeTestConfig(t, "[[rules]]\nid='broken'\nregex='['\n")
	defaults, err := configpkg.Default()
	require.NoError(t, err)
	defaultRuleHash, err := defaults.RuleHash("github-pat")
	require.NoError(t, err)

	// Compare the command with real scan output, including inherited components.
	root, output := newTestCLI(t)
	root.SetIn(strings.NewReader("PRIMARY COMPONENT\n"))
	root.SetArgs([]string{"stdin", "--config", inherited, "--no-banner", "--exit-code=0", "--output=-"})
	require.NoError(t, root.Execute())
	metadata, findings := decodeScanJSON(t, output.Bytes())
	require.Len(t, findings, 1)
	require.Len(t, findings[0].ComponentSets, 1)
	require.Len(t, findings[0].ComponentSets[0].Components, 1)
	ruleHash := findings[0].RuleHash
	writeErr := errors.New("output disconnected")
	for _, tc := range []struct {
		name      string
		args      []string
		envPath   string
		envTOML   string
		want      string
		wantErr   string
		failWrite bool
	}{
		{name: "default config", want: defaults.Hash()},
		{name: "default rule", args: []string{"--rule", "github-pat"}, want: defaultRuleHash},
		{name: "custom config", args: []string{"--config", custom}, want: metadata.ConfigHash},
		{name: "custom rule", args: []string{"--config", custom, "--rule", "token"}, want: ruleHash},
		{name: "inherited config", args: []string{inherited}, want: metadata.ConfigHash},
		{name: "inherited rule", args: []string{inherited, "--rule", "token"}, want: ruleHash},
		{name: "component rule", args: []string{inherited, "--rule", "part"}, want: findings[0].ComponentSets[0].Components[0].RuleHash},
		{name: "positional path wins", args: []string{"--config", invalid, inherited, "--rule", "token"}, want: ruleHash},
		{name: "environment file", envPath: inherited, args: []string{"--rule", "token"}, want: ruleHash},
		{name: "environment content", envTOML: primary + component, args: []string{"--rule", "token"}, want: ruleHash},
		{name: "unknown rule", args: []string{custom, "--rule", "missing"}, wantErr: `rule "missing" not found`},
		{name: "invalid config", args: []string{invalid}, wantErr: "invalid regex"},
		{name: "output error", args: []string{custom}, failWrite: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("BETTERLEAKS_CONFIG", tc.envPath)
			t.Setenv("BETTERLEAKS_CONFIG_TOML", tc.envTOML)
			root, stdout := newTestCLI(t)
			if tc.failWrite {
				root.runtime.stdout = testErrorWriter{err: writeErr}
			}
			root.SetArgs(append([]string{"config", "hash"}, tc.args...))
			err := root.Execute()
			if tc.failWrite {
				require.ErrorIs(t, err, writeErr)
			} else if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				require.Empty(t, stdout.String())
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.want+"\n", stdout.String())
			}
		})
	}
}

func TestRenderConfigTOMLRoundTrip(t *testing.T) {
	cfg := &configpkg.Config{
		MinVersion: "v1.8.0",
		Rules: []configpkg.Rule{
			{
				ID:    "primary",
				Regex: "primary",
				Components: []configpkg.Component{
					{
						RuleID:   "component",
						Optional: true,
						Within:   "-5L,+2L",
					},
				},
			},
			{
				ID:    "component",
				Regex: "component",
			},
		},
	}

	for _, specificity := range []int{-100, 0, 10} {
		cfg.Rules = append(cfg.Rules, configpkg.Rule{
			ID: fmt.Sprintf("priority-%d", specificity), Regex: "TOKEN", Specificity: specificity,
		})
	}
	rendered := renderConfigTOML(renderConfig(cfg))
	assert.Contains(t, rendered, "specificity = -100")
	assert.Contains(t, rendered, "specificity = 10")
	assert.NotContains(t, rendered, "specificity = 0")
	assert.Contains(t, rendered, "minVersion = 'v1.8.0'")
	assert.NotContains(t, rendered, "betterleaksMinVersion")
	assert.Contains(t, rendered, `components = [
  { id = 'component', optional = true, within = '-5L,+2L' },
]`)
	assert.NotContains(t, rendered, "[[rules.required]]")

	parsed, err := configpkg.ParseTOMLString(rendered, "")
	require.NoError(t, err)
	require.Equal(t, cfg.Hash(), parsed.Hash())
	primary, ok := parsed.Rule("primary")
	require.True(t, ok)
	require.Len(t, primary.Components, 1)
	assert.True(t, primary.Components[0].Optional)
	assert.Equal(t, "-5L,+2L", primary.Components[0].Within)

	defaults, err := configpkg.Default()
	require.NoError(t, err)
	parsed, err = configpkg.ParseTOMLString(renderConfigTOML(renderConfig(defaults)), "")
	require.NoError(t, err)
	require.Equal(t, defaults.Hash(), parsed.Hash(), "export preserves the complete built-in ruleset")
}

func TestConfigShowFixturesWithControlCharacters(t *testing.T) {
	var source strings.Builder
	source.WriteString("[[rules]]\nid = 'token'\nregex = '(?s)(?P<value>TOKEN.*)'\n")
	// Start from valid escaped TOML. Exercise every ASCII control byte alongside
	// a newline, which previously bypassed the exporter's control-byte check.
	for control := 0; control <= 0x7f; control++ {
		if control >= 0x20 && control != 0x7f {
			continue
		}
		value := fmt.Sprintf(`"TOKEN\n\u%04x"`, control)
		fmt.Fprintf(&source, "\n[[rules.tests]]\nname = 'control-%02x'\ninput = %s\nattributes = {path = %s}\nexpect = [{secret = %s, captures = {value = %s}}]\n",
			control, value, value, value, value)
	}
	// Literal multiline TOML normalizes CRLF; fixtures must retain exact bytes.
	source.WriteString("\n[[rules.tests]]\nname = 'CRLF'\ninput = \"TOKEN\\r\\nnext\"\nexpect = []\n")
	path := writeTestConfig(t, source.String())
	want, err := configpkg.LoadFile(path)
	require.NoError(t, err)

	root, stdout := newTestCLI(t)
	root.SetArgs([]string{"config", "show", path})
	require.NoError(t, root.Execute())
	got, err := configpkg.ParseTOML(stdout.Bytes(), path)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestConfigRevokeRoundTripAndCompile(t *testing.T) {
	const expression = `let response = http.delete("https://example.test/self", {}); response.status == 204 ? {"result": "revoked"} : revoke.unknown(response)`
	cfg := &configpkg.Config{Rules: []configpkg.Rule{{ID: "token", Regex: "unused", RevokeExpr: expression}}}
	rendered := renderConfigTOML(renderConfig(cfg))
	require.Contains(t, rendered, "revoke = ")
	parsed, err := configpkg.ParseTOMLString(rendered, "")
	require.NoError(t, err)
	require.Equal(t, expression, parsed.Rules[0].RevokeExpr)
	require.NoError(t, validateConfig(parsed, nil))
	parsed.Rules[0].RevokeExpr = `invalid revocation syntax ???`
	require.ErrorContains(t, validateConfig(parsed, nil), "compiling rule token revocation")
}

func writeTestConfig(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "betterleaks.toml")
	if err := os.WriteFile(path, []byte(strings.TrimSpace(contents)+"\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestCLIExplicitlyExcludesLoadedConfig(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "rules.toml")
	require.NoError(t, os.WriteFile(configPath, []byte("[[rules]]\nid = \"token\"\nregex = '''TOKEN'''\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.env"), []byte("TOKEN"), 0600))
	root, stdout := newTestCLI(t)
	root.SetArgs([]string{"fs", dir, "--config", configPath, "--jsonl", "--no-color", "--exit-code=0"})
	require.NoError(t, root.Execute())
	_, findings := decodeScanJSONL(t, stdout.Bytes())
	require.Len(t, findings, 1)
	require.Equal(t, filepath.ToSlash(filepath.Join(dir, "app.env")), findings[0].Location.Path)
}

func TestInvalidPrefilterStopsBeforeSourceIO(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, "TOKEN")
	}))
	defer server.Close()
	path := writeTestConfig(t, `
prefilter = 'tokenRatio(attributes.path) > 0'
[[rules]]
id = "token"
regex = 'TOKEN'
`)
	root, stdout := newTestCLI(t)
	root.SetArgs([]string{"url", server.URL, "--config", path, "--no-color", "--no-banner", "--output=-"})
	require.ErrorContains(t, root.Execute(), "unable to compile source prefilter")
	require.Empty(t, stdout.String())
	require.Zero(t, requests.Load())
}

func TestConfigShowIDs(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, `{}`)
	}))
	defer server.Close()
	configPath := writeTestConfig(t, fmt.Sprintf(`
[[rules]]
id = "z-local"
regex = '''unused'''

[[rules]]
id = "b-validation"
regex = '''unused'''
validate = '''let response = http.get(%[1]q, {}); {"result": "valid"}'''

[[rules]]
id = "a-analysis"
regex = '''unused'''
validate = '''let response = http.get(%[1]q, {}); {"result": "valid"}'''
analyze = '''let response = http.get(%[1]q, {}); {"capabilities": ["read"]}'''

[[rules]]
id = "d-revoke"
regex = '''unused'''
revoke = '''let response = http.delete(%[1]q, {}); {"result": "revoked"}'''

[[rules]]
id = "c-all-stages"
regex = '''unused'''
validate = '''let response = http.get(%[1]q, {}); {"result": "valid"}'''
analyze = '''let response = http.get(%[1]q, {}); {"capabilities": ["read"]}'''
revoke = '''let response = http.delete(%[1]q, {}); {"result": "revoked"}'''
`, server.URL))
	for _, test := range []struct {
		name  string
		flags []string
		want  string
	}{
		{name: "all", want: "a-analysis\nb-validation\nc-all-stages\nd-revoke\nz-local\n"},
		{name: "validation", flags: []string{"--validation"}, want: "a-analysis\nb-validation\nc-all-stages\n"},
		{name: "analysis", flags: []string{"--analysis"}, want: "a-analysis\nc-all-stages\n"},
		{name: "revocation", flags: []string{"--revocation"}, want: "c-all-stages\nd-revoke\n"},
		{name: "validation and analysis", flags: []string{"--validation", "--analysis"}, want: "a-analysis\nc-all-stages\n"},
		{name: "validation and revocation", flags: []string{"--validation", "--revocation"}, want: "c-all-stages\n"},
		{name: "analysis and revocation", flags: []string{"--analysis", "--revocation"}, want: "c-all-stages\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root, stdout := newTestCLI(t)
			args := []string{"config", "show", "ids", "--config", configPath}
			root.SetArgs(append(args, test.flags...))
			require.NoError(t, root.Execute())
			require.Equal(t, test.want, stdout.String())
		})
	}

	t.Run("no matches", func(t *testing.T) {
		localConfig := writeTestConfig(t, `[[rules]]
id = "local-only"
regex = '''unused'''
`)
		root, stdout := newTestCLI(t)
		root.SetArgs([]string{"config", "show", "ids", "--analysis", localConfig})
		require.NoError(t, root.Execute())
		require.Empty(t, stdout.String())
	})
	t.Run("positional config overrides global flag", func(t *testing.T) {
		root, stdout := newTestCLI(t)
		root.SetArgs([]string{"config", "show", "ids", "--config", "missing-config.toml", "--analysis", configPath})
		require.NoError(t, root.Execute())
		require.Equal(t, "a-analysis\nc-all-stages\n", stdout.String())
	})
	t.Run("config environment", func(t *testing.T) {
		t.Setenv("BETTERLEAKS_CONFIG", configPath)
		root, stdout := newTestCLI(t)
		root.SetArgs([]string{"config", "show", "ids", "--analysis"})
		require.NoError(t, root.Execute())
		require.Equal(t, "a-analysis\nc-all-stages\n", stdout.String())
	})
	require.Zero(t, requests.Load(), "listing IDs must not execute provider expressions")
}

func TestConfigShowIDsBuiltinRevocation(t *testing.T) {
	configPath := writeTestConfig(t, "[extend]\nuseDefault = true\n")
	root, stdout := newTestCLI(t)
	root.SetArgs([]string{"config", "show", "ids", "--config", configPath, "--revocation"})
	require.NoError(t, root.Execute())
	want := []string{
		"buildkite-user-access-token",
		"github-fine-grained-pat", "github-oauth", "github-pat", "github-refresh-token",
		"gitlab-pat", "gitlab-pat-routable", "gitlab-pat-routable-versioned",
		"huggingface-access-token", "huggingface-organization-api-token",
		"posthog-personal-api-key",
		"slack-bot-token", "slack-user-token", "twitch-api-token",
	}
	require.Equal(t, strings.Join(want, "\n")+"\n", stdout.String())
	// All built-in revocable credentials now also support validation.
	root, stdout = newTestCLI(t)
	root.SetArgs([]string{"config", "show", "ids", "--config", configPath, "--revocation", "--validation"})
	require.NoError(t, root.Execute())
	require.Equal(t, strings.Join(want, "\n")+"\n", stdout.String())
}

func TestConfigShowIDsPropagatesWriteError(t *testing.T) {
	configPath := writeTestConfig(t, "[[rules]]\nid = \"test-token\"\nregex = '''unused'''\n")
	root, _ := newTestCLI(t)
	want := errors.New("output failed")
	root.runtime.stdout = testErrorWriter{err: want}
	root.SetArgs([]string{"config", "show", "ids", configPath})
	require.ErrorIs(t, root.Execute(), want)
}

func TestConfigShowPreservesTOMLForms(t *testing.T) {
	configPath := writeTestConfig(t, "[[rules]]\nid = \"test-token\"\nregex = '''unused'''\n")
	for _, args := range [][]string{
		{"config", "show", "--config", configPath},
		{"config", "show", configPath},
		{"config", "show", "toml", configPath},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			root, stdout := newTestCLI(t)
			root.SetArgs(args)
			require.NoError(t, root.Execute())
			require.Contains(t, stdout.String(), "[[rules]]")
			require.Contains(t, stdout.String(), "id = 'test-token'")
		})
	}
}

func TestConfigShowPreservesYAMLRegex(t *testing.T) {
	path := writeTestConfig(t, `
[[rules]]
id = 'test-token'
regex = 'fixture_token=([a-z0-9]+)'
yamlRegex = '(?m:^ *)fixture:\n +token: ([a-z0-9]+)'
`)
	root, stdout := newTestCLI(t)
	root.SetArgs([]string{"config", "show", "toml", path})
	require.NoError(t, root.Execute())
	cfg, err := configpkg.ParseTOMLString(stdout.String(), "")
	require.NoError(t, err)
	require.Equal(t, `(?m:^ *)fixture:\n +token: ([a-z0-9]+)`, cfg.Rules[0].YAMLRegex)
}

const ruleTestConfig = `
prefilter = 'attributes["path"] == "ignored.env"'
filter = 'finding["secret"] == "filtered"'

[[rules]]
id = 'key'
regex = 'key_(?P<value>[a-z]+)'
path = '\.env$'
keywords = ['KEY_']
filter = 'finding.captures.value == "placeholder"'
components = [{id='account',within='2L'}, {id='region',optional=true,within='3L'}]
[[rules.tests]]
name = 'complete credential'
input = "key_abcdef\nacct_123\nregion_us"
attributes = {path='local.env'}
expect = [{secret='abcdef',captures={value='abcdef'},componentSets=[{account='acct_123',region='region_us'}]}]
[[rules.tests]]
name = 'optional component absent'
input = "key_abcdef\nacct_123"
attributes = {path='local.env'}
expect = [{secret='abcdef',captures={value='abcdef'},componentSets=[{account='acct_123'}]}]
[[rules.tests]]
name = 'multiple combinations are unordered'
input = "key_abcdef\nacct_123 acct_456"
attributes = {path='local.env'}
expect = [{secret='abcdef',captures={value='abcdef'},componentSets=[{account='acct_456'},{account='acct_123'}]}]
[[rules.tests]]
name = 'missing required component'
input = 'key_abcdef'
attributes = {path='local.env'}
expect = []
[[rules.tests]]
name = 'path constraint'
input = "key_abcdef\nacct_123"
attributes = {path='local.txt'}
expect = []
[[rules.tests]]
name = 'prefilter'
input = "key_abcdef\nacct_123"
attributes = {path='ignored.env'}
expect = []
[[rules.tests]]
name = 'global filter'
input = "key_filtered\nacct_123"
attributes = {path='local.env'}
expect = []
[[rules.tests]]
name = 'named capture filter'
input = "key_placeholder\nacct_123"
attributes = {path='local.env'}
expect = []
[[rules.tests]]
name = 'distant component'
input = "key_abcdef\n\n\n\nacct_123"
attributes = {path='local.env'}
expect = []

[[rules]]
id = 'account'
regex = 'acct_[0-9]+'
keywords = ['acct_']
skipReport = true
[[rules.tests]]
name = 'hidden leaf match'
mode = 'match'
input = 'acct_123'
expect = [{secret='acct_123'}]
[[rules.tests]]
name = 'hidden in findings'
mode = 'finding'
input = 'acct_123'
expect = []

[[rules]]
id = 'region'
regex = 'region_[a-z]+'
skipReport = true

[[rules]]
id = 'bundle'
path = '\.p12$'
[[rules.tests]]
name = 'empty path-only input'
input = ''
attributes = {path='keys.p12'}
expect = [{secret=''}]

# Rule tests must isolate their owner even when another rule would suppress it.
[[rules]]
id = 'competitor'
regex = 'key_[a-z]+'
specificity = 100
`

func TestConfigCheckRuleTests(t *testing.T) {
	path := writeTestConfig(t, ruleTestConfig)
	for _, engine := range []string{"re2", "stdlib"} {
		t.Run(engine, func(t *testing.T) {
			root, stdout := newTestCLI(t)
			var stderr bytes.Buffer
			root.runtime.stderr = &stderr
			root.SetArgs([]string{"--regex-engine", engine, "config", "check", path})
			require.NoError(t, root.Execute(), stderr.String())
			require.Contains(t, stdout.String(), "12 rule tests passed")
			require.Empty(t, stderr.String())
		})
	}
	// Exporting and reloading preserves authoring metadata and negative cases.
	cfg, err := configpkg.LoadFile(path)
	require.NoError(t, err)
	rendered := renderConfigTOML(renderConfig(cfg))
	parsed, err := configpkg.ParseTOMLString(rendered, path)
	require.NoError(t, err)
	require.Equal(t, cfg, parsed)
}

func TestConfigCheckReportsAllRuleTestFailures(t *testing.T) {
	path := writeTestConfig(t, `
[[rules]]
id = 'key'
regex = 'key_([a-z]+)'
keywords = ['key_']
[[rules.tests]]
name = 'wrong extraction'
input = 'key_abcdef'
expect = [{secret='key_abcdef'}]
[[rules.tests]]
name = 'unexpected extra finding'
input = 'key_abcdef key_ghijkl'
expect = [{secret='abcdef'}]
[[rules.tests]]
name = 'wrong negative'
input = 'key_abcdef'
expect = []
[[rules.tests]]
name = 'missing duplicate'
input = 'key_abcdef'
expect = [{secret='abcdef'},{secret='abcdef'}]
[[rules.tests]]
name = 'ordered differently'
input = 'key_abcdef key_ghijkl'
expect = [{secret='ghijkl'},{secret='abcdef'}]
[[rules.tests]]
name = 'true negative'
input = 'ordinary text'
expect = []
`)
	root, stdout := newTestCLI(t)
	var stderr bytes.Buffer
	root.runtime.stderr = &stderr
	root.SetArgs([]string{"config", "check", path})
	require.ErrorContains(t, root.Execute(), "4 of 6 rule tests failed")
	require.Empty(t, stdout.String())
	require.Equal(t, 4, strings.Count(stderr.String(), "FAIL:"))
	for _, name := range []string{"wrong extraction", "unexpected extra finding", "wrong negative", "missing duplicate"} {
		require.Contains(t, stderr.String(), fmt.Sprintf("rule %q test %q", "key", name))
	}
	require.Contains(t, stderr.String(), path)
	require.Contains(t, stderr.String(), "want:")
	require.Contains(t, stderr.String(), "got:")
}

func TestConfigCheckTestsExerciseDetectionPolicy(t *testing.T) {
	for _, tc := range []struct{ name, before, after, diagnostic string }{
		{"keywords", "keywords = ['KEY_']", "keywords = ['missing']", "findings differ"},
		{"capture assertion", "captures={value='abcdef'}", "captures={value='wrong'}", "findings differ"},
		{"component assertion", "region='region_us'", "region='region_eu'", "findings differ"},
		{"rule filter error", `finding.captures.value == "placeholder"`, `int(finding.captures.value) > 0`, "rule filter eval error"},
		{"prefilter error", `attributes["path"] == "ignored.env"`, `int(attributes["path"]) > 0`, "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTestConfig(t, strings.ReplaceAll(ruleTestConfig, tc.before, tc.after))
			root, _ := newTestCLI(t)
			var stderr bytes.Buffer
			root.runtime.stderr = &stderr
			root.SetArgs([]string{"config", "check", path})
			require.ErrorContains(t, root.Execute(), "rule tests failed")
			require.Contains(t, stderr.String(), tc.diagnostic)
		})
	}
}

func TestConfigCheckDirectoryAndConfigSelection(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.toml", "b.toml"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(ruleTestConfig), 0o600))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "README.md"), []byte("not TOML"), 0o600))
	for _, tc := range []struct {
		name, envPath, envTOML string
		args                   []string
		want                   string
	}{
		{"directory", "", "", []string{dir}, "24 rule tests passed across 2 config files"},
		{"flag directory", "", "", []string{"--config", dir}, "24 rule tests passed across 2 config files"},
		{"env directory", dir, "", nil, "24 rule tests passed across 2 config files"},
		{"env content", "", ruleTestConfig, nil, "12 rule tests passed"},
		{"positional wins", "nonexistent.toml", "", []string{"--config", "nonexistent.toml", dir}, "24 rule tests passed across 2 config files"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("BETTERLEAKS_CONFIG", tc.envPath)
			t.Setenv("BETTERLEAKS_CONFIG_TOML", tc.envTOML)
			root, stdout := newTestCLI(t)
			root.SetArgs(append([]string{"config", "check"}, tc.args...))
			require.NoError(t, root.Execute())
			require.Contains(t, stdout.String(), tc.want)
		})
	}
	// A bad file must fail the command without stopping checks of other files.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.toml"), []byte("unknown=true"), 0o600))
	root, stdout := newTestCLI(t)
	root.SetArgs([]string{"config", "check", dir})
	require.ErrorContains(t, root.Execute(), "a.toml")
	require.Contains(t, stdout.String(), "b.toml: OK:")
	require.NotContains(t, stdout.String(), "across")
	root.SetArgs([]string{"config", "check", t.TempDir()})
	require.ErrorContains(t, root.Execute(), "no TOML config files")
}

func TestConfigCheckRuleTestsNeverExecuteProviderOperations(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, `{}`)
	}))
	defer server.Close()
	text := fmt.Sprintf(`
[[rules]]
id = 'token'
regex = 'TOKEN'
validate = 'let r = http.get("%s", {}); {"result":"valid"}'
analyze = 'let r = http.get("%s", {}); {"identity":{"id":"test"}}'
revoke = 'let r = http.delete("%s", {}); {"result":"revoked"}'
[[rules.tests]]
name = 'detected'
input = 'TOKEN'
expect = [{secret='TOKEN'}]
`, server.URL, server.URL, server.URL)
	root, stdout := newTestCLI(t)
	root.SetArgs([]string{"config", "check", writeTestConfig(t, text)})
	require.NoError(t, root.Execute())
	require.Contains(t, stdout.String(), "1 rule tests passed")
	require.Zero(t, requests.Load())
	for _, field := range []string{"validate", "analyze", "revoke"} {
		invalid := strings.Replace(text, field+" = 'let r =", field+" = 'undefinedFunction(); let r =", 1)
		root.SetArgs([]string{"config", "check", writeTestConfig(t, invalid)})
		require.ErrorContains(t, root.Execute(), "undefinedFunction")
	}
	require.Zero(t, requests.Load())
}

func TestConfigCheckRuleTestsCancellationAndOutputErrors(t *testing.T) {
	path := writeTestConfig(t, ruleTestConfig)
	t.Run("cancelled", func(t *testing.T) {
		root, _ := newTestCLI(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		root.runtime.Context = ctx
		root.SetArgs([]string{"config", "check", path})
		require.ErrorIs(t, root.Execute(), context.Canceled)
	})
	t.Run("disconnected stdout", func(t *testing.T) {
		root, _ := newTestCLI(t)
		err := errors.New("output disconnected")
		root.runtime.stdout = testErrorWriter{err: err}
		root.SetArgs([]string{"config", "check", path})
		require.ErrorIs(t, root.Execute(), err)
	})
}
