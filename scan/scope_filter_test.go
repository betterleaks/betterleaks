package scan_test

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/fingerprint"
	"github.com/betterleaks/betterleaks/v2/redact"
	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
)

const (
	testDeepgramHex1 = "1f7b169c846f218ab552fa82fbf86758bf5c97d2"
	testDeepgramHex2 = "9a3c4e5f60718293a4b5c6d7e8f90123456789ab"
	testBittrexKey   = "5fbbd6p84oe7ut4qrttebiwar77s63do"
	testAdobeHex     = "1f7b169c846f218ab552fa82fbf86758"
	testAdobeHex2    = "bf5c97d2d2a313e4f95957818a7b3edc"
)

var scopeTestEngines = []struct {
	name   string
	engine regexp.Engine
}{
	{"stdlib", regexp.Stdlib{}},
	{"re2", re2.RE2{}},
}

func defaultTestConfig(t testing.TB) *config.Config {
	t.Helper()
	cfg, err := config.Default()
	require.NoError(t, err)
	return cfg
}

func scanFragment(t *testing.T, s *scan.Scanner, f sources.Fragment) []report.Finding {
	t.Helper()
	var findings []report.Finding
	_, err := s.Scan(context.Background(), singleFragmentSource{f}, func(finding report.Finding) error {
		findings = append(findings, finding)
		return nil
	})
	require.NoError(t, err)
	return findings
}

type singleFragmentSource struct{ f sources.Fragment }

func (s singleFragmentSource) Fragments(_ context.Context, yield sources.FragmentsFunc) error {
	return yield(s.f, nil)
}

func TestScopedFilterCoreExamples(t *testing.T) {
	cfg := defaultTestConfig(t)

	for _, eng := range scopeTestEngines {
		t.Run(eng.name, func(t *testing.T) {
			s, err := scan.New(cfg, scan.WithRegexEngine(eng.engine))
			require.NoError(t, err)

			t.Run("two SDK calls same literal value", func(t *testing.T) {
				input := "DeepgramClient(api_key=\"" + testDeepgramHex1 + "\")\nOtherClient(api_key=\"" + testDeepgramHex1 + "\")\n"
				findings := s.ScanString(input)
				require.Len(t, findings, 2)
				byLine := map[int]report.Finding{}
				for _, f := range findings {
					byLine[f.Location.StartLine] = f
				}
				require.Contains(t, byLine, 1)
				require.Contains(t, byLine, 2)
				assert.Equal(t, "deepgram-api-key", byLine[1].RuleID)
				assert.Equal(t, "generic-api-key", byLine[2].RuleID)
				assert.Equal(t, testDeepgramHex1, byLine[1].Match.Value)
				assert.Equal(t, testDeepgramHex1, byLine[2].Match.Value)
				assert.Equal(t, byLine[1].Match.Fingerprint, byLine[2].Match.Fingerprint)
			})

			t.Run("same line separated by semicolon", func(t *testing.T) {
				input := `DeepgramClient(api_key="` + testDeepgramHex1 + `"); OtherClient(api_key="` + testDeepgramHex1 + `")`
				findings := s.ScanString(input)
				require.Len(t, findings, 2)
				rules := []string{findings[0].RuleID, findings[1].RuleID}
				assert.ElementsMatch(t, []string{"deepgram-api-key", "generic-api-key"}, rules)
			})

			t.Run("direct detection keeps precedence", func(t *testing.T) {
				input := `DEEPGRAM_API_KEY="` + testDeepgramHex1 + `"`
				findings := s.ScanString(input)
				require.Len(t, findings, 1)
				assert.Equal(t, "deepgram-api-key", findings[0].RuleID)
				assert.Equal(t, testDeepgramHex1, findings[0].Match.Value)
			})

			t.Run("comment mentioning owner does not leak to next line", func(t *testing.T) {
				for _, input := range []string{
					"# DeepgramClient\nOtherClient(api_key=\"" + testDeepgramHex1 + "\")\n",
					"# DeepgramClient(\nOtherClient(api_key=\"" + testDeepgramHex1 + "\")\n",
					"// DeepgramClient\nOtherClient(api_key=\"" + testDeepgramHex1 + "\")\n",
				} {
					findings := s.ScanString(input)
					require.Len(t, findings, 1, input)
					assert.Equal(t, "generic-api-key", findings[0].RuleID, input)
				}
			})

			t.Run("comment above real direct assignment does not regress", func(t *testing.T) {
				input := "# adobe\nadobe_key = \"" + testAdobeHex + "\"\n"
				findings := s.ScanString(input)
				require.Len(t, findings, 1)
				assert.Equal(t, "adobe-client-id", findings[0].RuleID)
				assert.Equal(t, 2, findings[0].Location.StartLine)
			})

			t.Run("single-line commented SDK call still matches", func(t *testing.T) {
				input := `# DeepgramClient(api_key="` + testDeepgramHex1 + `")`
				findings := s.ScanString(input)
				require.Len(t, findings, 1)
				assert.Equal(t, "deepgram-api-key", findings[0].RuleID)
			})
		})
	}
}

func TestScopedFilterHardCasesAndSyntaxes(t *testing.T) {
	cfg := defaultTestConfig(t)

	for _, eng := range scopeTestEngines {
		t.Run(eng.name, func(t *testing.T) {
			s, err := scan.New(cfg, scan.WithRegexEngine(eng.engine))
			require.NoError(t, err)

			cases := []struct {
				name      string
				input     string
				wantRules []string
				wantLine  int
			}{
				{
					name: "AdobeClient with trace_id hex and nested Options() before client_id",
					input: "AdobeClient(\n" +
						"    options=Options(),\n" +
						"    trace_id=\"" + testAdobeHex + "\",\n" +
						"    client_id=\"" + testAdobeHex2 + "\",\n" +
						")\n",
					wantRules: []string{"adobe-client-id"},
					wantLine:  4,
				},
				{
					name: "DeepgramClient with nested OtherClient secret AND own secret promotes own secret cleanly",
					input: "DeepgramClient(\n" +
						"    fallback=OtherClient(api_key=\"" + testDeepgramHex2 + "\"),\n" +
						"    api_key=\"" + testDeepgramHex1 + "\",\n" +
						")\n",
					wantRules: []string{"deepgram-api-key", "generic-api-key"},
				},
				{
					name: "DeepgramClient with partial field-name decoy before real api_key skips decoy cleanly",
					input: "DeepgramClient(\n" +
						"    other-api-key=\"" + testDeepgramHex2 + "\",\n" +
						"    api_key=\"" + testDeepgramHex1 + "\",\n" +
						")\n",
					wantRules: []string{"generic-api-key", "deepgram-api-key"},
				},
				{
					name: "multiline call with nested call and hex ID before secret",
					input: "DeepgramClient(\n" +
						"    model=\"nova-2\",\n" +
						"    logger=get_logger(\"dg\"),\n" +
						"    trace_id=\"" + testDeepgramHex2 + "\",\n" +
						"    api_key=\"" + testDeepgramHex1 + "\",\n" +
						")\n",
					wantRules: []string{"deepgram-api-key"},
					wantLine:  5,
				},
				{
					name: "multiple secrets for the same rule in one call both promote cleanly",
					input: "DeepgramClient(\n" +
						"    key=\"" + testDeepgramHex1 + "\",\n" +
						"    token=\"" + testDeepgramHex2 + "\",\n" +
						")\n",
					wantRules: []string{"deepgram-api-key", "deepgram-api-key"},
				},
				{
					name:      "JS constructor with options object and camelCase field",
					input:     `const c = new Deepgram({ apiKey: "` + testDeepgramHex1 + `" });`,
					wantRules: []string{"deepgram-api-key"},
					wantLine:  1,
				},
				{
					name:      "TypeScript generic constructor",
					input:     `const c = new Deepgram<ClientOptions>({ apiKey: "` + testDeepgramHex1 + `" });`,
					wantRules: []string{"deepgram-api-key"},
					wantLine:  1,
				},
				{
					name:      "RHS generic factory call",
					input:     `const deepgram = createClient({ apiKey: "` + testDeepgramHex1 + `" });`,
					wantRules: []string{"deepgram-api-key"},
					wantLine:  1,
				},
				{
					name:      "RHS non-generic client does not inherit variable name",
					input:     `const deepgram = OtherClient({ apiKey: "` + testDeepgramHex1 + `" });`,
					wantRules: []string{"generic-api-key"},
					wantLine:  1,
				},
				{
					name:      "Go constructor with ClientOptions struct literal",
					input:     `c := deepgram.New("", &interfaces.ClientOptions{APIKey: "` + testDeepgramHex1 + `"})`,
					wantRules: []string{"deepgram-api-key"},
					wantLine:  1,
				},
				{
					name:      "Go direct config struct literal",
					input:     `cfg := deepgram.Config{APIKey: "` + testDeepgramHex1 + `"}`,
					wantRules: []string{"deepgram-api-key"},
					wantLine:  1,
				},
				{
					name:      "PHP associative array inside constructor",
					input:     `$dg = new Deepgram(['api_key' => '` + testDeepgramHex1 + `']);`,
					wantRules: []string{"deepgram-api-key"},
					wantLine:  1,
				},
				{
					name:      "arbitrary method call rejected",
					input:     `deepgram.transcribe(api_key="` + testDeepgramHex1 + `")`,
					wantRules: []string{"generic-api-key"},
					wantLine:  1,
				},
				{
					name:      "word boundary rejects MockDeepgramClient",
					input:     `MockDeepgramClient(api_key="` + testDeepgramHex1 + `")`,
					wantRules: []string{"generic-api-key"},
					wantLine:  1,
				},
				{
					name:      "nested non-generic call inside DeepgramClient is rejected",
					input:     `DeepgramClient(OtherClient(api_key="` + testDeepgramHex1 + `"))`,
					wantRules: []string{"generic-api-key"},
					wantLine:  1,
				},
				{
					name: "JSON nested object and sibling isolation",
					input: "{\n" +
						"  \"deepgram\": {\n" +
						"    \"options\": { \"tier\": \"nova\" },\n" +
						"    \"api_key\": \"" + testDeepgramHex1 + "\"\n" +
						"  },\n" +
						"  \"other\": {\n" +
						"    \"api_key\": \"" + testDeepgramHex2 + "\"\n" +
						"  }\n" +
						"}\n",
					wantRules: []string{"deepgram-api-key", "generic-api-key"},
				},
				{
					name: "YAML nested with generic auth container and sibling isolation",
					input: "services:\n" +
						"  deepgram:\n" +
						"    auth:\n" +
						"      api-key: \"" + testDeepgramHex1 + "\"\n" +
						"  other:\n" +
						"    api-key: \"" + testDeepgramHex2 + "\"\n",
					wantRules: []string{"deepgram-api-key", "generic-api-key"},
				},
				{
					name: "YAML inline list does not break enclosing owner",
					input: "deepgram:\n" +
						"  tags:\n" +
						"    [a, b]\n" +
						"  api_key: \"" + testDeepgramHex1 + "\"\n",
					wantRules: []string{"deepgram-api-key"},
					wantLine:  4,
				},
				{
					name: "YAML non-generic child subtree does not inherit parent owner",
					input: "deepgram:\n" +
						"  other_service:\n" +
						"    api_key: \"" + testDeepgramHex1 + "\"\n",
					wantRules: []string{"generic-api-key"},
					wantLine:  3,
				},
				{
					name: "TOML dotted table and neighboring table isolation",
					input: "[services.deepgram]\n" +
						"model = \"nova\"\n" +
						"api_key = \"" + testDeepgramHex1 + "\"\n\n" +
						"[services.other]\n" +
						"api_key = \"" + testDeepgramHex2 + "\"\n",
					wantRules: []string{"deepgram-api-key", "generic-api-key"},
				},
				{
					name: "TOML generic sub-table matches while non-generic sub-table does not",
					input: "[deepgram.auth]\n" +
						"api_key = \"" + testDeepgramHex1 + "\"\n\n" +
						"[deepgram.other_service]\n" +
						"api_key = \"" + testDeepgramHex2 + "\"\n",
					wantRules: []string{"deepgram-api-key", "generic-api-key"},
				},
				{
					name:      "HCL provider block",
					input:     "provider \"deepgram\" {\n  api_key = \"" + testDeepgramHex1 + "\"\n}\n",
					wantRules: []string{"deepgram-api-key"},
					wantLine:  2,
				},
				{
					name:      "Go conditional string equality does not open HCL block",
					input:     "if name == \"deepgram\" {\n  api_key = \"" + testDeepgramHex1 + "\"\n}\n",
					wantRules: []string{"generic-api-key"},
					wantLine:  2,
				},
				{
					name:      "Datadog multi-credential call",
					input:     `datadog.initialize(api_key="0024a29224affe29d173c0bf99e5a89d", app_key="abcDEF0123456789abcDEF0123456789abcDEF01")`,
					wantRules: []string{"datadog-api-key", "datadog-application-key"},
				},
				{
					name:      "BoxClient access_token passes box.go client filter",
					input:     `BoxClient(access_token="A4bC5dE6fG7hI8jK9lM0nO1pQ2rS3tU4")`,
					wantRules: []string{"box-api-access-token"},
					wantLine:  1,
				},
				{
					name: "JSON array of objects under owner and sibling isolation",
					input: "{\n" +
						"  \"deepgram\": [\n" +
						"    { \"model\": \"nova\" },\n" +
						"    { \"api_key\": \"" + testDeepgramHex1 + "\" }\n" +
						"  ],\n" +
						"  \"other\": [\n" +
						"    { \"api_key\": \"" + testDeepgramHex2 + "\" }\n" +
						"  ]\n" +
						"}\n",
					wantRules: []string{"deepgram-api-key", "generic-api-key"},
				},
				{
					name:      "JSON array of objects under generic auth container",
					input:     `{"deepgram": {"auth": [{"api_key": "` + testDeepgramHex1 + `"}]}}`,
					wantRules: []string{"deepgram-api-key"},
					wantLine:  1,
				},
				{
					name:      "PHP associative array variable assignment",
					input:     `$deepgram = ['api_key' => '` + testDeepgramHex1 + `'];`,
					wantRules: []string{"deepgram-api-key"},
					wantLine:  1,
				},
				{
					name:      "XML direct provider element",
					input:     `<deepgram_api_key>` + testDeepgramHex1 + `</deepgram_api_key>`,
					wantRules: []string{"deepgram-api-key"},
					wantLine:  1,
				},
				{
					name: "XML nested element with sibling and generic auth container",
					input: "<config>\n" +
						"  <deepgram env=\"prod\">\n" +
						"    <auth>\n" +
						"      <api_key>" + testDeepgramHex1 + "</api_key>\n" +
						"    </auth>\n" +
						"  </deepgram>\n" +
						"  <other>\n" +
						"    <api_key>" + testDeepgramHex2 + "</api_key>\n" +
						"  </other>\n" +
						"</config>\n",
					wantRules: []string{"deepgram-api-key", "generic-api-key"},
				},
				{
					name: "XML non-generic child subtree does not inherit parent owner",
					input: "<deepgram>\n" +
						"  <other_service>\n" +
						"    <api_key>" + testDeepgramHex1 + "</api_key>\n" +
						"  </other_service>\n" +
						"</deepgram>\n",
					wantRules: []string{"generic-api-key"},
					wantLine:  3,
				},
				{
					name:      "XML multi-attribute tag on single line",
					input:     `<deepgram model="nova" api_key="` + testDeepgramHex1 + `" />`,
					wantRules: []string{"deepgram-api-key"},
					wantLine:  1,
				},
				{
					name:      "XML multi-attribute tag across lines",
					input:     "<deepgram\n  model=\"nova\"\n  api_key=\"" + testDeepgramHex1 + "\"\n/>\n",
					wantRules: []string{"deepgram-api-key"},
					wantLine:  3,
				},
				{
					name:      "XML foreign tag with provider in attribute value stays generic",
					input:     `<other model="deepgram" api_key="` + testDeepgramHex1 + `" />`,
					wantRules: []string{"generic-api-key"},
					wantLine:  1,
				},
				{
					name:      "XML comment mentioning owner does not leak to sibling",
					input:     "<!-- <deepgram> -->\n<other><api_key>" + testDeepgramHex1 + "</api_key></other>\n",
					wantRules: []string{"generic-api-key"},
					wantLine:  2,
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					findings := s.ScanString(tc.input)
					gotRules := make([]string, len(findings))
					for i, f := range findings {
						gotRules[i] = f.RuleID
					}
					assert.ElementsMatch(t, tc.wantRules, gotRules)
					if tc.wantLine > 0 && len(findings) == 1 {
						assert.Equal(t, tc.wantLine, findings[0].Location.EndLine)
					}
				})
			}
		})
	}
}

func TestScopedFilterBittrexDisambiguation(t *testing.T) {
	cfg := defaultTestConfig(t)
	for _, eng := range scopeTestEngines {
		t.Run(eng.name, func(t *testing.T) {
			s, err := scan.New(cfg, scan.WithRegexEngine(eng.engine))
			require.NoError(t, err)

			// Ambiguous bare `key` falls back deterministically to generic-api-key.
			ambiguous := s.ScanString(`Bittrex(key="` + testBittrexKey + `")`)
			require.Len(t, ambiguous, 1)
			assert.Equal(t, "generic-api-key", ambiguous[0].RuleID)

			// Disjoint field names classify cleanly in one call.
			specific := s.ScanString(`Bittrex(access_key="` + testBittrexKey + `", secret_key="` + testBittrexKey + `")`)
			require.Len(t, specific, 2)
			assert.ElementsMatch(t, []string{"bittrex-access-key", "bittrex-secret-key"}, []string{specific[0].RuleID, specific[1].RuleID})
		})
	}
}

func TestScopedFilterSDKFeatures(t *testing.T) {
	t.Run("works when generic-api-key is disabled", func(t *testing.T) {
		cfg := defaultTestConfig(t)
		filtered := cfg.Rules[:0]
		for _, r := range cfg.Rules {
			if r.ID != "generic-api-key" {
				filtered = append(filtered, r)
			}
		}
		cfg.Rules = filtered
		s, err := scan.New(cfg)
		require.NoError(t, err)
		input := "DeepgramClient(api_key=\"" + testDeepgramHex1 + "\")\nOtherClient(api_key=\"" + testDeepgramHex1 + "\")\n"
		findings := s.ScanString(input)
		require.Len(t, findings, 1)
		assert.Equal(t, "deepgram-api-key", findings[0].RuleID)
	})

	t.Run("minimum confidence keeps high-confidence scoped match and drops generic", func(t *testing.T) {
		cfg := defaultTestConfig(t)
		s, err := scan.New(cfg, scan.WithMinimumConfidence(scan.ConfidenceHigh))
		require.NoError(t, err)
		input := "DeepgramClient(api_key=\"" + testDeepgramHex1 + "\")\nOtherClient(api_key=\"" + testDeepgramHex1 + "\")\n"
		findings := s.ScanString(input)
		require.Len(t, findings, 1)
		assert.Equal(t, "deepgram-api-key", findings[0].RuleID)
	})

	t.Run("missing required component falls back to generic while complete OVH and Algolia match", func(t *testing.T) {
		cfg := defaultTestConfig(t)
		s, err := scan.New(cfg)
		require.NoError(t, err)

		missing := s.ScanString(`ovh.Client(application_secret="eoStCxpP3EVXcbLq-Jt4b8wsZpgsxTmN")`)
		require.Len(t, missing, 1)
		assert.Equal(t, "generic-api-key", missing[0].RuleID)

		algolia := s.ScanString("algolia:\n  app_id: \"AB12CD34EF\"\n  api_key: \"bf5c97d2d2a313e4f95957818a7b3edc\"\n")
		require.Len(t, algolia, 1)
		assert.Equal(t, "algolia-api-key", algolia[0].RuleID)
		require.Len(t, algolia[0].ComponentSets, 1)
		require.Len(t, algolia[0].ComponentSets[0].Components, 1)
		assert.Equal(t, "algolia-application-id", algolia[0].ComponentSets[0].Components[0].RuleID)
		assert.Equal(t, "AB12CD34EF", algolia[0].ComponentSets[0].Components[0].Match.Value)
	})

	t.Run("allow signature on secret line suppresses finding", func(t *testing.T) {
		cfg := defaultTestConfig(t)
		s, err := scan.New(cfg)
		require.NoError(t, err)

		// An intervening allow signature spans the multiline provider match and
		// falls back to generic-api-key rather than losing the secret silently.
		intervening := "[deepgram]\nhost = \"api.deepgram.com\" # betterleaks:allow\napi_key = \"" + testDeepgramHex1 + "\"\n"
		findings := s.ScanString(intervening)
		require.Len(t, findings, 1)
		assert.Equal(t, "generic-api-key", findings[0].RuleID)
		assert.Equal(t, 3, findings[0].Location.StartLine)

		allowed := "[deepgram]\napi_key = \"" + testDeepgramHex1 + "\" # betterleaks:allow\n"
		assert.Empty(t, s.ScanString(allowed))
	})

	t.Run("ignored fingerprints, match context, and SCM link", func(t *testing.T) {
		cfg := defaultTestConfig(t)
		ignoredHash := fingerprint.Sum([]byte(testDeepgramHex1))
		sIgnored, err := scan.New(cfg, scan.WithIgnoredFingerprints(ignoredHash))
		require.NoError(t, err)
		assert.Empty(t, sIgnored.ScanString(`DeepgramClient(api_key="`+testDeepgramHex1+`")`))

		sCtx, err := scan.New(cfg, scan.WithMatchContext("1L"))
		require.NoError(t, err)
		findings := scanFragment(t, sCtx, sources.Fragment{
			Raw: "[deepgram]\nmodel = \"nova\"\napi_key = \"" + testDeepgramHex1 + "\"\n",
			Attributes: map[string]string{
				sources.AttrPath:         "config.toml",
				sources.AttrGitPlatform:  "github",
				sources.AttrGitRemoteURL: "https://github.com/org/repo",
				sources.AttrGitSHA:       "deadbeef",
			},
			StartLine: 10,
		})
		require.Len(t, findings, 1)
		assert.Equal(t, "deepgram-api-key", findings[0].RuleID)
		assert.Equal(t, 10, findings[0].Location.StartLine)
		assert.Equal(t, 12, findings[0].Location.EndLine)
		assert.Equal(t, "https://github.com/org/repo/blob/deadbeef/config.toml#L10-L12", findings[0].Attr(sources.AttrURL))
		assert.Contains(t, findings[0].Match.Context, "api_key")
	})

	t.Run("decoding passes and nonzero start column offset", func(t *testing.T) {
		cfg := defaultTestConfig(t)
		s, err := scan.New(cfg, scan.WithMaxDecodeDepth(2))
		require.NoError(t, err)

		enc1 := base64.StdEncoding.EncodeToString([]byte(`DeepgramClient(api_key="` + testDeepgramHex1 + `")`))
		enc2 := base64.StdEncoding.EncodeToString([]byte(`OtherClient(api_key="` + testDeepgramHex1 + `")`))
		findings := scanFragment(t, s, sources.Fragment{
			Raw:               "a=" + enc1 + " b=" + enc2,
			StartLine:         1,
			StartColumnOffset: 10,
		})
		require.Len(t, findings, 2)
		rules := []string{findings[0].RuleID, findings[1].RuleID}
		assert.ElementsMatch(t, []string{"deepgram-api-key", "generic-api-key"}, rules)
		for _, f := range findings {
			assert.Equal(t, 1, f.DecodeDepth)
			assert.Contains(t, f.Encodings, "base64")
			assert.Greater(t, f.Location.StartColumn, 10)
			assert.Equal(t, fingerprint.Format(fingerprint.Sum([]byte(testDeepgramHex1))), f.Match.Fingerprint)
		}

		combined := base64.StdEncoding.EncodeToString([]byte(
			`DeepgramClient(api_key="` + testDeepgramHex1 + `"); OtherClient(api_key="` + testDeepgramHex2 + `")`,
		))
		both := s.ScanString("payload=" + combined)
		require.Len(t, both, 2)
		assert.ElementsMatch(t, []string{"deepgram-api-key", "generic-api-key"}, []string{both[0].RuleID, both[1].RuleID})
	})

	t.Run("redactor honors high-confidence scoped findings", func(t *testing.T) {
		r, err := redact.New(redact.WithMinimumConfidence(scan.ConfidenceHigh))
		require.NoError(t, err)
		input := "DeepgramClient(api_key=\"" + testDeepgramHex1 + "\")\nOtherClient(api_key=\"" + testDeepgramHex2 + "\")\n"
		out, err := r.String(input)
		require.NoError(t, err)
		assert.NotContains(t, out, testDeepgramHex1)
		assert.Contains(t, out, testDeepgramHex2)
	})

	t.Run("adversarial nested openers stay strictly linear", func(t *testing.T) {
		cfg := defaultTestConfig(t)
		s, err := scan.New(cfg)
		require.NoError(t, err)
		adversarial := strings.Repeat("DeepgramClient(", 10000) + strings.Repeat(")", 10000)
		start := time.Now()
		findings := s.ScanString(adversarial)
		elapsed := time.Since(start)
		assert.Empty(t, findings)
		assert.Less(t, elapsed, 2*time.Second, "adversarial nested openers took too long: %s", elapsed)
	})
}

func TestScopedFilterPrefixAnchorsStaySelective(t *testing.T) {
	// Ensure compilePrefixWindows never trims a 3-byte keyword like "cs_" below
	// 3 bytes (which would disable ahocorasick prefix-pair skipping globally).
	cfg := defaultTestConfig(t)
	s, err := scan.New(cfg, scan.WithWorkers(1))
	require.NoError(t, err)
	woo := `WooCommerceClient(consumer_secret="cs_1f7b169c846f218ab552fa82fbf86758bf5c97d2")`
	findings := s.ScanString(woo)
	require.Len(t, findings, 1)
	assert.Equal(t, "woocommerce-consumer-secret.1", findings[0].RuleID)
}

func TestScopedFilterFullCatalogProviders(t *testing.T) {
	cfg := defaultTestConfig(t)

	for _, eng := range scopeTestEngines {
		t.Run(eng.name, func(t *testing.T) {
			s, err := scan.New(cfg, scan.WithRegexEngine(eng.engine))
			require.NoError(t, err)

			t.Run("Cloudinary config attaches cloud_name and api_key components", func(t *testing.T) {
				input := `cloudinary.config(
  cloud_name = "acme-media",
  api_key = "123456789012345",
  api_secret = "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV",
)`
				findings := s.ScanString(input)
				require.Len(t, findings, 1)
				assert.Equal(t, "cloudinary-api-secret", findings[0].RuleID)
				assert.Equal(t, "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV", findings[0].Match.Value)
				require.Len(t, findings[0].ComponentSets, 1)
				comps := map[string]string{}
				for _, c := range findings[0].ComponentSets[0].Components {
					comps[c.RuleID] = c.Match.Value
				}
				assert.Equal(t, map[string]string{
					"cloudinary-api-key":    "123456789012345",
					"cloudinary-cloud-name": "acme-media",
				}, comps)
			})

			t.Run("InfluxDB, TelegramBot, and Dropbox long/short tokens", func(t *testing.T) {
				influxTok := "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwXyZ0123456789+/aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwXyZ0123=="
				findings := s.ScanString(`InfluxDBClient(url="http://localhost:8086", token="` + influxTok + `", org="acme")`)
				require.Len(t, findings, 1)
				assert.Equal(t, "influxdb-api-token", findings[0].RuleID)

				tgTok := "17791850:A--wfu0y1vd_3l1cmfzxoud8et6xy88z3po"
				for _, snippet := range []string{
					`TelegramBot(token="` + tgTok + `")`,
					`telegram.Bot(token="` + tgTok + `")`,
				} {
					f := s.ScanString(snippet)
					require.Len(t, f, 1, snippet)
					assert.Equal(t, "telegram-bot-api-token", f[0].RuleID)
				}

				dbxShort := "sl." + strings.Repeat("aB1cD2eF3gH4iJ5", 9)
				fShort := s.ScanString(`Dropbox(oauth2_access_token="` + dbxShort + `")`)
				require.Len(t, fShort, 1)
				assert.Equal(t, "dropbox-short-lived-api-token", fShort[0].RuleID)

				dbxLong := "5fbbd6p84oeAAAAAAAAAA7ut4qrttebiwar77s63donnl8x7lipmar1rysjl9p9f"
				fLong := s.ScanString(`Dropbox(oauth2_access_token="` + dbxLong + `")`)
				require.Len(t, fLong, 1)
				assert.Equal(t, "dropbox-long-lived-api-token", fLong[0].RuleID)
			})

			t.Run("Twitter 5-credential client and NewRelic 3-key client disambiguate cleanly", func(t *testing.T) {
				tw := `TwitterClient(
  consumer_key="5fbbd6p84oe7ut4qrttebiwar",
  consumer_secret="5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1rysjl",
  access_token="177918506041298-Gd5Xav0yu99ZAMPTA7z7",
  access_token_secret="5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1",
  bearer_token="AAAAAAAAAAAAAAAAAAAAAAeoStCxpP3EVXcbLq%Jt4b8wsZpgsxTmNeV2zf6BHXUs%sZgjscQ6rfLOh2yePfu2IqY7410%7MNHRmXP",
)`
				twFindings := s.ScanString(tw)
				var twRules []string
				for _, f := range twFindings {
					twRules = append(twRules, f.RuleID)
				}
				assert.ElementsMatch(t, []string{
					"twitter-api-key",
					"twitter-api-secret",
					"twitter-access-token",
					"twitter-access-secret",
					"twitter-bearer-token",
				}, twRules)

				nr := `NewRelicClient(
  api_key="NRAK-5fbbd6p84oe7ut4qrttebiwar77",
  insert_key="NRII-bf5c97d2d2a313e4f95957818a7b3edc",
  license_key="NRJS-1f7b169c846f218ab55",
)`
				nrFindings := s.ScanString(nr)
				var nrRules []string
				for _, f := range nrFindings {
					nrRules = append(nrRules, f.RuleID)
				}
				assert.ElementsMatch(t, []string{
					"new-relic-user-api-key",
					"new-relic-insert-key",
					"new-relic-browser-api-token",
				}, nrRules)
			})

			t.Run("PayPal, Mux, and Token-parent scoped component attachment", func(t *testing.T) {
				pp := `PayPalClient(
  client_id="AWE6v05tg7Z5jXlNPAK_XEPcHzfjsqrpsQE_BdrxHCH92lITZzOK8pMcG7ubf2TxReZd1UXAceqba86woUt0S8f",
  client_secret="AZ9kL2mN8qR3sT7vY1zA3bC6dE0fG2hJ4kM6nP8qR0sT2uV4wX6yZ8aB0cD2eF4gH6iJ8kL0mN2oP4qR6s",
)`
				ppFindings := s.ScanString(pp)
				require.Len(t, ppFindings, 1)
				assert.Equal(t, "paypal-client-secret.1", ppFindings[0].RuleID)
				require.Len(t, ppFindings[0].ComponentSets, 1)
				assert.Equal(t, "paypal-client-id.1", ppFindings[0].ComponentSets[0].Components[0].RuleID)

				muxInput := `new Mux({ tokenId: "1f7b169c-846f-218a-b552-fa82fbf86758", tokenSecret: "VD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxGBG81kHSYyNJ7oLbF6tae1SwQdYc0TWZbdp9" })`
				muxFindings := s.ScanString(muxInput)
				require.Len(t, muxFindings, 1)
				assert.Equal(t, "mux-access-token-secret.1", muxFindings[0].RuleID)
				require.Len(t, muxFindings[0].ComponentSets, 1)
				assert.Equal(t, "mux-access-token-id.1", muxFindings[0].ComponentSets[0].Components[0].RuleID)

				ali := `AlibabaClient(
  access_key_id="STS.NTKaenSkmLhG4HpM576UV",
  access_key_secret="6itECZnhbG2RU6ktTSBSd6JxeLHKPWyBtSS62",
  security_token="CAISuwJ1q6Ft5B2yu9Kiaa5E0VnVJ8q2o3P4r5S6t7U8v9W0xYz",
)`
				aliFindings := s.ScanString(ali)
				require.NotEmpty(t, aliFindings)
				assert.Equal(t, "alibaba-sts-access-key-secret", aliFindings[0].RuleID)
				require.Len(t, aliFindings[0].ComponentSets, 1)
				aliComps := map[string]string{}
				for _, c := range aliFindings[0].ComponentSets[0].Components {
					aliComps[c.RuleID] = c.Match.Value
				}
				assert.Contains(t, aliComps, "alibaba-sts-access-key-id")
				assert.Contains(t, aliComps, "alibaba-sts-security-token")

				ch := `ClickHouseClient(key_id="4ywspD2Tb0gJh4QbLnDI", api_secret="4b1daB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwXyZ12")`
				chFindings := s.ScanString(ch)
				require.Len(t, chFindings, 1)
				assert.Equal(t, "clickhouse-cloud-api-secret-key", chFindings[0].RuleID)
				require.Len(t, chFindings[0].ComponentSets, 1)
				assert.Equal(t, "clickhouse-cloud-key-id", chFindings[0].ComponentSets[0].Components[0].RuleID)

				exo := `ExoscaleClient(api_key="EXO5fbbd6p84oe7ut4qrttebiwar7", api_secret="aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwXyZ1234567890ab")`
				exoFindings := s.ScanString(exo)
				require.Len(t, exoFindings, 1)
				assert.Equal(t, "exoscale-api-key", exoFindings[0].RuleID)
				require.Len(t, exoFindings[0].ComponentSets, 1)
				assert.Equal(t, "exoscale-api-secret", exoFindings[0].ComponentSets[0].Components[0].RuleID)

				ps := `PlanetScaleClient(token_id="0dm7fw8prpel", token="pscale_tkn_ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc903")`
				psFindings := s.ScanString(ps)
				require.Len(t, psFindings, 1)
				assert.Equal(t, "planetscale-api-token", psFindings[0].RuleID)
				require.Len(t, psFindings[0].ComponentSets, 1)
				assert.Equal(t, "planetscale-id", psFindings[0].ComponentSets[0].Components[0].RuleID)

				tab := `TableauClient(token_name="production_service", token="YMqNfVWiTSa0QgpoJ9GpCw==:0123456789abcdefghijklmnopqrstuv", server="https://prod-a.online.tableau.com")`
				tabFindings := s.ScanString(tab)
				require.Len(t, tabFindings, 1)
				assert.Equal(t, "tableau-personal-access-token.1", tabFindings[0].RuleID)
				require.Len(t, tabFindings[0].ComponentSets, 1)
				tabComps := map[string]string{}
				for _, c := range tabFindings[0].ComponentSets[0].Components {
					tabComps[c.RuleID] = c.Match.Value
				}
				assert.Contains(t, tabComps, "tableau-personal-access-token-name.1")
				assert.Contains(t, tabComps, "tableau-server-host.1")
			})

			t.Run("Clerk vs Stripe and Scalr vs JWT specificity", func(t *testing.T) {
				clerkF := s.ScanString(`ClerkClient(secret_key="sk_live_aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV")`)
				require.Len(t, clerkF, 1)
				assert.Equal(t, "clerk-secret-key", clerkF[0].RuleID)

				stripeF := s.ScanString(`StripeClient(api_key="sk_live_aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV")`)
				require.Len(t, stripeF, 1)
				assert.Equal(t, "stripe-access-token", stripeF[0].RuleID)

				scalrTok := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJ1c2VyIiwianRpIjoiYXQtdzFwNWtvN2h2ODh0bGVzcDAifQ.VCPHD8dI5RAO4yexSrfk7mhrBu1KFnGU3Rm2zwApplF"
				scalrF := s.ScanString(`ScalrClient(token="` + scalrTok + `")`)
				require.Len(t, scalrF, 1)
				assert.Equal(t, "scalr-api-access-token.1", scalrF[0].RuleID)

				jwtF := s.ScanString(`OtherClient(token="` + scalrTok + `")`)
				require.Len(t, jwtF, 1)
				assert.Equal(t, "jwt", jwtF[0].RuleID)
			})

			t.Run("common-word keywords resist false positives", func(t *testing.T) {
				benign := `
cursor.execute("SELECT * FROM users", key="key_1f7b169c846f218ab552fa82fbf86758bf5c97d21f7b169c846f218ab552fa82")
layer = nn.Linear(512, 256)
mux := http.NewServeMux()
scale := zoom(1.5)
val := sumOfProperty(access_key="3HSa1hQfz6BYzlxf7Yb1WKG3Hyovm56LMFChV2y9LgkRipsXCujcLb5ej3oQUJlx")
ApolloClient({ uri: "https://example.com/graphql", key: "aB1cD2eF3gH4iJ5kL6mN7o" })
ZoomClient(secret="pRFwiuYTaxYX44MsXXi9ViqakhhXiYje")
`
				findings := s.ScanString(benign)
				for _, f := range findings {
					assert.Equal(t, "generic-api-key", f.RuleID, "unexpected provider rule %q on benign/tight-field snippet", f.RuleID)
				}
			})
		})
	}
}

func TestScopedFilterRegressionsAndStructuredValueRecords(t *testing.T) {
	cfg := defaultTestConfig(t)

	// Build a second config with generic-api-key removed to verify provider rules
	// themselves fire (and don't silently fall back to generic-api-key).
	noGenericCfg := *cfg
	noGenericCfg.Rules = make([]config.Rule, 0, len(cfg.Rules))
	for _, r := range cfg.Rules {
		if r.ID == "generic-api-key" {
			continue
		}
		noGenericCfg.Rules = append(noGenericCfg.Rules, r)
	}

	for _, eng := range scopeTestEngines {
		t.Run(eng.name, func(t *testing.T) {
			s, err := scan.New(cfg, scan.WithRegexEngine(eng.engine))
			require.NoError(t, err)
			sNoGen, err := scan.New(&noGenericCfg, scan.WithRegexEngine(eng.engine))
			require.NoError(t, err)

			t.Run("earlier comment before direct space-separated assignment stays detected", func(t *testing.T) {
				for _, input := range []string{
					"# deepgram\ndeepgram api_key = \"" + testDeepgramHex1 + "\"\n",
					"{\n  \"note\": \"deepgram\",\n  \"deepgram api_key\": \"" + testDeepgramHex1 + "\"\n}\n",
				} {
					findings := sNoGen.ScanString(input)
					require.Len(t, findings, 1, input)
					assert.Equal(t, "deepgram-api-key", findings[0].RuleID, input)
					assert.Equal(t, testDeepgramHex1, findings[0].Match.Value)
				}
			})

			t.Run("operator-less multiline ScopedPattern direct matches stay detected", func(t *testing.T) {
				amp := sNoGen.ScanString("amplitude API_KEY\n8b6f8d6594749cb659b1be03e6a0a2e7\n")
				require.Len(t, amp, 1)
				assert.Equal(t, "amplitude-secret-key", amp[0].RuleID)

				bitly := sNoGen.ScanString("bitly token\n20e9817b9c5ddde1b0cec7622bfc557dbc823791\n")
				require.Len(t, bitly, 1)
				assert.Equal(t, "bitly-access-token", bitly[0].RuleID)

				aivenTok := strings.Repeat("aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV", 11) + "aB1cD2eF3gH4iJ5kL6mN"
				aiven := sNoGen.ScanString("aiven\n" + aivenTok + "\n")
				require.Len(t, aiven, 1)
				assert.Equal(t, "aiven-auth-token", aiven[0].RuleID)
			})

			t.Run("foreign qualified nested Client or Config stays generic", func(t *testing.T) {
				for _, input := range []string{
					`DeepgramClient(fallback=OtherProvider.Client(api_key="` + testDeepgramHex1 + `"))`,
					`DeepgramClient(fallback=OtherProvider.Config(api_key="` + testDeepgramHex1 + `"))`,
				} {
					findings := s.ScanString(input)
					require.Len(t, findings, 1, input)
					assert.Equal(t, "generic-api-key", findings[0].RuleID, input)
				}

				goNeutral := `dg := deepgram.New("", &interfaces.ClientOptions{APIKey: "` + testDeepgramHex1 + `"})`
				findings := s.ScanString(goNeutral)
				require.Len(t, findings, 1)
				assert.Equal(t, "deepgram-api-key", findings[0].RuleID)
			})

			t.Run("block-commented openers do not create live scopes", func(t *testing.T) {
				for _, input := range []string{
					"/* DeepgramClient( */\napi_key=\"" + testDeepgramHex1 + "\"\n",
					"/*\nDeepgramClient(\n*/\napi_key=\"" + testDeepgramHex1 + "\"\n",
				} {
					findings := s.ScanString(input)
					require.Len(t, findings, 1, input)
					assert.Equal(t, "generic-api-key", findings[0].RuleID, input)
				}

				inline := `DeepgramClient(/* prod key */ api_key="` + testDeepgramHex1 + `")`
				findings := s.ScanString(inline)
				require.Len(t, findings, 1)
				assert.Equal(t, "deepgram-api-key", findings[0].RuleID)
			})

			t.Run("JSON, XML, YAML, plist, CDATA, and YAML block scalar value records", func(t *testing.T) {
				positives := []struct {
					name   string
					input  string
					ruleID string
				}{
					{
						name:   "JSON k8s/env name+value",
						input:  `{"id": "env-1", "name": "DEEPGRAM_API_KEY", "value": "` + testDeepgramHex1 + `"}`,
						ruleID: "deepgram-api-key",
					},
					{
						name:   "JSON secretValue",
						input:  `{"name": "/prod/deepgram/api_key", "secretValue": "` + testDeepgramHex1 + `"}`,
						ruleID: "deepgram-api-key",
					},
					{
						name:   "JSON compound wrapper object",
						input:  `{"deepgram_api_key": {"sensitive": true, "value": "` + testDeepgramHex1 + `"}}`,
						ruleID: "deepgram-api-key",
					},
					{
						name:   "JSON owner -> field -> value",
						input:  `{"deepgram": {"api_key": {"value": "` + testDeepgramHex1 + `"}}}`,
						ruleID: "deepgram-api-key",
					},
					{
						name:   "JSON owner bare value",
						input:  `{"deepgram": {"tier": "nova", "value": "` + testDeepgramHex1 + `"}}`,
						ruleID: "deepgram-api-key",
					},
					{
						name:   "JSON owner array of name+value",
						input:  `{"deepgram": [{"name": "api_key", "value": "` + testDeepgramHex1 + `"}]}`,
						ruleID: "deepgram-api-key",
					},
					{
						name:   "YAML k8s env list item",
						input:  "env:\n  - name: DEEPGRAM_API_KEY\n    value: \"" + testDeepgramHex1 + "\"\n",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "YAML compound parent -> value",
						input:  "deepgram_api_key:\n  sensitive: true\n  value: \"" + testDeepgramHex1 + "\"\n",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "YAML owner -> field -> value",
						input:  "deepgram:\n  api_key:\n    value: \"" + testDeepgramHex1 + "\"\n",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "YAML literal block scalar",
						input:  "deepgram:\n  api_key: |-\n    " + testDeepgramHex1 + "\n",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "YAML folded block scalar",
						input:  "deepgram:\n  api_key: >\n    " + testDeepgramHex1 + "\n",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "XML bare owner value",
						input:  "<deepgram>\n  <model>nova</model>\n  <value>" + testDeepgramHex1 + "</value>\n</deepgram>",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "XML owner -> api_key -> value",
						input:  "<deepgram><api_key><value>" + testDeepgramHex1 + "</value></api_key></deepgram>",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "XML owner -> api_key value attr",
						input:  "<deepgram><api_key value=\"" + testDeepgramHex1 + "\"/></deepgram>",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "XML compound tag -> value",
						input:  "<deepgram_api_key><value>" + testDeepgramHex1 + "</value></deepgram_api_key>",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "XML .NET add key+value",
						input:  `<add key="Deepgram:ApiKey" value="` + testDeepgramHex1 + `"/>`,
						ruleID: "deepgram-api-key",
					},
					{
						name:   "XML Spring/Hadoop property name+value elements",
						input:  "<property>\n  <name>deepgram_api_key</name>\n  <value>" + testDeepgramHex1 + "</value>\n</property>",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "XML Android strings.xml",
						input:  "<resources>\n  <string name=\"deepgram_api_key\">" + testDeepgramHex1 + "</string>\n</resources>",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "XML field tag with attributes",
						input:  "<deepgram><api_key encrypted=\"false\">" + testDeepgramHex1 + "</api_key></deepgram>",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "XML field tag with CDATA",
						input:  "<deepgram><api_key><![CDATA[" + testDeepgramHex1 + "]]></api_key></deepgram>",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "Apple plist flat key+string",
						input:  "<dict>\n  <key>DEEPGRAM_API_KEY</key>\n  <string>" + testDeepgramHex1 + "</string>\n</dict>",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "Apple plist nested dict owner -> key -> string",
						input:  "<dict>\n  <key>deepgram</key>\n  <dict>\n    <key>api_key</key>\n    <string>" + testDeepgramHex1 + "</string>\n  </dict>\n</dict>",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "Bittrex access_key JSON record disambiguates",
						input:  `{"name": "BITTREX_ACCESS_KEY", "value": "8b6f8d6594749cb659b1be03e6a0a2e7"}`,
						ruleID: "bittrex-access-key",
					},
					{
						name:   "Bittrex secret_key JSON record disambiguates",
						input:  `{"name": "BITTREX_SECRET_KEY", "value": "8b6f8d6594749cb659b1be03e6a0a2e7"}`,
						ruleID: "bittrex-secret-key",
					},
					{
						name:   "Bitbucket client_id JSON record disambiguates",
						input:  `{"name": "BITBUCKET_CLIENT_ID", "value": "5fbbd6p84oe7ut4qrttebiwar77s63do"}`,
						ruleID: "bitbucket-client-id",
					},
					{
						name:   "Bitbucket client_secret JSON record disambiguates",
						input:  `{"name": "BITBUCKET_CLIENT_SECRET", "value": "5fbbd6p84oe7ut4qrttebiwar77s63donnl8x7lipmar1rysjl9p9f4p8u7nz6lc"}`,
						ruleID: "bitbucket-client-secret",
					},
					{
						name:   "Box access_token JSON record passes custom filter",
						input:  `{"name": "BOXCLIENT_ACCESS_TOKEN", "value": "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV"}`,
						ruleID: "box-api-access-token",
					},
				}

				for _, tc := range positives {
					t.Run(tc.name, func(t *testing.T) {
						findings := sNoGen.ScanString(tc.input)
						require.Len(t, findings, 1, "input:\n%s", tc.input)
						assert.Equal(t, tc.ruleID, findings[0].RuleID, "input:\n%s", tc.input)
					})
				}

				negatives := []struct {
					name  string
					input string
				}{
					{
						name:  "JSON non-credential name",
						input: `{"name": "DEEPGRAM_MODEL", "value": "` + testDeepgramHex1 + `"}`,
					},
					{
						name:  "JSON DEEPGRAM_MONKEY word boundary",
						input: `{"name": "DEEPGRAM_MONKEY", "value": "` + testDeepgramHex1 + `"}`,
					},
					{
						name:  "JSON CHECKBOX_ACCESS_TOKEN word boundary",
						input: `{"name": "CHECKBOX_ACCESS_TOKEN", "value": "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV"}`,
					},
					{
						name:  "JSON bare owner with conflicting name sibling",
						input: `{"deepgram": {"name": "model", "value": "` + testDeepgramHex1 + `"}}`,
					},
					{
						name:  "YAML non-credential name",
						input: "env:\n  - name: DEEPGRAM_MODEL\n    value: \"" + testDeepgramHex1 + "\"\n",
					},
					{
						name:  "XML .NET non-credential key",
						input: `<add key="DEEPGRAM_MODEL" value="` + testDeepgramHex1 + `"/>`,
					},
					{
						name:  "Apple plist non-credential key",
						input: "<dict>\n  <key>DEEPGRAM_MODEL</key>\n  <string>" + testDeepgramHex1 + "</string>\n</dict>",
					},
					{
						name:  "SDK function call with value kwarg",
						input: `DeepgramClient(value="` + testDeepgramHex1 + `")`,
					},
					{
						name:  "Bitbucket bare owner value stays ambiguous",
						input: `{"bitbucket": {"value": "5fbbd6p84oe7ut4qrttebiwar77s63do"}}`,
					},
					{
						name:  "Box client_secret JSON record rejected by custom filter",
						input: `{"name": "BOXCLIENT_CLIENT_SECRET", "value": "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV"}`,
					},
				}

				for _, tc := range negatives {
					t.Run("rejects_"+tc.name, func(t *testing.T) {
						findings := sNoGen.ScanString(tc.input)
						assert.Empty(t, findings, "expected no provider finding for:\n%s", tc.input)
					})
				}
			})

			t.Run("sibling provider and domain attribution across Markdown, SDK, JSON, YAML, TOML, XML", func(t *testing.T) {
				const (
					auth0ID  = "WE6v05tg7Z5jXlNPAK_XEPcHzfjsqrps"
					auth0Sec = "KbveM3nqfjwCbrhaUy_gDu2dss8TIlHIdzlyf33pB7dEK5u_NyQdp65O_o02hXs2"
				)

				// Markdown bullet list with Auth0 Domain + Client ID + Client Secret attaches BOTH components.
				mdAuth0 := "For example:\n" +
					"   - Domain: `test1234.auth0.com`\n" +
					"   - Client ID: `" + auth0ID + "`\n" +
					"   - Client Secret: `" + auth0Sec + "`\n"
				mdFindings := s.ScanString(mdAuth0)
				require.Len(t, mdFindings, 1)
				assert.Equal(t, "auth0-client-secret.1", mdFindings[0].RuleID)
				assert.Equal(t, auth0Sec, mdFindings[0].Match.Value)
				require.Len(t, mdFindings[0].ComponentSets, 1)
				mdComps := map[string]string{}
				for _, c := range mdFindings[0].ComponentSets[0].Components {
					mdComps[c.RuleID] = c.Match.Value
				}
				assert.Equal(t, map[string]string{
					"auth0-domain.1":    "test1234.auth0.com",
					"auth0-client-id.1": auth0ID,
				}, mdComps)

				// Markdown bold bullet list also attaches BOTH domain and client_id components.
				mdFull := "- **Domain**: `tenant.us.auth0.com`\n" +
					"- **Client ID**: `" + auth0ID + "`\n" +
					"- **Client Secret**: `" + auth0Sec + "`\n"
				mdFullFindings := s.ScanString(mdFull)
				require.Len(t, mdFullFindings, 1)
				assert.Equal(t, "auth0-client-secret.1", mdFullFindings[0].RuleID)
				require.Len(t, mdFullFindings[0].ComponentSets, 1)
				compRules := map[string]string{}
				for _, c := range mdFullFindings[0].ComponentSets[0].Components {
					compRules[c.RuleID] = c.Match.Value
				}
				assert.Equal(t, map[string]string{
					"auth0-domain.1":    "tenant.us.auth0.com",
					"auth0-client-id.1": auth0ID,
				}, compRules)

				// JS/TS AuthenticationClient({ domain, clientId, clientSecret }) attaches both components.
				sdkAuth0 := `const client = new AuthenticationClient({
  domain: 'my-tenant.us.auth0.com',
  clientId: '` + auth0ID + `',
  clientSecret: '` + auth0Sec + `',
})`
				sdkFindings := s.ScanString(sdkAuth0)
				require.Len(t, sdkFindings, 1)
				assert.Equal(t, "auth0-client-secret.1", sdkFindings[0].RuleID)
				require.Len(t, sdkFindings[0].ComponentSets, 1)
				sdkComps := map[string]string{}
				for _, c := range sdkFindings[0].ComponentSets[0].Components {
					sdkComps[c.RuleID] = c.Match.Value
				}
				assert.Equal(t, map[string]string{
					"auth0-domain.1":    "my-tenant.us.auth0.com",
					"auth0-client-id.1": auth0ID,
				}, sdkComps)

				positives := []struct {
					name   string
					input  string
					ruleID string
				}{
					{
						name:   "JSON provider sibling",
						input:  `{"provider": "deepgram", "model": "nova-2", "api_key": "` + testDeepgramHex1 + `"}`,
						ruleID: "deepgram-api-key",
					},
					{
						name:   "JSON endpoint URL sibling",
						input:  `{"endpoint": "https://api.deepgram.com/v1/listen", "api_key": "` + testDeepgramHex1 + `"}`,
						ruleID: "deepgram-api-key",
					},
					{
						name:   "JSON provider sibling with nested generic auth object",
						input:  `{"provider": "deepgram", "auth": {"api_key": "` + testDeepgramHex1 + `"}}`,
						ruleID: "deepgram-api-key",
					},
					{
						name:   "Python create_client with provider kwarg",
						input:  `create_client(provider="deepgram", api_key="` + testDeepgramHex1 + `")`,
						ruleID: "deepgram-api-key",
					},
					{
						name:   "YAML mapping with domain sibling",
						input:  "omniauth:\n  domain: test1234.auth0.com\n  client_id: \"" + auth0ID + "\"\n  client_secret: \"" + auth0Sec + "\"\n",
						ruleID: "auth0-client-secret.1",
					},
					{
						name:   "YAML list item with provider sibling",
						input:  "providers:\n  - provider: deepgram\n    api_key: \"" + testDeepgramHex1 + "\"\n",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "TOML neutral section with domain sibling",
						input:  "[sso]\ndomain = \"test1234.auth0.com\"\nclient_id = \"" + auth0ID + "\"\nclient_secret = \"" + auth0Sec + "\"\n",
						ruleID: "auth0-client-secret.1",
					},
					{
						name:   "XML sibling endpoint element",
						input:  "<stt>\n  <endpoint>https://api.deepgram.com/v1</endpoint>\n  <api_key>" + testDeepgramHex1 + "</api_key>\n</stt>",
						ruleID: "deepgram-api-key",
					},
					{
						name:   "XML parent domain attribute with Auth0 components",
						input:  "<oauth domain=\"test1234.auth0.com\">\n  <client_id>" + auth0ID + "</client_id>\n  <client_secret>" + auth0Sec + "</client_secret>\n</oauth>",
						ruleID: "auth0-client-secret.1",
					},
					{
						name:   "XML parent provider name attribute",
						input:  `<provider name="deepgram"><api_key>` + testDeepgramHex1 + `</api_key></provider>`,
						ruleID: "deepgram-api-key",
					},
					{
						name:   "XML same-tag provider attribute",
						input:  `<service provider="deepgram" api_key="` + testDeepgramHex1 + `"/>`,
						ruleID: "deepgram-api-key",
					},
					{
						name:   "Flat contiguous export env lines",
						input:  "export PROVIDER=deepgram\nexport API_KEY=" + testDeepgramHex1 + "\n",
						ruleID: "deepgram-api-key",
					},
				}

				for _, tc := range positives {
					t.Run(tc.name, func(t *testing.T) {
						findings := sNoGen.ScanString(tc.input)
						require.Len(t, findings, 1, "input:\n%s", tc.input)
						assert.Equal(t, tc.ruleID, findings[0].RuleID, "input:\n%s", tc.input)
					})
				}

				negatives := []struct {
					name  string
					input string
				}{
					{
						name:  "Markdown bullets separated by blank line",
						input: "- Domain: `test1234.auth0.com`\n\n- Client Secret: `" + auth0Sec + "`\n",
					},
					{
						name:  "Markdown bullets with conflicting later domain",
						input: "- Domain: `test1234.auth0.com`\n- Domain: `other.example.com`\n- Client Secret: `" + auth0Sec + "`\n",
					},
					{
						name:  "JSON spoofed domain evil-auth0.com",
						input: `{"domain": "evil-auth0.com", "client_secret": "` + auth0Sec + `"}`,
					},
					{
						name:  "JSON spoofed domain example.auth0.com.evil.example",
						input: `{"domain": "example.auth0.com.evil.example", "client_secret": "` + auth0Sec + `"}`,
					},
					{
						name:  "JSON URL path mention on github.com",
						input: `{"url": "https://github.com/deepgram/deepgram-go-sdk", "api_key": "` + testDeepgramHex1 + `"}`,
					},
					{
						name:  "JSON non-provider model sibling",
						input: `{"model": "deepgram", "api_key": "` + testDeepgramHex1 + `"}`,
					},
					{
						name:  "JSON provider sibling does not leak into non-generic child",
						input: `{"provider": "deepgram", "other_service": {"api_key": "` + testDeepgramHex1 + `"}}`,
					},
					{
						name:  "JSON prose in name field",
						input: `{"name": "Compare deepgram vs whisper", "api_key": "` + testDeepgramHex1 + `"}`,
					},
					{
						name:  "YAML separate list items do not leak provider sibling",
						input: "providers:\n  - provider: deepgram\n    api_key: \"placeholder\"\n  - provider: other\n    api_key: \"" + testDeepgramHex1 + "\"\n",
					},
					{
						name:  "Commented domain sibling inside object",
						input: "{\n  // domain: \"test1234.auth0.com\"\n  client_secret: \"" + auth0Sec + "\"\n}\n",
					},
				}

				for _, tc := range negatives {
					t.Run("rejects_"+tc.name, func(t *testing.T) {
						findings := sNoGen.ScanString(tc.input)
						assert.Empty(t, findings, "expected no provider finding for:\n%s", tc.input)
					})
				}
			})

			t.Run("earlier decoy values, field order, multi-secret blocks, and Markdown fences", func(t *testing.T) {
				// Greptile P1 #5: earlier decoy `value` inside metadata must not hide later `api_key`.
				decoyJSON := `{"deepgram":{"metadata":{"value":"` + testDeepgramHex1 + `"},"api_key":"` + testDeepgramHex2 + `"}}`
				decoyFindings := sNoGen.ScanString(decoyJSON)
				require.Len(t, decoyFindings, 1)
				assert.Equal(t, "deepgram-api-key", decoyFindings[0].RuleID)
				assert.Equal(t, testDeepgramHex2, decoyFindings[0].Match.Value)

				// Greptile P2 #6: field order (`value` before `name: model`) must still be rejected.
				for _, orderNeg := range []string{
					`{"deepgram":{"value":"` + testDeepgramHex1 + `","name":"model"}}`,
					"deepgram:\n  value: \"" + testDeepgramHex1 + "\"\n  name: model\n",
					"<deepgram><value>" + testDeepgramHex1 + "</value><name>model</name></deepgram>",
				} {
					assert.Empty(t, sNoGen.ScanString(orderNeg), "expected no provider finding for:\n%s", orderNeg)
				}

				// Post-value `name: api_key` is accepted.
				orderPos := sNoGen.ScanString(`{"deepgram":{"value":"` + testDeepgramHex1 + `","name":"api_key"}}`)
				require.Len(t, orderPos, 1)
				assert.Equal(t, "deepgram-api-key", orderPos[0].RuleID)

				// Multiple secrets for the same rule in YAML and JSON arrays both promote.
				yamlTwo := sNoGen.ScanString("deepgram:\n  key: " + testDeepgramHex1 + "\n  token: " + testDeepgramHex2 + "\n")
				require.Len(t, yamlTwo, 2)
				assert.ElementsMatch(t, []string{testDeepgramHex1, testDeepgramHex2}, []string{yamlTwo[0].Match.Value, yamlTwo[1].Match.Value})

				jsonArrTwo := sNoGen.ScanString(`{"deepgram":[{"api_key":"` + testDeepgramHex1 + `"},{"api_key":"` + testDeepgramHex2 + `"}]}`)
				require.Len(t, jsonArrTwo, 2)
				assert.ElementsMatch(t, []string{testDeepgramHex1, testDeepgramHex2}, []string{jsonArrTwo[0].Match.Value, jsonArrTwo[1].Match.Value})

				// Markdown fenced code block does not break forward lexer.
				mdFence := "```python\nclient = DeepgramClient(\n  api_key=\"" + testDeepgramHex1 + "\",\n)\n```\n"
				mdFenceFindings := sNoGen.ScanString(mdFence)
				require.Len(t, mdFenceFindings, 1)
				assert.Equal(t, "deepgram-api-key", mdFenceFindings[0].RuleID)

				// Greptile P1 (4864382910): XML <string name="..."> and whitespace before <![CDATA[.
				for _, tc := range []struct {
					name  string
					input string
				}{
					{
						name:  "xml_string_with_name_attr",
						input: `<deepgram><string name="api_key">` + testDeepgramHex1 + `</string></deepgram>`,
					},
					{
						name:  "xml_string_with_space_before_cdata",
						input: "<deepgram><string name=\"api_key\">\n  <![CDATA[" + testDeepgramHex1 + "]]></string></deepgram>",
					},
					{
						name:  "xml_field_with_newline_before_cdata",
						input: "<deepgram><api_key>\n  <![CDATA[\n  " + testDeepgramHex1 + "\n  ]]></api_key></deepgram>",
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						got := sNoGen.ScanString(tc.input)
						require.Len(t, got, 1, "input:\n%s", tc.input)
						assert.Equal(t, "deepgram-api-key", got[0].RuleID)
						assert.Equal(t, testDeepgramHex1, got[0].Match.Value)
					})
				}

				// Greptile P1 (4864382926): HCL two-label resource/data blocks keep provider label.
				hclRes := "resource \"deepgram\" \"main\" {\n  api_key = \"" + testDeepgramHex1 + "\"\n}\n"
				hclResFindings := sNoGen.ScanString(hclRes)
				require.Len(t, hclResFindings, 1)
				assert.Equal(t, "deepgram-api-key", hclResFindings[0].RuleID)
				assert.Equal(t, testDeepgramHex1, hclResFindings[0].Match.Value)

				hclForeign := "resource \"other_service\" \"deepgram\" {\n  api_key = \"" + testDeepgramHex1 + "\"\n}\n"
				assert.Empty(t, sNoGen.ScanString(hclForeign))

				// Greptile P1 (4862634956): single-line sibling decoy value before real api_key.
				for _, tc := range []struct {
					name  string
					input string
				}{
					{
						name:  "single_line_json_sibling_decoy_value",
						input: `{"provider": "deepgram", "name": "model", "value": "` + testDeepgramHex1 + `", "api_key": "` + testDeepgramHex2 + `"}`,
					},
					{
						name:  "single_line_xml_attr_decoy_value",
						input: `<config provider="deepgram" name="model" value="` + testDeepgramHex1 + `" api_key="` + testDeepgramHex2 + `"/>`,
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						got := sNoGen.ScanString(tc.input)
						require.Len(t, got, 1, "input:\n%s", tc.input)
						assert.Equal(t, "deepgram-api-key", got[0].RuleID)
						assert.Equal(t, testDeepgramHex2, got[0].Match.Value)
					})
				}
			})
		})
	}
}

func BenchmarkScopedFilterMatching(b *testing.B) {
	cfg := defaultTestConfig(b)

	scanners := map[string]*scan.Scanner{}
	for _, eng := range scopeTestEngines {
		s, err := scan.New(cfg, scan.WithRegexEngine(eng.engine), scan.WithPrecompile(), scan.WithWorkers(1))
		require.NoError(b, err)
		scanners[eng.name] = s
	}

	corpora := []struct {
		name string
		data string
	}{
		{
			name: "NoProviderKeywords",
			data: strings.Repeat("func process(x int) int { return x*2 + 1 }\nconst msg = \"hello world\"\n", 2000),
		},
		{
			name: "DenseProseAndMethodCalls",
			data: strings.Repeat(
				"# Using Deepgram and Datadog and Adobe SDKs in docs\n"+
					"import deepgram, datadog, ovh, algolia, cohere\n"+
					"deepgram.transcribe(audio_file, model=\"nova-2\")\n"+
					"datadog.statsd.increment(\"page.views\")\n"+
					"if provider == \"deepgram\" { count++ }\n",
				500,
			),
		},
		{
			name: "CommonWordCodebase",
			data: strings.Repeat(
				"cursor.execute(\"SELECT id FROM events WHERE day = ?\", (monday,))\n"+
					"layer := nn.Linear(512, 256)\n"+
					"mux := http.NewServeMux()\n"+
					"canvas.zoom(1.5)\n"+
					"total := sumOfValues(poly.vertices())\n"+
					"apollo.query(\"GetUsers\")\n",
				500,
			),
		},
		{
			name: "ManyGenericsNoProviders",
			data: strings.Repeat("OtherClient(api_key=\""+testDeepgramHex1+"\")\n", 200),
		},
		{
			name: "AdversarialMinifiedOpeners",
			data: strings.Repeat("DeepgramClient(model=\"nova\",timeout=30);", 2000),
		},
		{
			name: "PositiveSDKAndConfigs",
			data: strings.Repeat(
				"DeepgramClient(model=\"nova\", api_key=\""+testDeepgramHex1+"\")\n"+
					"OtherClient(api_key=\""+testDeepgramHex2+"\")\n"+
					"[datadog]\napi_key = \"0024a29224affe29d173c0bf99e5a89d\"\n\n",
				100,
			),
		},
	}

	for _, corpus := range corpora {
		for _, mode := range []string{"re2", "stdlib"} {
			s := scanners[mode]
			b.Run(corpus.name+"/"+mode, func(b *testing.B) {
				b.SetBytes(int64(len(corpus.data)))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					_ = s.ScanString(corpus.data)
				}
			})
		}
	}
}
