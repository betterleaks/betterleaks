package scan

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/stretchr/testify/require"
)

func clearNarrowing(s *Scanner) {
	for i := range s.rulesBySpecificity {
		r := &s.rulesBySpecificity[i]
		r.guard = nil
		r.anchorGuard = nil
		r.literalGuard = nil
		r.span = nil
		r.searchAnchors = nil
		r.requiredByte = 0
		r.requiredExact = nil
		r.requiredFolded = nil
	}
	clear(s.anchorRuleIndexes)
}

func TestStructuredRuleWindows(t *testing.T) {
	cfg, err := config.Default()
	require.NoError(t, err)
	s := mustNew(t, cfg)
	// Structured padding must remain bounded in lines so keyword search
	// windows stay available, even when an assignment guard cannot be used.
	for _, id := range []string{"generic-api-key", "generic-password"} {
		index, ok := s.ruleIndexByID[id]
		require.True(t, ok, id)
		require.NotNil(t, s.rulesBySpecificity[index].span, id)
		// A multiline value capture can silently widen every keyword search.
		require.GreaterOrEqual(t, s.rulesBySpecificity[index].span.Newlines, 0, id)
		require.LessOrEqual(t, s.rulesBySpecificity[index].span.Newlines, 32, id)
	}
}

func TestStructuredRuleWindowsPreserveFindings(t *testing.T) {
	cfg, err := config.Default()
	require.NoError(t, err)
	const token = "Zf3D0LXCM3EIMbgJpUNnkRtOfOueHznB"
	xmlOpen := func(name string) string {
		return "<" + name + "\n a=\"1\"\n b='2'\n c=\"3\"\n d='4'\n e=\"5\"\n>\n"
	}
	for _, engine := range []regexp.Engine{regexp.Stdlib{}, re2.RE2{}} {
		t.Run(engine.Version(), func(t *testing.T) {
			narrowed := mustNew(t, cfg, WithRegexEngine(engine))
			original := mustNew(t, cfg, WithRegexEngine(engine))
			clearNarrowing(original)
			for _, input := range []string{
				"{\"credential\": {\n\"score\":42,\n\"category\":\"fixture\",\n\"enabled\":true,\n\"expires\":null,\n\"ratio\":-1.25e-3,\n\"value\":\"" + token + "\"}}",
				"<auth></auth>\n<cfg:API_KEYS>\n<production>\n<site>" + token + "</site\n></production></cfg:API_KEYS>",
				"<PASSWORD><![CDATA[p4ss<word!]]></PASSWORD \r\n\t>",
				xmlOpen("API_KEYS") + xmlOpen("production") + xmlOpen("site") + token + "</site></production></API_KEYS>",
				xmlOpen("PASSWORD") + xmlOpen("production") + xmlOpen("site") + "<![CDATA[\nhunter2\n]]></site></production></PASSWORD>",
				// The generic parent match must still yield to the provider rule.
				"{\"tokens\": {\n  \"github\": \"ghp_aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5\"\n}}",
			} {
				// Separate matches far enough to exercise distinct keyword windows.
				raw := strings.Repeat("ordinary text\n", 100) + input + "\n" + strings.Repeat("other text\n", 100) + input
				fragment := sources.Fragment{Raw: raw, StartLine: 31}
				want := original.detectFragment(t.Context(), fragment)
				require.Len(t, want, 2, input)
				require.Equal(t, want, narrowed.detectFragment(t.Context(), fragment), input)
			}
		})
	}
}

func TestProviderYAMLWindowsPreserveOwnership(t *testing.T) {
	cfg, err := config.Default()
	require.NoError(t, err)
	rule, ok := cfg.Rule("deepgram-api-key")
	require.True(t, ok)
	require.NotEmpty(t, rule.YAMLRegex)
	cfg.Rules = []config.Rule{rule}
	const token = "17f86e9a5b2e9fb35d7c103e854a92cd8fb41f0a"
	const other = "cd3918f10a7384c6339c8c88dd3a84a515a5ac81"
	const field = `api_key: "` + token + `"`
	owner := "deepgram:\n"
	cases := []struct {
		name, input string
		want        []string
	}{
		{"block", owner + "  model: nova\n  api_key: " + token, []string{token}},
		{"wrapper", "services:\n  deepgram:\n    auth:\n      " + field, []string{token}},
		{"CRLF and comments", "deepgram: # owner\r\n  auth:\r\n  # comment\r\n\r\n    " + field, []string{token}},
		{"quoted hash in value", owner + " model: \"#nova\"\n " + field, []string{token}},
		{"maximum owner indent", strings.Repeat(" ", 16) + owner + strings.Repeat(" ", 17) + field, []string{token}},
		{"foreign child", owner + "  other_service:\n    " + field, nil},
		{"sibling", owner + "  model: nova\nother:\n  " + field, nil},
		{"dedent", "  deepgram:\n    model: nova\nother: true\n  " + field, nil},
		{"same indentation", "services:\n  deepgram:\n  " + field, nil},
		{"mid-line owner", "ordinary text deepgram:\n  " + field, nil},
		{"wrapper dedent", owner + "  auth:\n    model: nova\n  " + field, nil},
		{"wrapper offset", owner + "   auth:\n     " + field, nil},
		{"value boundary", owner + `  api_key: "` + token + `0"`, nil},
		{"mixed providers", owner + "  model: nova\nother:\n  " + field + "\n" + owner + `  api_key: "` + other + `"`, []string{other}},
		{"valid scope after rejected match", "  deepgram:\n  " + field + "\n" + owner + `  api_key: "` + other + `"`, []string{other}},
		{"inline after scope", owner + "  " + field + "\n" + `DeepgramClient(api_key="` + other + `")`, []string{token, other}},
	}
	for _, engine := range []regexp.Engine{regexp.Stdlib{}, re2.RE2{}} {
		t.Run(engine.Version(), func(t *testing.T) {
			narrowed := mustNew(t, cfg, WithRegexEngine(engine), WithMaxDecodeDepth(1))
			full := mustNew(t, cfg, WithRegexEngine(engine), WithMaxDecodeDepth(1))
			clearNarrowing(full)
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					for _, input := range []string{tc.input, base64.StdEncoding.EncodeToString([]byte(tc.input))} {
						raw := strings.Repeat("unrelated text\n", 60) + input + "\n" + strings.Repeat("unrelated text\n", 60) + input
						got := narrowed.ScanString(raw)
						require.Equal(t, full.ScanString(raw), got)
						var values []string
						for _, finding := range got {
							values = append(values, finding.Match.Value)
						}
						require.Equal(t, slices.Concat(tc.want, tc.want), values)
					}
				})
			}
		})
	}
}

func TestSearchWindowsPreserveFindings(t *testing.T) {
	for _, engine := range []regexp.Engine{regexp.Stdlib{}, re2.RE2{}} {
		t.Run(engine.Version(), func(t *testing.T) {
			t.Parallel()
			pattern := `(?i)(?:key|keyword)[\w ]{0,3}[\s'"]{0,2}(?:=|:)(missing)?(?P<value>[a-z0-9]{8,})(?:;|$)`
			cfg := &config.Config{Rules: []config.Rule{{ID: "token", Regex: pattern, Keywords: []string{"key", "keyword"}, ValueGroup: 2}}}
			narrowed := mustNew(t, cfg, WithRegexEngine(engine), WithMaxDecodeDepth(2), WithMatchContext("1L,20C"))
			original := mustNew(t, cfg, WithRegexEngine(engine), WithMaxDecodeDepth(2), WithMatchContext("1L,20C"))
			clearNarrowing(original)
			require.NotNil(t, narrowed.rulesBySpecificity[0].span)
			for _, value := range []string{
				"key=abcd1234;", "keyword=abcd1234;", "Key=abcd1234;", "key\n\t:abcd1234;",
				"key=missingabcd1234;", "key=abcd1234", "key=" + strings.Repeat("a", 8192) + ";",
				"key isn't assigned; keyword=abcd1234;", "key=abcd1234;key=efgh5678;",
			} {
				for depth := 0; depth <= 2; depth++ {
					raw := value
					for range depth {
						raw = base64.StdEncoding.EncodeToString([]byte(raw))
					}
					raw = strings.Repeat("filler, \xff😀\n", 100) + raw + "\n" + strings.Repeat("unrelated line\n", 100) + raw
					fragment := sources.Fragment{Raw: raw, StartLine: 41, Attributes: map[string]string{sources.AttrPath: "nested/test.txt"}}
					want := original.detectFragment(t.Context(), fragment)
					// The existing decoder accepts printable ASCII only.
					if depth > 0 && strings.IndexFunc(value, func(r rune) bool { return r > 127 }) >= 0 {
						require.Empty(t, want, "encoded Unicode is not decoded")
					} else {
						require.NotEmpty(t, want, "value %q depth %d", value, depth)
					}
					require.Equal(t, want, narrowed.detectFragment(t.Context(), fragment), "value %q depth %d", value, depth)
				}
			}
		})
	}
}

func TestSearchWindowsKeepComponentCoordinates(t *testing.T) {
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "primary", Regex: `primary=([a-z]+)`, Keywords: []string{"primary"}, Components: []config.Component{{RuleID: "account", Within: "1L"}}},
		{ID: "account", Regex: `account=([a-z]+)`, Keywords: []string{"account"}, SkipReport: true},
	}}
	narrowed := mustNew(t, cfg, WithMaxDecodeDepth(2), WithMatchContext("1L,20C"))
	original := mustNew(t, cfg, WithMaxDecodeDepth(2), WithMatchContext("1L,20C"))
	clearNarrowing(original)
	for depth := 0; depth <= 2; depth++ {
		value := "primary=secret account=identity"
		for range depth {
			value = base64.StdEncoding.EncodeToString([]byte(value))
		}
		raw := strings.Repeat("ordinary text\n", 200) + value + "\n" + strings.Repeat("other text\n", 200) + value
		fragment := sources.Fragment{Raw: raw, StartLine: 31}
		want := original.detectFragment(t.Context(), fragment)
		require.Len(t, want, 2)
		require.Equal(t, want, narrowed.detectFragment(t.Context(), fragment))
	}
}

func TestPrefixWindowsPreserveEligibility(t *testing.T) {
	for _, engine := range []regexp.Engine{regexp.Stdlib{}, re2.RE2{}} {
		t.Run(engine.Version(), func(t *testing.T) {
			t.Parallel()
			pattern := `(?i)(?:password=[a-z]{5,}|(?:login|log_in|authenticate)[ \t]*\([ \t]*[a-z]+,[ \t]*"([a-z]{4,})"[ \t]*\))`
			cfg := &config.Config{Rules: []config.Rule{{ID: "password", Regex: pattern, Keywords: []string{"password", "login(", "login (", "log_in(", "log_in (", "authenticate(", "authenticate ("}}}}
			narrowed := mustNew(t, cfg, WithRegexEngine(engine), WithMaxDecodeDepth(2), WithMatchContext("2L,20C"))
			original := mustNew(t, cfg, WithRegexEngine(engine), WithMaxDecodeDepth(2), WithMatchContext("2L,20C"))
			clearNarrowing(original)
			require.NotNil(t, narrowed.rulesBySpecificity[0].searchAnchors)
			for _, tc := range []struct {
				raw   string
				count int
			}{
				{`login   (user,"hunter")`, 0},
				{"password keyword\nlogin   (user,\"hunter\")", 1},
				{"password keyword\nauthenticate\t\t(user,\"hunter\")", 1},
				{"login(user,\"hunter\")\n" + strings.Repeat("ordinary text\n", 100) + "log_in   (user,\"longsecret\")", 2},
				{"password keyword\nlogin" + strings.Repeat(" ", 16384) + "(user,\"hunter\")", 1},
				{"password keyword\nlogin\n(user,\"hunter\")", 0},
				{"paſſword=secret", 1},
			} {
				for depth := 0; depth <= 2; depth++ {
					raw := tc.raw
					for range depth {
						raw = base64.StdEncoding.EncodeToString([]byte(raw))
					}
					fragment := sources.Fragment{Raw: raw, StartLine: 31, Attributes: map[string]string{sources.AttrPath: "nested/test.txt"}}
					want := original.detectFragment(t.Context(), fragment)
					count := tc.count
					// Preserve the decoder's existing ASCII-only output contract.
					if depth > 0 && strings.IndexFunc(tc.raw, func(r rune) bool { return r > 127 }) >= 0 {
						count = 0
					}
					require.Len(t, want, count, "input %q depth %d", tc.raw, depth)
					require.Equal(t, want, narrowed.detectFragment(t.Context(), fragment), "depth %d", depth)
				}
			}
		})
	}
}

func FuzzSearchAnchorEligibility(f *testing.F) {
	cfg := &config.Config{Rules: []config.Rule{{
		ID: "password", Regex: `(?i)(?:passw[a-z]{0,5}=[a-z]{5,}|(?:login|log_in)[ \t]*\([a-z]+,[ \t]*"([a-z]{4,})"\))`,
		Keywords: []string{"passw", "login(", "login (", "log_in(", "log_in ("},
	}}}
	narrowed, err := New(cfg, WithMaxDecodeDepth(2), WithMatchContext("2L,20C"))
	if err != nil {
		f.Fatal(err)
	}
	original, err := New(cfg, WithMaxDecodeDepth(2), WithMatchContext("2L,20C"))
	if err != nil {
		f.Fatal(err)
	}
	clearNarrowing(original)
	for _, seed := range []string{
		"", `login   (user,"hunter")`, "passw\nlogin   (user,\"hunter\")",
		`login(user,"hunter") log_in    (user,"othersecret")`, "paſſword=secret", "\xffpassw=other",
		base64.StdEncoding.EncodeToString([]byte("passw\nlogin   (user,\"hunter\")")),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 16000 {
			return
		}
		fragment := sources.Fragment{Raw: raw, StartLine: 31}
		want := original.detectFragment(t.Context(), fragment)
		got := narrowed.detectFragment(t.Context(), fragment)
		require.Equal(t, want, got)
	})
}

func TestLiteralWindowsPreserveEligibility(t *testing.T) {
	for _, engine := range []regexp.Engine{regexp.Stdlib{}, re2.RE2{}} {
		t.Run(engine.Version(), func(t *testing.T) {
			t.Parallel()
			// The keyword is context: a match need not contain it, so only the
			// regex's own literal can locate windows.
			cfg := &config.Config{Rules: []config.Rule{{ID: "context", Regex: `\b(re_[a-z0-9]{8})\b`, Keywords: []string{"resend"}}}}
			narrowed := mustNew(t, cfg, WithRegexEngine(engine), WithMaxDecodeDepth(2))
			original := mustNew(t, cfg, WithRegexEngine(engine), WithMaxDecodeDepth(2))
			clearNarrowing(original)
			require.Equal(t, []string{"re_"}, narrowed.rulesBySpecificity[0].searchAnchors)
			filler := strings.Repeat("ordinary text\n", 200)
			for _, tc := range []struct {
				raw   string
				count int
			}{
				{"re_abcd1234", 0},
				{"resend\n" + filler + "re_abcd1234", 1},
				{"re_abcd1234\n" + filler + "RESEND", 1},
				{"resend re_abcd1234 " + filler + "re_efgh5678", 2},
				{"resend RE_abcd1234 re_ABCD1234", 0},
				{"resend pre_abcd1234", 0},
			} {
				for depth := 0; depth <= 2; depth++ {
					raw := tc.raw
					for range depth {
						raw = base64.StdEncoding.EncodeToString([]byte(raw))
					}
					fragment := sources.Fragment{Raw: raw, StartLine: 31}
					want := original.detectFragment(t.Context(), fragment)
					require.Len(t, want, tc.count, "input %q depth %d", tc.raw, depth)
					require.Equal(t, want, narrowed.detectFragment(t.Context(), fragment), "input %q depth %d", tc.raw, depth)
				}
			}
		})
	}
}
