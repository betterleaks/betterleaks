package exprruntime

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeScopeFinding(raw, match, secret string) map[string]any {
	idx := strings.Index(raw, match)
	if idx < 0 {
		panic("match not found in raw: " + match)
	}
	return map[string]any{
		"fragment_raw":    raw,
		"match":           match,
		"secret":          secret,
		"match_start_idx": idx,
		"match_end_idx":   idx + len(match),
	}
}

func TestInScopeFilterUnit(t *testing.T) {
	const sec = "1f7b169c846f218ab552fa82fbf86758bf5c97d2"
	owners := []any{"deepgram"}

	cases := []struct {
		name   string
		raw    string
		match  string
		owners []any
		want   bool
	}{
		{
			name:   "direct assignment fast path",
			raw:    `deepgram_api_key = "` + sec + `"`,
			match:  `deepgram_api_key = "` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "owner substring inside secret value does not fool direct fast path",
			raw:    `OtherClient(api_key="deepgram_secret_value_1234567890abcdef")`,
			match:  `api_key="deepgram_secret_value_1234567890abcdef"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "direct SDK call",
			raw:    `DeepgramClient(api_key="` + sec + `")`,
			match:  `api_key="` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "nested helper call before secret",
			raw:    `DeepgramClient(opt=Options(), logger=get_logger("dg"), api_key="` + sec + `")`,
			match:  `api_key="` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "nested OtherClient inside DeepgramClient rejects inner secret",
			raw:    `DeepgramClient(fallback=OtherClient(api_key="` + sec + `"), model="nova")`,
			match:  `api_key="` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "nested ClientOptions inside DeepgramClient accepts inner secret",
			raw:    `DeepgramClient(opts=ClientOptions(api_key="` + sec + `"))`,
			match:  `api_key="` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "nested Go struct literal inside constructor",
			raw:    `c := deepgram.New("", &interfaces.ClientOptions{APIKey: "` + sec + `"})`,
			match:  `APIKey: "` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "TypeScript generic constructor",
			raw:    `const c = new Deepgram<ClientOptions>({ apiKey: "` + sec + `" });`,
			match:  `apiKey: "` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "RHS generic factory call",
			raw:    `const deepgram = createClient({ apiKey: "` + sec + `" });`,
			match:  `apiKey: "` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "RHS non-generic client rejected",
			raw:    `const deepgram = OtherClient({ apiKey: "` + sec + `" });`,
			match:  `apiKey: "` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "partial hyphenated field name rejected",
			raw:    `DeepgramClient(other-api-key="` + sec + `")`,
			match:  `api-key="` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "partial dotted field name rejected",
			raw:    `DeepgramClient(other.api_key="` + sec + `")`,
			match:  `api_key="` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "equality comparison rejected",
			raw:    `DeepgramClient(api_key == "` + sec + `")`,
			match:  `api_key == "` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "arbitrary method call rejected",
			raw:    `deepgram.transcribe(api_key="` + sec + `")`,
			match:  `api_key="` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "commented opener on earlier line does not leak",
			raw:    "# DeepgramClient(\nOtherClient(api_key=\"" + sec + "\")\n",
			match:  `api_key="` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "same-line commented SDK call matches",
			raw:    `# DeepgramClient(api_key="` + sec + `")`,
			match:  `api_key="` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "URL with double slash inside quotes before secret",
			raw:    `DeepgramClient(url="https://api.deepgram.com", api_key="` + sec + `")`,
			match:  `api_key="` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "JSON generic auth sub-object matches",
			raw:    "{\n  \"deepgram\": {\n    \"auth\": {\n      \"api_key\": \"" + sec + "\"\n    }\n  }\n}",
			match:  `api_key": "` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "JSON non-generic child object rejected",
			raw:    "{\n  \"deepgram\": {\n    \"other\": {\n      \"api_key\": \"" + sec + "\"\n    }\n  }\n}",
			match:  `api_key": "` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "YAML nested generic container matches",
			raw:    "services:\n  deepgram:\n    auth:\n      api-key: \"" + sec + "\"\n",
			match:  `api-key: "` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "YAML inline list inside owner block does not hijack section check",
			raw:    "deepgram:\n  tags:\n    [a, b]\n  api_key: \"" + sec + "\"\n",
			match:  `api_key: "` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "YAML non-generic child rejected",
			raw:    "deepgram:\n  other_service:\n    api_key: \"" + sec + "\"\n",
			match:  `api_key: "` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "TOML dotted table and generic leaf matches",
			raw:    "[services.deepgram.auth]\napi_key = \"" + sec + "\"\n",
			match:  `api_key = "` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "TOML non-generic leaf rejected",
			raw:    "[deepgram.other_service]\napi_key = \"" + sec + "\"\n",
			match:  `api_key = "` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "HCL provider block matches",
			raw:    "provider \"deepgram\" {\n  api_key = \"" + sec + "\"\n}\n",
			match:  `api_key = "` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "Go equality condition does not match HCL",
			raw:    "if name == \"deepgram\" {\n  api_key = \"" + sec + "\"\n}\n",
			match:  `api_key = "` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "provider-first match inside DeepgramClient accepted",
			raw:    `DeepgramClient(logger=get_logger("dg"), api_key="` + sec + `")`,
			match:  `DeepgramClient(logger=get_logger("dg"), api_key="` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "provider-first match crossing closed DeepgramClient into OtherClient rejected",
			raw:    `DeepgramClient(); OtherClient(api_key="` + sec + `")`,
			match:  `DeepgramClient(); OtherClient(api_key="` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "provider-first match on arbitrary method call rejected",
			raw:    `deepgram.transcribe(api_key="` + sec + `")`,
			match:  `deepgram.transcribe(api_key="` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "provider-first match on commented opener before OtherClient rejected",
			raw:    "# DeepgramClient\nOtherClient(api_key=\"" + sec + "\")\n",
			match:  "DeepgramClient\nOtherClient(api_key=\"" + sec + "\"",
			owners: owners,
			want:   false,
		},
		{
			name:   "provider-first match on YAML non-generic child rejected",
			raw:    "deepgram:\n  other_service:\n    api_key: \"" + sec + "\"\n",
			match:  "deepgram:\n  other_service:\n    api_key: \"" + sec + "\"",
			owners: owners,
			want:   false,
		},
		{
			name:   "provider-first match on YAML generic auth child accepted",
			raw:    "deepgram:\n  auth:\n    api_key: \"" + sec + "\"\n",
			match:  "deepgram:\n  auth:\n    api_key: \"" + sec + "\"",
			owners: owners,
			want:   true,
		},
		{
			name:   "JSON array of objects under owner accepted",
			raw:    "{\n  \"deepgram\": [\n    { \"api_key\": \"" + sec + "\" }\n  ]\n}",
			match:  "deepgram\": [\n    { \"api_key\": \"" + sec + "\"",
			owners: owners,
			want:   true,
		},
		{
			name:   "JSON array of objects under generic auth child accepted",
			raw:    `{"deepgram": {"auth": [{"api_key": "` + sec + `"}]}}`,
			match:  `deepgram": {"auth": [{"api_key": "` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "JSON sibling array isolated",
			raw:    `{"deepgram": [{"model": "nova"}], "other": [{"api_key": "` + sec + `"}]}`,
			match:  `deepgram": [{"model": "nova"}], "other": [{"api_key": "` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "XML nested element accepted",
			raw:    "<deepgram>\n  <model>nova</model>\n  <api_key>" + sec + "</api_key>\n</deepgram>",
			match:  "deepgram>\n  <model>nova</model>\n  <api_key>" + sec + "<",
			owners: owners,
			want:   true,
		},
		{
			name:   "XML nested generic auth container with namespace accepted",
			raw:    "<services><DeepgramConfig env=\"prod\"><auth><cfg:api-key>" + sec + "</cfg:api-key></auth></DeepgramConfig></services>",
			match:  "DeepgramConfig env=\"prod\"><auth><cfg:api-key>" + sec + "<",
			owners: owners,
			want:   true,
		},
		{
			name:   "XML non-generic child element rejected",
			raw:    "<deepgram><other_service><api_key>" + sec + "</api_key></other_service></deepgram>",
			match:  "deepgram><other_service><api_key>" + sec + "<",
			owners: owners,
			want:   false,
		},
		{
			name:   "XML closed sibling element rejected",
			raw:    "<deepgram><model>nova</model></deepgram><other><api_key>" + sec + "</api_key></other>",
			match:  "deepgram><model>nova</model></deepgram><other><api_key>" + sec + "<",
			owners: owners,
			want:   false,
		},
		{
			name:   "XML comment opener does not leak to sibling",
			raw:    "<!-- <deepgram> -->\n<other><api_key>" + sec + "</api_key></other>",
			match:  "deepgram> -->\n<other><api_key>" + sec + "<",
			owners: owners,
			want:   false,
		},
		{
			name:   "XML multi-attribute tag accepted",
			raw:    `<deepgram model="nova" api_key="` + sec + `" />`,
			match:  `deepgram model="nova" api_key="` + sec + `"`,
			owners: owners,
			want:   true,
		},
		{
			name:   "XML foreign tag with provider in attribute value rejected",
			raw:    `<other model="deepgram" api_key="` + sec + `" />`,
			match:  `deepgram" api_key="` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "non-XML greater-than comparison rejected",
			raw:    `DeepgramClient(key > ` + sec + `)`,
			match:  `DeepgramClient(key > ` + sec + `)`,
			owners: owners,
			want:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			secret := sec
			if strings.Contains(tc.match, "deepgram_secret_value") {
				secret = "deepgram_secret_value_1234567890abcdef"
			}
			got := inScope(makeScopeFinding(tc.raw, tc.match, secret), tc.owners)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestInScopeCompiledFilterExpr(t *testing.T) {
	rt, err := New(nil)
	require.NoError(t, err)

	prog, err := rt.CompileFilter(`!inScope(finding, ["deepgram"]) || entropy(finding["secret"]) < 3.3`, nil)
	require.NoError(t, err)

	const sec = "1f7b169c846f218ab552fa82fbf86758bf5c97d2"
	inScopeFinding := makeScopeFinding(`DeepgramClient(api_key="`+sec+`")`, `api_key="`+sec+`"`, sec)
	outScopeFinding := makeScopeFinding(`OtherClient(api_key="`+sec+`")`, `api_key="`+sec+`"`, sec)

	filtered, err := rt.EvalFilter(prog, inScopeFinding, nil)
	require.NoError(t, err)
	assert.False(t, filtered, "in-scope high-entropy finding should not be filtered")

	filtered, err = rt.EvalFilter(prog, outScopeFinding, nil)
	require.NoError(t, err)
	assert.True(t, filtered, "out-of-scope finding should be filtered")
}
