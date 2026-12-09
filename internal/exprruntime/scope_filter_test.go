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
		// Greptile P1 #1: earlier mention/comment must not hide direct assignment on secret line.
		{
			name:   "earlier comment before space-separated direct assignment accepted",
			raw:    "# deepgram\ndeepgram api_key = \"" + sec + "\"",
			match:  "deepgram\ndeepgram api_key = \"" + sec + "\"",
			owners: owners,
			want:   true,
		},
		{
			name:   "earlier mention before quoted direct assignment accepted",
			raw:    "{\n  \"note\": \"deepgram\",\n  \"deepgram api_key\": \"" + sec + "\"\n}",
			match:  "deepgram\",\n  \"deepgram api_key\": \"" + sec + "\"",
			owners: owners,
			want:   true,
		},
		// Greptile P1 #2: operator-less multiline direct match preserved.
		{
			name:   "operator-less multiline direct match accepted",
			raw:    "amplitude API_KEY\n" + sec[:32],
			match:  "amplitude API_KEY\n" + sec[:32],
			owners: []any{"amplitude"},
			want:   true,
		},
		// Greptile P2 #3: foreign qualified Client/Config must not inherit outer owner.
		{
			name:   "foreign qualified OtherProvider.Client inside DeepgramClient rejected",
			raw:    `DeepgramClient(fallback=OtherProvider.Client(api_key="` + sec + `"))`,
			match:  `DeepgramClient(fallback=OtherProvider.Client(api_key="` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "foreign qualified OtherProvider.Config inside DeepgramClient rejected",
			raw:    `DeepgramClient(fallback=OtherProvider.Config(api_key="` + sec + `"))`,
			match:  `DeepgramClient(fallback=OtherProvider.Config(api_key="` + sec + `"`,
			owners: owners,
			want:   false,
		},
		{
			name:   "neutral package qualified interfaces.ClientOptions inside deepgram.New accepted",
			raw:    `deepgram.New("", &interfaces.ClientOptions{APIKey: "` + sec + `"})`,
			match:  `deepgram.New("", &interfaces.ClientOptions{APIKey: "` + sec + `"`,
			owners: owners,
			want:   true,
		},
		// Greptile P2 #4: block-commented openers must not create live scopes.
		{
			name:   "single-line block comment opener does not leak to next line",
			raw:    "/* DeepgramClient( */\napi_key=\"" + sec + "\"",
			match:  "DeepgramClient( */\napi_key=\"" + sec + "\"",
			owners: owners,
			want:   false,
		},
		{
			name:   "multiline block comment opener does not leak to later line",
			raw:    "/*\nDeepgramClient(\n*/\napi_key=\"" + sec + "\"",
			match:  "DeepgramClient(\n*/\napi_key=\"" + sec + "\"",
			owners: owners,
			want:   false,
		},
		{
			name:   "inline block comment inside live DeepgramClient call accepted",
			raw:    `DeepgramClient(/* prod key */ api_key="` + sec + `")`,
			match:  `DeepgramClient(/* prod key */ api_key="` + sec + `"`,
			owners: owners,
			want:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			secret := sec
			if strings.Contains(tc.match, "deepgram_secret_value") {
				secret = "deepgram_secret_value_1234567890abcdef"
			} else if strings.Contains(tc.raw, "amplitude API_KEY") {
				secret = sec[:32]
			}
			got := inScope(makeScopeFinding(tc.raw, tc.match, secret), tc.owners)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestInScopeStructuredValueRecordsUnit(t *testing.T) {
	const sec = "1f7b169c846f218ab552fa82fbf86758bf5c97d2"
	dgOwners := []string{"deepgram"}
	dgFields := []string{"api_key", "key", "token"}
	bxOwners := []string{"bittrex"}
	bxAccessFields := []string{"access_key"}
	bxSecretFields := []string{"secret_key"}
	boxOwners := []string{"box"}
	boxFields := []string{"access_token", "developer_token"}

	cases := []struct {
		name   string
		raw    string
		match  string
		owners []string
		fields []string
		want   bool
	}{
		// JSON key/value records & nested wrappers.
		{
			name:   "JSON name+value env record accepted",
			raw:    `{"name": "DEEPGRAM_API_KEY", "value": "` + sec + `"}`,
			match:  `DEEPGRAM_API_KEY", "value": "` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "JSON id+name+value env record does not let id shadow name",
			raw:    `{"id": "env-001", "name": "DEEPGRAM_API_KEY", "value": "` + sec + `"}`,
			match:  `DEEPGRAM_API_KEY", "value": "` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "JSON path-style name + secretValue accepted",
			raw:    `{"name": "/prod/deepgram/api_key", "secretValue": "` + sec + `"}`,
			match:  `deepgram/api_key", "secretValue": "` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "JSON compound parent wrapper object with id accepted",
			raw:    `{"deepgram_api_key": {"id": "sec-1", "sensitive": true, "value": "` + sec + `"}}`,
			match:  `deepgram_api_key": {"id": "sec-1", "sensitive": true, "value": "` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "JSON nested owner -> field -> value accepted",
			raw:    `{"deepgram": {"api_key": {"value": "` + sec + `"}}}`,
			match:  `deepgram": {"api_key": {"value": "` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "JSON owner array of name+value records accepted",
			raw:    `{"deepgram": [{"name": "api_key", "value": "` + sec + `"}]}`,
			match:  `deepgram": [{"name": "api_key", "value": "` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "JSON bare owner value accepted for primary credential rule",
			raw:    `{"deepgram": {"tier": "nova", "value": "` + sec + `"}}`,
			match:  `deepgram": {"tier": "nova", "value": "` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "JSON non-credential sibling name inside owner rejected",
			raw:    `{"deepgram": {"name": "model", "value": "` + sec + `"}}`,
			match:  `deepgram": {"name": "model", "value": "` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   false,
		},
		{
			name:   "JSON non-credential env record name rejected",
			raw:    `{"name": "DEEPGRAM_MODEL", "value": "` + sec + `"}`,
			match:  `DEEPGRAM_MODEL", "value": "` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   false,
		},
		{
			name:   "JSON word-boundary rejects DEEPGRAM_MONKEY matching key",
			raw:    `{"name": "DEEPGRAM_MONKEY", "value": "` + sec + `"}`,
			match:  `DEEPGRAM_MONKEY", "value": "` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   false,
		},
		{
			name:   "JSON word-boundary rejects CHECKBOX_ACCESS_TOKEN for box owner",
			raw:    `{"name": "CHECKBOX_ACCESS_TOKEN", "value": "` + sec + `"}`,
			match:  `BOX_ACCESS_TOKEN", "value": "` + sec + `"`,
			owners: boxOwners,
			fields: boxFields,
			want:   false,
		},
		{
			name:   "JSON Bittrex access_key vs secret_key disambiguation",
			raw:    `{"name": "BITTREX_ACCESS_KEY", "value": "` + sec[:32] + `"}`,
			match:  `BITTREX_ACCESS_KEY", "value": "` + sec[:32] + `"`,
			owners: bxOwners,
			fields: bxAccessFields,
			want:   true,
		},
		{
			name:   "JSON Bittrex access_key rejected by secret_key rule",
			raw:    `{"name": "BITTREX_ACCESS_KEY", "value": "` + sec[:32] + `"}`,
			match:  `BITTREX_ACCESS_KEY", "value": "` + sec[:32] + `"`,
			owners: bxOwners,
			fields: bxSecretFields,
			want:   false,
		},
		{
			name:   "JSON Bittrex bare owner value rejected for ambiguous rules",
			raw:    `{"bittrex": {"value": "` + sec[:32] + `"}}`,
			match:  `bittrex": {"value": "` + sec[:32] + `"`,
			owners: bxOwners,
			fields: bxAccessFields,
			want:   false,
		},
		{
			name:   "function call value kwarg rejected",
			raw:    `DeepgramClient(value="` + sec + `")`,
			match:  `DeepgramClient(value="` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   false,
		},
		// XML value records, attributes, CDATA, and Apple .plist.
		{
			name:   "XML bare owner value element accepted",
			raw:    "<deepgram>\n  <model>nova</model>\n  <value>" + sec + "</value>\n</deepgram>",
			match:  "deepgram>\n  <model>nova</model>\n  <value>" + sec + "<",
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "XML .NET add key+value with colon separator accepted",
			raw:    `<add id="1" key="Deepgram:ApiKey" value="` + sec + `"/>`,
			match:  `Deepgram:ApiKey" value="` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "XML Spring/Hadoop property name+value elements accepted",
			raw:    "<property>\n  <name>deepgram_api_key</name>\n  <id>p1</id>\n  <value>" + sec + "</value>\n</property>",
			match:  "deepgram_api_key</name>\n  <id>p1</id>\n  <value>" + sec + "<",
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "XML nested property name=api_key inside owner accepted",
			raw:    "<deepgram><property name=\"api_key\" value=\"" + sec + "\"/></deepgram>",
			match:  "deepgram><property name=\"api_key\" value=\"" + sec + "\"",
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "XML field tag with attributes and CDATA accepted",
			raw:    "<deepgram><api_key encrypted=\"false\"><![CDATA[" + sec + "]]></api_key></deepgram>",
			match:  "deepgram><api_key encrypted=\"false\"><![CDATA[" + sec + "]",
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "Apple plist flat key+string accepted",
			raw:    "<dict>\n  <key>DEEPGRAM_API_KEY</key>\n  <string>" + sec + "</string>\n</dict>",
			match:  "DEEPGRAM_API_KEY</key>\n  <string>" + sec + "<",
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "Apple plist nested dict owner -> key -> string accepted",
			raw:    "<dict>\n  <key>deepgram</key>\n  <dict>\n    <key>api_key</key>\n    <string>" + sec + "</string>\n  </dict>\n</dict>",
			match:  "deepgram</key>\n  <dict>\n    <key>api_key</key>\n    <string>" + sec + "<",
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "Apple plist non-credential key rejected",
			raw:    "<dict>\n  <key>DEEPGRAM_MODEL</key>\n  <string>" + sec + "</string>\n</dict>",
			match:  "DEEPGRAM_MODEL</key>\n  <string>" + sec + "<",
			owners: dgOwners,
			fields: dgFields,
			want:   false,
		},
		// YAML records and block scalars.
		{
			name:   "YAML k8s env name+value list item accepted",
			raw:    "env:\n  - name: DEEPGRAM_API_KEY\n    id: env-1\n    value: \"" + sec + "\"",
			match:  "DEEPGRAM_API_KEY\n    id: env-1\n    value: \"" + sec + "\"",
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "YAML owner -> env list item name=api_key accepted",
			raw:    "deepgram:\n  env:\n    - name: api_key\n      value: \"" + sec + "\"",
			match:  "deepgram:\n  env:\n    - name: api_key\n      value: \"" + sec + "\"",
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "YAML previous list item does not bleed into new list item",
			raw:    "items:\n  - name: DEEPGRAM_API_KEY\n    enabled: true\n  - value: \"" + sec + "\"",
			match:  "DEEPGRAM_API_KEY\n    enabled: true\n  - value: \"" + sec + "\"",
			owners: dgOwners,
			fields: dgFields,
			want:   false,
		},
		{
			name:   "YAML block scalar literal strip accepted",
			raw:    "deepgram:\n  api_key: |-\n    " + sec,
			match:  "deepgram:\n  api_key: |-\n    " + sec,
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "YAML block scalar folded accepted",
			raw:    "deepgram:\n  api_key: >\n    " + sec,
			match:  "deepgram:\n  api_key: >\n    " + sec,
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		// Sibling provider/domain attribution across Markdown, JSON, YAML, TOML, XML, SDK objects, and flat KV blocks.
		{
			name:   "Markdown bullet list with Auth0 domain sibling accepted",
			raw:    "   - Domain: `test1234.auth0.com`\n   - Client ID: `t6X8L2465bNePWLOvt9yi41i`\n   - Client Secret: `" + sec + "`",
			match:  "auth0.com`\n   - Client ID: `t6X8L2465bNePWLOvt9yi41i`\n   - Client Secret: `" + sec + "`",
			owners: []string{"auth0"},
			fields: []string{"client_secret", "secret"},
			want:   true,
		},
		{
			name:   "Markdown bold bullet list with domain sibling accepted",
			raw:    "- **Domain**: `test1234.auth0.com`\n- **Client Secret**: `" + sec + "`",
			match:  "auth0.com`\n- **Client Secret**: `" + sec + "`",
			owners: []string{"auth0"},
			fields: []string{"client_secret", "secret"},
			want:   true,
		},
		{
			name:   "Markdown bullet list separated by blank line rejected",
			raw:    "- Domain: `test1234.auth0.com`\n\n- Client Secret: `" + sec + "`",
			match:  "auth0.com`\n\n- Client Secret: `" + sec + "`",
			owners: []string{"auth0"},
			fields: []string{"client_secret", "secret"},
			want:   false,
		},
		{
			name:   "Markdown bullet list with conflicting later domain rejected",
			raw:    "- Domain: `test1234.auth0.com`\n- Domain: `other.example.com`\n- Client Secret: `" + sec + "`",
			match:  "auth0.com`\n- Domain: `other.example.com`\n- Client Secret: `" + sec + "`",
			owners: []string{"auth0"},
			fields: []string{"client_secret", "secret"},
			want:   false,
		},
		{
			name:   "SDK object literal with Auth0 domain sibling accepted",
			raw:    `new AuthenticationClient({ domain: "tenant.us.auth0.com", clientSecret: "` + sec + `" })`,
			match:  `auth0.com", clientSecret: "` + sec + `"`,
			owners: []string{"auth0"},
			fields: []string{"client_secret", "secret"},
			want:   true,
		},
		{
			name:   "JSON provider sibling accepted",
			raw:    `{"provider": "deepgram", "api_key": "` + sec + `"}`,
			match:  `deepgram", "api_key": "` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "JSON endpoint URL sibling accepted",
			raw:    `{"base_url": "https://api.deepgram.com/v1/listen", "api_key": "` + sec + `"}`,
			match:  `deepgram.com/v1/listen", "api_key": "` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "JSON spoofed domain evil-auth0.com rejected",
			raw:    `{"domain": "evil-auth0.com", "client_secret": "` + sec + `"}`,
			match:  `auth0.com", "client_secret": "` + sec + `"`,
			owners: []string{"auth0"},
			fields: []string{"client_secret", "secret"},
			want:   false,
		},
		{
			name:   "JSON spoofed subdomain example.auth0.com.evil.example rejected",
			raw:    `{"domain": "example.auth0.com.evil.example", "client_secret": "` + sec + `"}`,
			match:  `auth0.com.evil.example", "client_secret": "` + sec + `"`,
			owners: []string{"auth0"},
			fields: []string{"client_secret", "secret"},
			want:   false,
		},
		{
			name:   "JSON URL path mention on github.com rejected",
			raw:    `{"url": "https://github.com/deepgram/deepgram-go-sdk", "api_key": "` + sec + `"}`,
			match:  `deepgram/deepgram-go-sdk", "api_key": "` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   false,
		},
		{
			name:   "JSON conflicting later provider overrides earlier provider",
			raw:    `{"provider": "deepgram", "provider": "other", "api_key": "` + sec + `"}`,
			match:  `deepgram", "provider": "other", "api_key": "` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   false,
		},
		{
			name:   "JSON prose in name field rejected",
			raw:    `{"name": "Compare deepgram vs whisper", "api_key": "` + sec + `"}`,
			match:  `deepgram vs whisper", "api_key": "` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   false,
		},
		{
			name:   "commented domain sibling inside object rejected",
			raw:    "{\n  // domain: \"test1234.auth0.com\"\n  client_secret: \"" + sec + "\"\n}",
			match:  "auth0.com\"\n  client_secret: \"" + sec + "\"",
			owners: []string{"auth0"},
			fields: []string{"client_secret", "secret"},
			want:   false,
		},
		{
			name:   "TOML section with domain sibling accepted",
			raw:    "[sso]\ndomain = \"test1234.auth0.com\"\nclient_secret = \"" + sec + "\"",
			match:  "auth0.com\"\nclient_secret = \"" + sec + "\"",
			owners: []string{"auth0"},
			fields: []string{"client_secret", "secret"},
			want:   true,
		},
		{
			name:   "YAML mapping with domain sibling accepted",
			raw:    "auth:\n  domain: test1234.auth0.com\n  client_secret: \"" + sec + "\"",
			match:  "auth0.com\n  client_secret: \"" + sec + "\"",
			owners: []string{"auth0"},
			fields: []string{"client_secret", "secret"},
			want:   true,
		},
		{
			name:   "YAML separate list items do not leak provider sibling",
			raw:    "providers:\n  - provider: deepgram\n    api_key: \"0000\"\n  - provider: other\n    api_key: \"" + sec + "\"",
			match:  "deepgram\n    api_key: \"0000\"\n  - provider: other\n    api_key: \"" + sec + "\"",
			owners: dgOwners,
			fields: dgFields,
			want:   false,
		},
		{
			name:   "XML sibling domain element accepted",
			raw:    "<oauth><domain>test1234.auth0.com</domain><client_secret>" + sec + "</client_secret></oauth>",
			match:  "auth0.com</domain><client_secret>" + sec + "<",
			owners: []string{"auth0"},
			fields: []string{"client_secret", "secret"},
			want:   true,
		},
		{
			name:   "XML parent provider attribute accepted",
			raw:    `<provider name="deepgram"><api_key>` + sec + `</api_key></provider>`,
			match:  `deepgram"><api_key>` + sec + `<`,
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
		{
			name:   "XML same-tag provider attribute accepted",
			raw:    `<service provider="deepgram" api_key="` + sec + `"/>`,
			match:  `deepgram" api_key="` + sec + `"`,
			owners: dgOwners,
			fields: dgFields,
			want:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			secret := sec
			if len(tc.owners) > 0 && tc.owners[0] == "bittrex" {
				secret = sec[:32]
			}
			got := inScope(makeScopeFinding(tc.raw, tc.match, secret), tc.owners, tc.fields)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestInScopeCompiledFilterExpr(t *testing.T) {
	rt, err := New(nil)
	require.NoError(t, err)

	// Verify both 2-arg (backwards-compatible) and 3-arg (fields-aware) signatures compile and evaluate.
	prog2, err := rt.CompileFilter(`!inScope(finding, ["deepgram"]) || entropy(finding["secret"]) < 3.3`, nil)
	require.NoError(t, err)
	prog3, err := rt.CompileFilter(`!inScope(finding, ["deepgram"], ["api_key", "key", "token"]) || entropy(finding["secret"]) < 3.3`, nil)
	require.NoError(t, err)

	const sec = "1f7b169c846f218ab552fa82fbf86758bf5c97d2"
	inScopeFinding := makeScopeFinding(`DeepgramClient(api_key="`+sec+`")`, `api_key="`+sec+`"`, sec)
	outScopeFinding := makeScopeFinding(`OtherClient(api_key="`+sec+`")`, `api_key="`+sec+`"`, sec)
	kvFinding := makeScopeFinding(`{"name": "DEEPGRAM_API_KEY", "value": "`+sec+`"}`, `DEEPGRAM_API_KEY", "value": "`+sec+`"`, sec)
	kvBadFinding := makeScopeFinding(`{"name": "DEEPGRAM_MODEL", "value": "`+sec+`"}`, `DEEPGRAM_MODEL", "value": "`+sec+`"`, sec)

	for _, prog := range []Program{prog2, prog3} {
		filtered, err := rt.EvalFilter(prog, inScopeFinding, nil)
		require.NoError(t, err)
		assert.False(t, filtered, "in-scope high-entropy finding should not be filtered")

		filtered, err = rt.EvalFilter(prog, outScopeFinding, nil)
		require.NoError(t, err)
		assert.True(t, filtered, "out-of-scope finding should be filtered")
	}

	filtered, err := rt.EvalFilter(prog3, kvFinding, nil)
	require.NoError(t, err)
	assert.False(t, filtered, "valid JSON key/value record should not be filtered")

	filtered, err = rt.EvalFilter(prog3, kvBadFinding, nil)
	require.NoError(t, err)
	assert.True(t, filtered, "non-credential JSON key/value record should be filtered")

	// Verify scope(finding) and hasWord(...) Expr bindings directly for custom rule filters.
	progScope, err := rt.CompileFilter(`!(scope(finding)["key"] == "apikey" && ("deepgram" in scope(finding)["owner"]))`, nil)
	require.NoError(t, err)
	filtered, err = rt.EvalFilter(progScope, inScopeFinding, nil)
	require.NoError(t, err)
	assert.False(t, filtered, "scope(finding) Expr binding should accept DeepgramClient api_key")
	filtered, err = rt.EvalFilter(progScope, outScopeFinding, nil)
	require.NoError(t, err)
	assert.True(t, filtered, "scope(finding) Expr binding should reject OtherClient api_key")

	progWord, err := rt.CompileFilter(`!(hasWord(scope(finding)["label"], ["deepgram"]) && hasWord(scope(finding)["label"], ["api_key", "key"]))`, nil)
	require.NoError(t, err)
	filtered, err = rt.EvalFilter(progWord, kvFinding, nil)
	require.NoError(t, err)
	assert.False(t, filtered, "hasWord Expr binding should match DEEPGRAM_API_KEY")
	monkeyFinding := makeScopeFinding(`{"name": "DEEPGRAM_MONKEY", "value": "`+sec+`"}`, `DEEPGRAM_MONKEY", "value": "`+sec+`"`, sec)
	filtered, err = rt.EvalFilter(progWord, monkeyFinding, nil)
	require.NoError(t, err)
	assert.True(t, filtered, "hasWord Expr binding should reject DEEPGRAM_MONKEY")
}

func TestScopeLexerDirectAndPostValueOrder(t *testing.T) {
	const sec = "1f7b169c846f218ab552fa82fbf86758bf5c97d2"

	// Greptile P2 #6: field order must not change value-record decisions.
	for _, tc := range []struct {
		name  string
		raw   string
		match string
		want  bool
	}{
		{
			name:  "JSON name after value rejects non-credential model",
			raw:   `{"deepgram":{"value":"` + sec + `","name":"model"}}`,
			match: `deepgram":{"value":"` + sec + `"`,
			want:  false,
		},
		{
			name:  "YAML name after value rejects non-credential model",
			raw:   "deepgram:\n  value: \"" + sec + "\"\n  name: model\n",
			match: "deepgram:\n  value: \"" + sec + "\"",
			want:  false,
		},
		{
			name:  "XML name after value rejects non-credential model",
			raw:   "<deepgram><value>" + sec + "</value><name>model</name></deepgram>",
			match: "deepgram><value>" + sec + "<",
			want:  false,
		},
		{
			name:  "JSON name after value accepts credential field api_key",
			raw:   `{"deepgram":{"value":"` + sec + `","name":"api_key"}}`,
			match: `deepgram":{"value":"` + sec + `"`,
			want:  true,
		},
		{
			name:  "Markdown fenced code block does not swallow code as backtick string",
			raw:   "```python\nclient = DeepgramClient(api_key=\"" + sec + "\")\n```\n",
			match: `DeepgramClient(api_key="` + sec + `"`,
			want:  true,
		},
		{
			name:  "Apple plist with multiple key/string pairs uses immediately preceding key",
			raw:   "<dict>\n  <key>DEEPGRAM_API_KEY</key>\n  <string>" + sec + "</string>\n  <key>OTHER_SETTING</key>\n  <string>foo</string>\n</dict>",
			match: "DEEPGRAM_API_KEY</key>\n  <string>" + sec + "<",
			want:  true,
		},
		{
			name:  "HCL resource block ignores instance name label",
			raw:   "resource \"deepgram\" \"main\" {\n  api_key = \"" + sec + "\"\n}",
			match: "deepgram\" \"main\" {\n  api_key = \"" + sec + "\"",
			want:  true,
		},
		{
			name:  "HCL data block ignores instance name label",
			raw:   "data \"deepgram\" \"current\" {\n  api_key = \"" + sec + "\"\n}",
			match: "deepgram\" \"current\" {\n  api_key = \"" + sec + "\"",
			want:  true,
		},
		{
			name:  "HCL foreign resource with deepgram instance name rejected",
			raw:   "resource \"other_service\" \"deepgram\" {\n  api_key = \"" + sec + "\"\n}",
			match: "deepgram\" {\n  api_key = \"" + sec + "\"",
			want:  false,
		},
		{
			name:  "XML Android string element with name attribute inside owner",
			raw:   `<deepgram><string name="api_key">` + sec + `</string></deepgram>`,
			match: `deepgram><string name="api_key">` + sec + `<`,
			want:  true,
		},
		{
			name:  "XML Android string element with compound name attribute",
			raw:   `<resources><string name="deepgram_api_key">` + sec + `</string></resources>`,
			match: `deepgram_api_key">` + sec + `<`,
			want:  true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := inScope(makeScopeFinding(tc.raw, tc.match, sec), []string{"deepgram"}, []string{"api_key", "key", "token"})
			assert.Equal(t, tc.want, got)
		})
	}

	// Verify scopeOf returns expected structured fields directly.
	f := makeScopeFinding(
		`{"deepgram":{"value":"`+sec+`","name":"model"}}`,
		`deepgram":{"value":"`+sec+`"`,
		sec,
	)
	s := scopeOf(f)
	assert.Equal(t, "model", s["key"])
	assert.Equal(t, "model", s["label"])
	assert.Equal(t, []string{"deepgram"}, s["owner"])
	sibs := s["siblings"].(map[string]string)
	assert.Equal(t, "model", sibs["name"])
}
