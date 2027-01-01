package rulebuilder

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/betterleaks/betterleaks/v2/regexp"
)

func TestSemiGenericRegex(t *testing.T) {
	tests := []struct {
		name              string
		identifiers       []string
		secretRegex       string
		isCaseInsensitive []bool
		validStrings      []string
		invalidStrings    []string
	}{
		{
			name:              "secret is case sensitive, if isCaseInsensitive is false",
			identifiers:       []string{"api_key"},
			secretRegex:       `[a-z]{3}`,
			isCaseInsensitive: []bool{false},
			validStrings:      []string{"api_key=xxx"},
			invalidStrings:    []string{"api_key=XXX", "api_key=xXx"},
		},
		{
			name:              "secret is case insensitive, if isCaseInsensitive is true",
			identifiers:       []string{"api_key"},
			secretRegex:       `[a-z]{3}`,
			isCaseInsensitive: []bool{true},
			validStrings:      []string{"api_key=xxx", "api_key=XXX", "api_key=xXx"},
			invalidStrings:    []string{"api_key=x!x"},
		},
		{
			name:              "identifier is case insensitive, regardless of isCaseInsensitive",
			identifiers:       []string{"api_key"},
			secretRegex:       `[a-z]{3}`,
			isCaseInsensitive: []bool{true, false},
			validStrings:      []string{"api_key=xxx", "ApI_KeY=xxx", "aPi_kEy=xxx", "API_KEY=xxx"},
			invalidStrings:    []string{"api!key=xxx"},
		},
		{
			name:              "identifier can be case sensitive",
			identifiers:       []string{"(?-i:[Aa]pi_?[Kk]ey|API_?KEY)"},
			secretRegex:       `[a-z]{3}`,
			isCaseInsensitive: []bool{true, false},
			validStrings:      []string{"apikey=xxx", "ApiKey=xxx", "Apikey=xxx", "APIKEY=xxx", "api_key=xxx"},
			invalidStrings:    []string{"ApIKeY=xxx", "aPikEy=xxx"},
		},
		{
			name:              "identifier can be part of a longer word",
			identifiers:       []string{"key"},
			secretRegex:       `[a-z]{3}`,
			isCaseInsensitive: []bool{true, false},
			validStrings:      []string{"mykey=xxx", "keys=xxx", "key1=xxx", "keystore=xxx", "monkey=xxx"},
			invalidStrings:    []string{},
		},
		{
			name:              "identifier may be followed by specific characters",
			identifiers:       []string{"api_key"},
			secretRegex:       `[a-z]{3}`,
			isCaseInsensitive: []bool{true, false},
			validStrings: []string{
				"api_key-----=xxx",
				"api_key.....=xxx",
				"api_key_____=xxx",
				"'''api_key'''=xxx",
				`"""api_key"""=xxx`,
				"api_key          =xxx",
				"api_key\t\t\t\t\t=xxx",
				"api_key\n\n\n=xxx", // potentially invalid?,
				"api_key\r\n=xxx",
				// "api_key|||=xxx",
			},
			invalidStrings: []string{
				"api_key&=xxx",
				"$api_key$=xxx",
				"%api_key%=xxx",
				"api_key[0]=xxx",
				"api_key/*REMOVE*/=xxx",
			},
		},
		{
			name:              "identifier and secret must be separated by specific operators",
			identifiers:       []string{"api_key"},
			secretRegex:       `[a-z]{3}`,
			isCaseInsensitive: []bool{true, false},
			validStrings: []string{
				"api_key=xxx",
				"api_key: xxx",
				"<api_key>xxx",
				"api_key:=xxx",
				"api_key:::=xxx",
				// "api_key||:=xxx", // this isn't anything
				// "api_key <= xxx",
				"api_key => xxx",
				"api_key ?= xxx",
				"api_key, xxx",
			},
			invalidStrings: []string{
				"api_keyxxx",
				"api_key\txxx", // potentially valid in a tab-separated file
				"api_key; xxx",
				"api_key<xxx>",
				"api_key&xxx",
				"api_key = true ? 'xxx' : 'yyy'",
			},
		},
		{
			name:              "secret is limited by specific boundaries",
			identifiers:       []string{"api_key"},
			secretRegex:       `[a-z]{3}`,
			isCaseInsensitive: []bool{true, false},
			validStrings: []string{
				"api_key=    xxx ",
				"api_key=xxx\n",
				"api_key=xxx\r\n",
				"api_key=\n\n\n\n\nxxx", // potentially invalid (e.g. .env.example)
				"api_key=\r\n\r\nxxx",
				"api_key=\t\t\t\txxx\t",
				"api_key======xxx;",
				"api_key='''xxx'''",
				`api_key="""xxx"""`,
				"api_key=```xxx```",
				`api_key="xxx'`, // could try to match only same opening and closing quotes, might not be worth the complexity
				`api_key="don't do it!"`,
				`api_key="xxx;notpartofthematch"`,
			},
			invalidStrings: []string{
				"api_key=_xxx",
				"api_key=xxx_",
				"api_key=$xxx",
				"api_key=%xxx%",
				"api_key=[xxx]",
				"api_key=(xxx)",
				"api_key=<xxx>",
				"api_key={xxx}",
				"<api_key>xxx</api_key>",            // potentially valid
				"example.com?api_key=xxx&other=yyy", // potentially valid
			},
		},
		// Note: these test cases do not necessarily prescribe the expected behavior of the function,
		// but rather document the current behavior, to ensure that future changes are intentional.
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, isCaseInsensitive := range tt.isCaseInsensitive {
				regex := regexp.MustCompile(semiGenericRegex(tt.identifiers, tt.secretRegex, isCaseInsensitive))
				for _, validString := range tt.validStrings {
					if !regex.MatchString(validString) {
						t.Errorf("Expected match, but got none, \nfor semiGenericRegex(%v, /%v/, caseInsensitive=%v).MatchString(`%v`)\n%v",
							tt.identifiers, tt.secretRegex, isCaseInsensitive, validString, regex)
					}
				}
				for _, invalidString := range tt.invalidStrings {
					if regex.MatchString(invalidString) {
						t.Errorf("Expected no match, but got one, \nfor semiGenericRegex(%v, /%v/, caseInsensitive=%v).MatchString(`%v`)\n%v",
							tt.identifiers, tt.secretRegex, isCaseInsensitive, invalidString, regex)
					}
				}
			}
		})
	}

	t.Run("python byte string literals", func(t *testing.T) {
		for _, engine := range engines {
			for _, isCaseInsensitive := range []bool{false, true} {
				re := compileForEngine(t, engine, semiGenericRegex([]string{"api_key"}, `[a-z]{3}`, isCaseInsensitive))
				for _, tc := range []struct {
					input string
					want  string
				}{
					{`api_key=b"xxx"`, "xxx"},
					{`api_key = b"xxx"`, "xxx"},
					{`api_key = b'xxx'`, "xxx"},
					{`api_key = B"xxx"`, "xxx"},
					{`api_key = B'xxx'`, "xxx"},
					{`api_key = b"""xxx"""`, "xxx"},
					{`api_key = b'''xxx'''`, "xxx"},
					{`api_key = rb"xxx"`, "xxx"},
					{`api_key = rb'xxx'`, "xxx"},
					{`api_key = br"xxx"`, "xxx"},
					{`api_key = br'xxx'`, "xxx"},
					{`api_key = RB"xxx"`, "xxx"},
					{`api_key = Rb'xxx'`, "xxx"},
					{`api_key = rB"xxx"`, "xxx"},
					{`api_key = BR"xxx"`, "xxx"},
					{`api_key = Br'xxx'`, "xxx"},
					{`api_key = bR"xxx"`, "xxx"},
					{`api_key = rb"""xxx"""`, "xxx"},
					{`api_key = br'''xxx'''`, "xxx"},
					{`api_key = b"bxx"`, "bxx"},
					{`api_key = b"brx"`, "brx"},
					{`api_key = bxx`, "bxx"},
					{`api_key = brx`, "brx"},
					{`api_key = rbx`, "rbx"},
				} {
					got := re.FindStringSubmatch(tc.input)
					if len(got) != 2 || got[1] != tc.want {
						t.Errorf("%s caseInsensitive=%v input=%q: got %q, want %q", engine.Version(), isCaseInsensitive, tc.input, got, tc.want)
					}
				}
				for _, invalid := range []string{
					`api_key = b "xxx"`,
					`api_key = rb "xxx"`,
					"api_key = b`xxx`",
					`api_key = bb"xxx"`,
					`api_key = rbrb"xxx"`,
					`api_key = "b"xxx"`,
					`api_key = 'b'xxx'`,
					`api_key = b""xxx`,
					`api_key = b''xxx`,
					`api_key = bxxx`,
					`api_key = brxxx`,
					`api_key = rbxxx`,
				} {
					if got := re.FindStringSubmatch(invalid); got != nil {
						t.Errorf("%s caseInsensitive=%v input=%q: unexpected match %q", engine.Version(), isCaseInsensitive, invalid, got)
					}
				}

				digitRe := compileForEngine(t, engine, semiGenericRegex([]string{"api_key"}, `[0-9]{3}`, isCaseInsensitive))
				for _, invalid := range []string{`api_key = rbr"123"`, `api_key = brb"123"`, `api_key = rr"123"`, `api_key = r"123"`} {
					if got := digitRe.FindStringSubmatch(invalid); got != nil {
						t.Errorf("%s digit pattern caseInsensitive=%v input=%q: unexpected match %q", engine.Version(), isCaseInsensitive, invalid, got)
					}
				}

				// Even when the value pattern can match 1-2 character prefixes,
				// byte string syntax must capture the quoted secret instead of "b" or "rb".
				shortRe := compileForEngine(t, engine, semiGenericRegex([]string{"api_key"}, `[a-z]{1,10}`, isCaseInsensitive))
				for _, input := range []string{`api_key = b"secret"`, `api_key = rb"secret"`, `api_key = br'secret'`} {
					got := shortRe.FindStringSubmatch(input)
					if len(got) != 2 || got[1] != "secret" {
						t.Errorf("%s short pattern caseInsensitive=%v input=%q: got %q, want %q", engine.Version(), isCaseInsensitive, input, got, "secret")
					}
				}
			}
		}
	})
}

// TestProviderAssignment checks which scopes attribute a credential field to
// the provider. {s} is the secret; every valid string must capture it.
func TestProviderAssignment(t *testing.T) {
	const secret = "5f0c2a9e81d7b34c"
	pattern := ProviderAssignment([]string{"acme"}, `(?i)[a-f0-9]{16}`)
	valid := map[string]string{
		"direct assignment":           `ACME_API_KEY = "{s}"`,
		"call":                        `AcmeClient(api_key="{s}")`,
		"call in a comment":           `# AcmeClient(api_key="{s}")`,
		"call with bare key field":    `AcmeClient(key="{s}", token="0000")`,
		"constructor method":          `acme.NewClient(token="{s}")`,
		"arbitrary method":            `acme.transcribe(api_key="{s}")`,
		"split method call":           "acme\r\n  .connect(api_key=\"{s}\")",
		"newline before value":        "acme.transcribe(api_key=\n  \"{s}\")",
		"OAuth2 token field":          `AcmeClient(oauth2_access_token="{s}")`,
		"bearer token field":          `AcmeClient(bearerToken="{s}")`,
		"prefixed constructor":        `createAcmeClient(api_key="{s}")`,
		"field of the scope's object": `Acme.configure { |config| config.api_key = "{s}" }`,
		"field of this":               `acme.init(() => { this.apiKey = "{s}" })`,
		"options call":                `AcmeClient(config=ClientOptions(api_key="{s}"))`,
		"options call left open":      "AcmeClient(\n  config=ClientOptions(\n    api_key=\"{s}\",\n  ),\n)",
		"dict call":                   `acme.transcribe(audio, dict(api_key="{s}"))`,
		"ruby constructor":            `AcmeClient.new(api_key: "{s}")`,
		"multiline call":              "AcmeClient(\n    logger=get_logger(\"acme\"),\n    trace_id=\"9a3c4e5f60718293\",\n    api_key=\"{s}\",\n)",
		"array before field":          `AcmeClient(headers=["x"], api_key="{s}")`,
		"json array before field":     `{"acme": {"scopes": ["a", "b"], "token": "{s}"}}`,
		"snake case owner":            `acme_client(api_key="{s}")`,
		"quoted paren before field":   `AcmeClient(note="unbalanced ) inside", api_key="{s}")`,
		"js options object":           "new Acme({\n  apiKey: \"{s}\",\n});",
		"php array":                   `$c = new Acme(['api_key' => '{s}']);`,
		"go options struct":           `c := acme.New("", &interfaces.ClientOptions{APIAccessKey: "{s}"})`,
		"factory assigned":            `const acme = createClient({ apiKey: "{s}" });`,
		"json object":                 `{"acme": {"x-api-key": "{s}"}}`,
		"yaml block":                  "acme:\n  model: nova\n  api_key: {s}",
		"yaml wrapper":                "services:\n  acme:\n    auth:\n      api-key: \"{s}\"",
		"toml table":                  "[acme]\nmodel = \"nova\" # comment\n\napi_key = \"{s}\"",
		"toml nested table":           "[services.acme.auth]\ntoken = \"{s}\"",
		"hcl block":                   "provider \"acme\" {\n  region  = \"us\"\n  api_key = \"{s}\"\n}",
		"field on the last line":      "AcmeClient(\n" + strings.Repeat("  a=1,\n", scopeLines-1) + "  api_key=\"{s}\")",
		// A scope descends into object literals and into calls left open at
		// the end of a line, which keeps the regex small. The field may then
		// belong to another client.
		"foreign factory assigned":      `const acme = OtherClient({ apiKey: "{s}" });`,
		"foreign call left open":        "AcmeClient(\n  other=OtherClient(\n    api_key=\"{s}\",\n  ),\n)",
		"hcl nested block":              "provider \"acme\" {\n  other {\n    api_key = \"{s}\"\n  }\n}",
		"json record":                   `{"name": "ACME_API_KEY", "value": "{s}"}`,
		"yaml record":                   "- name: ACME_API_KEY\n  value: \"{s}\"",
		"xml record":                    `<add key="Acme:ApiKey" value="{s}" />`,
		"direct python bytes":           `ACME_API_KEY = b"{s}"`,
		"direct python raw bytes":       `ACME_API_KEY = rb'{s}'`,
		"call python bytes":             `AcmeClient(api_key=b"{s}")`,
		"call python raw bytes rb":      `AcmeClient(api_key=rb"{s}")`,
		"call python raw bytes br":      `AcmeClient(api_key=br'{s}')`,
		"call python triple bytes":      `AcmeClient(api_key=B"""{s}""")`,
		"call python bytes multiline":   "acme.transcribe(api_key=\n  b\"{s}\")",
		"call python bytes after bytes": `AcmeClient(note=b"unbalanced ) inside", api_key=b"{s}")`,
		"python dict record bytes":      `{"name": "ACME_API_KEY", "value": b"{s}"}`,
		"python dict record raw bytes":  `{"name": "ACME_API_KEY", "value": rb'{s}'}`,
	}
	invalid := map[string]string{
		"other caller":                  `OtherClient(api_key="{s}")`,
		"foreign nested call":           `AcmeClient(other=OtherClient(api_key="{s}"))`,
		"commented opener":              "# AcmeClient(\nOtherClient(api_key=\"{s}\")",
		"field of another object":       `AcmeClient(other.api_key="{s}")`,
		"comparison block":              "if name == \"acme\" {\n  api_key = \"{s}\"\n}",
		"description record":            `{"description": "acme", "value": "{s}"}`,
		"yaml dedent":                   "  acme:\n    model: nova\nother: true\n  api_key: {s}",
		"provider inside a name":        `MockAcmeClient(api_key="{s}")`,
		"underscore field prefix":       `AcmeClient(other_api_key="{s}")`,
		"hyphen field prefix":           `AcmeClient(other-api-key="{s}")`,
		"field suffix":                  `AcmeClient(api_key_id="{s}")`,
		"comparison":                    `AcmeClient(api_key == "{s}")`,
		"closed call":                   `AcmeClient(api_key=None); OtherClient(api_key="{s}")`,
		"yaml foreign child":            "acme:\n  other_service:\n    api_key: {s}",
		"yaml sibling":                  "acme:\n  model: nova\nother:\n  api_key: {s}",
		"toml next table":               "[acme]\nmodel = \"nova\"\n[other]\napi_key = \"{s}\"",
		"toml foreign subtable":         "[acme.other_service]\napi_key = \"{s}\"",
		"provider as a value":           `{"model": "acme", "api_key": "{s}"}`,
		"bare value in a scope":         `{"acme": {"value": "{s}", "name": "model"}}`,
		"field beyond the lines":        "AcmeClient(\n" + strings.Repeat("  a=1,\n", scopeLines) + "  api_key=\"{s}\")",
		"sibling object":                `{"acme": {"model": "x"}, "other": {"api_key": "{s}"}}`,
		"value with a longer token":     `AcmeClient(api_key="{s}extra")`,
		"call unquoted b prefix":        `AcmeClient(api_key=b{s})`,
		"call space after bytes prefix": `AcmeClient(api_key=b "{s}")`,
		"call backtick after bytes":     "AcmeClient(api_key=b`{s}`)",
		"call empty bytes before value": `AcmeClient(api_key=b""{s})`,
	}
	for _, engine := range engines {
		t.Run(engine.Version(), func(t *testing.T) {
			re := compileForEngine(t, engine, pattern)
			if re.NumSubexp() != 1 {
				t.Fatalf("expected one capture group, got %d\n%s", re.NumSubexp(), re)
			}
			for name, input := range valid {
				input = strings.ReplaceAll(input, "{s}", secret)
				if got := re.FindStringSubmatch(input); len(got) != 2 || got[1] != secret {
					t.Errorf("%s: got %q, want %q\ninput: %s", name, got, secret, input)
				}
			}
			for name, input := range invalid {
				input = strings.ReplaceAll(input, "{s}", secret)
				if got := re.FindStringSubmatch(input); got != nil {
					t.Errorf("%s: unexpected match %q\ninput: %s", name, got[0], input)
				}
			}
		})
	}
}

func TestProviderAssignmentOptions(t *testing.T) {
	const secret = "5f0c2a9e81d7b34c"
	regex := ProviderAssignment([]string{"acme"}, `[a-f0-9]{16}`,
		WithFields("api key", "access token"), WithAssignmentAliases("AC_KEY", "ac.key", "ac token"))
	for _, engine := range engines {
		t.Run(engine.Version(), func(t *testing.T) {
			re := compileForEngine(t, engine, regex)
			for _, input := range []string{
				`ACME_API_KEY     ="{s}"`, `PROD_ACME_API_KEY="{s}"`,
				`-Dacme.apiKey={s}`, `java "-Dacme.apiKey={s}"`,
				`acme.connect(apiKey="{s}")`, `acme.connect("access-token": "{s}")`,
				`{"name": "ACME_API_KEY", "value": "{s}"}`, `<add key="Acme:APIKey" value="{s}" />`,
				`export ac_key     ="{s}"`, `PROD_AC_KEY="{s}"`, `ac.key="{s}"`,
				`AC_TOKEN="{s}"`, `acToken="{s}"`, `ac-token="{s}"`,
			} {
				if got := re.FindStringSubmatch(strings.ReplaceAll(input, "{s}", secret)); len(got) != 2 || got[1] != secret {
					t.Errorf("%s: got %q, want the full value", input, got)
				}
			}
			for _, input := range []string{
				`ACME_PROJECT_ID="{s}"`, `ACME_API_KEY_ID="{s}"`, `NOTACME_API_KEY="{s}"`,
				`java -Dacme.projectId={s}`, `java --Dacme.apiKey={s}`, `java -dacme.apiKey={s}`,
				`acme.connect(project_id="{s}")`, `OtherClient(api_key="{s}")`,
				`{"name": "ACME_PROJECT_ID", "value": "{s}"}`,
				`AC_KEY_ID="{s}"`, `acXkey="{s}"`, `AC_KEY(api_key="{s}")`,
			} {
				if re.MatchString(strings.ReplaceAll(input, "{s}", secret)) {
					t.Errorf("%s: unexpected match", input)
				}
			}
		})
	}
}

func TestUniqueTokenRegex(t *testing.T) {
	tests := []struct {
		name              string
		secretRegex       string
		isCaseInsensitive bool
		validStrings      []string
		invalidStrings    []string
	}{
		{
			name:              "case sensitive secret",
			secretRegex:       `[a-c]{3}`,
			isCaseInsensitive: false,
			validStrings:      []string{"abc"},
			invalidStrings:    []string{"ABC", "Abc"},
		},
		{
			name:              "case insensitive secret",
			secretRegex:       `[a-c]{3}`,
			isCaseInsensitive: true,
			validStrings:      []string{"abc", "ABC", "Abc"},
			invalidStrings:    []string{"123"},
		},
		{
			name:              "allowed boundaries",
			secretRegex:       `[a-c]{3}`,
			isCaseInsensitive: false,
			validStrings: []string{
				"abc",
				" abc ",
				"\nabc\n",
				"\r\nabc\r\n",
				"\tabc\t",
				"'abc'",
				`"abc"`,
				"```abc```",
				"my abc's",
				".com?abc",
				"(abc)", // command wrappers, e.g. Bash(export KEY=abc)
				`Bash(curl -H \"X: abc\")`,
				".com?abc&def",         // URL query
				"https://key:abc@host", // URL user-info
				"abc#note",             // trailing comment
				"abc, d",               // list
				"KEY,abc,prod",         // CSV
				"abc|base64",           // shell pipe
				"[abc]",                // TOML array
				"{secret: abc}",        // flow map
				"{{{abc}}}",
				"<str>abc</str>", // element content
				"abc\x00next",    // string in a binary
			},
			invalidStrings: []string{
				"abcabc",
				"abcabc&",
				"abcd,",
				"_abc_",
				"/*abc*/",
				"<abc>", // placeholder
				"abc>",
				"abc/def",
				"abc.def",
				"abc%2F",
				"abc:def",
				"abc=",
			},
		},
		// Note: these test cases do not necessarily prescribe the expected behavior of the function,
		// but rather document the current behavior, to ensure that future changes are intentional.
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			regex := regexp.MustCompile(uniqueTokenRegex(tt.secretRegex, tt.isCaseInsensitive))
			for _, validString := range tt.validStrings {
				if !regex.MatchString(validString) {
					t.Errorf("Expected match, but got none, \nfor uniqueTokenRegex(/%v/, caseInsensitive=%v).MatchString(`%v`)\n%v",
						tt.secretRegex, tt.isCaseInsensitive, validString, regex)
				}
			}
			for _, invalidString := range tt.invalidStrings {
				if regex.MatchString(invalidString) {
					t.Errorf("Expected no match, but got one, \nfor uniqueTokenRegex(/%v/, caseInsensitive=%v).MatchString(`%v`)\n%v",
						tt.secretRegex, tt.isCaseInsensitive, invalidString, regex)
				}
			}
		})
	}
}

func TestURLQueryParam(t *testing.T) {
	const (
		pat    = `[A-Za-z0-9]{4}`
		within = 86
	)
	tiles := `https://api.maptiler.com/tiles/v2/[z]/[x]/[y].webp?key=Ab12`
	cased := `https://API.MapTiler.com/maps/x?format=json&key=Ab12`
	port := `https://maptiler.com:443/a?key=Ab12`

	tests := []struct {
		name           string
		domains        []string
		params         []string
		pattern        string
		within         int
		validStrings   []string
		invalidStrings []string
		want           string
	}{
		{
			name:    "query parameter on the service domain",
			domains: []string{"maptiler.com"},
			params:  []string{"key"},
			pattern: pat,
			within:  within,
			want:    "Ab12",
			validStrings: []string{
				tiles,
				cased,
				port,
				tiles + "&other=1",
				cased + "&other=1",
				port + "&other=1",
				`https://maptiler.com/a?key=Ab12#section`,
				`"https://api.maptiler.com/v1?key=Ab12"`,
				`https://user:pass@api.maptiler.com/a?key=Ab12`,
				`HTTPS://API.MAPTILER.COM/v1?key=Ab12`,
			},
			invalidStrings: []string{
				`https://api.maptiler.com.example.io/v1?key=Ab12`,
				`https://notmaptiler.com/v1?key=Ab12`,
				`https://foo-maptiler.com/v1?key=Ab12`,
				`https://api.maptiler.com/v1?token=Ab12`,
				`https://api.maptiler.com/v1?mykey=Ab12`,
				`https://API.MapTiler.com/maps/x?format=json&KEY=Ab12`,
				`https://api.maptiler.com/v1?Key=Ab12`,
				`https://api.maptiler.com/v1?key=Ab123`,
				`https://maptilerXcom/v1?key=Ab12`,
				// The first "/" is outside the repeat, so one more "a" exceeds {0,within}.
				"https://api.maptiler.com/" + strings.Repeat("a", within+1) + "?key=Ab12",
			},
		},
		{
			name:         "secret stays case sensitive",
			domains:      []string{"maptiler.com"},
			params:       []string{"key"},
			pattern:      `[a-z]{4}`,
			within:       within,
			want:         "abcd",
			validStrings: []string{`https://API.MapTiler.com/v1?key=abcd`},
			invalidStrings: []string{
				`https://API.MapTiler.com/v1?key=ABCD`,
				`https://API.MapTiler.com/v1?KEY=abcd`,
				`https://api.maptiler.com/v1?key=Abcd`,
			},
		},
		{
			name:    "leading (?i) makes the secret case insensitive",
			domains: []string{"maptiler.com"},
			params:  []string{"key"},
			pattern: `(?i)[a-z]{4}`,
			within:  within,
			validStrings: []string{
				`https://maptiler.com/v1?key=abcd`,
				`https://maptiler.com/v1?key=ABCD`,
				`https://maptiler.com/v1?key=AbCd`,
			},
			invalidStrings: []string{
				`https://maptiler.com/v1?key=ab12`,
				`https://maptiler.com/v1?KEY=ABCD`,
			},
		},
		{
			name:    "host case fold includes percent hex; parameter names do not",
			domains: []string{"ex%4Ample.com"},
			params:  []string{"a%2eb"},
			pattern: pat,
			within:  within,
			want:    "Ab12",
			validStrings: []string{
				`https://ex%4Ample.com/v1?a%2eb=Ab12`,
				`https://EX%4ample.COM/v1?a%2eb=Ab12`,
				`https://ex%4aMPLE.com/v1?a%2eb=Ab12`,
			},
			invalidStrings: []string{
				`https://example.com/v1?a%2eb=Ab12`,
				`https://ex%4Bmple.com/v1?a%2eb=Ab12`,
				`https://ex%4Ample.com/v1?A%2eb=Ab12`,
				`https://ex%4Ample.com/v1?a%2Eb=Ab12`,
			},
		},
		{
			name:         "domain and parameter are literals",
			domains:      []string{"map.tiler.com"},
			params:       []string{"k.ey"},
			pattern:      pat,
			within:       within,
			want:         "Ab12",
			validStrings: []string{`https://api.map.tiler.com/v1?k.ey=Ab12`},
			invalidStrings: []string{
				`https://api.mapXtiler.com/v1?k.ey=Ab12`,
				`https://api.map.tiler.com/v1?kXey=Ab12`,
				`https://api.map.tiler.com.example.io/v1?k.ey=Ab12`,
			},
		},
		{
			name:    "any listed domain and parameter",
			domains: []string{"example.com", "example.com.evil.net"},
			params:  []string{"key", "token"},
			pattern: pat,
			within:  within,
			want:    "Ab12",
			validStrings: []string{
				`https://example.com/v1?key=Ab12`,
				`https://a.example.com/v1?token=Ab12`,
				`https://example.com.evil.net/v1?key=Ab12`,
				`https://api.example.com.evil.net/v1?token=Ab12&other=1`,
			},
			invalidStrings: []string{
				`https://example.com.notevil.net/v1?key=Ab12`,
				`https://notexample.com/v1?key=Ab12`,
				`https://example.org/v1?key=Ab12`,
				`https://example.com/v1?secret=Ab12`,
			},
		},
		{
			name:    "longer domain is not hidden by a shorter prefix",
			domains: []string{"example.com.evil.net", "example.com"},
			params:  []string{"key"},
			pattern: pat,
			within:  within,
			want:    "Ab12",
			validStrings: []string{
				`https://example.com/v1?key=Ab12`,
				`https://example.com.evil.net/v1?key=Ab12`,
			},
			invalidStrings: []string{
				`https://example.com.evil.net.other/v1?key=Ab12`,
			},
		},
		{
			name:    "secret regex is inserted as written",
			domains: []string{"maptiler.com"},
			params:  []string{"key"},
			pattern: `A.12`,
			within:  within,
			validStrings: []string{
				`https://maptiler.com/v1?key=Ab12`,
				`https://maptiler.com/v1?key=AX12`,
			},
			invalidStrings: []string{
				`https://maptiler.com/v1?key=ab12`,
				`https://maptiler.com/v1?key=A12`,
			},
		},
		{
			name:    "within zero allows the introducer next to the domain",
			domains: []string{"maptiler.com"},
			params:  []string{"key"},
			pattern: pat,
			within:  0,
			want:    "Ab12",
			validStrings: []string{
				`https://maptiler.com?key=Ab12`,
				`https://maptiler.com/?key=Ab12`,
				`https://API.MapTiler.com?key=Ab12&other=1`,
			},
			invalidStrings: []string{
				`https://maptiler.com/a?key=Ab12`,
				tiles,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pattern := URLQueryParam(tt.domains, tt.params, tt.pattern, tt.within)
			for _, engine := range engines {
				t.Run(engine.Version(), func(t *testing.T) {
					re := compileForEngine(t, engine, pattern)
					if re.NumSubexp() != 1 {
						t.Fatalf("expected one capture group, got %d\n%s", re.NumSubexp(), re)
					}
					for _, validString := range tt.validStrings {
						got, ok := querySecret(re, validString)
						if !ok {
							t.Errorf("Expected match, but got none, \nfor URLQueryParam(%v, %v, /%s/, %d).MatchString(`%s`)\n%s",
								tt.domains, tt.params, tt.pattern, tt.within, validString, re)
							continue
						}
						if tt.want != "" && got != tt.want {
							t.Errorf("capture %q, want %q\nfor URLQueryParam(%v, %v, /%s/, %d) on `%s`\n%s",
								got, tt.want, tt.domains, tt.params, tt.pattern, tt.within, validString, re)
						}
						if tt.want == "" && !strings.Contains(validString, "="+got) {
							t.Errorf("capture %q is not the query value of `%s`\n%s", got, validString, re)
						}
					}
					for _, invalidString := range tt.invalidStrings {
						if re.MatchString(invalidString) {
							t.Errorf("Expected no match, but got one, \nfor URLQueryParam(%v, %v, /%s/, %d).MatchString(`%s`)\n%s",
								tt.domains, tt.params, tt.pattern, tt.within, invalidString, re)
						}
					}
				})
			}
		})
	}
}

// TestURLQueryParamSecretSuffix checks the characters that end a query secret.
// The suffix is the shared secret terminator, plus "&", "#", "%", "\",
// the punctuation ".,/", and the brackets "<>]}".
// The secret pattern is unbounded alphanumerics, so the suffix is what ends
// the capture: "&" stops "&amp;", "\" stops "\u0026", and "%" stops "%26".
func TestURLQueryParamSecretSuffix(t *testing.T) {
	const (
		secret = "Ab12"
		within = 32
	)
	pattern := URLQueryParam([]string{"example.com"}, []string{"key"}, `[A-Za-z0-9]+`, within)
	at := func(tail string) string {
		return "https://example.com?key=" + secret + tail
	}
	tests := []struct {
		name  string
		in    string
		match bool
	}{
		{"end of text", at(""), true},
		{"ampersand", at("&other=1"), true},
		{"html amp", at("&amp;other=1"), true},
		{"fragment", at("#section"), true},
		{"backslash", at(`\rest`), true},
		{"json u0026", at(`\u0026other=1`), true},
		{"semicolon", at(";other=1"), true},
		{"closing paren", at(")rest"), true},
		{"double quote", at(`"rest`), true},
		{"single quote", at("'rest"), true},
		{"backtick", at("\x60rest"), true},
		{"escaped quote", at(`\"rest`), true},
		{"space", at(" rest"), true},
		{"newline", at("\nrest"), true},
		{"tab", at("\trest"), true},
		{"NUL", at("\x00rest"), true},
		{"escaped n", at(`\nrest`), true},
		{"escaped r", at(`\rrest`), true},
		{"percent-encoded ampersand", at("%26other=1"), true},
		{"slash", at("/rest"), true},
		{"comma", at(",rest"), true},
		{"dot", at(".rest"), true},
		{"less than", at("<rest"), true},
		{"greater than", at(">rest"), true},
		{"closing square bracket", at("]rest"), true},
		{"closing curly brace", at("}rest"), true},
		{"plus", at("+rest"), false},
		{"underscore", at("_rest"), false},
		{"equals", at("=rest"), false},
		{"opening paren", at("(rest"), false},
		{"opening square bracket", at("[rest"), false},
		{"opening curly brace", at("{rest"), false},
	}

	for _, engine := range engines {
		t.Run(engine.Version(), func(t *testing.T) {
			re := compileForEngine(t, engine, pattern)
			for _, tc := range tests {
				got, ok := querySecret(re, tc.in)
				if tc.match {
					if !ok || got != secret {
						t.Errorf("%s: capture %q, want %q\nfor %q\n%s", tc.name, got, secret, tc.in, re)
					}
					continue
				}
				if ok {
					t.Errorf("%s: expected no match, got %q\nfor %q\n%s", tc.name, got, tc.in, re)
				}
			}
		})
	}
}

// within is the {0,within} run after the first ":", "/", "?", or "\".
// The parameter name, and "&amp;" or "\u0026", sit outside that run.
func TestURLQueryParamWithin(t *testing.T) {
	const (
		pat   = `[A-Za-z0-9]{4}`
		value = "Ab12"
	)
	gaps := []struct {
		gap    string
		within int
	}{
		{"/tiles/v2/[z]/[x]/[y].webp?key=", len("/tiles/v2/[z]/[x]/[y].webp") - 1},
		{"/maps/x?format=json&key=", len("/maps/x?format=json") - 1},
		{":443/a?key=", len(":443/a") - 1},
		{"?key=", 0},
		{"/?key=", 0},
		{"?format=json&key=", len("?format=json") - 1},
		{"/a?key=", len("/a") - 1},
		{"?x=1&amp;key=", len("?x=1") - 1},
		{`?x=1\u0026key=`, len("?x=1") - 1},
	}
	for _, tc := range gaps {
		t.Run(tc.gap, func(t *testing.T) {
			in := "https://api.maptiler.com" + tc.gap + value
			exact := URLQueryParam([]string{"maptiler.com"}, []string{"key"}, pat, tc.within)
			for _, engine := range engines {
				re := compileForEngine(t, engine, exact)
				if got, ok := querySecret(re, in); !ok || got != value {
					t.Errorf("%s: within %d should match %q, got %q\n%s", engine.Version(), tc.within, in, got, re)
				}
				if tc.within == 0 {
					continue
				}
				re = compileForEngine(t, engine, URLQueryParam([]string{"maptiler.com"}, []string{"key"}, pat, tc.within-1))
				if re.MatchString(in) {
					t.Errorf("%s: within %d should not match %q\n%s", engine.Version(), tc.within-1, in, re)
				}
			}
		})
	}

	gap := "/tiles/v2/[z]/[x]/[y].webp?key="
	stretched := "/tiles/v2/[z]/[x]/[y].webpx?key="
	pattern := URLQueryParam([]string{"maptiler.com"}, []string{"key"}, pat, len("/tiles/v2/[z]/[x]/[y].webp")-1)
	for _, engine := range engines {
		re := compileForEngine(t, engine, pattern)
		if got, ok := querySecret(re, "https://api.maptiler.com"+gap+value); !ok || got != value {
			t.Errorf("%s: path at the within limit should match, got %q\n%s", engine.Version(), got, re)
		}
		if re.MatchString("https://api.maptiler.com" + stretched + value) {
			t.Errorf("%s: path stretched past within should not match\n%s", engine.Version(), re)
		}
	}

	// The parameter name is outside the budget, so "key" and "token" share it.
	// "/a?name=" needs one character ("a") after the "/".
	both := URLQueryParam([]string{"maptiler.com"}, []string{"key", "token"}, pat, len("/a")-1)
	for _, engine := range engines {
		re := compileForEngine(t, engine, both)
		for _, in := range []string{
			"https://maptiler.com?key=" + value,
			"https://maptiler.com?token=" + value,
			"https://maptiler.com/a?key=" + value,
			"https://maptiler.com/a?token=" + value,
		} {
			if got, ok := querySecret(re, in); !ok || got != value {
				t.Errorf("%s: expected capture %s for %q, got %q\n%s", engine.Version(), value, in, got, re)
			}
		}
		for _, in := range []string{
			"https://maptiler.com/aa?key=" + value,
			"https://maptiler.com/aa?token=" + value,
		} {
			if re.MatchString(in) {
				t.Errorf("%s: expected no match for %q\n%s", engine.Version(), in, re)
			}
		}
	}
}

func TestURLQueryParamRejects(t *testing.T) {
	pat := `[A-Za-z0-9]{4}`
	mustPanic := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s: did not reject", name)
			}
		}()
		fn()
	}
	mustPanic("negative within", func() { URLQueryParam([]string{"maptiler.com"}, []string{"key"}, pat, -1) })
	mustPanic("within above 1000", func() { URLQueryParam([]string{"maptiler.com"}, []string{"key"}, pat, 1001) })
	mustPanic("empty pattern", func() { URLQueryParam([]string{"maptiler.com"}, []string{"key"}, "", 8) })
	mustPanic("no domains", func() { URLQueryParam(nil, []string{"key"}, pat, 8) })
	mustPanic("empty domain", func() { URLQueryParam([]string{""}, []string{"key"}, pat, 8) })
	mustPanic("no params", func() { URLQueryParam([]string{"maptiler.com"}, nil, pat, 8) })
	mustPanic("empty param", func() { URLQueryParam([]string{"maptiler.com"}, []string{"key", ""}, pat, 8) })

	if got := URLQueryParam([]string{"maptiler.com"}, []string{"key"}, pat, 0); !strings.Contains(got, `maptiler\.com`) {
		t.Fatalf("within 0 should build a pattern, got %s", got)
	}
	if got := URLQueryParam([]string{"maptiler.com"}, []string{"key"}, pat, 1000); !strings.Contains(got, `{0,1000}`) {
		t.Fatalf("within 1000 should allow 1000 characters after the first, got %s", got)
	}
}

func TestSubdomain(t *testing.T) {
	label := strings.Repeat("a", 63)
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"bare hostname", "acme.example.com", "acme.example.com"},
		{"nested subdomain", "host=acme.us-east-1.example.com", "acme.us-east-1.example.com"},
		{"second domain", "host=acme.example.io", "acme.example.io"},
		{"scheme, port, and path", `"https://acme.example.com:443/v1"`, "acme.example.com"},
		{"after userinfo", "https://user:pass@acme.example.com/", "acme.example.com"},
		{"mixed case", "HTTPS://Acme.EXAMPLE.com", "Acme.EXAMPLE.com"},
		{"underscore", "my_org-acct.example.com", "my_org-acct.example.com"},
		{"root dot", "acme.example.com./v1", "acme.example.com"},
		{"end of sentence", "Use acme.example.com.", "acme.example.com"},
		{"escaped newline", `"A=1\nacme.example.com\nB=2"`, "acme.example.com"},
		{"escaped tab", `host:\tacme.example.com`, "acme.example.com"},
		{"JSON unicode escape", `host\u003dacme.example.com\u0026x=1`, "acme.example.com"},
		{"percent-encoded URL", "url=https%3A%2F%2Facme.example.com%2Fv1", "acme.example.com"},
		{"JSON-escaped slashes", `"https:\/\/acme.example.com\/v1"`, "acme.example.com"},
		{"double-encoded URL", "url=https%253A%252F%252Facme.example.com", "acme.example.com"},
		{"escape before a leading dot", `"\n.example.com"`, ""},
		{"escape before a leading hyphen", `\n-acme.example.com`, ""},
		{"encoded slash before a leading dot", "%2F.example.com", ""},
		{"format verb", "https://%s.example.com", ""},
		{"unsupported escape", `\x2facme.example.com`, ""},
		{"longest label", label + ".example.com", label + ".example.com"},
		{"label too long", label + "a.example.com", ""},
		{"no subdomain", "https://example.com", ""},
		{"empty label", "acme..example.com", ""},
		{"leading hyphen", "-acme.example.com", ""},
		{"trailing hyphen", "acme-.example.com", ""},
		{"invalid parent label", "-bad.acme.example.com", ""},
		{"lookalike domain", "acme.notexample.com", ""},
		{"hyphenated lookalike domain", "foo-example.com", ""},
		{"domain is a literal", "acme.exampleXcom", ""},
		{"longer domain", "acme.example.com.evil.net", ""},
		{"longer final label", "acme.example.community", ""},
		{"hostname as userinfo", "https://acme.example.com@evil.net", ""},
	}
	pattern := Subdomain("example.com", "example.io")
	for _, engine := range engines {
		t.Run(engine.Version(), func(t *testing.T) {
			re := compileForEngine(t, engine, pattern)
			for _, tc := range tests {
				got := ""
				if match := re.FindStringSubmatch(tc.in); match != nil {
					got = match[1]
				}
				if got != tc.want {
					t.Errorf("%s: capture %q, want %q\nfor %q\n%s", tc.name, got, tc.want, tc.in, re)
				}
			}
			if got := re.FindAllStringSubmatchIndex("a.example.com\nb.example.io\nc.example.com", -1); len(got) != 3 {
				t.Errorf("expected a match on each line, got %v", got)
			}
		})
	}
}

func TestSubdomainRejects(t *testing.T) {
	require.Panics(t, func() { Subdomain() })
	require.Panics(t, func() { Subdomain("example.com", "") })
}

func compileForEngine(t *testing.T, engine regexp.Engine, pattern string) *regexp.Regexp {
	t.Helper()
	re, err := regexp.CompileWithEngine(pattern, engine)
	if err != nil {
		t.Fatalf("%s parse: %v\n%s", engine.Version(), err, pattern)
	}
	if err := re.Compile(); err != nil {
		t.Fatalf("%s compile: %v\n%s", engine.Version(), err, pattern)
	}
	return re
}

func querySecret(re *regexp.Regexp, in string) (string, bool) {
	got := re.FindStringSubmatch(in)
	if len(got) != 2 {
		return "", false
	}
	return got[1], true
}
