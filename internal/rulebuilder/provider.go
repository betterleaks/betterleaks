package rulebuilder

import (
	"slices"
	"strconv"
	"strings"
)

// Provider scopes. RE2 cannot balance brackets or compare indentation, so a
// scope is a bracket opened on the provider's line, or a section named for
// it, followed by text the regex can skip. An unmatched closing bracket ends
// a bracketed scope; a nested key that is not a wrapper ends a YAML one.
const (
	// credentialField is a field that holds the provider's credential. A
	// bare value field counts only in a record labeled for the provider.
	credentialField = `(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token`

	// wrapperName names a section that keeps the enclosing provider, such as
	// auth: under deepgram:.
	wrapperName = `(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client`

	// fieldOperator follows a field name, up to the value, which may start
	// on the next line.
	fieldOperator = `["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?(?:` + PythonBytesQuote + `|["'\x60])?`

	// scopeText is a line of a bracketed scope: any characters but closing
	// brackets, plus strings and flat groups, which may contain them. A flat
	// [...] needs a character before it on the line, so a [section] header
	// still ends a table.
	scopeText = `(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?`
	// optionsCall opens a nested call whose fields stay in scope, as in
	// DeepgramClient(config=ClientOptions(api_key=...)). Fields of any other
	// call on the line, such as OtherClient(api_key=...), belong to it.
	optionsCall = `(?:options|config(?:uration)?|settings|credentials|auth|dict)\(`
	// fieldStart precedes a field, so other_api_key and other-api-key do not
	// contain an api_key field.
	fieldStart = `[^\w\n"'\x60()\]}.-]`
	// fieldOwner qualifies a field with the scope's own object, as in
	// config.api_key; other.api_key belongs to something else.
	fieldOwner = `(?:(?:self|this|config|options|opts)\.)?`

	// ownerStart precedes the provider's name: the start of a line, or
	// anything but a comparison, so if name == "deepgram" { opens no scope.
	ownerStart = `(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b`
	// ownerPrefix allows a factory verb before the provider, as in
	// createDeepgramClient(...).
	ownerPrefix = `(?:new|create|make|init|configure|setup|async)?_?`
	// ownerLine is the rest of the provider's line before its bracket. The
	// call may continue on the next line, as in deepgram\n  .transcribe(...).
	ownerLine = `[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?`

	// lineEnd ends a line, after an optional comment.
	lineEnd = `[ \t]*(?:#[^\n]*)?\r?\n`
	// YAML mappings put one entry on each line: a comment, or a key with a
	// value that does not open a nested mapping.
	// A key at the start of a line ends every indented scope.
	yamlLine   = `(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?` + lineEnd
	yamlParent = `[ \t]+["']?(?:` + wrapperName + `)["']?[ \t]*:` + lineEnd

	// recordKey names a record's label, so a description that mentions the
	// provider does not label the value.
	recordKey = `\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?`
	// recordGap separates a record's label from its value field.
	recordGap = `(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)`

	// qualifiedName bounds a provider-prefixed field name: at the start of an
	// identifier, after a qualifier such as PROD_, or after -D in a JVM
	// argument.
	qualifiedNameStart = `(?:\b|_|(?:^|[\s"'\x60(])(?-i:-D))`
	qualifiedNameEnd   = `[ \t]{0,20}`

	// scopeLines bounds the lines between a scope's opener and its field, so
	// that keyword windows still apply.
	scopeLines = 8
)

// OAuth client fields use a few conventions that API keys do not. They are
// reached only through the OAuth helpers, so ProviderAssignment regexes are
// unchanged.
const (
	// oauthNameSeparator also accepts __, which ASP.NET uses for nested
	// configuration in environment names: Authentication__GitHub__ClientId.
	oauthNameSeparator = `(?:__|[ :_.-])?`
	// oauthOwnerPrefix adds ASP.NET's registration verbs: .AddGitHub(o => ...).
	oauthOwnerPrefix = `(?:new|create|make|init|configure|setup|async|add|use)?_?`
	// oauthFieldOwner adds the parameter names of ASP.NET option lambdas.
	oauthFieldOwner = `(?:(?:self|this|config|options|opts|o|opt|cfg)\.)?`
	// oauthBareFieldStart precedes a field with no provider name: the start
	// of a line or anything but part of a longer name.
	oauthBareFieldStart = `(?:(?m:^)|[^\w"'\x60.-])`
)

// oauthScope holds the OAuth extensions to a provider assignment.
type oauthScope struct {
	// directNames are short names ("fb") that may start a variable name but
	// never open a scope: FB_CLIENT_ID=... and {"name": "FB_CLIENT_ID",
	// "value": ...} match, an fb: YAML block or fb.Client(...) does not.
	directNames []string
	// qualifiers may come between a name and a qualified field:
	// ZOOM_OAUTH_CLIENT_ID, ZOOM_S2S_OAUTH_CLIENT_ID (up to two, counting
	// environments).
	qualifiers []string
	// environments may come before any field, as a qualifier
	// (PLAID_SANDBOX_CLIENT_ID, PLAID_SANDBOX_SECRET), and once after it
	// (PAYPAL_CLIENT_SECRET_SANDBOX).
	environments []string
	// qualifiedFields are the multi-word fields (client id, app secret,
	// ...) and may follow qualifiers: ZOOM_OAUTH_CLIENT_ID, zoomClientId.
	qualifiedFields []string
	// directFields (id, secret) only follow a name directly, or after one
	// environment: GITHUB_ID, AUTH_GITHUB_SECRET, PLAID_SANDBOX_SECRET. They
	// take no qualifiers (GITHUB_OAUTH_ID doesn't match), and an id: field
	// inside a github: block doesn't match either.
	directFields []string
	// scopeFields are one-word ExtraFields. Unlike the built-in id and
	// secret, they also count inside a scope: key in 'dropbox' => [...].
	// Like directFields, they take an environment but no qualifiers.
	scopeFields []string
	// bare also matches the qualified fields with no provider name, for an
	// ID beside a prefixed secret: CLIENT_ID=... next to CLIENT_SECRET=p8e-...
	bare bool
}

func providerAssignmentRegex(names []string, opts providerAssignmentOptions, secretRegex string, insensitive bool) string {
	provider := `(?:` + strings.Join(names, "|") + `)`
	lines := func(line string) string {
		return `(?:` + line + `){0,` + strconv.Itoa(scopeLines) + `}?`
	}

	// The direct assignment, as Assignment writes it, unless the rule names
	// its fields: then only the provider followed by one of them.
	fields := credentialField
	direct := provider + identifierTail
	recordLabel := provider + `(?:[\w.-]|:\w)*`
	prefix, owner := ownerPrefix, fieldOwner
	var bareField string
	if len(opts.fields) != 0 {
		fields = strings.Join(opts.fields, "|")
		recordLabel = provider + `[ :_.-]?(?:` + fields + `)`
		if o := opts.oauth; o != nil {
			labelNames := provider
			if len(o.directNames) != 0 {
				labelNames = `(?:` + strings.Join(append(slices.Clone(names), o.directNames...), "|") + `)`
			}
			// Qualifiers and environments work the same in every context:
			// ZOOM_APP_CLIENT_SECRET, app_client_secret in a zoom: block and
			// a bare APP_CLIENT_ID all match.
			environment := `(?:` + strings.Join(o.environments, "|") + `)`
			environmentAfter := `(?:(?:__|[:_.-])` + environment + `)?`
			single := func(words []string) string {
				return `|(?:` + environment + oauthNameSeparator + `)?(?:` + strings.Join(words, "|") + `)`
			}
			qualified := `(?:(?:` + strings.Join(append(slices.Clone(o.qualifiers), o.environments...), "|") + `)` + oauthNameSeparator + `){0,2}(?:` + strings.Join(o.qualifiedFields, "|") + `)`
			labelFields, scopeFields := qualified, qualified
			if len(o.directFields) != 0 {
				labelFields += single(o.directFields)
			}
			if len(o.scopeFields) != 0 {
				scopeFields += single(o.scopeFields)
			}
			recordLabel = labelNames + oauthNameSeparator + `(?:` + labelFields + `)` + environmentAfter
			fields = `(?:` + scopeFields + `)` + environmentAfter
			bareField = qualified + environmentAfter
			prefix, owner = oauthOwnerPrefix, oauthFieldOwner
		}
		direct = qualifiedNameStart + recordLabel + qualifiedNameEnd
	}
	if len(opts.aliases) != 0 {
		direct = `(?:` + direct + `|` + qualifiedNameStart + `(?:` + strings.Join(opts.aliases, "|") + `)` + qualifiedNameEnd + `)`
	}
	fieldAssignment := `["'\x60]?(?:` + fields + `)` + fieldOperator

	// A bracket opened on the provider's line: DeepgramClient(...),
	// deepgram.transcribe(...), "deepgram": {...}, provider "deepgram" {...}.
	bracket := ownerStart + prefix + provider + ownerLine + `[({\[]`
	// [deepgram], [services.deepgram], [deepgram.auth]
	table := `(?m:^)[ \t]*\[\[?[^\]\n]*?\b` + provider + `[\w-]*["']?(?:\.(?:` + wrapperName + `))?[ \t]*\]\]?` + lineEnd
	// A bracket left open at the end of a line continues the scope.
	body := lines(scopeText+`\(?\r?\n`) + `(?:` + scopeText + `(?:` + fieldStart + `|` + optionsCall + `))??`
	// deepgram:
	//   api_key: ...
	yaml := `(?m:^)[ \t]*["']?` + provider + `[\w-]*["']?[ \t]*:` + lineEnd + `(?:` + yamlParent + `)?` + lines(yamlLine) + `[ \t]+`
	// A credential field inside one of those scopes.
	scoped := `(?:(?:` + bracket + `|` + table + `)` + body + owner + `|` + yaml + `)` + fieldAssignment
	// A value labeled for the provider: {"name": "DEEPGRAM_API_KEY", "value": ...}
	// or <add key="Deepgram:ApiKey" value="..."/>.
	record := recordKey + recordLabel + `["']?` + recordGap + `["']?value["']?[ \t]*(?:=>|[:=])[ \t]*(?:` + PythonBytesQuote + `|["'])?`
	if o := opts.oauth; o != nil && o.bare {
		// client_id = "..." with no provider name.
		record += `|` + oauthBareFieldStart + `["'\x60]?(?:` + bareField + `)` + fieldOperator
	}

	var sb strings.Builder
	if insensitive {
		sb.WriteString(caseInsensitive)
	}
	sb.WriteString(`(?:` + identifierCaseInsensitivePrefix + direct + assignmentQuotes + identifierCaseInsensitiveSuffix + operator + SecretPadding)
	sb.WriteString(`|(?i:` + scoped + `|` + record + `))(`)
	sb.WriteString(secretRegex)
	sb.WriteString(secretSuffix)
	return sb.String()
}
