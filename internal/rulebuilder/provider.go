package rulebuilder

import (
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
	fieldOperator = `["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?`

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
	if len(opts.fields) != 0 {
		fields = strings.Join(opts.fields, "|")
		recordLabel = provider + `[ :_.-]?(?:` + fields + `)`
		direct = qualifiedNameStart + recordLabel + qualifiedNameEnd
	}
	if len(opts.aliases) != 0 {
		direct = `(?:` + direct + `|` + qualifiedNameStart + `(?:` + strings.Join(opts.aliases, "|") + `)` + qualifiedNameEnd + `)`
	}
	fieldAssignment := `["'\x60]?(?:` + fields + `)` + fieldOperator

	// A bracket opened on the provider's line: DeepgramClient(...),
	// deepgram.transcribe(...), "deepgram": {...}, provider "deepgram" {...}.
	bracket := ownerStart + ownerPrefix + provider + ownerLine + `[({\[]`
	// [deepgram], [services.deepgram], [deepgram.auth]
	table := `(?m:^)[ \t]*\[\[?[^\]\n]*?\b` + provider + `[\w-]*["']?(?:\.(?:` + wrapperName + `))?[ \t]*\]\]?` + lineEnd
	// A bracket left open at the end of a line continues the scope.
	body := lines(scopeText+`\(?\r?\n`) + `(?:` + scopeText + `(?:` + fieldStart + `|` + optionsCall + `))??`
	// deepgram:
	//   api_key: ...
	yaml := `(?m:^)[ \t]*["']?` + provider + `[\w-]*["']?[ \t]*:` + lineEnd + `(?:` + yamlParent + `)?` + lines(yamlLine) + `[ \t]+`
	// A credential field inside one of those scopes.
	scoped := `(?:(?:` + bracket + `|` + table + `)` + body + fieldOwner + `|` + yaml + `)` + fieldAssignment
	// A value labeled for the provider: {"name": "DEEPGRAM_API_KEY", "value": ...}
	// or <add key="Deepgram:ApiKey" value="..."/>.
	record := recordKey + recordLabel + `["']?` + recordGap + `["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?`

	var sb strings.Builder
	if insensitive {
		sb.WriteString(caseInsensitive)
	}
	sb.WriteString(`(?:` + identifierCaseInsensitivePrefix + direct + assignmentQuotes + identifierCaseInsensitiveSuffix + operator + secretPadding)
	sb.WriteString(`|(?i:` + scoped + `|` + record + `))(`)
	sb.WriteString(secretRegex)
	sb.WriteString(secretSuffix)
	return sb.String()
}
