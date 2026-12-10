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
	credentialField = `(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value`

	// wrapperName names a section that keeps the enclosing provider, such as
	// auth: under deepgram:.
	wrapperName = `(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client`

	// fieldAssignment is the credential field and its operator, up to the value.
	fieldAssignment = `["'\x60]?(?:` + credentialField + `)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*["'\x60]?`

	// scopeText is a line of a bracketed scope: any characters but closing
	// brackets, plus strings and flat groups, which may contain them. A flat
	// [...] needs a character before it on the line, so a [section] header
	// still ends a table.
	scopeText = `(?:[^\n)\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n)\]}"'\x60]\[[^\[\]\n]*\])*?`
	// fieldStart precedes a field, so other_api_key and other-api-key do not
	// contain an api_key field.
	fieldStart = `[^\w\n"'\x60)\]}-]`

	// lineEnd ends a line, after an optional comment.
	lineEnd = `[ \t]*(?:#[^\n]*)?\r?\n`
	// YAML mappings put one entry on each line: a comment, or a key with a
	// value that does not open a nested mapping.
	yamlLine   = `[ \t]*(?:["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?` + lineEnd
	yamlParent = `[ \t]+["']?(?:` + wrapperName + `)["']?[ \t]*:` + lineEnd

	// recordGap separates a record's label from its value field.
	recordGap = `(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)`

	// scopeLines bounds the lines between a scope's opener and its field, so
	// that keyword windows still apply.
	scopeLines = 8
)

func providerAssignmentRegex(names []string, secretRegex string, insensitive bool) string {
	provider := `(?:` + strings.Join(names, "|") + `)`
	lines := func(line string) string {
		return `(?:` + line + `){0,` + strconv.Itoa(scopeLines) + `}?`
	}

	// The direct assignment, as Assignment writes it.
	var direct strings.Builder
	direct.WriteString(identifierCaseInsensitivePrefix)
	writeIdentifiers(&direct, names)
	direct.WriteString(identifierCaseInsensitiveSuffix + operator + secretPadding)

	// A bracket opened on the provider's line: DeepgramClient(...),
	// deepgram.transcribe(...), "deepgram": {...}, provider "deepgram" {...}.
	bracket := `\b` + provider + `[^\n(){}\[\];,]*[({\[]`
	// [deepgram], [services.deepgram], [deepgram.auth]
	table := `(?m:^)[ \t]*\[\[?[^\]\n]*?\b` + provider + `[\w-]*["']?(?:\.(?:` + wrapperName + `))?[ \t]*\]\]?` + lineEnd
	body := lines(scopeText+`\r?\n`) + `(?:` + scopeText + fieldStart + `)??`
	// deepgram:
	//   api_key: ...
	yaml := `(?m:^)[ \t]*["']?` + provider + `[\w-]*["']?[ \t]*:` + lineEnd + `(?:` + yamlParent + `)?` + lines(yamlLine) + `[ \t]+`
	// A credential field inside one of those scopes.
	scoped := `(?:(?:` + bracket + `|` + table + `)` + body + `|` + yaml + `)` + fieldAssignment
	// A value labeled for the provider: {"name": "DEEPGRAM_API_KEY", "value": ...}
	// or <add key="Deepgram:ApiKey" value="..."/>.
	record := `\b` + provider + `(?:[\w.-]|:\w)*["']?` + recordGap + `["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?`

	var sb strings.Builder
	if insensitive {
		sb.WriteString(caseInsensitive)
	}
	sb.WriteString(`(?:` + direct.String() + `|(?i:` + scoped + `|` + record + `))(`)
	sb.WriteString(secretRegex)
	sb.WriteString(secretSuffix)
	return sb.String()
}
