package rulebuilder

import (
	"strconv"
	"strings"
)

// Provider scopes. RE2 cannot balance brackets or compare indentation, so a
// scope is an opener named for the provider followed by entries the regex
// can skip whole. Anything else, such as a closing bracket, a nested object
// that is not a wrapper, or a new section, ends the scope.
const (
	// credentialField is a field that holds the provider's credential. It
	// must be the whole key, so other_api_key and api_key_id are not fields.
	// A bare value field counts only in a record labeled for the provider.
	credentialField = `(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value`

	// wrapperName names a nested call, object, or section that keeps the
	// enclosing provider, such as ClientOptions(...) or auth:.
	wrapperName = `(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client`

	// fieldAssignment is the credential field and its operator, up to the value.
	fieldAssignment = `["'\x60]?(?:` + credentialField + `)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*["'\x60]?`

	// Calls and objects separate entries with commas. An entry is an
	// optional key and a string, word, number, or word with one flat call.
	argSpace   = `[ \t]*(?:\r?\n[ \t]*)?`
	argKey     = `["'\x60]?[\w$.-]+["'\x60]?[ \t]*(?:=>|[:=])[ \t]*`
	argScalar  = `(?:"[^"\n]*"|'[^'\n]*'|[\w$.:/+-]+(?:\([^()\n]*\))?)`
	arg        = `(?:` + argKey + `)?` + argScalar + `[ \t]*,` + argSpace
	argWrapper = `(?:` + argKey + `)?&?(?:\w+\.)*["'\x60]?(?:` + wrapperName + `)["'\x60]?[ \t]*(?:(?:=>|[:=])[ \t]*)?[({\[][ \t]*[{\[]?` + argSpace

	// Tables, blocks, and YAML mappings put one entry on each line: a
	// comment, or a key with a value that does not open a nested block.
	lineEnd    = `[ \t]*(?:(?:#|//|;)[^\n]*)?\r?\n`
	blockLine  = `[ \t]*(?:["'\x60]?[\w.-]+["'\x60]?[ \t]*[=:][ \t]*[^\s{\[][^\n]*)?` + lineEnd
	yamlEnd    = `[ \t]*(?:#[^\n]*)?\r?\n`
	yamlLine   = `[ \t]*(?:["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?` + yamlEnd
	yamlParent = `[ \t]+["']?(?:` + wrapperName + `)["']?[ \t]*:` + yamlEnd

	// constructor is a method that creates the provider's client, as in
	// deepgram.New(...) or createClient(...).
	constructor = `(?:new|create|init|client)\w*`
	opener      = `[ \t]*(?:\([ \t]*[{\[]?|\{)`

	// recordGap separates a record's label from its value field.
	recordGap = `(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)`

	// scopeEntries bounds the entries skipped before the field, so that a
	// match spans a bounded number of lines and keyword windows still apply.
	scopeEntries = 8
)

func providerAssignmentRegex(names []string, secretRegex string, insensitive bool) string {
	provider := `(?:` + strings.Join(names, "|") + `)`
	skip := func(entry string) string {
		return `(?:` + entry + `){0,` + strconv.Itoa(scopeEntries) + `}?`
	}

	// The direct assignment, as Assignment writes it.
	var direct strings.Builder
	direct.WriteString(identifierCaseInsensitivePrefix)
	writeIdentifiers(&direct, names)
	direct.WriteString(identifierCaseInsensitiveSuffix + operator + secretPadding)

	// DeepgramClient(...), deepgram.New(...), DeepgramOptions{...}
	call := `\b` + provider + `\w*(?:(?:\.|::)` + constructor + `)?` + opener
	// deepgram: {...}, "deepgram": {...}, deepgram = createClient(...)
	object := `\b` + provider + `[\w-]*["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:[{\[]|(?:new[ \t]+)?(?:\w+\.)*` + constructor + opener + `)`
	// [deepgram], [services.deepgram], [deepgram.auth]
	table := `(?m:^)[ \t]*\[\[?[ \t]*(?:["']?[\w-]+["']?\.)*["']?` + provider + `[\w-]*["']?(?:\.(?:` + wrapperName + `))?[ \t]*\]\]?` + lineEnd
	// provider "deepgram" {...}
	block := `\b[a-z_][\w-]*[ \t]+"` + provider + `[\w-]*"(?:[ \t]+"[^"\n]*")?[ \t]*\{` + lineEnd
	// deepgram:
	//   api_key: ...
	yaml := `(?m:^)[ \t]*["']?` + provider + `[\w-]*["']?[ \t]*:` + yamlEnd
	// A credential field inside one of those scopes.
	scoped := `(?:(?:` + call + `|` + object + `)` + argSpace + skip(arg) + `(?:` + argWrapper + `)?` +
		`|(?:` + table + `|` + block + `)` + skip(blockLine) + `[ \t]*` +
		`|` + yaml + `(?:` + yamlParent + `)?` + skip(yamlLine) + `[ \t]+)` + fieldAssignment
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
