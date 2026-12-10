package rulebuilder

import (
	"strconv"
	"strings"
)

const (
	// Match the whole field name. A bare value only counts in a labeled record.
	credentialField = `(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token`
	wrapperName     = `(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client`
	fieldStart      = `["'\x60]?`
	fieldOperator   = `["'\x60]?[ \t]*(?:=>|[:=])`

	// Skip whole arguments, including flat calls and arrays. A field inside
	// an unrelated argument does not belong to the enclosing provider.
	argSpace   = `[ \t]*(?:\r?\n[ \t]*)?`
	argKey     = `["'\x60]?[\w$.-]+["'\x60]?[ \t]*(?:=>|[:=])[ \t]*`
	argScalar  = `(?:"(?:[^"\\\r\n]|\\[^\r\n])*"|'(?:[^'\\\r\n]|\\[^\r\n])*'|\x60[^\x60\n]*\x60|[\w$.:/+-]+(?:\([^()\n]*\))?|\[[^\[\]\n]*\]|\{[^{}\n]*\})`
	arg        = `(?:` + argKey + `)?` + argScalar + `[ \t]*,` + argSpace
	argWrapper = `(?:(?:` + argKey + `)?&?(?:\w+\.)*(?:` + wrapperName + `)[ \t]*[({\[]|["'\x60]?(?:` + wrapperName + `|api[ _.-]?key)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*[\[{])`
	opener     = `[ \t]*(?:\(` + argSpace + `[\[{]?|\{)`
	callMember = `(?:` + argSpace + `\.|::)\w+`

	lineEnd   = `[ \t]*(?:#[^\n]*)?\r?\n`
	blockLine = `[ \t]*(?:["'\x60]?[\w.-]+["'\x60]?[ \t]*[=:][ \t]*[^\s{\[][^\r\n]*)?` + lineEnd
	yamlEntry = `["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\r\n]*`
	recordGap = `(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)`

	// Match at the start of an identifier, after a qualifier such as PROD_,
	// or after -D at the start of a JVM argument.
	qualifiedNameStart = `(?:\b|_|(?:^|[\s"'\x60(])(?-i:-D))`
	qualifiedNameEnd   = `[ \t]{0,20}`

	scopeLines         = 8
	maxYAMLOwnerIndent = 16
)

func providerAssignmentRegex(names []string, opts providerAssignmentOptions, secretRegex string, insensitive bool) (pattern, yaml string) {
	provider := `(?:` + strings.Join(names, "|") + `)`
	fields := credentialField
	direct := provider + identifierTail
	// {"name": "DEEPGRAM_API_KEY", "value": ...} or <add key="Deepgram:ApiKey" value="..."/>.
	recordLabel := provider + `(?:[\w.-]|:\w)*`
	if len(opts.fields) != 0 {
		fields = strings.Join(opts.fields, "|")
		recordLabel = provider + `[ :_.-]?(?:` + fields + `)`
		direct = qualifiedNameStart + recordLabel + qualifiedNameEnd
	}
	if len(opts.aliases) != 0 {
		direct = `(?:` + direct + `|` + qualifiedNameStart + `(?:` + strings.Join(opts.aliases, "|") + `)` + qualifiedNameEnd + `)`
	}

	field := fieldStart + `(?:` + fields + `)` + fieldOperator
	call := `\b(?:new|create|make|init|configure|setup|async)?_?` + provider + `[\w-]*(?:` + callMember + `){0,3}` + opener
	object := `\b` + provider + `[\w-]*["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:[{\[]|(?:new[ \t]+)?(?:create|make|init)(?:client|config|options)?` + opener + `)`
	table := `(?m:^)[ \t]*\[\[?[ \t]*(?:["']?[\w-]+["']?\.)*["']?` + provider + `[\w-]*["']?(?:\.(?:` + wrapperName + `))?[ \t]*\]\]?` + lineEnd
	block := `(?m:^)[ \t]*(?:provider|resource|data|module)[ \t]+"` + provider + `[\w-]*"(?:[ \t]+"[^"\n]*")?[ \t]*\{` + lineEnd
	record := `(?:^|[ \t,{<])["']?(?:name|key)["']?[ \t]*(?::|=)[ \t]*["']?` + recordLabel + `["']?` + recordGap + `["']?value` + fieldOperator + `[ \t]*` + fieldStart
	inline := scopedFields(call+`|`+object) + field + argSpace + fieldStart
	section := `(?:` + table + `|` + block + `)` + scopeEntries(blockLine, scopeLines-1) + `[ \t]*` + field + `[ \t]*` + fieldStart
	yamlPrefix := yamlFieldPrefix(provider) + field + `[ \t]*` + fieldStart
	yaml = `(?i:` + yamlPrefix + `)(` + secretRegex + secretSuffix
	if insensitive {
		yaml = caseInsensitive + yaml
	}
	return assignmentWithContext(direct, inline+`|`+section+`|`+record, secretRegex, insensitive), yaml
}

func scopeEntries(entry string, maxEntries int) string {
	return `(?:` + entry + `){0,` + strconv.Itoa(maxEntries) + `}?`
}

func scopedFields(owners string) string {
	return `(?:` + owners + `)` + argSpace + scopeEntries(arg, scopeLines-1) + `(?:` + argWrapper + argSpace + scopeEntries(arg, scopeLines-1) + `)?`
}

func yamlFieldPrefix(provider string) string {
	// The scanner checks relative indentation on the matched lines. Keep the
	// grammar and line bounds in the regex without duplicating it per indent.
	owner := `(?m:^)[ ]{0,` + strconv.Itoa(maxYAMLOwnerIndent) + `}["']?` + provider + `[\w-]*["']?[ \t]*:` + lineEnd
	entry := `(?: +` + yamlEntry + `)?` + lineEnd
	wrapper := ` +["']?(?:` + wrapperName + `)["']?[ \t]*:` + lineEnd
	return owner + `(?:` + scopeEntries(entry, scopeLines-1) + `|` + wrapper + scopeEntries(entry, scopeLines-2) + `) +`
}

func assignmentWithContext(direct, scoped, secretRegex string, insensitive bool) string {
	var sb strings.Builder
	if insensitive {
		sb.WriteString(caseInsensitive)
	}
	sb.WriteString(`(?:` + identifierCaseInsensitivePrefix + direct + assignmentQuotes + identifierCaseInsensitiveSuffix + operator + secretPadding)
	sb.WriteString(`|(?i:` + scoped + `))(`)
	sb.WriteString(secretRegex)
	sb.WriteString(secretSuffix)
	return sb.String()
}
