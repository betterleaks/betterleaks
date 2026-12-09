package rulebuilder

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/betterleaks/betterleaks/v2/config"
)

// Token matches a credential with a distinctive format, such as a fixed
// prefix, bounded by the standard token delimiters. A leading (?i) makes the
// whole pattern case-insensitive.
func Token(pattern string) string {
	pattern, insensitive := strings.CutPrefix(pattern, "(?i)")
	return uniqueTokenRegex(pattern, insensitive)
}

// Assignment matches a credential assigned to a name containing one of names,
// such as ACME_SECRET = "...". Names are case-insensitive regex fragments. A
// leading (?i) makes the value pattern case-insensitive too.
func Assignment(names []string, pattern string) string {
	pattern, insensitive := strings.CutPrefix(pattern, "(?i)")
	return semiGenericRegex(names, pattern, insensitive)
}

// scopeLineLimit bounds the cross-line distance between a provider owner literal
// and a secondary-anchor field assignment. Counting newlines (<=9 NFA states)
// instead of bytes (384 NFA states) keeps RE2's DFA fast and matches
// regexspan's native newline-bounded search windows.
const scopeLineLimit = 8

// Scope declares a provider-scoped assignment or custom pattern so Regex and
// FilterExpr share a single source of truth for owners and secondary fields.
type Scope struct {
	// Names are case-insensitive regex fragments for direct provider-named
	// assignments (e.g. DEEPGRAM_API_KEY = ...). Mutually exclusive with DirectRegex.
	Names []string
	// DirectRegex is a custom single-capture regex for rules whose direct
	// format is not a standard Assignment (e.g. amplitude, aiven, cloudinary).
	DirectRegex string
	// Owners are literal provider identifiers used in the scoped regex branch
	// and passed to inScope(...). Defaults to Names when omitted.
	Owners []string
	// Fields are secondary credential field names (e.g. "api_key", "token")
	// matched inside provider scopes and passed to inScope(...).
	Fields []string
	// Pattern is the value regex captured in group 1 (optional leading (?i)).
	Pattern string
}

// Scoped populates rule.Regex and prepends !inScope(finding, owners, fields)
// to rule.FilterExpr from a single Scope declaration so owners and fields
// cannot drift between Regex and FilterExpr.
func Scoped(rule config.Rule, s Scope) config.Rule {
	owners := s.Owners
	if len(owners) == 0 {
		owners = s.Names
	}
	if s.DirectRegex != "" {
		if len(s.Names) > 0 {
			panic("rulebuilder.Scoped: Names and DirectRegex are mutually exclusive")
		}
		rule.Regex = ScopedPattern(s.DirectRegex, owners, s.Fields, s.Pattern)
	} else {
		rule.Regex = ScopedAssignment(s.Names, owners, s.Fields, s.Pattern)
	}
	rule.FilterExpr = InScopeFilter(owners, s.Fields, rule.FilterExpr)
	return rule
}

// ScopedAssignment matches either a direct provider-prefixed assignment
// (identical to Assignment) or a provider-anchored secondary-field assignment
// (matched case- and separator-insensitively from fields, e.g. "api_key"
// matches api_key, apiKey, api-key, API_KEY) intended to be paired with
// inScope(finding, owners, fields) in FilterExpr. Both branches require a
// provider literal in the regex itself and share a single capture group for
// the secret.
func ScopedAssignment(names, owners, fields []string, pattern string) string {
	if hasBlank(names) || hasBlank(owners) || hasBlank(fields) || pattern == "" {
		panic("rulebuilder.ScopedAssignment: names, owners, fields, and pattern must be non-empty")
	}
	pattern, insensitive := strings.CutPrefix(pattern, "(?i)")
	var sb strings.Builder
	sb.WriteString(`(?i:`)
	if slices.Equal(names, owners) && !hasRegexMeta(names) {
		// Factor the shared provider literal prefix in front of both branches.
		sb.WriteString(`(?:`)
		writeLiterals(&sb, owners)
		sb.WriteString(`)(?:[ \t\w.-]{0,20}[\s'"]{0,3}`)
		sb.WriteString(operator)
		sb.WriteString(`|`)
		writeProviderScopeGapAndFields(&sb, fields)
		sb.WriteString(`)`)
	} else {
		sb.WriteString(`(?:`)
		sb.WriteString(strings.Join(names, "|"))
		sb.WriteString(`)[ \t\w.-]{0,20}[\s'"]{0,3}`)
		sb.WriteString(operator)
		sb.WriteString(`|(?:`)
		writeLiterals(&sb, owners)
		sb.WriteString(`)`)
		writeProviderScopeGapAndFields(&sb, fields)
	}
	sb.WriteString(`)[\x60'"\s=]{0,5}(`)
	if insensitive {
		sb.WriteString(`(?i:`)
		sb.WriteString(pattern)
		sb.WriteByte(')')
	} else {
		sb.WriteString(pattern)
	}
	sb.WriteString(`)(?:\\?['"\x60]|[\s;,)}\]<]|\\[nr]|$)`)
	return sb.String()
}

// ScopedPattern extends a custom single-capture regex with a provider-anchored
// secondary-field assignment branch for use with inScope(finding, owners, fields)
// in FilterExpr.
func ScopedPattern(directRegex string, owners, fields []string, valuePattern string) string {
	if directRegex == "" || hasBlank(owners) || hasBlank(fields) || valuePattern == "" {
		panic("rulebuilder.ScopedPattern: directRegex, owners, fields, and valuePattern must be non-empty")
	}
	valuePattern, insensitive := strings.CutPrefix(valuePattern, "(?i)")
	var sb strings.Builder
	sb.WriteString(`(?:`)
	sb.WriteString(directRegex)
	sb.WriteString(`|(?i:(?:`)
	writeLiterals(&sb, owners)
	sb.WriteString(`)`)
	writeProviderScopeGapAndFields(&sb, fields)
	sb.WriteString(`)[\x60'"\s=]{0,5}(`)
	if insensitive {
		sb.WriteString(`(?i:`)
		sb.WriteString(valuePattern)
		sb.WriteByte(')')
	} else {
		sb.WriteString(valuePattern)
	}
	sb.WriteString(`)(?:\\?['"\x60]|[\s;,)}\]<]|\\[nr]|$))`)
	return sb.String()
}

func writeProviderScopeGapAndFields(sb *strings.Builder, fields []string) {
	type fieldPat struct {
		pat      string
		canonLen int
	}
	pats := make([]fieldPat, 0, len(fields))
	for _, f := range fields {
		p, clen := fieldToSecondaryRegex(f)
		if clen > 0 {
			pats = append(pats, fieldPat{pat: p, canonLen: clen})
		}
	}
	slices.SortFunc(pats, func(a, b fieldPat) int {
		if a.canonLen != b.canonLen {
			return b.canonLen - a.canonLen
		}
		return strings.Compare(a.pat, b.pat)
	})
	sb.WriteString(`[^\n]*?(?:\n[^\n]*?){0,`)
	sb.WriteString(strconv.Itoa(scopeLineLimit))
	sb.WriteString(`}?[^\w.-](?:(?:`)
	for i, fp := range pats {
		if i > 0 {
			sb.WriteByte('|')
		}
		sb.WriteString(fp.pat)
	}
	const xmlElementTail = `(?:[ \t]+[^<>\n]*)?>(?:(?:\r?\n[ \t]*|[ \t]{0,5})<!\[CDATA\[)?(?:\r?\n[ \t]*)?`
	sb.WriteString(`|(?:secret[ _.-]?)?value)(?:(?:\\?["'\x60]|\*\*)?[ \t]*(?:=>|:=|[:=])(?:[ \t]*[|>][+-]?[ \t]*\r?\n[ \t]*|[ \t]*\\)?|` + xmlElementTail + `)|string` + xmlElementTail + `)`)
}

func hasRegexMeta(values []string) bool {
	for _, v := range values {
		if regexp.QuoteMeta(v) != v {
			return true
		}
	}
	return false
}

func fieldToSecondaryRegex(field string) (string, int) {
	var b strings.Builder
	canonLen := 0
	prevSep := false
	for i := 0; i < len(field); i++ {
		c := field[i]
		if c == '_' || c == '-' || c == '.' {
			if canonLen > 0 {
				prevSep = true
			}
			continue
		}
		if prevSep {
			b.WriteString(`[ _.-]?`)
			prevSep = false
		}
		b.WriteByte(c)
		canonLen++
	}
	return b.String(), canonLen
}

// Domain matches a credential passed as a URL query parameter on one of
// domains, or a subdomain of one. Domains and params are literals. The host
// is case-insensitive; parameter names are case-sensitive. pattern is the
// secret and the only capture; a leading (?i) applies to the secret alone.
// It must not match "\", "&", or ";", which end the secret. within is the
// maximum number of characters (port, path, earlier parameters) between the
// domain and the "?" or ampersand that introduces the parameter.
func Domain(domains, params []string, pattern string, within int) string {
	if hasBlank(domains) || hasBlank(params) || pattern == "" {
		panic("rulebuilder.Domain: domains, params, and pattern must be non-empty")
	}
	if within < 0 || within > 1000 { // 1000 is the regexp repeat limit
		panic("rulebuilder.Domain: within must be between 0 and 1000")
	}
	return domainRegex(domains, params, pattern, within)
}

const (
	// case insensitive prefix
	caseInsensitive = `(?i)`

	// identifier prefix (just an ignore group)
	identifierCaseInsensitivePrefix = `(?i:`
	identifierCaseInsensitiveSuffix = `)`
	identifierPrefix                = `(?:`
	identifierSuffix                = `)(?:[ \t\w.-]{0,20})[\s'"]{0,3}`

	// commonly used assignment operators or function call
	//language=regexp
	operator = `(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)`

	// boundaries for the secret
	secretPrefixUnique = `\b(`
	secretPrefix       = `[\x60'"\s=]{0,5}(`

	// A secret ends at a quote, whitespace, a closer, an escaped newline, or
	// the end of the text.
	secretTerminator = `\\?['"\x60]|[\s;)]|\\[nr]|$`
	secretSuffix     = `)(?:` + secretTerminator + `)`
	// A query value also ends at "&", "#", "%" (a percent-encoded delimiter),
	// trailing punctuation, or a closing bracket.
	// Assume that secrets in query values contain no "\", "&", ";", or "%",
	// so a single "\", "&", or "%" also covers "&amp;", "\u0026", and "%26".
	domainSecretSuffix = `)(?:` + secretTerminator + `|[&#\\%.,/<>\]}])`

	// domain boundaries. The character before the domain ends the previous
	// hostname label, so notgoogle.com and foo-google.com do not match.
	// The host is case-insensitive.
	domainPrefix = `(?:^|[^A-Za-z0-9-])(?i:`
	// The character after the domain is "?", or ":", "/", "?", "\" (a JSON
	// escape) starting a port or path, so google.com.example.io does not match.
	// The gap never crosses whitespace, quotes, or into the fragment.
	domainGapPrefix = `)(?:\?|[:/?\\][^\s"'<>#]{0,`
	// The parameter follows "?" or "&", including "&amp;" (HTML) and
	// "\u0026" (JSON written by Go's encoding/json).
	domainGapSuffix   = `}(?:\?|&(?:amp;)?|\\u0026))(?:`
	domainParamSuffix = `)=(`
)

func semiGenericRegex(identifiers []string, secretRegex string, isCaseInsensitive bool) string {
	var sb strings.Builder
	// The identifiers should always be case-insensitive.
	// This is inelegant but prevents an extraneous `(?i:)` from being added to the pattern; it could be removed.
	if isCaseInsensitive {
		sb.WriteString(caseInsensitive)
		writeIdentifiers(&sb, identifiers)
	} else {
		sb.WriteString(identifierCaseInsensitivePrefix)
		writeIdentifiers(&sb, identifiers)
		sb.WriteString(identifierCaseInsensitiveSuffix)
	}
	sb.WriteString(operator)
	sb.WriteString(secretPrefix)
	sb.WriteString(secretRegex)
	sb.WriteString(secretSuffix)
	return sb.String()
}

func writeIdentifiers(sb *strings.Builder, identifiers []string) {
	sb.WriteString(identifierPrefix)
	sb.WriteString(strings.Join(identifiers, "|"))
	sb.WriteString(identifierSuffix)
}

func uniqueTokenRegex(secretRegex string, isCaseInsensitive bool) string {
	var sb strings.Builder
	if isCaseInsensitive {
		sb.WriteString(caseInsensitive)
	}
	sb.WriteString(secretPrefixUnique)
	sb.WriteString(secretRegex)
	sb.WriteString(secretSuffix)
	return sb.String()
}

func domainRegex(domains, params []string, secretRegex string, within int) string {
	var sb strings.Builder
	sb.WriteString(domainPrefix)
	writeLiterals(&sb, domains)
	sb.WriteString(domainGapPrefix)
	sb.WriteString(strconv.Itoa(within))
	sb.WriteString(domainGapSuffix)
	writeLiterals(&sb, params)
	sb.WriteString(domainParamSuffix)
	sb.WriteString(secretRegex)
	sb.WriteString(domainSecretSuffix)
	return sb.String()
}

// writeLiterals writes values as a regex alternation of literals.
func writeLiterals(sb *strings.Builder, values []string) {
	for i, v := range values {
		if i > 0 {
			sb.WriteByte('|')
		}
		sb.WriteString(regexp.QuoteMeta(v))
	}
}

func hasBlank(values []string) bool {
	return len(values) == 0 || slices.Contains(values, "")
}
