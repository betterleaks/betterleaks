package rulebuilder

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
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

// ProviderAssignment is Assignment that also matches a credential field, such
// as api_key or token, inside a scope owned by the provider: a bracket opened
// on a line that names it, as in deepgram.transcribe(api_key="...") or
// provider "deepgram" {...}, a deepgram: YAML block, or a [deepgram] table.
// An owner must start with one of names, so names must name the provider,
// not a field. Use WithFields when the field matters, and
// WithAssignmentAliases for direct assignments with another name.
func ProviderAssignment(names []string, pattern string, options ...ProviderAssignmentOption) string {
	var opts providerAssignmentOptions
	for _, option := range options {
		option(&opts)
	}
	pattern, insensitive := strings.CutPrefix(pattern, "(?i)")
	regex := providerAssignmentRegex(names, opts, pattern, insensitive)
	if len(opts.fields) == 0 {
		providerNames[regex] = names
	}
	return regex
}

type providerAssignmentOptions struct {
	fields  []string
	aliases []string
	oauth   *oauthScope // set only by the OAuth helpers
}

// ProviderAssignmentOption customizes which names a provider assignment accepts.
type ProviderAssignmentOption func(*providerAssignmentOptions)

// WithFields limits matching to the listed field names in provider scopes and
// provider-prefixed assignments and records. Write names as space-separated
// words: "api key" also matches apiKey, API_KEY, api-key and api.key.
func WithFields(fields ...string) ProviderAssignmentOption {
	patterns := assignmentNamePatterns(fields)
	return func(opts *providerAssignmentOptions) {
		opts.fields = append(opts.fields, patterns...)
	}
}

// WithAssignmentAliases adds case-insensitive direct assignment names, such as
// "CO_API_KEY". They do not name provider scopes.
func WithAssignmentAliases(names ...string) ProviderAssignmentOption {
	patterns := assignmentNamePatterns(names)
	return func(opts *providerAssignmentOptions) {
		opts.aliases = append(opts.aliases, patterns...)
	}
}

func assignmentNamePatterns(names []string) []string {
	patterns := make([]string, len(names))
	for i, name := range names {
		words := strings.Fields(name)
		if len(words) == 0 {
			panic("rulebuilder: assignment names and fields must not be blank")
		}
		for j, word := range words {
			words[j] = regexp.QuoteMeta(word)
		}
		patterns[i] = strings.Join(words, `[ _.-]?`)
	}
	return patterns
}

// providerNames maps each regex that ProviderAssignment built with the
// default fields to its names.
var providerNames = map[string][]string{}

// ProviderNames reports the names that ProviderAssignment built regex from,
// or nil if it did not build regex, so tests can probe a rule's scopes.
func ProviderNames(regex string) []string {
	return providerNames[regex]
}

// URLQueryParam matches a credential passed as a URL query parameter on one of
// domains, or a subdomain of one. Domains and params are literals. The host
// is case-insensitive; parameter names are case-sensitive. pattern is the
// secret and the only capture; a leading (?i) applies to the secret alone.
// It must not match "\", "&", or ";", which end the secret. within is the
// maximum number of characters (port, path, earlier parameters) between the
// domain and the "?" or ampersand that introduces the parameter.
func URLQueryParam(domains, params []string, pattern string, within int) string {
	if hasBlank(domains) || hasBlank(params) || pattern == "" {
		panic("rulebuilder.URLQueryParam: domains, params, and pattern must be non-empty")
	}
	if within < 0 || within > 1000 { // 1000 is the regexp repeat limit
		panic("rulebuilder.URLQueryParam: within must be between 0 and 1000")
	}
	return urlQueryParamRegex(domains, params, pattern, within)
}

// Subdomain matches a hostname under one of domains, such as
// example.us.auth0.com for auth0.com. Domains are case-insensitive literals
// and never match without a subdomain. The hostname is the only capture: it
// excludes the scheme, port, and path, so expressions must add "https://"
// themselves. Hostnames are not secrets, so set SkipReport on the rule, and
// use FilterExpr for provider-specific limits on the subdomain.
//
// Known limits:
//   - A hostname directly after a lone "\" or "%", as in
//     DOMAIN\acme.auth0.com, does not match.
//   - "\n", "\r", and "\t" are always read as escapes, so \nacme.auth0.com
//     captures acme.auth0.com even if the text means a backslash and "nacme".
//   - Other encodings are not decoded. Quoted-printable =3Dacme.auth0.com
//     captures 3Dacme.auth0.com.
//   - Of two bare hostnames separated by a single character other than a
//     newline, as in a.auth0.com,b.auth0.com, only the first matches.
func Subdomain(domains ...string) string {
	if hasBlank(domains) {
		panic("rulebuilder.Subdomain: domains must be non-empty")
	}
	return subdomainRegex(domains)
}

const (
	// case insensitive prefix
	caseInsensitive = `(?i)`

	// identifier prefix (just an ignore group)
	identifierCaseInsensitivePrefix = `(?i:`
	identifierCaseInsensitiveSuffix = `)`
	identifierPrefix                = `(?:`
	identifierTail                  = `(?:[ \t\w.-]{0,20})`
	assignmentQuotes                = `[\s'"]{0,3}`
	identifierSuffix                = `)` + identifierTail + assignmentQuotes

	// commonly used assignment operators or function call
	//language=regexp
	operator = `(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)`

	// boundaries for the secret
	secretPrefixUnique = `\b(`
	// PythonBytesPrefix matches Python (and Rust) byte string literal prefixes
	// (b, rb, br in any case). PythonBytesQuote requires an opening quote so
	// unquoted secrets starting with "b" or "br" are never truncated, and uses
	// {3} instead of triple single quotes so generated TOML literal strings stay valid.
	PythonBytesPrefix = `(?i:r?b|br)`
	PythonBytesQuote  = PythonBytesPrefix + `(?:"{3}|'{3}|["'])`
	SecretPadding     = `(?:[\s=]{0,5}` + PythonBytesQuote + `|[\x60'"\s=]{0,5})`
	secretPrefix      = SecretPadding + `(`

	// A secret ends at a quote, whitespace, a closer, a NUL (as strings in
	// binaries do), an escaped newline, or the end of the text.
	secretTerminator = `\\?['"\x60]|[\s;)\x00]|\\[nr]|$`
	secretSuffix     = `)(?:` + secretTerminator + `)`
	// A distinctive token also ends at a query or user-info delimiter, a
	// comment, a list or flow-map separator, a pipe, a closing bracket, or the
	// start of a closing tag. ">" is left out so <placeholder> values do not
	// match; "/", ".", "%", ":", and "=" can occur inside tokens.
	tokenSecretSuffix = `)(?:` + secretTerminator + `|[&@#,|\]}<])`
	// A query value also ends at "&", "#", "%" (a percent-encoded delimiter),
	// trailing punctuation, or a closing bracket.
	// Assume that secrets in query values contain no "\", "&", ";", or "%",
	// so a single "\", "&", or "%" also covers "&amp;", "\u0026", and "%26".
	querySecretSuffix = `)(?:` + secretTerminator + `|[&#\\%.,/<>\]}])`

	// query domain boundaries. The character before the domain ends the previous
	// hostname label, so notgoogle.com and foo-google.com do not match.
	// The host is case-insensitive.
	queryDomainPrefix = `(?:^|[^A-Za-z0-9-])(?i:`
	// The character after the domain is "?", or ":", "/", "?", "\" (a JSON
	// escape) starting a port or path, so google.com.example.io does not match.
	// The gap never crosses whitespace, quotes, or into the fragment.
	queryGapPrefix = `)(?:\?|[:/?\\][^\s"'<>#]{0,`
	// The parameter follows "?" or "&", including "&amp;" (HTML) and
	// "\u0026" (JSON written by Go's encoding/json).
	queryGapSuffix   = `}(?:\?|&(?:amp;)?|\\u0026))(?:`
	queryParamSuffix = `)=(`

	// A hostname starts at a line start or after a character that cannot
	// belong to one, so a match is never the tail of a longer name. "\" and
	// "%" only count as part of a whole escape, such as "\n", "\u003d", "%2F",
	// or the double-encoded "%252F". Otherwise the rest of the escape would be
	// read as part of the hostname.
	hostnamePrefix = `(?i)(?:(?m:^)|\\(?:[nrt]|u[0-9a-f]{4})|%(?:25)*[0-9][0-9a-f]|[^a-z0-9_.%\\-])(`
	// A DNS label. Underscores are not valid in RFC 1123 hostnames, but DNS
	// allows them and some providers use them.
	hostnameLabel = `[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?`
	// A hostname may end with the root dot. Another label or "@" after it
	// means that the URL points to a different host.
	hostnameSuffix = `))\.?(?:[^a-z0-9_.@-]|(?m:$))`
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
	sb.WriteString(tokenSecretSuffix)
	return sb.String()
}

func urlQueryParamRegex(domains, params []string, secretRegex string, within int) string {
	var sb strings.Builder
	sb.WriteString(queryDomainPrefix)
	writeLiterals(&sb, domains)
	sb.WriteString(queryGapPrefix)
	sb.WriteString(strconv.Itoa(within))
	sb.WriteString(queryGapSuffix)
	writeLiterals(&sb, params)
	sb.WriteString(queryParamSuffix)
	sb.WriteString(secretRegex)
	sb.WriteString(querySecretSuffix)
	return sb.String()
}

func subdomainRegex(domains []string) string {
	var sb strings.Builder
	sb.WriteString(hostnamePrefix)
	sb.WriteString(`(?:` + hostnameLabel + `\.)+(?:`)
	writeLiterals(&sb, domains)
	sb.WriteString(hostnameSuffix)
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
