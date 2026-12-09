package exprruntime

import (
	"strings"
)

const (
	scopeFilterMaxLines = 64
	scopeFilterMaxBytes = 4096
	scopeFilterMaxDepth = 3
)

// ownerSuffixes are standard SDK client/config suffixes allowed on an owner
// identifier (e.g. DeepgramClient, TelegramBot, AlgoliaSearch).
var scopeOwnerSuffixes = map[string]struct{}{
	"client": {}, "sdk": {}, "api": {}, "apiclient": {}, "config": {},
	"configuration": {}, "options": {}, "opts": {}, "clientoptions": {},
	"clientconfig": {}, "auth": {}, "credentials": {}, "creds": {},
	"service": {}, "provider": {}, "session": {}, "connection": {},
	"conn": {}, "app": {}, "bot": {}, "settings": {}, "params": {},
	"v1": {}, "v2": {}, "v3": {}, "rest": {}, "restclient": {},
	"http": {}, "httpclient": {}, "cloud": {}, "cloudclient": {},
	"search": {}, "admin": {}, "async": {}, "asyncclient": {},
	"sync": {}, "syncclient": {},
}

// scopeOwnerMembers are dotted/scoped constructor or config members allowed
// after an owner namespace (e.g. deepgram.NewClient, cloudinary.config, telegram.Bot).
var scopeOwnerMembers = map[string]struct{}{
	"client": {}, "asyncclient": {}, "syncclient": {}, "restclient": {},
	"apiclient": {}, "new": {}, "newclient": {}, "create": {},
	"createclient": {}, "init": {}, "initialize": {}, "connect": {},
	"configure": {}, "config": {}, "configuration": {}, "options": {},
	"opts": {}, "clientoptions": {}, "clientconfig": {}, "auth": {},
	"credentials": {}, "creds": {}, "session": {}, "sdk": {}, "api": {},
	"app": {}, "bot": {}, "service": {}, "setup": {}, "fromconfig": {},
	"withconfig": {}, "builder": {}, "v1": {}, "v2": {}, "v3": {},
}

// scopeGenericContainers are neutral wrapper/sub-container names that preserve
// the enclosing provider owner across nesting levels.
var scopeGenericContainers = map[string]struct{}{
	"auth": {}, "authentication": {}, "credentials": {}, "credential": {},
	"creds": {}, "config": {}, "configuration": {}, "options": {}, "opts": {},
	"clientoptions": {}, "clientconfig": {}, "settings": {}, "params": {},
	"parameters": {}, "secrets": {}, "secret": {}, "client": {}, "api": {},
	"dict": {}, "map": {}, "object": {}, "headers": {},
}

// scopeGenericFactories are generic client factory function names allowed on
// the RHS of an owner variable assignment (const deepgram = createClient(...)).
var scopeGenericFactories = map[string]struct{}{
	"client": {}, "newclient": {}, "createclient": {}, "initclient": {},
	"makeclient": {}, "buildclient": {}, "getclient": {}, "connect": {},
	"configure": {}, "config": {}, "options": {}, "clientoptions": {},
	"clientconfig": {}, "sdk": {}, "createsdk": {}, "newsdk": {},
	"apiclient": {}, "newapiclient": {}, "createapiclient": {},
}

var scopeHCLBlockTypes = map[string]struct{}{
	"provider": {}, "resource": {}, "data": {}, "module": {}, "service": {},
}

// inScope reports whether finding is either a direct provider-named assignment
// (Branch 1) or a secondary-anchor field assignment sitting inside a structured
// call/brace/YAML/TOML/HCL scope owned by one of owners (Branch 2).
func inScope(finding map[string]any, owners any) bool {
	ownerList := toStringSlice(owners)
	if len(ownerList) == 0 || finding == nil {
		return false
	}
	raw, _ := finding["fragment_raw"].(string)
	match, _ := finding["match"].(string)
	secret, _ := finding["secret"].(string)
	matchStart, _ := finding["match_start_idx"].(int)

	// Slice the LHS (text before the captured secret) inside match.
	secretInMatch := len(match)
	if secret != "" {
		if idx := strings.LastIndex(match, secret); idx >= 0 {
			secretInMatch = idx
		}
	}
	lhs := match[:secretInMatch]

	// Fast path 1: direct single-assignment LHS naming one of owners
	// (e.g. deepgram_api_key = "...", deepgramToken: "...", aivenv1 <tok>).
	// Scoped matches containing delimiters/nested assignments (e.g.
	// DeepgramClient(api_key=...) or deepgram:\n  api_key: ...) fall through
	// to structural scope verification below.
	if isDirectProviderLHS(lhs, ownerList) {
		return true
	}

	if raw == "" || matchStart < 0 || matchStart > len(raw) {
		return false
	}

	// Resolve the start of the secondary-anchor field immediately preceding
	// the secret value (works for both provider-first and field-first matches).
	secretPos := matchStart + secretInMatch
	if secretPos > len(raw) {
		return false
	}
	fieldStart, isXMLTag, ok := locateSecondaryFieldStart(raw, matchStart, secretPos)
	if !ok {
		return false
	}

	// Reject partial identifiers like `other_api_key`, `other-api-key`, `other.api_key`.
	if !isXMLTag && fieldStart > 0 && isScopeFieldByte(raw[fieldStart-1]) {
		return false
	}

	// Normalize owners into canonical lowercase forms once.
	var canonOwners [8]string
	nOwners := 0
	var extraOwners []string
	var buf [64]byte
	for _, o := range ownerList {
		c, ok := scopeCanonicalIdent(o, buf[:])
		if !ok {
			continue
		}
		cs := string(c)
		if nOwners < len(canonOwners) {
			canonOwners[nOwners] = cs
			nOwners++
		} else {
			extraOwners = append(extraOwners, cs)
		}
	}
	if nOwners == 0 {
		return false
	}
	ownerSlice := canonOwners[:nOwners]
	if len(extraOwners) > 0 {
		ownerSlice = append(append([]string(nil), ownerSlice...), extraOwners...)
	}

	// 0. XML elements (<deepgram><api_key>...</api_key></deepgram>) and
	// multi-attribute XML opening tags (<deepgram model="nova" api_key="..."/>).
	if isXMLTag {
		return checkEnclosingXMLElementScope(raw, fieldStart, ownerSlice)
	}
	if matched, decided := checkEnclosingXMLAttrTag(raw, fieldStart, ownerSlice); decided {
		return matched
	}

	matchLineStart := strings.LastIndexByte(raw[:fieldStart], '\n') + 1
	matchCommented := isScopePosCommented(raw, matchLineStart, fieldStart)

	// 1. Check enclosing (...) / {...} / [...] delimiters by scanning backward
	// line-by-line (each line scanned forward so quotes, escapes, and comments
	// are exact).
	if matched, decided := checkEnclosingDelimitedScope(raw, fieldStart, matchLineStart, matchCommented, ownerSlice); decided {
		return matched
	}

	// If the match itself is inside a comment and wasn't inside a same-line
	// call/brace, never attribute it to a YAML/TOML block above.
	if matchCommented {
		return false
	}

	// 2. Check enclosing TOML/INI [section] header above matchLineStart.
	if matched, decided := checkEnclosingSectionScope(raw, matchLineStart, ownerSlice); decided {
		return matched
	}

	// 3. Check enclosing YAML parent mapping by indentation above matchLineStart.
	return checkEnclosingYAMLScope(raw, fieldStart, matchLineStart, ownerSlice)
}

// isDirectProviderLHS reports whether lhs (the match prefix before the secret)
// is a direct provider-named assignment rather than a multi-token scoped block.
func isDirectProviderLHS(lhs string, ownerList []string) bool {
	if lhs == "" {
		return false
	}
	lowerLHS := strings.ToLower(lhs)
	hasOwner := false
	for _, owner := range ownerList {
		if owner != "" && strings.Contains(lowerLHS, strings.ToLower(owner)) {
			hasOwner = true
			break
		}
	}
	if !hasOwner {
		return false
	}
	// Any container/statement/comment delimiter means this is not a flat direct assignment.
	for i := 0; i < len(lhs); i++ {
		switch lhs[i] {
		case '(', ')', '{', '}', '[', ']', ';', '#':
			return false
		case '/':
			if i+1 < len(lhs) && lhs[i+1] == '/' {
				return false
			}
		}
	}
	// Find the first assignment operator in lhs.
	opStart, opEnd := -1, -1
	for i := 0; i < len(lhs); i++ {
		switch lhs[i] {
		case '=', '>', ',':
			opStart, opEnd = i, i+1
			if lhs[i] == '=' && i+1 < len(lhs) && lhs[i+1] == '>' {
				opEnd = i + 2
			}
		case ':':
			opStart, opEnd = i, i+1
			for opEnd < len(lhs) && lhs[opEnd] == ':' {
				opEnd++
			}
			if opEnd < len(lhs) && lhs[opEnd] == '=' {
				opEnd++
			}
		case '|':
			if i+1 < len(lhs) && lhs[i+1] == '|' {
				opStart, opEnd = i, i+2
			}
		case '?':
			if i+1 < len(lhs) && lhs[i+1] == '=' {
				opStart, opEnd = i, i+2
			}
		}
		if opStart >= 0 {
			break
		}
	}
	if opStart < 0 {
		// Operator-less direct match (e.g. "Authorization: aivenv1 <token>").
		return len(lhs) <= 48 && !strings.ContainsAny(lhs, "\r\n")
	}
	// Reject multiline or quoted-value content before the operator when another
	// identifier follows (e.g. `<other model="deepgram" api_key="..."/>`).
	if sep := strings.IndexAny(lhs[:opStart], "\r\n\"'`"); sep >= 0 {
		for i := sep + 1; i < opStart; i++ {
			b := lhs[i]
			if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
				return false
			}
		}
	}
	// After the operator, only short value-prefix punctuation/whitespace may appear
	// (no nested secondary field name like `deepgram:\n  api_key: "`).
	after := lhs[opEnd:]
	if len(after) > 8 {
		return false
	}
	for i := 0; i < len(after); i++ {
		switch after[i] {
		case ' ', '\t', '\r', '\n', '"', '\'', '`', '=', '\\':
		default:
			return false
		}
	}
	return true
}

// locateSecondaryFieldStart walks backward from secretPos (the start of the
// captured secret in raw) over the secondary-field assignment operator and
// field name, returning the start index of the field (or '<' for an XML element
// tag like <api_key>...</api_key>) and whether it is an XML opening tag.
func locateSecondaryFieldStart(raw string, matchStart, secretPos int) (int, bool, bool) {
	p := secretPos - 1
	// Optional opening quote (with optional escape backslash).
	sawQuote := false
	if p >= matchStart && (raw[p] == '"' || raw[p] == '\'' || raw[p] == '`') {
		sawQuote = true
		p--
		if p >= matchStart && raw[p] == '\\' {
			p--
		}
	}
	// Whitespace after operator (allow newlines only when unquoted for XML `<api_key>\n  val`).
	for p >= matchStart {
		b := raw[p]
		if b == ' ' || b == '\t' || (!sawQuote && (b == '\n' || b == '\r')) {
			p--
			continue
		}
		break
	}
	if p < matchStart {
		return 0, false, false
	}
	// Assignment operator: =>, :=, =, :, or XML opening tag '>' (reject ==).
	isXMLOp := false
	switch raw[p] {
	case '=':
		if p > matchStart && raw[p-1] == '=' {
			return 0, false, false
		}
		if p > matchStart && raw[p-1] == ':' {
			p -= 2
		} else {
			p--
		}
	case '>':
		if p > matchStart && raw[p-1] == '=' {
			p -= 2
		} else if !sawQuote {
			isXMLOp = true
			p--
		} else {
			return 0, false, false
		}
	case ':':
		p--
	default:
		return 0, false, false
	}
	// Horizontal whitespace before operator.
	for p >= matchStart && (raw[p] == ' ' || raw[p] == '\t') {
		p--
	}
	if isXMLOp {
		if p < matchStart || !isScopeIdentByte(raw[p]) {
			return 0, false, false
		}
		for p >= matchStart && isScopeFieldByte(raw[p]) {
			p--
		}
		// Require '<' (or '<ns:') immediately preceding the XML field tag name.
		if p >= 0 && raw[p] == '<' {
			return p, true, true
		}
		if p >= 1 && raw[p] == ':' {
			q := p - 1
			for q >= 0 && isScopeFieldByte(raw[q]) {
				q--
			}
			if q >= 0 && q < p-1 && raw[q] == '<' {
				return q, true, true
			}
		}
		return 0, false, false
	}
	// Optional closing quote around key name (e.g. "api_key": "..." or 'api_key' => '...').
	if p >= matchStart && (raw[p] == '"' || raw[p] == '\'' || raw[p] == '`') {
		p--
		if p >= matchStart && raw[p] == '\\' {
			p--
		}
	}
	if p < matchStart || !isScopeIdentByte(raw[p]) {
		return 0, false, false
	}
	for p >= matchStart && isScopeFieldByte(raw[p]) {
		p--
	}
	return p + 1, false, true
}

type scopeDelim struct {
	pos int
	ch  byte
}

// checkEnclosingDelimitedScope walks backward line-by-line from matchStart to
// find the innermost unmatched '(' or '{'. Returns (matched, true) when an
// enclosing call/brace scope is found (either matching or rejecting ownership),
// or (false, false) when matchStart is not inside any '(' or '{'.
func checkEnclosingDelimitedScope(raw string, matchStart, matchLineStart int, matchCommented bool, owners []string) (bool, bool) {
	limitStart := max(0, matchStart-scopeFilterMaxBytes)
	lineEnd := matchStart
	lineStart := matchLineStart
	linesScanned := 0

	parenDepth := 0   // unmatched ')' seen so far going backward
	braceDepth := 0   // unmatched '}' seen so far going backward
	bracketDepth := 0 // unmatched ']' seen so far going backward
	genericDepth := 0

	var delims []scopeDelim

	for linesScanned < scopeFilterMaxLines {
		// Scan [lineStart, lineEnd) forward so strings and comments are exact.
		delims = scanLineDelimiters(raw, lineStart, lineEnd, matchCommented && lineStart == matchLineStart, delims[:0])

		for idx := len(delims) - 1; idx >= 0; idx-- {
			d := delims[idx]
			switch d.ch {
			case ')':
				parenDepth++
			case '}':
				braceDepth++
			case ']':
				bracketDepth++
			case '(':
				if parenDepth > 0 {
					parenDepth--
					continue
				}
				// Unmatched opening '(' encloses matchStart!
				if !matchCommented && isScopePosCommented(raw, lineStart, d.pos) {
					return false, true
				}
				if matchesDelimitedOpener(raw, lineStart, d.pos, '(', owners) {
					return true, true
				}
				if genericDepth < scopeFilterMaxDepth && isGenericDelimitedContainer(raw, lineStart, d.pos, '(') {
					genericDepth++
					continue
				}
				return false, true

			case '{':
				if braceDepth > 0 {
					braceDepth--
					continue
				}
				// Unmatched opening '{' encloses matchStart!
				if !matchCommented && isScopePosCommented(raw, lineStart, d.pos) {
					return false, true
				}
				if matchesDelimitedOpener(raw, lineStart, d.pos, '{', owners) {
					return true, true
				}
				if genericDepth < scopeFilterMaxDepth && isGenericDelimitedContainer(raw, lineStart, d.pos, '{') {
					genericDepth++
					continue
				}
				return false, true

			case '[':
				if bracketDepth > 0 {
					bracketDepth--
					continue
				}
				// Unmatched opening '[' encloses matchStart (e.g. JSON array
				// `"deepgram": [{...}]` or PHP `$deepgram = ['api_key' => ...]`).
				if !matchCommented && isScopePosCommented(raw, lineStart, d.pos) {
					return false, true
				}
				if matchesDelimitedOpener(raw, lineStart, d.pos, '[', owners) {
					return true, true
				}
				if genericDepth < scopeFilterMaxDepth && isGenericDelimitedContainer(raw, lineStart, d.pos, '[') {
					genericDepth++
					continue
				}
				return false, true
			}
		}

		// A commented match only checks the same line.
		if matchCommented || lineStart <= limitStart || lineStart == 0 {
			break
		}
		linesScanned++
		lineEnd = lineStart - 1 // before '\n'
		prevNL := strings.LastIndexByte(raw[:lineEnd], '\n')
		lineStart = prevNL + 1
	}
	return false, false
}

// scanLineDelimiters scans raw[start:end] forward and appends bare '(', ')',
// '{', '}' tokens outside quotes and comments. When allowCommented is true
// (for a match inside a single-line comment like `# DeepgramClient(api_key=...)`),
// delimiters after the comment marker are included.
func scanLineDelimiters(raw string, start, end int, allowCommented bool, out []scopeDelim) []scopeDelim {
	var quote byte
	for i := start; i < end; i++ {
		b := raw[i]
		if quote != 0 {
			if b == '\\' && quote != '`' && i+1 < end {
				i++
				continue
			}
			if b == quote {
				quote = 0
			}
			continue
		}
		switch b {
		case '"', '\'', '`':
			quote = b
		case '#':
			if !allowCommented {
				return out
			}
		case '/':
			if i+1 < end && raw[i+1] == '/' {
				if !allowCommented {
					return out
				}
				i++
			}
		case '(', ')', '{', '}', '[', ']':
			out = append(out, scopeDelim{pos: i, ch: b})
		}
	}
	return out
}

// matchesDelimitedOpener inspects the tokens immediately preceding '(' or '{'
// at openPos and reports whether they form a valid provider scope opener for
// any owner in owners.
func matchesDelimitedOpener(raw string, lineStart, openPos int, openChar byte, owners []string) bool {
	var buf [64]byte
	p := openPos - 1
	for p >= lineStart && (raw[p] == ' ' || raw[p] == '\t') {
		p--
	}
	if p < lineStart {
		return false
	}

	// Optional TypeScript/Go generic type arguments `<...>`.
	if raw[p] == '>' {
		depth := 0
		for p >= lineStart {
			if raw[p] == '>' {
				depth++
			} else if raw[p] == '<' {
				depth--
				if depth == 0 {
					p--
					break
				}
			}
			p--
		}
		for p >= lineStart && (raw[p] == ' ' || raw[p] == '\t') {
			p--
		}
		if p < lineStart {
			return false
		}
	}

	// Case 1: Keyed brace/bracket container: `deepgram: {`, `"deepgram": [`, `deepgram = [`, `$deepgram = [`.
	if (openChar == '{' || openChar == '[') && (raw[p] == ':' || raw[p] == '=' || raw[p] == '>') {
		if raw[p] == '=' && p > lineStart && raw[p-1] == '=' {
			return false // equality comparison `== {`
		}
		if raw[p] == '>' && p > lineStart && raw[p-1] == '=' {
			p -= 2
		} else if raw[p] == '=' && p > lineStart && raw[p-1] == ':' {
			p -= 2
		} else {
			p--
		}
		for p >= lineStart && (raw[p] == ' ' || raw[p] == '\t') {
			p--
		}
		if p < lineStart {
			return false
		}
		quoted := false
		if raw[p] == '"' || raw[p] == '\'' {
			quoted = true
			p--
		}
		nameEnd := p + 1
		for p >= lineStart && isScopeIdentOrHyphen(raw[p]) {
			p--
		}
		nameStart := p + 1
		if nameStart >= nameEnd {
			return false
		}
		if quoted {
			if p < lineStart || (raw[p] != '"' && raw[p] != '\'') {
				return false
			}
		} else if p >= lineStart && isScopeIdentByte(raw[p]) {
			return false
		}
		return matchOwnerToken(raw[nameStart:nameEnd], owners, !quoted, buf[:])
	}

	// Case 2: HCL block `provider "deepgram" {` or `resource "deepgram" "main" {`.
	if openChar == '{' && raw[p] == '"' {
		return matchesHCLBlockBeforeBrace(raw, lineStart, p, owners, buf[:])
	}

	// Case 3: Call or struct literal:
	// - `DeepgramClient(`, `DeepgramConfig{`, `new Deepgram(`
	// - `deepgram.NewClient(`, `cloudinary.config(`, `telegram.Bot(`
	// - `const deepgram = createClient(`, `deepgram := NewClient{`
	if !isScopeIdentByte(raw[p]) {
		return false
	}

	// Read the trailing identifier segment right before '(' or '{'.
	segEnd := p + 1
	for p >= lineStart && isScopeIdentByte(raw[p]) {
		p--
	}
	segStart := p + 1
	seg := raw[segStart:segEnd]

	// 3a. Direct owner (optionally with SDK suffix): `Deepgram(`, `DeepgramClient(`, `DeepgramConfig{`.
	if matchOwnerToken(seg, owners, true, buf[:]) {
		return true
	}

	// 3b. Namespace member chain: `deepgram.NewClient(`, `deepgram::Client(`, `deepgram.v1.Client(`.
	if canon, ok := scopeCanonicalIdent(seg, buf[:]); ok {
		if _, isMember := scopeOwnerMembers[string(canon)]; isMember {
			cur := segStart - 1
			for cur >= lineStart {
				if raw[cur] == '.' {
					cur--
				} else if raw[cur] == ':' && cur > lineStart && raw[cur-1] == ':' {
					cur -= 2
				} else {
					break
				}
				mEnd := cur + 1
				for cur >= lineStart && isScopeIdentByte(raw[cur]) {
					cur--
				}
				mStart := cur + 1
				if mStart >= mEnd {
					break
				}
				if matchOwnerToken(raw[mStart:mEnd], owners, true, buf[:]) {
					return true
				}
				mc, ok := scopeCanonicalIdent(raw[mStart:mEnd], buf[:])
				if !ok {
					break
				}
				if _, ok := scopeOwnerMembers[string(mc)]; !ok {
					break
				}
			}
		}

		// 3c. RHS generic factory call: `const deepgram = createClient(`, `deepgram := new Client(`.
		if _, isFactory := scopeGenericFactories[string(canon)]; isFactory {
			return matchesLHSAssignOwner(raw, lineStart, segStart, owners, buf[:])
		}
	}

	return false
}

func matchesHCLBlockBeforeBrace(raw string, lineStart, closeQuote int, owners []string, buf []byte) bool {
	// Parse up to 2 quoted labels working backward from closeQuote.
	labels := make([]string, 0, 2)
	p := closeQuote
	for len(labels) < 2 && p >= lineStart && raw[p] == '"' {
		qStart := p - 1
		for qStart >= lineStart && raw[qStart] != '"' {
			qStart--
		}
		if qStart < lineStart {
			return false
		}
		labels = append(labels, raw[qStart+1:p])
		p = qStart - 1
		for p >= lineStart && (raw[p] == ' ' || raw[p] == '\t') {
			p--
		}
	}
	if len(labels) == 0 || p < lineStart || !isScopeIdentByte(raw[p]) {
		return false
	}
	kwEnd := p + 1
	for p >= lineStart && isScopeIdentByte(raw[p]) {
		p--
	}
	kwStart := p + 1
	// Must be at start of line (rejects `if name == "deepgram" {`).
	for q := lineStart; q < kwStart; q++ {
		if raw[q] != ' ' && raw[q] != '\t' {
			return false
		}
	}
	kwCanon, ok := scopeCanonicalIdent(raw[kwStart:kwEnd], buf)
	if !ok {
		return false
	}
	if _, allowed := scopeHCLBlockTypes[string(kwCanon)]; !allowed {
		return false
	}
	// First label in source order is labels[len(labels)-1].
	return matchOwnerToken(labels[len(labels)-1], owners, false, buf)
}

func matchesLHSAssignOwner(raw string, lineStart, factoryStart int, owners []string, buf []byte) bool {
	p := factoryStart - 1
	// Skip optional qualified prefix (`sdk.createClient`), `&`, or `new `.
	for p >= lineStart {
		if raw[p] == '.' || raw[p] == ':' || isScopeIdentByte(raw[p]) || raw[p] == '&' {
			p--
			continue
		}
		if raw[p] == ' ' || raw[p] == '\t' {
			// Check for `new ` before factory
			q := p
			for q >= lineStart && (raw[q] == ' ' || raw[q] == '\t') {
				q--
			}
			if q >= lineStart+2 && strings.EqualFold(raw[q-2:q+1], "new") && (q-2 == lineStart || !isScopeIdentByte(raw[q-3])) {
				p = q - 3
				continue
			}
			p = q
			break
		}
		break
	}
	if p < lineStart || raw[p] != '=' {
		return false
	}
	if p > lineStart && raw[p-1] == '=' {
		return false // `==`
	}
	if p > lineStart && raw[p-1] == ':' {
		p -= 2
	} else {
		p--
	}
	for p >= lineStart && (raw[p] == ' ' || raw[p] == '\t') {
		p--
	}
	if p < lineStart || !isScopeIdentByte(raw[p]) {
		return false
	}
	lhsEnd := p + 1
	for p >= lineStart && isScopeIdentByte(raw[p]) {
		p--
	}
	lhsStart := p + 1
	return matchOwnerToken(raw[lhsStart:lhsEnd], owners, true, buf)
}

func isGenericDelimitedContainer(raw string, lineStart, openPos int, openChar byte) bool {
	var buf [64]byte
	p := openPos - 1
	for p >= lineStart && (raw[p] == ' ' || raw[p] == '\t') {
		p--
	}
	if p < lineStart {
		return openChar == '{' || openChar == '['
	}
	// Anonymous `{` or `[` after `(`, `,`, `[`, or at start of indented line inside call/array.
	if (openChar == '{' || openChar == '[') && (raw[p] == '(' || raw[p] == ',' || raw[p] == '[') {
		return true
	}
	// Keyed generic container: `auth: {`, `"auth": [`, `auth = {`, `'auth' => [`.
	if (openChar == '{' || openChar == '[') && (raw[p] == ':' || raw[p] == '=' || raw[p] == '>') {
		if raw[p] == '>' && p > lineStart && raw[p-1] == '=' {
			p -= 2
		} else {
			p--
		}
		for p >= lineStart && (raw[p] == ' ' || raw[p] == '\t') {
			p--
		}
		if p >= lineStart && (raw[p] == '"' || raw[p] == '\'' || raw[p] == '`') {
			p--
		}
		nameEnd := p + 1
		for p >= lineStart && isScopeFieldByte(raw[p]) {
			p--
		}
		nameStart := p + 1
		if nameStart >= nameEnd {
			return false
		}
		canon, ok := scopeCanonicalIdent(raw[nameStart:nameEnd], buf[:])
		if !ok {
			return false
		}
		_, allowed := scopeGenericContainers[string(canon)]
		return allowed
	}
	// Generic wrapper call or struct literal: `ClientOptions(`, `deepgram.ClientOptions{`.
	if isScopeIdentByte(raw[p]) {
		nameEnd := p + 1
		for p >= lineStart && isScopeIdentByte(raw[p]) {
			p--
		}
		nameStart := p + 1
		canon, ok := scopeCanonicalIdent(raw[nameStart:nameEnd], buf[:])
		if !ok {
			return false
		}
		if _, allowed := scopeGenericContainers[string(canon)]; allowed {
			return true
		}
		_, allowed := scopeGenericFactories[string(canon)]
		return allowed
	}
	return false
}

// checkEnclosingSectionScope walks upward for a TOML/INI `[section]` header.
func checkEnclosingSectionScope(raw string, matchLineStart int, owners []string) (bool, bool) {
	if matchLineStart == 0 {
		return false, false
	}
	var buf [64]byte
	limitStart := max(0, matchLineStart-scopeFilterMaxBytes)
	lineEnd := matchLineStart - 1
	linesScanned := 0

	for lineEnd > limitStart && linesScanned < scopeFilterMaxLines {
		prevNL := strings.LastIndexByte(raw[:lineEnd], '\n')
		lineStart := prevNL + 1
		linesScanned++

		p := lineStart
		for p < lineEnd && (raw[p] == ' ' || raw[p] == '\t') {
			p++
		}
		if p == lineStart && p < lineEnd && raw[p] == '[' {
			line := strings.TrimRight(raw[p:lineEnd], " \t\r")
			if closeIdx := strings.LastIndexByte(line, ']'); closeIdx > 0 {
				after := strings.TrimSpace(line[closeIdx+1:])
				if after == "" || after[0] == '#' || after[0] == ';' {
					body := line[1:closeIdx]
					if strings.HasPrefix(body, "[") && strings.HasSuffix(body, "]") {
						body = body[1 : len(body)-1]
					}
					if body != "" && !strings.ContainsAny(body, ",=:") {
						return matchesSectionBody(body, owners, buf[:]), true
					}
				}
			}
		}

		if lineStart == 0 {
			break
		}
		lineEnd = lineStart - 1
	}
	return false, false
}

func matchesSectionBody(body string, owners []string, buf []byte) bool {
	parts := strings.Split(body, ".")
	if len(parts) == 0 {
		return false
	}
	last := strings.Trim(strings.TrimSpace(parts[len(parts)-1]), "\"'")
	if matchOwnerToken(last, owners, false, buf) {
		return true
	}
	// Allow one generic leaf sub-table such as [deepgram.auth] or [services.deepgram.credentials].
	if len(parts) >= 2 {
		if canon, ok := scopeCanonicalIdent(last, buf); ok {
			if _, generic := scopeGenericContainers[string(canon)]; generic {
				parent := strings.Trim(strings.TrimSpace(parts[len(parts)-2]), "\"'")
				return matchOwnerToken(parent, owners, false, buf)
			}
		}
	}
	return false
}

// checkEnclosingYAMLScope walks upward by indentation to find enclosing YAML
// parent keys, ascending through generic containers up to scopeFilterMaxDepth.
func checkEnclosingYAMLScope(raw string, matchStart, matchLineStart int, owners []string) bool {
	if matchLineStart == 0 {
		return false
	}
	var buf [64]byte

	// Determine effective indentation of the match line.
	p := matchLineStart
	for p < matchStart && (raw[p] == ' ' || raw[p] == '\t') {
		p++
	}
	if p < matchStart && raw[p] == '-' && p+1 < matchStart && (raw[p+1] == ' ' || raw[p+1] == '\t') {
		p++
		for p < matchStart && (raw[p] == ' ' || raw[p] == '\t') {
			p++
		}
	}
	curIndent := p - matchLineStart
	if curIndent == 0 {
		return false
	}

	limitStart := max(0, matchLineStart-scopeFilterMaxBytes)
	lineEnd := matchLineStart - 1
	linesScanned := 0
	genericDepth := 0

	for lineEnd > limitStart && linesScanned < scopeFilterMaxLines {
		prevNL := strings.LastIndexByte(raw[:lineEnd], '\n')
		lineStart := prevNL + 1
		linesScanned++

		q := lineStart
		for q < lineEnd && (raw[q] == ' ' || raw[q] == '\t') {
			q++
		}
		if q >= lineEnd || raw[q] == '#' || raw[q] == '\r' {
			if lineStart == 0 {
				break
			}
			lineEnd = lineStart - 1
			continue
		}

		// Handle YAML list item header `- deepgram:`.
		keyPos := q
		if raw[keyPos] == '-' && keyPos+1 < lineEnd && (raw[keyPos+1] == ' ' || raw[keyPos+1] == '\t') {
			keyPos++
			for keyPos < lineEnd && (raw[keyPos] == ' ' || raw[keyPos] == '\t') {
				keyPos++
			}
		}
		indent := keyPos - lineStart
		if indent < curIndent {
			key, ok := yamlParentKey(raw[keyPos:lineEnd])
			if !ok {
				return false
			}
			if matchOwnerToken(key, owners, false, buf[:]) {
				return true
			}
			if genericDepth < scopeFilterMaxDepth {
				if canon, ok := scopeCanonicalIdent(key, buf[:]); ok {
					if _, generic := scopeGenericContainers[string(canon)]; generic {
						genericDepth++
						curIndent = indent
						if curIndent == 0 || lineStart == 0 {
							return false
						}
						lineEnd = lineStart - 1
						continue
					}
				}
			}
			return false
		}

		if lineStart == 0 {
			break
		}
		lineEnd = lineStart - 1
	}
	return false
}

func yamlParentKey(trimmed string) (string, bool) {
	colon := strings.IndexByte(trimmed, ':')
	if colon <= 0 {
		return "", false
	}
	after := strings.TrimSpace(strings.TrimRight(trimmed[colon+1:], "\r"))
	if after != "" && after[0] != '#' {
		return "", false
	}
	key := strings.Trim(strings.TrimSpace(trimmed[:colon]), "\"'")
	if key == "" {
		return "", false
	}
	return key, true
}

// matchOwnerToken reports whether token matches one of canonical owners,
// optionally followed by an SDK suffix (e.g. DeepgramClient) when allowSuffix
// is true.
func matchOwnerToken(token string, canonOwners []string, allowSuffix bool, buf []byte) bool {
	canon, ok := scopeCanonicalIdent(token, buf)
	if !ok {
		return false
	}
	cs := string(canon)
	for _, owner := range canonOwners {
		if cs == owner {
			return true
		}
		if allowSuffix && len(cs) > len(owner) && strings.HasPrefix(cs, owner) {
			if _, ok := scopeOwnerSuffixes[cs[len(owner):]]; ok {
				return true
			}
		}
	}
	return false
}

func scopeCanonicalIdent(raw string, buf []byte) ([]byte, bool) {
	n := 0
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b == '_' || b == '-' || b == '.' {
			continue
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		} else if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')) {
			return nil, false
		}
		if n >= len(buf) {
			return nil, false
		}
		buf[n] = b
		n++
	}
	if n == 0 {
		return nil, false
	}
	return buf[:n], true
}

func isScopePosCommented(raw string, lineStart, pos int) bool {
	var quote byte
	for i := lineStart; i < pos; i++ {
		b := raw[i]
		if quote != 0 {
			if b == '\\' && quote != '`' && i+1 < pos {
				i++
				continue
			}
			if b == quote {
				quote = 0
			}
			continue
		}
		switch b {
		case '"', '\'', '`':
			quote = b
		case '#':
			return true
		case '/':
			if i+1 < pos && raw[i+1] == '/' {
				return true
			}
		}
	}
	return false
}

func isScopeIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isScopeIdentOrHyphen(b byte) bool {
	return isScopeIdentByte(b) || b == '-'
}

func isScopeFieldByte(b byte) bool {
	return isScopeIdentByte(b) || b == '-' || b == '.'
}

func isXMLTagStartByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isXMLTagNameByte(b byte) bool {
	return isScopeFieldByte(b) || b == ':'
}

func stripXMLNamespace(name string) string {
	if idx := strings.LastIndexByte(name, ':'); idx >= 0 && idx+1 < len(name) {
		return name[idx+1:]
	}
	return name
}

// checkEnclosingXMLAttrTag reports whether fieldStart (an attribute assignment
// such as api_key="...") sits inside an unclosed XML opening tag like
// `<deepgram model="nova" api_key="..."/>`.
func checkEnclosingXMLAttrTag(raw string, fieldStart int, owners []string) (bool, bool) {
	if fieldStart <= 1 {
		return false, false
	}
	start := max(0, fieldStart-512)
	if start > 0 {
		if nl := strings.IndexByte(raw[start:fieldStart], '\n'); nl >= 0 {
			start += nl + 1
		}
	}
	inTagOpen := -1
	var quote byte
	for i := start; i < fieldStart; i++ {
		b := raw[i]
		if quote != 0 {
			if b == quote {
				quote = 0
			}
			continue
		}
		if b == '<' {
			if strings.HasPrefix(raw[i:fieldStart], "<!--") {
				end := strings.Index(raw[i+4:fieldStart], "-->")
				if end < 0 {
					return false, false
				}
				i += 4 + end + 2
				inTagOpen = -1
				continue
			}
			if i+1 < fieldStart && isXMLTagStartByte(raw[i+1]) {
				inTagOpen = i
			} else {
				inTagOpen = -1
			}
			continue
		}
		if inTagOpen >= 0 {
			switch b {
			case '"', '\'':
				quote = b
			case '>', ';', '{', '}', '(', ')':
				inTagOpen = -1
			}
		}
	}
	if inTagOpen < 0 || quote != 0 {
		return false, false
	}
	nameStart := inTagOpen + 1
	nameEnd := nameStart
	for nameEnd < fieldStart && isXMLTagNameByte(raw[nameEnd]) {
		nameEnd++
	}
	// Require whitespace separating the XML tag name from its attributes.
	if nameEnd == nameStart || nameEnd >= fieldStart {
		return false, false
	}
	sep := raw[nameEnd]
	if sep != ' ' && sep != '\t' && sep != '\n' && sep != '\r' {
		return false, false
	}
	var buf [64]byte
	tagName := stripXMLNamespace(raw[nameStart:nameEnd])
	return matchOwnerToken(tagName, owners, true, buf[:]), true
}

// checkEnclosingXMLElementScope walks XML tags forward across the bounded
// window before tagStart (the '<' of `<api_key>...</api_key>`) to determine
// whether the innermost enclosing element belongs to one of owners (ascending
// through generic container tags like <auth>, <config>, <credentials>).
func checkEnclosingXMLElementScope(raw string, tagStart int, owners []string) bool {
	if tagStart <= 0 {
		return false
	}
	start := max(0, tagStart-scopeFilterMaxBytes)
	if start > 0 {
		if nl := strings.IndexByte(raw[start:tagStart], '\n'); nl >= 0 {
			start += nl + 1
		}
	}

	var stack []string
	var buf [64]byte

	for i := start; i < tagStart; i++ {
		if raw[i] != '<' {
			continue
		}
		rem := raw[i:tagStart]
		if strings.HasPrefix(rem, "<!--") {
			end := strings.Index(raw[i+4:tagStart], "-->")
			if end < 0 {
				return false // tagStart itself sits inside an unclosed XML comment
			}
			i += 4 + end + 2
			continue
		}
		if strings.HasPrefix(rem, "<![CDATA[") {
			end := strings.Index(raw[i+9:tagStart], "]]>")
			if end < 0 {
				return false
			}
			i += 9 + end + 2
			continue
		}
		if i+1 >= tagStart {
			break
		}
		next := raw[i+1]
		if next == '?' || next == '!' {
			end := strings.IndexByte(raw[i+2:tagStart], '>')
			if end < 0 {
				break
			}
			i += 2 + end
			continue
		}
		if next == '/' {
			// Closing tag `</name>`.
			nameStart := i + 2
			nameEnd := nameStart
			for nameEnd < tagStart && isXMLTagNameByte(raw[nameEnd]) {
				nameEnd++
			}
			closeGT := strings.IndexByte(raw[nameEnd:tagStart], '>')
			if closeGT < 0 {
				break
			}
			if nameEnd > nameStart && len(stack) > 0 {
				closeName := stripXMLNamespace(raw[nameStart:nameEnd])
				if c, ok := scopeCanonicalIdent(closeName, buf[:]); ok {
					closeCanon := string(c)
					// Unwind up to 4 entries to tolerate stray unclosed HTML-like void tags.
					minIdx := max(0, len(stack)-4)
					for k := len(stack) - 1; k >= minIdx; k-- {
						if sc, ok := scopeCanonicalIdent(stack[k], buf[:]); ok && string(sc) == closeCanon {
							stack = stack[:k]
							break
						}
					}
				}
			}
			i = nameEnd + closeGT
			continue
		}
		if !isXMLTagStartByte(next) {
			continue
		}
		// Opening or self-closing tag `<name ...>` / `<name .../>`.
		nameStart := i + 1
		nameEnd := nameStart
		for nameEnd < tagStart && isXMLTagNameByte(raw[nameEnd]) {
			nameEnd++
		}
		var quote byte
		gt := -1
		for j := nameEnd; j < tagStart; j++ {
			b := raw[j]
			if quote != 0 {
				if b == quote {
					quote = 0
				}
				continue
			}
			if b == '"' || b == '\'' {
				quote = b
				continue
			}
			if b == '>' {
				gt = j
				break
			}
		}
		if gt < 0 {
			break
		}
		// Check for self-closing `/>`.
		prev := gt - 1
		for prev >= nameEnd && (raw[prev] == ' ' || raw[prev] == '\t') {
			prev--
		}
		if prev < nameEnd || raw[prev] != '/' {
			stack = append(stack, stripXMLNamespace(raw[nameStart:nameEnd]))
		}
		i = gt
	}

	genericDepth := 0
	for k := len(stack) - 1; k >= 0; k-- {
		tag := stack[k]
		if matchOwnerToken(tag, owners, true, buf[:]) {
			return true
		}
		if genericDepth < scopeFilterMaxDepth {
			if canon, ok := scopeCanonicalIdent(tag, buf[:]); ok {
				if _, generic := scopeGenericContainers[string(canon)]; generic {
					genericDepth++
					continue
				}
			}
		}
		return false
	}
	return false
}
