package exprruntime

import (
	"strings"
)

// scopeNamingKeys are sibling key/attribute names in structured key/value
// records (Kubernetes env, Helm, Spring, .NET web.config, Hadoop, Vault, JSON).
var scopeNamingKeys = map[string]struct{}{
	"name": {}, "key": {}, "id": {}, "variable": {}, "var": {},
	"env": {}, "envvar": {}, "secretname": {}, "keyname": {},
	"property": {}, "param": {}, "setting": {}, "field": {},
}

// scopePrimaryValueFields are generic primary credential fields whose rule may
// match bare `<owner><value>...</value></owner>` or `{"owner": {"value": "..."}}`
// when no disambiguating sibling `name`/`key` is present.
var scopePrimaryValueFields = map[string]struct{}{
	"apikey": {}, "key": {}, "token": {}, "accesstoken": {},
	"apitoken": {}, "authtoken": {}, "bearertoken": {},
	"personaltoken": {}, "repotoken": {}, "sdkkey": {}, "writekey": {},
}

// isScopePosCommentedFull reports whether pos is inside a line/block comment on
// matchLineStart (`sameLineComment`) or inside an unclosed `/* ... */` block
// comment that began on an earlier line (`earlierBlockComment`).
func isScopePosCommentedFull(raw string, matchLineStart, pos int) (sameLineComment bool, earlierBlockComment bool) {
	if isScopePosCommented(raw, matchLineStart, pos) {
		return true, false
	}
	limitStart := max(0, pos-scopeFilterMaxBytes)
	window := raw[limitStart:pos]
	if !strings.Contains(window, "/*") && !strings.Contains(window, "*/") {
		return false, false
	}
	inBlock := false
	blockStartLine := -1
	curLine := 0
	var quote byte
	for i := limitStart; i < pos; i++ {
		b := raw[i]
		if b == '\n' {
			curLine++
			if quote == '"' || quote == '\'' {
				quote = 0
			}
			continue
		}
		if inBlock {
			if b == '*' && i+1 < pos && raw[i+1] == '/' {
				inBlock = false
				i++
			}
			continue
		}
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
			// Skip until end of line.
			for i+1 < pos && raw[i+1] != '\n' {
				i++
			}
		case '/':
			if i+1 < pos && raw[i+1] == '/' {
				for i+1 < pos && raw[i+1] != '\n' {
					i++
				}
			} else if i+1 < pos && raw[i+1] == '*' {
				inBlock = true
				blockStartLine = curLine
				i++
			}
		}
	}
	if !inBlock {
		return false, false
	}
	if blockStartLine == curLine {
		return true, false
	}
	return false, true
}

// checkEnclosingDelimitedScopeBlockAware scans [limitStart, matchStart) forward
// once, skipping strings, line comments, and multiline `/* ... */` block
// comments so commented openers like `/* DeepgramClient( */\napi_key="..."`
// never act as live scopes.
func checkEnclosingDelimitedScopeBlockAware(raw string, limitStart, matchStart int, owners []string) (bool, bool) {
	start := limitStart
	if start > 0 {
		if nl := strings.IndexByte(raw[start:matchStart], '\n'); nl >= 0 {
			start += nl + 1
		}
	}
	var delims []scopeDelim
	inBlock := false
	var quote byte
	for i := start; i < matchStart; i++ {
		b := raw[i]
		if b == '\n' {
			if quote == '"' || quote == '\'' {
				quote = 0
			}
			continue
		}
		if inBlock {
			if b == '*' && i+1 < matchStart && raw[i+1] == '/' {
				inBlock = false
				i++
			}
			continue
		}
		if quote != 0 {
			if b == '\\' && quote != '`' && i+1 < matchStart {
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
			for i+1 < matchStart && raw[i+1] != '\n' {
				i++
			}
		case '/':
			if i+1 < matchStart && raw[i+1] == '/' {
				for i+1 < matchStart && raw[i+1] != '\n' {
					i++
				}
			} else if i+1 < matchStart && raw[i+1] == '*' {
				inBlock = true
				i++
			}
		case '(', ')', '{', '}', '[', ']':
			delims = append(delims, scopeDelim{pos: i, ch: b})
		}
	}

	parenDepth, braceDepth, bracketDepth, genericDepth := 0, 0, 0, 0
	for idx := len(delims) - 1; idx >= 0; idx-- {
		d := delims[idx]
		lineStart := strings.LastIndexByte(raw[:d.pos], '\n') + 1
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
			if matchesDelimitedOpener(raw, lineStart, d.pos, '(', owners) {
				return true, true
			}
			if genericDepth < scopeFilterMaxDepth && isGenericDelimitedContainer(raw, lineStart, d.pos, '(', owners) {
				genericDepth++
				continue
			}
			return false, true
		case '{':
			if braceDepth > 0 {
				braceDepth--
				continue
			}
			if matchesDelimitedOpener(raw, lineStart, d.pos, '{', owners) {
				return true, true
			}
			if genericDepth < scopeFilterMaxDepth && isGenericDelimitedContainer(raw, lineStart, d.pos, '{', owners) {
				genericDepth++
				continue
			}
			return false, true
		case '[':
			if bracketDepth > 0 {
				bracketDepth--
				continue
			}
			if matchesDelimitedOpener(raw, lineStart, d.pos, '[', owners) {
				return true, true
			}
			if genericDepth < scopeFilterMaxDepth && isGenericDelimitedContainer(raw, lineStart, d.pos, '[', owners) {
				genericDepth++
				continue
			}
			return false, true
		}
	}
	return false, false
}

func isValueWrapperField(fieldName string, isXMLTag bool) bool {
	var buf [64]byte
	canon, ok := scopeCanonicalIdent(fieldName, buf[:])
	if !ok {
		return false
	}
	cs := string(canon)
	if cs == "value" || cs == "secretvalue" {
		return true
	}
	return isXMLTag && cs == "string"
}

func matchesFieldOnly(name string, canonFields []string) bool {
	if len(canonFields) == 0 {
		return false
	}
	var buf [64]byte
	canon, ok := scopeCanonicalIdent(name, buf[:])
	if !ok {
		return false
	}
	cs := string(canon)
	for _, f := range canonFields {
		if cs == f {
			return true
		}
	}
	return false
}

// splitScopeWords splits a compound key/path/identifier (such as
// `DEEPGRAM_API_KEY`, `deepgramApiKey`, `Deepgram:ApiKey`, or
// `/prod/deepgram/api_key`) into lowercase alphanumeric word tokens along
// punctuation and camelCase boundaries.
func splitScopeWords(name string, dst []string) []string {
	words := dst[:0]
	n := len(name)
	i := 0
	for i < n {
		for i < n && !isASCIIAlnum(name[i]) {
			i++
		}
		if i >= n {
			break
		}
		start := i
		i++
		for i < n && isASCIIAlnum(name[i]) {
			prev := name[i-1]
			cur := name[i]
			// Split on lowercase/digit -> uppercase (`deepgramApi` -> `deepgram`, `Api`)
			// or acronym -> CamelWord (`APIKey` -> `API`, `Key`).
			if isASCIIUpper(cur) {
				if isASCIILower(prev) || isASCIIDigit(prev) {
					break
				}
				if isASCIIUpper(prev) && i+1 < n && isASCIILower(name[i+1]) {
					break
				}
			}
			i++
		}
		words = append(words, strings.ToLower(name[start:i]))
	}
	return words
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isASCIIUpper(b byte) bool { return b >= 'A' && b <= 'Z' }
func isASCIILower(b byte) bool { return b >= 'a' && b <= 'z' }
func isASCIIDigit(b byte) bool { return b >= '0' && b <= '9' }

// matchWordSpanConcat reports whether a contiguous slice of words[i..j]
// concatenates to target, skipping any span overlapping [skipStart, skipEnd).
func matchWordSpanConcat(words []string, target string, skipStart, skipEnd int) (int, int, bool) {
	if target == "" {
		return 0, 0, false
	}
	for i := 0; i < len(words); i++ {
		if i >= skipStart && i < skipEnd {
			continue
		}
		if !strings.HasPrefix(target, words[i]) {
			continue
		}
		pos := len(words[i])
		if pos == len(target) {
			return i, i + 1, true
		}
		for j := i + 1; j < len(words); j++ {
			if j >= skipStart && j < skipEnd {
				break
			}
			w := words[j]
			if pos+len(w) > len(target) || target[pos:pos+len(w)] != w {
				break
			}
			pos += len(w)
			if pos == len(target) {
				return i, j + 1, true
			}
		}
	}
	return 0, 0, false
}

// matchesOwnerAndField reports whether a compound key/name such as
// `DEEPGRAM_API_KEY`, `deepgramApiKey`, `Deepgram:ApiKey`, or
// `/prod/deepgram/api_key` names both an owner in canonOwners and one of the
// rule's secondary fields in canonFields at word boundaries.
func matchesOwnerAndField(name string, canonOwners, canonFields []string) bool {
	var wordBuf [16]string
	words := splitScopeWords(name, wordBuf[:0])
	if len(words) == 0 {
		return false
	}
	var buf [64]byte

	// 1. Word-boundary owner + disjoint word-boundary field match.
	ownerStart, ownerEnd := -1, -1
	for _, owner := range canonOwners {
		if s, e, ok := matchWordSpanConcat(words, owner, -1, -1); ok {
			ownerStart, ownerEnd = s, e
			break
		}
	}
	if ownerStart < 0 {
		// Also accept a single compound owner word such as `DeepgramClient` in
		// `DEEPGRAMCLIENT_API_KEY`.
		for i, w := range words {
			if matchOwnerToken(w, canonOwners, true, buf[:]) {
				ownerStart, ownerEnd = i, i+1
				break
			}
		}
	}
	if ownerStart >= 0 {
		if len(canonFields) == 0 {
			return true
		}
		for _, field := range canonFields {
			if _, _, ok := matchWordSpanConcat(words, field, ownerStart, ownerEnd); ok {
				return true
			}
		}
		// Handle single-word suffix after owner (e.g. `DEEPGRAM_CLIENTAPIKEY` or
		// `DEEPGRAMAPIKEY` split into one word because of ALLCAPS).
	}

	// 2. Exact all-caps concatenation with no separators (e.g. `DEEPGRAMAPIKEY`,
	// `DEEPGRAMKEY`), requiring the word to equal owner+field or field+owner
	// exactly so `DEEPGRAMMONKEY` and `CHECKBOXTOKEN` stay rejected.
	if len(words) == 1 && len(canonFields) > 0 {
		w := words[0]
		for _, owner := range canonOwners {
			for _, field := range canonFields {
				if len(w) == len(owner)+len(field) {
					if (strings.HasPrefix(w, owner) && strings.HasSuffix(w, field)) ||
						(strings.HasPrefix(w, field) && strings.HasSuffix(w, owner)) {
						return true
					}
				}
			}
		}
	}
	return false
}

func allowsBareOwnerValue(canonFields []string) bool {
	if len(canonFields) == 0 {
		return true
	}
	for _, f := range canonFields {
		if _, ok := scopePrimaryValueFields[f]; ok {
			return true
		}
	}
	return false
}

// checkValueRecordScope validates generic value-wrapper fields (`value`,
// `secret_value`, XML `<value>`/`<string>`) across Apple .plist, XML elements
// and attributes, JSON/JS/HCL brace objects, and YAML key/value mappings.
func checkValueRecordScope(raw string, fieldStart int, fieldName string, isXMLTag bool, owners, fields []string) bool {
	var buf [64]byte
	canon, ok := scopeCanonicalIdent(fieldName, buf[:])
	if !ok {
		return false
	}
	if isXMLTag && string(canon) == "string" {
		return checkPlistKeyValue(raw, fieldStart, owners, fields)
	}
	if isXMLTag {
		return checkXMLValueElementScope(raw, fieldStart, owners, fields)
	}
	if matched, decided := checkXMLValueAttrScope(raw, fieldStart, owners, fields); decided {
		return matched
	}
	matchLineStart := strings.LastIndexByte(raw[:fieldStart], '\n') + 1
	matchCommented, matchInEarlierBlockComment := isScopePosCommentedFull(raw, matchLineStart, fieldStart)
	if matchInEarlierBlockComment || matchCommented {
		return false
	}
	if matched, decided := checkBraceValueRecordScope(raw, fieldStart, owners, fields); decided {
		return matched
	}
	return checkYAMLValueRecordScope(raw, fieldStart, matchLineStart, owners, fields)
}

// checkPlistKeyValue checks:
//   - Flat Apple .plist: `<key>DEEPGRAM_API_KEY</key>\n<string>...</string>`
//   - Nested Apple .plist `<dict>`: `<key>deepgram</key>\n<dict><key>api_key</key><string>...</string></dict>`
//   - Android/XML `<string name="api_key">...</string>` nested inside `<deepgram>`
func checkPlistKeyValue(raw string, stringTagStart int, owners, fields []string) bool {
	// 1. Check `<string name="api_key">...</string>` attributes when enclosed in an owner element.
	if gt := strings.IndexByte(raw[stringTagStart:], '>'); gt > 0 {
		rawTag := raw[stringTagStart : stringTagStart+gt+1]
		if attrVals := extractXMLNamingAttrs(rawTag); len(attrVals) > 0 {
			for _, v := range attrVals {
				if matchesOwnerAndField(v, owners, fields) {
					return true
				}
			}
			for _, v := range attrVals {
				if matchesFieldOnly(v, fields) && checkEnclosingXMLElementScope(raw, stringTagStart, owners) {
					return true
				}
			}
			return false
		}
	}

	// 2. Apple .plist immediately preceding `<key>...</key>`.
	keyText, keyOpenPos, ok := extractPrecedingPlistKey(raw, stringTagStart)
	if !ok {
		return false
	}
	if matchesOwnerAndField(keyText, owners, fields) {
		return true
	}
	if !matchesFieldOnly(keyText, fields) {
		return false
	}
	// Nested `<dict>` inside `<key>deepgram</key><dict>...</dict>` (allowing up
	// to scopeFilterMaxDepth generic `<dict>` wrappers like `auth`/`config`).
	stack, _, inComment := parseEnclosingXMLStack(raw, keyOpenPos)
	if inComment || len(stack) == 0 {
		return false
	}
	var buf [64]byte
	genericDepth := 0
	for k := len(stack) - 1; k >= 0; k-- {
		tag := strings.ToLower(stack[k].name)
		if tag != "dict" {
			return checkXMLStackBelongsToOwners(stack[:k+1], owners)
		}
		dictKey, _, ok := extractPrecedingPlistKey(raw, stack[k].openPos)
		if !ok {
			return false
		}
		if matchOwnerToken(dictKey, owners, true, buf[:]) {
			return true
		}
		if genericDepth < scopeFilterMaxDepth {
			if canon, ok := scopeCanonicalIdent(dictKey, buf[:]); ok {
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

func extractPrecedingPlistKey(raw string, pos int) (string, int, bool) {
	p := pos - 1
	for p >= 0 && (raw[p] == ' ' || raw[p] == '\t' || raw[p] == '\n' || raw[p] == '\r') {
		p--
	}
	// Require immediately preceding `</key>` (case-insensitive).
	if p < 5 || !strings.EqualFold(raw[p-5:p+1], "</key>") {
		return "", 0, false
	}
	closeStart := p - 5
	openLimit := max(0, closeStart-128)
	openIdx := strings.LastIndex(strings.ToLower(raw[openLimit:closeStart]), "<key>")
	if openIdx < 0 {
		return "", 0, false
	}
	keyText := strings.TrimSpace(raw[openLimit+openIdx+5 : closeStart])
	if keyText == "" || strings.ContainsAny(keyText, "<>\r\n") {
		return "", 0, false
	}
	return keyText, openLimit + openIdx, true
}

type xmlTagInfo struct {
	name    string
	openPos int
	rawTag  string
}

// parseEnclosingXMLStack scans [start, limitPos) forward and returns the stack
// of open XML elements plus all closed naming sibling element texts inside the
// innermost open element (e.g. `<name>`, `<key>`, `<id>`).
func parseEnclosingXMLStack(raw string, limitPos int) (stack []xmlTagInfo, namingSiblings []string, inComment bool) {
	start := max(0, limitPos-scopeFilterMaxBytes)
	if start > 0 {
		if nl := strings.IndexByte(raw[start:limitPos], '\n'); nl >= 0 {
			start += nl + 1
		}
	}
	var buf [64]byte
	// Track naming sibling texts at each depth so sibling `<id>` and `<name>`
	// inside `<property>` are all preserved and reset when the parent closes.
	var depthSiblings [][]string
	var openContentStart []int

	for i := start; i < limitPos; i++ {
		if raw[i] != '<' {
			continue
		}
		rem := raw[i:limitPos]
		if strings.HasPrefix(rem, "<!--") {
			end := strings.Index(raw[i+4:limitPos], "-->")
			if end < 0 {
				return nil, nil, true
			}
			i += 4 + end + 2
			continue
		}
		if strings.HasPrefix(rem, "<![CDATA[") {
			end := strings.Index(raw[i+9:limitPos], "]]>")
			if end < 0 {
				return nil, nil, true
			}
			i += 9 + end + 2
			continue
		}
		if i+1 >= limitPos {
			break
		}
		next := raw[i+1]
		if next == '?' || next == '!' {
			end := strings.IndexByte(raw[i+2:limitPos], '>')
			if end < 0 {
				break
			}
			i += 2 + end
			continue
		}
		if next == '/' {
			nameStart := i + 2
			nameEnd := nameStart
			for nameEnd < limitPos && isXMLTagNameByte(raw[nameEnd]) {
				nameEnd++
			}
			closeGT := strings.IndexByte(raw[nameEnd:limitPos], '>')
			if closeGT < 0 {
				break
			}
			if nameEnd > nameStart && len(stack) > 0 {
				closeName := stripXMLNamespace(raw[nameStart:nameEnd])
				if c, ok := scopeCanonicalIdent(closeName, buf[:]); ok {
					closeCanon := string(c)
					minIdx := max(0, len(stack)-4)
					for k := len(stack) - 1; k >= minIdx; k-- {
						if sc, ok := scopeCanonicalIdent(stack[k].name, buf[:]); ok && string(sc) == closeCanon {
							// If this closed tag is a naming sibling (e.g. `<name>deepgram_api_key</name>`),
							// record its inner text on the enclosing parent depth.
							if k > 0 {
								if _, isNaming := scopeNamingKeys[closeCanon]; isNaming {
									inner := strings.TrimSpace(raw[openContentStart[k]:i])
									if inner != "" && !strings.ContainsAny(inner, "<>\r\n") {
										depthSiblings[k-1] = append(depthSiblings[k-1], inner)
									}
								}
							}
							stack = stack[:k]
							depthSiblings = depthSiblings[:k]
							openContentStart = openContentStart[:k]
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
		nameStart := i + 1
		nameEnd := nameStart
		for nameEnd < limitPos && isXMLTagNameByte(raw[nameEnd]) {
			nameEnd++
		}
		var quote byte
		gt := -1
		for j := nameEnd; j < limitPos; j++ {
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
		prev := gt - 1
		for prev >= nameEnd && (raw[prev] == ' ' || raw[prev] == '\t') {
			prev--
		}
		if prev < nameEnd || raw[prev] != '/' {
			stack = append(stack, xmlTagInfo{
				name:    stripXMLNamespace(raw[nameStart:nameEnd]),
				openPos: i,
				rawTag:  raw[i : gt+1],
			})
			depthSiblings = append(depthSiblings, nil)
			openContentStart = append(openContentStart, gt+1)
		}
		i = gt
	}
	if len(depthSiblings) > 0 {
		namingSiblings = depthSiblings[len(depthSiblings)-1]
	}
	return stack, namingSiblings, false
}

// extractXMLNamingAttrs extracts all values of naming attributes (`key`, `name`,
// `id`, `variable`, etc.) from an XML opening tag string such as
// `<add id="1" key="DEEPGRAM_API_KEY" value="..." />`.
func extractXMLNamingAttrs(rawTag string) []string {
	var buf [64]byte
	var vals []string
	// Skip `<tagName`.
	i := 1
	for i < len(rawTag) && isXMLTagNameByte(rawTag[i]) {
		i++
	}
	for i < len(rawTag) {
		for i < len(rawTag) && (rawTag[i] == ' ' || rawTag[i] == '\t' || rawTag[i] == '\n' || rawTag[i] == '\r') {
			i++
		}
		if i >= len(rawTag) || rawTag[i] == '>' || rawTag[i] == '/' {
			break
		}
		attrStart := i
		for i < len(rawTag) && isXMLTagNameByte(rawTag[i]) {
			i++
		}
		attrEnd := i
		for i < len(rawTag) && (rawTag[i] == ' ' || rawTag[i] == '\t') {
			i++
		}
		if i >= len(rawTag) || rawTag[i] != '=' {
			i++
			continue
		}
		i++
		for i < len(rawTag) && (rawTag[i] == ' ' || rawTag[i] == '\t') {
			i++
		}
		if i >= len(rawTag) || (rawTag[i] != '"' && rawTag[i] != '\'') {
			continue
		}
		q := rawTag[i]
		i++
		valStart := i
		for i < len(rawTag) && rawTag[i] != q {
			i++
		}
		valEnd := i
		if i < len(rawTag) {
			i++
		}
		attrName := stripXMLNamespace(rawTag[attrStart:attrEnd])
		if canon, ok := scopeCanonicalIdent(attrName, buf[:]); ok {
			if _, isNaming := scopeNamingKeys[string(canon)]; isNaming {
				if valEnd > valStart {
					vals = append(vals, rawTag[valStart:valEnd])
				}
			}
		}
	}
	return vals
}

func checkXMLStackBelongsToOwners(stack []xmlTagInfo, owners []string) bool {
	var buf [64]byte
	genericDepth := 0
	for k := len(stack) - 1; k >= 0; k-- {
		tag := stack[k].name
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

func checkXMLValueElementScope(raw string, tagStart int, owners, fields []string) bool {
	stack, namingSiblings, inComment := parseEnclosingXMLStack(raw, tagStart)
	if inComment || len(stack) == 0 {
		return false
	}
	parent := stack[len(stack)-1]
	parentAttrs := extractXMLNamingAttrs(parent.rawTag)

	// A1. Any naming sibling element or parent naming attribute names both owner and field.
	for _, s := range namingSiblings {
		if matchesOwnerAndField(s, owners, fields) {
			return true
		}
	}
	for _, a := range parentAttrs {
		if matchesOwnerAndField(a, owners, fields) {
			return true
		}
	}
	// A2. Naming sibling or parent naming attribute names a field inside an owner ancestor
	// (e.g. `<deepgram><param><name>api_key</name><value>...</value></param></deepgram>`
	// or `<deepgram><entry key="api_key"><value>...</value></entry></deepgram>`).
	for _, s := range namingSiblings {
		if matchesFieldOnly(s, fields) && checkXMLStackBelongsToOwners(stack[:len(stack)-1], owners) {
			return true
		}
	}
	for _, a := range parentAttrs {
		if matchesFieldOnly(a, fields) && checkXMLStackBelongsToOwners(stack[:len(stack)-1], owners) {
			return true
		}
	}
	// B. Compound parent tag `<deepgram_api_key><value>...</value></deepgram_api_key>`.
	if matchesOwnerAndField(parent.name, owners, fields) {
		return true
	}
	// C. Field parent tag inside owner `<deepgram><api_key><value>...</value></api_key></deepgram>`.
	if matchesFieldOnly(parent.name, fields) {
		return checkXMLStackBelongsToOwners(stack[:len(stack)-1], owners)
	}
	// D. Bare owner parent `<deepgram><value>...</value></deepgram>`, only when no
	// conflicting naming sibling/attribute was present on the same record.
	if len(namingSiblings) == 0 && len(parentAttrs) == 0 && allowsBareOwnerValue(fields) {
		return checkXMLStackBelongsToOwners(stack, owners)
	}
	return false
}

// checkXMLValueAttrScope validates `value="..."` inside an unclosed XML opening
// tag (e.g. `<add key="DEEPGRAM_API_KEY" value="..."/>`,
// `<property name="deepgram_api_key" value="..."/>`,
// `<deepgram><api_key value="..."/></deepgram>`).
func checkXMLValueAttrScope(raw string, fieldStart int, owners, fields []string) (bool, bool) {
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
	if nameEnd == nameStart || nameEnd >= fieldStart {
		return false, false
	}
	sep := raw[nameEnd]
	if sep != ' ' && sep != '\t' && sep != '\n' && sep != '\r' {
		return false, false
	}
	tagName := stripXMLNamespace(raw[nameStart:nameEnd])
	namingAttrs := extractXMLNamingAttrs(raw[inTagOpen:fieldStart] + ">")

	// A1. Naming attribute on the same tag names owner + field:
	// `<add id="1" key="DEEPGRAM_API_KEY" value="..."/>`.
	for _, a := range namingAttrs {
		if matchesOwnerAndField(a, owners, fields) {
			return true, true
		}
	}
	// A2. Naming attribute names field inside an owner ancestor:
	// `<deepgram><property name="api_key" value="..."/></deepgram>`.
	for _, a := range namingAttrs {
		if matchesFieldOnly(a, fields) && checkEnclosingXMLElementScope(raw, inTagOpen, owners) {
			return true, true
		}
	}
	// B. Compound tag name: `<deepgram_api_key id="1" value="..."/>`.
	if matchesOwnerAndField(tagName, owners, fields) {
		return true, true
	}
	// C. Field tag inside owner: `<deepgram><api_key value="..."/></deepgram>`.
	if matchesFieldOnly(tagName, fields) {
		return checkEnclosingXMLElementScope(raw, inTagOpen, owners), true
	}
	// D. Direct owner tag `<deepgram value="..."/>` when no conflicting naming attr exists.
	var buf [64]byte
	if len(namingAttrs) == 0 && allowsBareOwnerValue(fields) && matchOwnerToken(tagName, owners, true, buf[:]) {
		return true, true
	}
	return false, true
}

// checkBraceValueRecordScope validates `"value": "..."` / `value: "..."` inside
// JSON/JS/HCL brace objects, supporting:
//   - `{"name": "DEEPGRAM_API_KEY", "value": "..."}`
//   - `{"deepgram_api_key": {"sensitive": true, "value": "..."}}`
//   - `{"deepgram": {"api_key": {"value": "..."}}}`
//   - `{"deepgram": {"value": "..."}}` / `{"deepgram": [{"value": "..."}]}`
func checkBraceValueRecordScope(raw string, fieldStart int, owners, fields []string) (bool, bool) {
	limitStart := max(0, fieldStart-scopeFilterMaxBytes)
	start := limitStart
	if start > 0 {
		if nl := strings.IndexByte(raw[start:fieldStart], '\n'); nl >= 0 {
			start += nl + 1
		}
	}
	// Collect delimiters outside strings and comments up to fieldStart.
	var delims []scopeDelim
	inBlock := false
	var quote byte
	for i := start; i < fieldStart; i++ {
		b := raw[i]
		if b == '\n' {
			if quote == '"' || quote == '\'' {
				quote = 0
			}
			continue
		}
		if inBlock {
			if b == '*' && i+1 < fieldStart && raw[i+1] == '/' {
				inBlock = false
				i++
			}
			continue
		}
		if quote != 0 {
			if b == '\\' && quote != '`' && i+1 < fieldStart {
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
			for i+1 < fieldStart && raw[i+1] != '\n' {
				i++
			}
		case '/':
			if i+1 < fieldStart && raw[i+1] == '/' {
				for i+1 < fieldStart && raw[i+1] != '\n' {
					i++
				}
			} else if i+1 < fieldStart && raw[i+1] == '*' {
				inBlock = true
				i++
			}
		case '(', ')', '{', '}', '[', ']':
			delims = append(delims, scopeDelim{pos: i, ch: b})
		}
	}

	// Find innermost unmatched delimiter.
	parenDepth, braceDepth, bracketDepth := 0, 0, 0
	openBracePos := -1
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
			// Function call like `DeepgramClient(value="...")` is not a value record.
			return false, true
		case '[':
			if bracketDepth > 0 {
				bracketDepth--
				continue
			}
			return false, true
		case '{':
			if braceDepth > 0 {
				braceDepth--
				continue
			}
			openBracePos = d.pos
		}
		if openBracePos >= 0 {
			break
		}
	}
	if openBracePos < 0 {
		return false, false
	}

	braceLineStart := strings.LastIndexByte(raw[:openBracePos], '\n') + 1
	sibVals := extractBraceSiblingNamingValues(raw[openBracePos+1 : fieldStart])

	// A1. Sibling naming key (`"name": "DEEPGRAM_API_KEY"`, `"key": ...`) at depth 0 inside `{...}`.
	for _, sv := range sibVals {
		if matchesOwnerAndField(sv, owners, fields) {
			return true, true
		}
	}
	// A2. Sibling naming key names a field inside an owner-owned object/array
	// (e.g. `{"deepgram": [{"name": "api_key", "value": "..."}]}`).
	for _, sv := range sibVals {
		if matchesFieldOnly(sv, fields) {
			matched, decided := checkEnclosingDelimitedScope(raw, openBracePos, braceLineStart, false, owners)
			if matched && decided {
				return true, true
			}
		}
	}

	// B/C. Key immediately preceding `{` (e.g. `"deepgram_api_key": {` or `"api_key": {`).
	if keyName, ok := extractKeyBeforeOpenBrace(raw, braceLineStart, openBracePos); ok {
		if matchesOwnerAndField(keyName, owners, fields) {
			return true, true
		}
		if matchesFieldOnly(keyName, fields) {
			matched, decided := checkEnclosingDelimitedScope(raw, openBracePos, braceLineStart, false, owners)
			return matched && decided, true
		}
	}

	// D. Bare owner object/array (`{"deepgram": {"value": "..."}}`), only when
	// no conflicting sibling naming key (`"name": "model"`) was present.
	if len(sibVals) == 0 && allowsBareOwnerValue(fields) {
		matched, decided := checkEnclosingDelimitedScope(raw, fieldStart, strings.LastIndexByte(raw[:fieldStart], '\n')+1, false, owners)
		return matched && decided, true
	}
	return false, true
}

func extractBraceSiblingNamingValues(body string) []string {
	var buf [64]byte
	var vals []string
	depth := 0
	inBlock := false
	for i := 0; i < len(body); i++ {
		b := body[i]
		if inBlock {
			if b == '*' && i+1 < len(body) && body[i+1] == '/' {
				inBlock = false
				i++
			}
			continue
		}
		if b == '/' && i+1 < len(body) {
			if body[i+1] == '/' {
				for i+1 < len(body) && body[i+1] != '\n' {
					i++
				}
				continue
			}
			if body[i+1] == '*' {
				inBlock = true
				i++
				continue
			}
		}
		if b == '#' {
			for i+1 < len(body) && body[i+1] != '\n' {
				i++
			}
			continue
		}
		if b == '"' || b == '\'' || b == '`' {
			q := b
			kStart := i + 1
			i++
			for i < len(body) && body[i] != q {
				if body[i] == '\\' && q != '`' && i+1 < len(body) {
					i++
				}
				i++
			}
			kEnd := i
			if i >= len(body) {
				break
			}
			if depth == 0 && q != '`' {
				if val, nextPos, ok := readSiblingValueAfterKey(body, i+1, body[kStart:kEnd], buf[:]); ok {
					vals = append(vals, val)
					i = nextPos
				}
			}
			continue
		}
		switch b {
		case '{', '[', '(':
			depth++
			continue
		case '}', ']', ')':
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth != 0 {
			continue
		}
		if isScopeIdentByte(b) && (i == 0 || !isScopeFieldByte(body[i-1])) {
			kStart := i
			for i < len(body) && isScopeFieldByte(body[i]) {
				i++
			}
			kEnd := i
			if val, nextPos, ok := readSiblingValueAfterKey(body, i, body[kStart:kEnd], buf[:]); ok {
				vals = append(vals, val)
				i = nextPos
			} else {
				i--
			}
		}
	}
	return vals
}

func readSiblingValueAfterKey(body string, pos int, key string, buf []byte) (string, int, bool) {
	canon, ok := scopeCanonicalIdent(key, buf)
	if !ok {
		return "", pos, false
	}
	if _, isNaming := scopeNamingKeys[string(canon)]; !isNaming {
		return "", pos, false
	}
	p := pos
	for p < len(body) && (body[p] == ' ' || body[p] == '\t' || body[p] == '\r' || body[p] == '\n') {
		p++
	}
	if p >= len(body) {
		return "", pos, false
	}
	if body[p] == ':' || body[p] == '=' {
		p++
		if p < len(body) && body[p] == '>' {
			p++
		}
	} else {
		return "", pos, false
	}
	for p < len(body) && (body[p] == ' ' || body[p] == '\t' || body[p] == '\r' || body[p] == '\n') {
		p++
	}
	if p >= len(body) || (body[p] != '"' && body[p] != '\'') {
		return "", pos, false
	}
	q := body[p]
	vStart := p + 1
	p++
	for p < len(body) && body[p] != q {
		if body[p] == '\\' && p+1 < len(body) {
			p++
		}
		p++
	}
	if p >= len(body) || p == vStart {
		return "", pos, false
	}
	return body[vStart:p], p, true
}

func extractKeyBeforeOpenBrace(raw string, lineStart, openPos int) (string, bool) {
	p := openPos - 1
	for p >= lineStart && (raw[p] == ' ' || raw[p] == '\t') {
		p--
	}
	if p < lineStart || (raw[p] != ':' && raw[p] != '=' && raw[p] != '>') {
		return "", false
	}
	if raw[p] == '=' && p > lineStart && raw[p-1] == '=' {
		return "", false
	}
	if (raw[p] == '>' && p > lineStart && raw[p-1] == '=') || (raw[p] == '=' && p > lineStart && raw[p-1] == ':') {
		p -= 2
	} else {
		p--
	}
	for p >= lineStart && (raw[p] == ' ' || raw[p] == '\t') {
		p--
	}
	if p < lineStart {
		return "", false
	}
	quoted := false
	if raw[p] == '"' || raw[p] == '\'' {
		quoted = true
		p--
	}
	nameEnd := p + 1
	for p >= lineStart && isScopeFieldByte(raw[p]) {
		p--
	}
	nameStart := p + 1
	if nameStart >= nameEnd {
		return "", false
	}
	if quoted && (p < lineStart || (raw[p] != '"' && raw[p] != '\'')) {
		return "", false
	}
	return raw[nameStart:nameEnd], true
}

// checkYAMLValueRecordScope validates `value: ...` in YAML, supporting:
//   - `- name: DEEPGRAM_API_KEY\n  value: "..."`
//   - `deepgram_api_key:\n  sensitive: true\n  value: "..."`
//   - `deepgram:\n  api_key:\n    value: "..."`
//   - `deepgram:\n  value: "..."` (when rule allows bare owner value)
func checkYAMLValueRecordScope(raw string, fieldStart, matchLineStart int, owners, fields []string) bool {
	if matchLineStart == 0 {
		return false
	}
	var buf [64]byte
	// Compute effective indentation of the `value:` line.
	p := matchLineStart
	for p < fieldStart && (raw[p] == ' ' || raw[p] == '\t') {
		p++
	}
	hitListItemBoundary := false
	if p < fieldStart && raw[p] == '-' && p+1 < fieldStart && (raw[p+1] == ' ' || raw[p+1] == '\t') {
		hitListItemBoundary = true
		p++
		for p < fieldStart && (raw[p] == ' ' || raw[p] == '\t') {
			p++
		}
	}
	curIndent := p - matchLineStart

	// 1. Scan upward through sibling lines at curIndent to collect ALL naming
	// keys (`name`, `key`, `id`, etc.) in the same mapping / list item, then
	// inspect the enclosing parent key if one is reached.
	limitStart := max(0, matchLineStart-scopeFilterMaxBytes)
	lineEnd := matchLineStart - 1
	linesScanned := 0
	var sibVals []string
	parentKey := ""
	parentKeyPos, parentLineStart := 0, 0
	hasParent := false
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
		isListItem := false
		keyPos := q
		if raw[keyPos] == '-' && keyPos+1 < lineEnd && (raw[keyPos+1] == ' ' || raw[keyPos+1] == '\t') {
			isListItem = true
			keyPos++
			for keyPos < lineEnd && (raw[keyPos] == ' ' || raw[keyPos] == '\t') {
				keyPos++
			}
		}
		indent := keyPos - lineStart
		if indent < curIndent {
			if pk, ok := yamlParentKey(raw[keyPos:lineEnd]); ok {
				parentKey = pk
				parentKeyPos = keyPos
				parentLineStart = lineStart
				hasParent = true
			}
			break
		}
		if indent == curIndent && !hitListItemBoundary {
			if sibVal, ok := yamlNamingKeyValue(raw[keyPos:lineEnd], buf[:]); ok {
				sibVals = append(sibVals, sibVal)
			}
			if isListItem {
				// Stop collecting siblings from earlier list items, but keep
				// walking up for an enclosing parent key (e.g. `deepgram:\n  - name: api_key`).
				hitListItemBoundary = true
			}
		}
		if lineStart == 0 {
			break
		}
		lineEnd = lineStart - 1
	}

	// A1. Any sibling naming key matches owner + field:
	// `- id: 1\n  name: DEEPGRAM_API_KEY\n  value: "..."`
	for _, sv := range sibVals {
		if matchesOwnerAndField(sv, owners, fields) {
			return true
		}
	}
	// A2. Any sibling naming key matches field inside an owner ancestor:
	// `deepgram:\n  env:\n    - name: api_key\n      value: "..."`
	for _, sv := range sibVals {
		if matchesFieldOnly(sv, fields) && checkEnclosingYAMLScope(raw, fieldStart, matchLineStart, owners) {
			return true
		}
	}
	if !hasParent {
		return false
	}
	// B. Compound parent key: `deepgram_api_key:\n  id: 1\n  value: "..."`
	if matchesOwnerAndField(parentKey, owners, fields) {
		return true
	}
	// C. Field parent key: `deepgram:\n  api_key:\n    value: "..."`
	if matchesFieldOnly(parentKey, fields) {
		return checkEnclosingYAMLScope(raw, parentKeyPos, parentLineStart, owners)
	}
	// D. Bare owner parent key: `deepgram:\n  value: "..."` when no conflicting naming sibling exists.
	if len(sibVals) == 0 && allowsBareOwnerValue(fields) {
		return checkEnclosingYAMLScope(raw, fieldStart, matchLineStart, owners)
	}
	return false
}

func yamlNamingKeyValue(trimmed string, buf []byte) (string, bool) {
	colon := strings.IndexByte(trimmed, ':')
	if colon <= 0 {
		return "", false
	}
	key := strings.Trim(strings.TrimSpace(trimmed[:colon]), "\"'")
	canon, ok := scopeCanonicalIdent(key, buf)
	if !ok {
		return "", false
	}
	if _, isNaming := scopeNamingKeys[string(canon)]; !isNaming {
		return "", false
	}
	val := strings.TrimSpace(strings.TrimRight(trimmed[colon+1:], "\r"))
	// Strip trailing inline comment if unquoted.
	if val == "" {
		return "", false
	}
	if val[0] == '"' || val[0] == '\'' {
		q := val[0]
		if end := strings.IndexByte(val[1:], q); end > 0 {
			return val[1 : 1+end], true
		}
		return "", false
	}
	if hash := strings.IndexByte(val, '#'); hash >= 0 {
		val = strings.TrimSpace(val[:hash])
	}
	if val == "" {
		return "", false
	}
	return val, true
}
