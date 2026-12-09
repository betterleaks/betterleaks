package exprruntime

import (
	"slices"
	"strings"
)

// scope(finding) describes where a finding's secret sits in the surrounding
// text: the key it is assigned to, the innermost non-neutral enclosing owner
// (call, object, section, YAML mapping, or XML element), the full path, and
// sibling key-value pairs in the same record (scanned both before and after
// the value). It understands syntax, not provider lists; rules supply owners
// and fields in their filters.
//
//	key      — canonical concatenated key ("apikey"); value records such as
//	           {"name": "X", "value": V} and <add key="X" value="V"/> resolve
//	           to the record's naming key.
//	label    — that key as written ("DEEPGRAM_API_KEY", "Client Secret").
//	owner    — spellings of the innermost non-neutral enclosing name
//	           (["deepgramclient", "deepgram"]); empty at top level.
//	path     — every enclosing segment outermost first, followed by key.
//	siblings — sibling key-value pairs on the enclosing record (canonical keys).

const (
	scopeBefore = 4096
	scopeAfter  = 1024
)

// scopeNeutral names are structural wrappers skipped when walking upward for an
// owner (auth, ClientOptions, interfaces, deepgram.New) and stripped as suffixes
// from owner spellings (DeepgramClient -> deepgram).
var scopeNeutral = []string{
	"apiclient", "asyncclient", "authentication", "clientconfig", "clientoptions",
	"configuration", "credentials", "environment", "httpclient", "interfaces",
	"parameters", "properties", "restclient", "syncclient", "credential",
	"initialize", "variables", "configure", "settings", "provider", "services",
	"service", "session", "builder", "connect", "options", "secrets", "headers",
	"configs", "client", "config", "create", "models", "module", "object",
	"params", "secret", "shared", "common", "search", "types", "admin", "async",
	"creds", "props", "proto", "setup", "cloud", "build", "internal", "resource",
	"auth", "conn", "core", "data", "dict", "init", "make", "opts", "rest",
	"sync", "vars", "http", "api", "app", "bot", "env", "get", "map", "new",
	"pkg", "sdk", "pb", "v1", "v2", "v3",
}

func init() {
	// Shortest first so stripping visits every spelling: rapidapiclient -> rapidapi -> rapid.
	slices.SortStableFunc(scopeNeutral, func(a, b string) int { return len(a) - len(b) })
}

var (
	// scopeHCLBlocks are block keywords whose quoted label names the owner
	// (`provider "deepgram" { ... }`), distinguishing them from `switch "deepgram" {`.
	scopeHCLBlocks = map[string]struct{}{
		"provider": {}, "resource": {}, "data": {}, "module": {}, "service": {},
	}

	// scopeDeclKeywords are leading variable-declaration keywords stripped from
	// assignment targets (`const deepgram = ...`, `export API_KEY=...`).
	scopeDeclKeywords = map[string]struct{}{
		"export": {}, "const": {}, "let": {}, "var": {}, "local": {}, "final": {}, "static": {},
	}

	// scopeNamingKeys identify the key/name of a structured value record
	// (`{"name": "DEEPGRAM_API_KEY", "value": V}`, `<add key="..." value="..."/>`).
	scopeNamingKeys = []string{
		"name", "key", "variable", "var", "env", "envvar",
		"secretname", "keyname", "property", "param", "setting", "field",
	}

	// scopePrimaryValueFields are unambiguous primary-credential fields allowed
	// to match bare `<owner><value>V</value></owner>` / `{"owner": {"value": V}}`
	// when no conflicting naming sibling (`name`/`key`) exists in the record.
	scopePrimaryValueFields = map[string]struct{}{
		"apikey": {}, "key": {}, "token": {}, "accesstoken": {},
		"apitoken": {}, "authtoken": {}, "bearertoken": {},
		"personaltoken": {}, "repotoken": {}, "sdkkey": {}, "writekey": {},
	}

	// scopeProviderIdentityKeys are sibling keys whose value directly names a
	// provider (`provider: "deepgram"`, `engine = "hubspot"`). Ultra-generic
	// keys like `type`/`kind`/`id` are excluded to avoid UI/ML false positives.
	scopeProviderIdentityKeys = map[string]struct{}{
		"provider": {}, "service": {}, "vendor": {}, "platform": {},
		"engine": {}, "driver": {}, "adapter": {}, "backend": {},
		"binding": {}, "integration": {}, "exchange": {}, "broker": {},
		"gateway": {}, "issuer": {}, "idp": {}, "name": {}, "client": {},
	}

	// scopeProviderEndpointKeys are sibling keys whose value is a hostname or
	// URL whose registrable domain names the provider (`domain: "tenant.auth0.com"`).
	scopeProviderEndpointKeys = map[string]struct{}{
		"domain": {}, "host": {}, "hostname": {}, "url": {}, "uri": {},
		"endpoint": {}, "baseurl": {}, "apiurl": {}, "server": {},
		"serverurl": {}, "authority": {}, "issuer": {}, "tenant": {},
		"tenanturl": {}, "tenantdomain": {}, "site": {}, "origin": {},
		"realm": {}, "instance": {}, "instanceurl": {},
	}

	// scopeConflictProviderKeys are dedicated provider/endpoint sibling keys
	// where a non-matching concrete value explicitly assigns the block to
	// another provider.
	scopeConflictProviderKeys = map[string]struct{}{
		"provider": {}, "service": {}, "vendor": {}, "platform": {},
		"engine": {}, "driver": {}, "adapter": {}, "backend": {},
		"binding": {}, "integration": {}, "exchange": {}, "broker": {},
		"gateway": {}, "domain": {}, "host": {}, "hostname": {},
		"endpoint": {}, "baseurl": {}, "apiurl": {}, "server": {},
		"serverurl": {}, "authority": {}, "issuer": {}, "tenant": {},
		"tenanturl": {}, "tenantdomain": {},
	}

	scopeDomainSuffixes = map[string]struct{}{
		"hq": {}, "cloud": {}, "api": {}, "app": {}, "io": {}, "dev": {}, "ai": {},
	}

	scopeSecondLevelTLDs = map[string]struct{}{
		"co": {}, "com": {}, "net": {}, "org": {}, "gov": {}, "edu": {}, "ac": {}, "or": {}, "ne": {},
	}
)

type scopeTok struct {
	text string
	str  bool
}

type scopeFrame struct {
	kind         byte // 0 root, ( [ { brackets, 't' XML tag, 'e' XML element, 'i' indented key, '-' list item, 's' section
	tag          string
	indent       int
	segs         []string // raw label parts, outermost first
	holder       bool     // labelled by a key/tag, so it can name a value record
	siblings     map[string]string
	textStart    int
	children     bool
	lastPlistKey string // immediately preceding `<key>...</key>` text inside `<dict>`
}

type scopeKVBlock struct {
	active   bool
	indent   int
	bullet   bool
	siblings map[string]string
}

type scopeInfo struct {
	key            string
	rawKey         string
	label          string
	owner          []string
	path           []string
	siblings       map[string]string
	namingSiblings []string
	holderLabel    string
	holderOwner    []string
	capElem        bool
	capInCall      bool
	inBlockComment bool
}

type scopeLexer struct {
	raw        string
	i, end     int
	valuePos   int
	stack      []*scopeFrame
	pending    []scopeTok
	target     []scopeTok
	assigned   bool
	assignOp   byte
	valueToks  int
	blockHint  bool
	lineIndent int
	lineBullet bool
	lineRawInd int
	kvBlock    scopeKVBlock
	block      struct {
		active bool
		indent int
		key    []scopeTok
	}
	captured       bool
	done           bool
	doneDepth      int
	inBlockComment bool
	capStack       []*scopeFrame
	capKey         []scopeTok
	capElem        bool
	capPlistKey    string
	capKVBlock     *scopeKVBlock
}

// scopeOf is the Expr binding `scope(finding)` exposing parsed syntax around
// finding's secret value.
func scopeOf(finding map[string]any) map[string]any {
	info := analyzeScope(finding)
	sibs := info.siblings
	if sibs == nil {
		sibs = map[string]string{}
	}
	return map[string]any{
		"key":      info.key,
		"label":    info.label,
		"owner":    info.owner,
		"path":     info.path,
		"siblings": sibs,
	}
}

func analyzeScope(finding map[string]any) scopeInfo {
	empty := scopeInfo{owner: []string{}, path: []string{}}
	if finding == nil {
		return empty
	}
	raw, _ := finding["fragment_raw"].(string)
	match, _ := finding["match"].(string)
	secret, _ := finding["secret"].(string)
	matchStart, _ := finding["match_start_idx"].(int)
	if raw == "" || matchStart < 0 || matchStart > len(raw) {
		return empty
	}
	valuePos := matchStart
	if secret != "" {
		if idx := strings.LastIndex(match, secret); idx >= 0 {
			valuePos = matchStart + idx
		}
	}
	if valuePos > len(raw) {
		return empty
	}
	start := max(0, valuePos-scopeBefore)
	if start > 0 {
		if nl := strings.IndexByte(raw[start:valuePos], '\n'); nl >= 0 {
			start += nl + 1
		}
	}
	lx := &scopeLexer{
		raw:      raw,
		i:        start,
		end:      min(len(raw), valuePos+scopeAfter),
		valuePos: valuePos,
		stack:    []*scopeFrame{{}},
	}
	lx.beginLine()
	lx.run()
	if !lx.captured {
		lx.capture()
	}
	if lx.inBlockComment {
		return scopeInfo{owner: []string{}, path: []string{}, inBlockComment: true}
	}
	return lx.result()
}

func (lx *scopeLexer) top() *scopeFrame { return lx.stack[len(lx.stack)-1] }

func (lx *scopeLexer) reset() {
	lx.pending, lx.target = lx.pending[:0], nil
	lx.assigned, lx.valueToks, lx.blockHint = false, 0, false
}

func (lx *scopeLexer) resetKVBlock() {
	if lx.kvBlock.active {
		if lx.capKVBlock == &lx.kvBlock {
			// Freeze captured contiguous KV block when a blank line / boundary ends it.
			frozen := lx.kvBlock
			frozen.siblings = cloneStringMap(lx.kvBlock.siblings)
			lx.capKVBlock = &frozen
		}
		lx.kvBlock = scopeKVBlock{}
	}
}

func (lx *scopeLexer) push(f *scopeFrame) {
	if f.kind == 't' {
		if p := lx.top(); p.kind == 'e' {
			p.children = true
		}
	}
	lx.stack = append(lx.stack, f)
}

func (lx *scopeLexer) popTo(n int) {
	if lx.captured && n < lx.doneDepth {
		lx.done = true
	}
	lx.stack = lx.stack[:max(1, n)]
}

func (lx *scopeLexer) capture() {
	lx.captured = true
	lx.capStack = slices.Clone(lx.stack)
	lx.doneDepth = len(lx.capStack)
	if lx.assigned && len(lx.target) > 0 {
		lx.capKey = slices.Clone(lx.target)
		if lx.kvBlock.active {
			lx.capKVBlock = &lx.kvBlock
		}
	} else if top := lx.top(); top.kind == 'e' {
		lx.capKey, lx.capElem = []scopeTok{{text: top.tag}}, true
		// Keep scanning past `</value>` until the enclosing parent element closes
		// so trailing sibling elements like `<name>model</name>` are captured.
		lx.doneDepth = max(1, len(lx.capStack)-1)
		if top.tag == "string" && len(lx.capStack) >= 2 {
			lx.capPlistKey = lx.capStack[len(lx.capStack)-2].lastPlistKey
		}
	}
}

func (lx *scopeLexer) run() {
	raw := lx.raw
	for lx.i < lx.end && !lx.done {
		if !lx.captured && lx.i >= lx.valuePos {
			lx.capture()
		}
		c := raw[lx.i]
		next := byte(0)
		if lx.i+1 < lx.end {
			next = raw[lx.i+1]
		}
		switch {
		case c == '\n':
			lx.newline()
		case c == ' ' || c == '\t' || c == '\r' || c == '*' || c == '&' || c == '@':
			lx.i++
		case c == '"' || c == '\'' || c == '`':
			lx.str()
		case c == '#' && (lx.i == 0 || raw[lx.i-1] == ' ' || raw[lx.i-1] == '\t' || raw[lx.i-1] == '\n' || raw[lx.i-1] == ';'):
			lx.lineComment(1)
		case c == '/' && next == '/' && (lx.i == 0 || raw[lx.i-1] != ':'):
			lx.lineComment(2)
		case c == '/' && next == '*':
			lx.blockComment("*/")
		case c == ']' && strings.HasPrefix(raw[lx.i:lx.end], "]]>"):
			lx.i += 3
		case c == '/' && next == '>' && lx.top().kind == 't':
			lx.popTo(len(lx.stack) - 1)
			lx.reset()
			lx.i += 2
		case c == '>' && lx.top().kind == 't':
			f := lx.top()
			f.kind, f.textStart = 'e', lx.i+1
			lx.reset()
			lx.i++
		case c == '<':
			lx.angle()
		case c == '(' || c == '[' || c == '{':
			lx.open(c)
		case c == ')' || c == ']' || c == '}':
			lx.close(c)
		case c == '=' && next == '=':
			lx.reset()
			lx.i += 2
		case c == '!' && next == '=':
			lx.reset()
			lx.i += 2
		case c == '=' && next == '>':
			lx.assign('=')
			lx.i += 2
		case c == ':' && next == '=':
			lx.assign('=')
			lx.i += 2
		case (c == '?' || c == '+') && next == '=':
			lx.assign('=')
			lx.i += 2
		case c == '=' || c == ':':
			lx.assign(c)
			lx.i++
		case (c == '|' || c == '>') && lx.assigned && lx.valueToks == 0:
			lx.blockHint = true
			lx.i++
			if lx.i < lx.end && (raw[lx.i] == '+' || raw[lx.i] == '-') {
				lx.i++
			}
		case scopeIdentStart(c):
			lx.ident()
		default:
			lx.reset()
			lx.i++
		}
	}
}

// lineComment skips a `#` or `//` comment unless valuePos sits on this same
// comment line (e.g. `# DeepgramClient(api_key="...")`), in which case any
// outer scope frames are cleared and only the comment line itself is lexed.
func (lx *scopeLexer) lineComment(markerLen int) {
	end := lx.end
	if nl := strings.IndexByte(lx.raw[lx.i:lx.end], '\n'); nl >= 0 {
		end = lx.i + nl
	}
	if !lx.captured && lx.valuePos >= lx.i && lx.valuePos < end {
		lx.popTo(1)
		lx.resetKVBlock()
		lx.reset()
		lx.i += markerLen
		return
	}
	lx.i = end
}

// blockComment skips `/* ... */` or `<!-- ... -->`. If valuePos falls inside
// a block comment, it marks the finding as commented-out.
func (lx *scopeLexer) blockComment(closer string) {
	markerLen := 2
	if closer == "-->" {
		markerLen = 4
	}
	end := lx.end
	if idx := strings.Index(lx.raw[lx.i+markerLen:lx.end], closer); idx >= 0 {
		end = lx.i + markerLen + idx + len(closer)
	}
	if !lx.captured && lx.valuePos >= lx.i && lx.valuePos < end {
		lx.inBlockComment = true
		lx.done = true
		return
	}
	lx.i = end
}

func (lx *scopeLexer) str() {
	raw, q, start := lx.raw, lx.raw[lx.i], lx.i

	// Markdown fenced code block (``` ...): skip the fence line cleanly so the
	// code inside the fence is lexed normally rather than swallowed as a string.
	if q == '`' && start+2 < lx.end && raw[start+1] == '`' && raw[start+2] == '`' {
		lx.resetKVBlock()
		lx.reset()
		if nl := strings.IndexByte(raw[start:lx.end], '\n'); nl >= 0 {
			lx.i = start + nl
		} else {
			lx.i = lx.end
		}
		return
	}

	// Python/TOML triple-quoted string ("""...""" or '''...''').
	if (q == '"' || q == '\'') && start+2 < lx.end && raw[start+1] == q && raw[start+2] == q {
		delim := raw[start : start+3]
		j := start + 3
		if closeIdx := strings.Index(raw[j:lx.end], delim); closeIdx >= 0 {
			j += closeIdx
		} else {
			j = lx.end
		}
		if !lx.captured && lx.valuePos > start && lx.valuePos <= j {
			lx.capture()
		}
		lx.token(scopeTok{text: raw[start+3 : min(j, lx.end)], str: true})
		lx.i = min(j+3, lx.end)
		return
	}

	j := start + 1
	for j < lx.end {
		b := raw[j]
		if b == '\\' {
			j += 2
			continue
		}
		if b == q || (b == '\n' && q != '`') {
			break
		}
		j++
	}
	if !lx.captured && lx.valuePos > start && lx.valuePos <= j {
		lx.capture()
	}
	lx.token(scopeTok{text: raw[start+1 : min(j, lx.end)], str: true})
	lx.i = min(j+1, lx.end)
	if j < lx.end && raw[j] == '\n' {
		lx.i = j
	}
}

func (lx *scopeLexer) ident() {
	raw, start := lx.raw, lx.i
	j := start
	for j < lx.end {
		b := raw[j]
		if scopeIdentStart(b) || b == '-' {
			j++
			continue
		}
		// Unquoted URL value (e.g. `endpoint: https://api.deepgram.com/v1`):
		// keep the full URL as one token instead of splitting on `:`.
		if b == ':' && j+2 < lx.end && raw[j+1] == '/' && raw[j+2] == '/' {
			j += 3
			for j < lx.end && !isURLStopByte(raw[j]) {
				j++
			}
			break
		}
		if (b == '.' || b == ':' || b == '-') && j+1 < lx.end {
			k := j + 1
			if (b == ':' && raw[k] == ':') || (b == '-' && raw[k] == '>') {
				k++
			}
			if k < lx.end && scopeIdentStart(raw[k]) && (b != ':' || k == j+2) {
				j = k
				continue
			}
		}
		break
	}
	lx.token(scopeTok{text: raw[start:j]})
	lx.i = j
}

func isURLStopByte(b byte) bool {
	return b <= ' ' || b == ',' || b == ';' || b == ')' || b == '}' || b == ']' || b == '<' || b == '>' || b == '"' || b == '\'' || b == '`'
}

func (lx *scopeLexer) token(t scopeTok) {
	// A quoted value completes a pair: model="nova" api_key=...
	if lx.assigned && lx.valueToks > 0 && len(lx.pending) > 0 && lx.pending[len(lx.pending)-1].str {
		lx.reset()
	}
	if lx.assigned && lx.valueToks == 0 && len(lx.target) > 0 {
		ck := scopeConcat(scopeJoin(lx.target))
		if ck != "" {
			f := lx.top()
			if f.siblings == nil {
				f.siblings = map[string]string{}
			}
			if len(f.siblings) < 64 {
				f.siblings[ck] = t.text
			}
			if lx.kvBlock.active {
				if lx.kvBlock.siblings == nil {
					lx.kvBlock.siblings = map[string]string{}
				}
				if len(lx.kvBlock.siblings) < 64 {
					lx.kvBlock.siblings[ck] = t.text
				}
			}
		}
	}
	if lx.assigned {
		lx.valueToks++
	}
	lx.pending = append(lx.pending, t)
}

func (lx *scopeLexer) assign(op byte) {
	if len(lx.pending) > 0 {
		target := lx.pending
		for len(target) > 1 && !target[0].str {
			if _, isDecl := scopeDeclKeywords[strings.ToLower(target[0].text)]; isDecl {
				target = target[1:]
				continue
			}
			break
		}
		lx.target = slices.Clone(target)
		lx.pending = lx.pending[:0]
		lx.assigned, lx.assignOp, lx.valueToks, lx.blockHint = true, op, 0, false
	}
}

func (lx *scopeLexer) open(c byte) {
	lx.resetKVBlock()
	var segs []string
	holder := false
	if lx.assigned {
		for _, t := range lx.target {
			segs = append(segs, t.text)
		}
		holder = len(lx.pending) == 0
	}
	if c != '{' || (len(lx.pending) > 0 && !lx.pending[0].str) {
		isHCL := c == '{' && len(lx.pending) > 0 && !lx.pending[0].str
		if isHCL {
			_, isHCL = scopeHCLBlocks[strings.ToLower(lx.pending[0].text)]
		}
		hclLabelTaken := false
		for _, t := range lx.pending {
			if t.str {
				// Keep only the first HCL block label (provider/resource type)
				// and ignore instance names such as `"main"` in
				// `resource "deepgram" "main" { ... }`.
				if !isHCL || hclLabelTaken {
					continue
				}
				hclLabelTaken = true
			}
			segs = append(segs, t.text)
		}
	}
	lx.push(&scopeFrame{kind: c, segs: segs, holder: holder && c != '('})
	lx.reset()
	lx.i++
}

func (lx *scopeLexer) close(c byte) {
	want := map[byte]byte{')': '(', ']': '[', '}': '{'}[c]
	for n := len(lx.stack) - 1; n > 0; n-- {
		if k := lx.stack[n].kind; k == want {
			lx.popTo(n)
			break
		} else if k == 'e' || k == 't' || k == 's' {
			break
		}
	}
	lx.reset()
	lx.i++
}

func (lx *scopeLexer) angle() {
	raw, i := lx.raw, lx.i
	rest := raw[i:lx.end]
	switch {
	case strings.HasPrefix(rest, "<!--"):
		lx.blockComment("-->")
	case strings.HasPrefix(rest, "<![CDATA["):
		lx.i += 9
	case strings.HasPrefix(rest, "<!") || strings.HasPrefix(rest, "<?"):
		if k := strings.IndexByte(rest, '>'); k >= 0 {
			lx.i += k + 1
		} else {
			lx.i = lx.end
		}
	case strings.HasPrefix(rest, "</"):
		j := i + 2
		for j < lx.end && scopeTagByte(raw[j]) {
			j++
		}
		lx.closeElement(scopeTagName(raw[i+2:j]), i)
		if k := strings.IndexByte(raw[j:lx.end], '>'); k >= 0 {
			j += k + 1
		}
		lx.reset()
		lx.i = j
	case len(rest) > 1 && scopeIdentStart(rest[1]) && (i == 0 || !scopeIdentStart(raw[i-1])):
		j := i + 1
		for j < lx.end && scopeTagByte(raw[j]) {
			j++
		}
		localTag := scopeTagName(raw[i+1 : j])
		segs := []string{localTag}
		// Apple .plist nested `<key>deepgram</key><dict>...</dict>` labels the
		// `<dict>` frame with its preceding `<key>` text.
		if localTag == "dict" && lx.top().lastPlistKey != "" {
			segs = []string{lx.top().lastPlistKey}
			lx.top().lastPlistKey = ""
		}
		lx.resetKVBlock()
		lx.reset()
		lx.push(&scopeFrame{kind: 't', tag: localTag, segs: segs, holder: true})
		lx.i = j
	case len(rest) > 1 && scopeIdentStart(rest[1]):
		// Type arguments: DeepgramClient<ClientOptions>(...).
		if k := strings.IndexAny(rest, ">\n"); k > 0 && rest[k] == '>' {
			lx.i += k + 1
			return
		}
		lx.reset()
		lx.i++
	default:
		lx.reset()
		lx.i++
	}
}

func (lx *scopeLexer) closeElement(tag string, at int) {
	for n := len(lx.stack) - 1; n > 0; n-- {
		f := lx.stack[n]
		if f.kind != 'e' || f.tag != tag {
			continue
		}
		parent := lx.stack[n-1]
		if !f.children && f.textStart > 0 && f.textStart <= at {
			inner := stripCDATA(strings.TrimSpace(lx.raw[f.textStart:at]))
			if inner != "" {
				if parent.siblings == nil {
					parent.siblings = map[string]string{}
				}
				parent.siblings[scopeConcat(tag)] = inner
				if tag == "key" {
					parent.lastPlistKey = inner
				} else {
					parent.lastPlistKey = ""
				}
			}
		} else {
			parent.lastPlistKey = ""
		}
		parent.children = true
		lx.popTo(n)
		return
	}
}

func stripCDATA(s string) string {
	if strings.HasPrefix(s, "<![CDATA[") && strings.HasSuffix(s, "]]>") {
		return strings.TrimSpace(s[9 : len(s)-3])
	}
	return s
}

func (lx *scopeLexer) newline() {
	if lx.assigned && lx.assignOp == ':' && lx.valueToks == 0 && len(lx.target) > 0 && lx.indented() {
		if lx.blockHint {
			lx.block.active, lx.block.indent, lx.block.key = true, lx.lineIndent, slices.Clone(lx.target)
		} else {
			segs := make([]string, len(lx.target))
			for i, t := range lx.target {
				segs[i] = t.text
			}
			lx.resetKVBlock()
			lx.push(&scopeFrame{kind: 'i', indent: lx.lineIndent, segs: segs, holder: true})
		}
	} else if !lx.assigned && lx.kvBlock.active {
		// A non-KV line breaks a contiguous Markdown/flat KV block.
		lx.resetKVBlock()
	}
	lx.reset()
	lx.i++
	lx.beginLine()
}

// indented reports whether indentation is structural at the current position.
func (lx *scopeLexer) indented() bool {
	switch lx.top().kind {
	case 0, 'i', '-', 's':
		return true
	}
	return false
}

func (lx *scopeLexer) beginLine() {
	raw, j := lx.raw, lx.i
	for j < lx.end && (raw[j] == ' ' || raw[j] == '\t') {
		j++
	}
	if j >= lx.end || raw[j] == '\n' || raw[j] == '\r' {
		lx.resetKVBlock()
		return
	}
	rawIndent := j - lx.i
	indent := rawIndent
	lineEnd := lx.end
	if k := strings.IndexByte(raw[j:lx.end], '\n'); k >= 0 {
		lineEnd = j + k
	}
	if lx.block.active {
		if indent > lx.block.indent {
			if !lx.captured && lx.valuePos >= j && lx.valuePos <= lineEnd {
				lx.target, lx.assigned = lx.block.key, true
				lx.capture()
			}
			lx.i = lineEnd
			return
		}
		lx.block.active = false
	}
	if !lx.indented() {
		return
	}
	if raw[j] == '#' || strings.HasPrefix(raw[j:lineEnd], "//") {
		lx.resetKVBlock()
		return
	}
	if indent == 0 && raw[j] == '[' {
		if name, ok := scopeSection(raw[j:lineEnd]); ok {
			lx.resetKVBlock()
			lx.popTo(1)
			lx.push(&scopeFrame{kind: 's', segs: []string{name}, holder: true})
			lx.i = lineEnd
			return
		}
	}
	lx.popIndent(indent)
	hasBullet := false
	for j+1 < lineEnd && (raw[j] == '-' || raw[j] == '*' || raw[j] == '+') && (raw[j+1] == ' ' || raw[j+1] == '\t') {
		if raw[j] == '-' {
			lx.push(&scopeFrame{kind: '-', indent: indent})
		}
		hasBullet = true
		j += 2
		for j < lineEnd && (raw[j] == ' ' || raw[j] == '\t') {
			j++
		}
		indent = j - lx.i
	}
	// Maintain contiguous same-indent / same-bullet KV block (e.g. Markdown
	// `- Domain: ...` / `- Client Secret: ...` or flat `export PROVIDER=...`).
	if !lx.kvBlock.active || lx.kvBlock.indent != rawIndent || lx.kvBlock.bullet != hasBullet {
		lx.resetKVBlock()
		lx.kvBlock = scopeKVBlock{active: true, indent: rawIndent, bullet: hasBullet}
	}
	lx.lineRawInd = rawIndent
	lx.lineBullet = hasBullet
	lx.lineIndent = indent
	lx.i = j
}

func (lx *scopeLexer) popIndent(indent int) {
	n := len(lx.stack)
	for n > 1 {
		f := lx.stack[n-1]
		if (f.kind != 'i' && f.kind != '-') || f.indent < indent {
			break
		}
		n--
	}
	if n < len(lx.stack) {
		lx.popTo(n)
	}
}

func (lx *scopeLexer) result() scopeInfo {
	frames := lx.capStack
	label := scopeJoin(lx.capKey)
	rawKey := scopeConcat(label)
	capInCall := false

	var record []*scopeFrame
	if lx.capElem && len(frames) > 0 {
		record = append(record, frames[len(frames)-1])
		frames = frames[:len(frames)-1]
	}
	if len(frames) > 0 {
		top := frames[len(frames)-1]
		capInCall = top.kind == '('
		record = append(record, top)
	}

	var namingSiblings []string
	var holderLabel string
	var holderOwner []string

	// Resolve value-wrapper fields (`value`, `secret_value`, XML `<string>`).
	if rawKey == "string" && lx.capElem {
		// Apple .plist `<key>X</key><string>V</string>` or Android `<string name="X">V</string>`.
		for _, k := range scopeNamingKeys {
			if len(record) > 0 {
				if v, ok := record[0].siblings[k]; ok && v != "" {
					namingSiblings = append(namingSiblings, v)
				}
			}
		}
		if len(namingSiblings) > 0 {
			label = namingSiblings[0]
		} else if lx.capPlistKey != "" {
			label = lx.capPlistKey
		} else {
			label = ""
		}
	} else if rawKey == "value" || rawKey == "secretvalue" {
		// Collect ALL naming siblings across the record (both before and after the value).
		for _, f := range record {
			for _, k := range scopeNamingKeys {
				if v, ok := f.siblings[k]; ok && v != "" {
					namingSiblings = append(namingSiblings, v)
				}
			}
		}
		if len(namingSiblings) > 0 {
			label = namingSiblings[0]
			// A `<property name="api_key" value="..."/>` or `<param><name>api_key</name><value>...</value></param>`
			// element is the key/value record wrapper itself; pop it so the
			// enclosing owner (`<deepgram>`) is visible.
			if len(frames) > 1 {
				if top := frames[len(frames)-1]; top.kind == 't' || top.kind == 'e' {
					frames = frames[:len(frames)-1]
				}
			}
		} else if !capInCall && len(frames) > 1 {
			if f := frames[len(frames)-1]; f.holder && len(f.segs) > 0 {
				holderLabel = f.segs[len(f.segs)-1]
				holderOwner = scopeOwnerFromFrames(frames)
				label = holderLabel
				frames = frames[:len(frames)-1]
			}
		}
	}

	path := scopePathFromFrames(frames)
	owner := scopeOwnerFromPath(path)

	// Merge sibling KV maps walking upward through neutral/anonymous frames
	// (innermost frame wins) plus any captured contiguous Markdown/flat KV block.
	siblings := collectScopeSiblings(frames, record, lx.capKVBlock)

	return scopeInfo{
		key:            scopeConcat(label),
		rawKey:         rawKey,
		label:          label,
		owner:          owner,
		path:           append(path, scopeCanon(label)),
		siblings:       siblings,
		namingSiblings: namingSiblings,
		holderLabel:    holderLabel,
		holderOwner:    holderOwner,
		capElem:        lx.capElem,
		capInCall:      capInCall,
	}
}

func scopePathFromFrames(frames []*scopeFrame) []string {
	var path []string
	for _, f := range frames {
		for _, s := range f.segs {
			for _, part := range scopeSplitPath(s) {
				if c := scopeCanon(part); c != "" {
					path = append(path, c)
				}
			}
		}
	}
	return path
}

func scopeOwnerFromPath(path []string) []string {
	for i := len(path) - 1; i >= 0; i-- {
		if owner := scopeStrip(strings.ReplaceAll(path[i], "_", "")); len(owner) > 0 {
			return owner
		}
	}
	return []string{}
}

func scopeOwnerFromFrames(frames []*scopeFrame) []string {
	return scopeOwnerFromPath(scopePathFromFrames(frames))
}

func frameHasNonNeutralOwner(f *scopeFrame) bool {
	for _, s := range f.segs {
		for _, part := range scopeSplitPath(s) {
			if len(scopeStrip(scopeConcat(part))) > 0 {
				return true
			}
		}
	}
	return false
}

func collectScopeSiblings(frames, record []*scopeFrame, kvBlock *scopeKVBlock) map[string]string {
	out := map[string]string{}
	merge := func(m map[string]string) {
		for k, v := range m {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
	}
	for _, f := range record {
		merge(f.siblings)
	}
	// Walk upward through enclosing frames only while frames are neutral or
	// anonymous (stopping once a non-neutral named container is processed, so
	// `{"provider": "deepgram", "other_service": {"api_key": V}}` stays isolated).
	for i := len(frames) - 1; i >= 1; i-- {
		f := frames[i]
		merge(f.siblings)
		if frameHasNonNeutralOwner(f) {
			break
		}
	}
	if kvBlock != nil {
		// Apply contiguous Markdown/flat KV siblings when not inside an
		// enclosing `{}`/`()`/`[]`/XML container.
		topKind := byte(0)
		if len(frames) > 0 {
			topKind = frames[len(frames)-1].kind
		}
		if topKind == 0 || topKind == '-' || topKind == 'i' {
			merge(kvBlock.siblings)
		}
	}
	return out
}

func cloneStringMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// --- Policy: inScope & hasWord ---

// inScope reports whether finding is either a direct provider-named assignment
// or a scoped secondary-field / structured value-record assignment owned by
// one of owners. An optional third argument lists the rule's secondary fields.
func inScope(finding map[string]any, owners any, fields ...any) bool {
	ownerList := toStringSlice(owners)
	if len(ownerList) == 0 || finding == nil {
		return false
	}
	var fieldList []string
	if len(fields) > 0 {
		fieldList = toStringSlice(fields[0])
	}

	// Fast path: direct single-assignment match (or operator-less multiline
	// ScopedPattern match) bypasses the lexer completely (~50ns).
	match, _ := finding["match"].(string)
	secret, _ := finding["secret"].(string)
	lhs := match
	if secret != "" {
		if idx := strings.LastIndex(match, secret); idx >= 0 {
			lhs = match[:idx]
		}
	}
	if isDirectProviderLHS(lhs, ownerList) {
		return true
	}

	canonOwners := canonicalizeWords(ownerList)
	if len(canonOwners) == 0 {
		return false
	}
	canonFields := canonicalizeWords(fieldList)

	info := analyzeScope(finding)
	if info.inBlockComment {
		return false
	}

	// 1. Value-wrapper fields (`value`, `secret_value`, XML `<string>`).
	if info.rawKey == "value" || info.rawKey == "secretvalue" || (info.rawKey == "string" && info.capElem) {
		// 1a. Naming sibling(s) (`{"name": "DEEPGRAM_API_KEY", "value": V}`,
		// `<add key="DEEPGRAM_API_KEY" value="V"/>`, `<string name="...">`).
		for _, sib := range info.namingSiblings {
			if matchesOwnerAndFieldWords(sib, canonOwners, canonFields) {
				return true
			}
			if len(canonFields) > 0 && slices.Contains(canonFields, scopeConcat(sib)) && scopeOwnedBy(info, canonOwners) {
				return true
			}
		}
		// 1b. Resolved label (Apple .plist `<key>` or compound holder key like
		// `{"deepgram_api_key": {"value": V}}` or `{"deepgram": {"api_key": {"value": V}}}`).
		if info.label != "" && len(info.namingSiblings) == 0 {
			if matchesOwnerAndFieldWords(info.label, canonOwners, canonFields) {
				return true
			}
			if (len(canonFields) == 0 || slices.Contains(canonFields, info.key)) && scopeOwnedBy(info, canonOwners) {
				return true
			}
		}
		// 1c. Bare primary-credential owner value (`<deepgram><value>V</value></deepgram>`,
		// `{"deepgram": {"tier": "nova", "value": V}}`), ONLY when no naming
		// sibling (`name`/`key`) was present anywhere in the record (before or after).
		if (info.rawKey == "value" || info.rawKey == "secretvalue") &&
			!info.capInCall &&
			len(info.namingSiblings) == 0 &&
			allowsBareOwnerValue(canonFields) {
			if info.holderLabel != "" {
				if slices.ContainsFunc(info.holderOwner, func(c string) bool { return slices.Contains(canonOwners, c) }) {
					return true
				}
			} else if scopeOwnedBy(info, canonOwners) {
				return true
			}
		}
		return false
	}

	// 2. Direct compound key on the secret's own line (e.g. `# deepgram\ndeepgram api_key = V`,
	// `DeepgramClient(deepgram_api_key=V)`).
	if info.label != "" && matchesOwnerAndFieldWords(info.label, canonOwners, canonFields) {
		return true
	}

	// 3. Bare secondary field (`api_key`, `client_secret`, etc.) inside an
	// enclosing owner scope or attributed by a sibling provider/domain key.
	if info.key == "" {
		return false
	}
	if len(canonFields) > 0 {
		if !slices.Contains(canonFields, info.key) {
			return false
		}
	} else {
		// 2-arg backwards-compatibility: reject partial field-first matches
		// starting mid-identifier (e.g. `other-api-key` or `other.api_key`).
		raw, _ := finding["fragment_raw"].(string)
		matchStart, _ := finding["match_start_idx"].(int)
		if matchStart > 0 && matchStart <= len(raw) {
			prev := raw[matchStart-1]
			if prev == '-' || prev == '.' || prev == '_' {
				return false
			}
		}
	}
	return scopeOwnedBy(info, canonOwners)
}

func scopeOwnedBy(info scopeInfo, canonOwners []string) bool {
	sibClass := classifySiblingProviderMap(info.siblings, canonOwners)
	if sibClass > 0 {
		return true
	}
	if sibClass < 0 {
		// An explicit conflicting provider/domain sibling (e.g. `provider: "other"`)
		// overrides an outer generic wrapper, unless the immediate owner itself
		// directly named one of canonOwners.
		if !slices.ContainsFunc(info.owner, func(c string) bool { return slices.Contains(canonOwners, c) }) {
			return false
		}
	}
	return slices.ContainsFunc(info.owner, func(c string) bool { return slices.Contains(canonOwners, c) })
}

// isDirectProviderLHS is a fast path (~50ns) recognizing flat Branch-1 direct
// provider-named assignments (`DEEPGRAM_API_KEY = V`, `deepgramToken: V`) and
// operator-less ScopedPattern direct matches (`amplitude API_KEY\n<hex>`).
func isDirectProviderLHS(lhs string, ownerList []string) bool {
	lhs = strings.TrimLeft(lhs, " \t\"'`")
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
	for i := 0; i < len(lhs); i++ {
		switch lhs[i] {
		case '(', ')', '{', '}', '[', ']', ';', '#':
			return false
		case '/':
			if i+1 < len(lhs) && (lhs[i+1] == '/' || lhs[i+1] == '*') {
				return false
			}
		}
	}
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
		// Operator-less direct match from a custom ScopedPattern rule
		// (e.g. `amplitude API_KEY\n<hex>`, `aiven\n<tok>`).
		return len(lhs) <= 80
	}
	if sep := strings.IndexAny(lhs[:opStart], "\r\n\"'`"); sep >= 0 {
		for i := sep + 1; i < opStart; i++ {
			b := lhs[i]
			if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
				return false
			}
		}
	}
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

// hasWord reports whether text contains one of words as a run of whole words,
// ignoring case and separators: "DEEPGRAM_API_KEY" has "deepgram" and "api_key";
// "DEEPGRAM_MONKEY" lacks "key"; "CHECKBOX_ACCESS_TOKEN" lacks "box".
func hasWord(text string, words any) bool {
	ws := scopeWords(text)
	for _, w := range toStringSlice(words) {
		target := scopeConcat(w)
		if _, _, ok := matchWordSpan(ws, target, -1, -1); ok {
			return true
		}
	}
	return false
}

func matchesOwnerAndFieldWords(text string, canonOwners, canonFields []string) bool {
	ws := scopeWords(text)
	if len(ws) == 0 {
		return false
	}
	ownerStart, ownerEnd := -1, -1
	for _, o := range canonOwners {
		if s, e, ok := matchWordSpan(ws, o, -1, -1); ok {
			ownerStart, ownerEnd = s, e
			break
		}
	}
	if ownerStart < 0 {
		for i, w := range ws {
			if slices.ContainsFunc(scopeStrip(w), func(c string) bool { return slices.Contains(canonOwners, c) }) {
				ownerStart, ownerEnd = i, i+1
				break
			}
		}
	}
	if ownerStart >= 0 {
		if len(canonFields) == 0 {
			return true
		}
		for _, f := range canonFields {
			if _, _, ok := matchWordSpan(ws, f, ownerStart, ownerEnd); ok {
				return true
			}
		}
	}
	// Exact single-word all-caps concatenation fallback (`DEEPGRAMAPIKEY`),
	// rejecting stray substrings like `DEEPGRAMMONKEY`.
	if len(ws) == 1 && len(canonFields) > 0 {
		w := ws[0]
		for _, o := range canonOwners {
			for _, f := range canonFields {
				if len(w) == len(o)+len(f) &&
					((strings.HasPrefix(w, o) && strings.HasSuffix(w, f)) ||
						(strings.HasPrefix(w, f) && strings.HasSuffix(w, o))) {
					return true
				}
			}
		}
	}
	return false
}

func matchWordSpan(ws []string, target string, skipStart, skipEnd int) (int, int, bool) {
	if target == "" {
		return 0, 0, false
	}
	for i := range ws {
		if i >= skipStart && i < skipEnd {
			continue
		}
		if !strings.HasPrefix(target, ws[i]) {
			continue
		}
		pos := len(ws[i])
		if pos == len(target) {
			return i, i + 1, true
		}
		for j := i + 1; j < len(ws); j++ {
			if j >= skipStart && j < skipEnd {
				break
			}
			if pos+len(ws[j]) > len(target) || target[pos:pos+len(ws[j])] != ws[j] {
				break
			}
			pos += len(ws[j])
			if pos == len(target) {
				return i, j + 1, true
			}
		}
	}
	return 0, 0, false
}

func classifySiblingProviderMap(siblings map[string]string, canonOwners []string) int {
	if len(siblings) == 0 {
		return 0
	}
	conflict := false
	for k, v := range siblings {
		_, isIdent := scopeProviderIdentityKeys[k]
		_, isEndpoint := scopeProviderEndpointKeys[k]
		if !isIdent && !isEndpoint {
			continue
		}
		if isEndpoint && valMatchesProviderDomain(v, canonOwners) {
			return 1
		}
		if isIdent && valMatchesProviderIdentity(v, canonOwners) {
			return 1
		}
		if _, isConf := scopeConflictProviderKeys[k]; isConf && strings.Trim(strings.TrimSpace(v), "\"'`") != "" {
			conflict = true
		}
	}
	if conflict {
		return -1
	}
	return 0
}

func valMatchesProviderIdentity(val string, canonOwners []string) bool {
	v := strings.Trim(strings.TrimSpace(val), "\"'`")
	if v == "" || len(v) > 64 || strings.ContainsAny(v, "\r\n") {
		return false
	}
	ws := scopeWords(v)
	if len(ws) == 0 || len(ws) > 2 {
		return false
	}
	if slices.ContainsFunc(scopeStrip(strings.Join(ws, "")), func(c string) bool { return slices.Contains(canonOwners, c) }) {
		return true
	}
	if len(ws) == 2 && slices.Contains(canonOwners, ws[0]) {
		switch ws[1] {
		case "oauth", "oauth2", "oidc", "sso", "enterprise", "pro", "stt", "tts", "llm", "server":
			return true
		}
	}
	return false
}

// valMatchesProviderDomain checks whether val is a hostname or URL whose
// registrable base domain label matches one of canonOwners (e.g.
// `test1234.auth0.com`, `https://api.deepgram.com/v1`, `api.datadoghq.com`).
// Rejects spoofed domains (`evil-auth0.com`, `example.auth0.com.evil.example`)
// and URL path mentions (`https://github.com/deepgram/deepgram-go-sdk`).
func valMatchesProviderDomain(val string, canonOwners []string) bool {
	v := strings.TrimSpace(val)
	if strings.HasPrefix(v, "[") {
		if mid := strings.Index(v, "]("); mid > 0 {
			if end := strings.IndexByte(v[mid+2:], ')'); end > 0 {
				v = v[mid+2 : mid+2+end]
			}
		}
	}
	v = strings.Trim(strings.TrimSpace(v), "\"'`<>")
	if v == "" || len(v) > 256 || strings.ContainsAny(v, "\r\n") {
		return false
	}
	if idx := strings.Index(v, "://"); idx >= 0 {
		v = v[idx+3:]
	}
	if at := strings.IndexByte(v, '@'); at >= 0 {
		if slash := strings.IndexByte(v, '/'); slash < 0 || at < slash {
			v = v[at+1:]
		}
	}
	if cut := strings.IndexAny(v, "/?#: \t"); cut >= 0 {
		v = v[:cut]
	}
	v = strings.ToLower(strings.TrimRight(v, "."))
	if !strings.ContainsRune(v, '.') {
		return false
	}
	for i := 0; i < len(v); i++ {
		b := v[i]
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '.' || b == '-') {
			return false
		}
	}
	labels := strings.Split(v, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if lbl == "" {
			return false
		}
	}
	baseIdx := len(labels) - 2
	if len(labels) >= 3 && len(labels[len(labels)-1]) == 2 {
		if _, is2LD := scopeSecondLevelTLDs[labels[len(labels)-2]]; is2LD {
			baseIdx = len(labels) - 3
		}
	}
	base := labels[baseIdx]
	for _, owner := range canonOwners {
		if base == owner {
			return true
		}
		if len(owner) >= 4 && strings.HasPrefix(base, owner) {
			if _, ok := scopeDomainSuffixes[base[len(owner):]]; ok {
				return true
			}
		}
	}
	return false
}

// --- Lexer & word utilities ---

func canonicalizeWords(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if c := scopeConcat(item); c != "" {
			out = append(out, c)
		}
	}
	return out
}

func scopeIdentStart(b byte) bool {
	return b == '_' || b == '$' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b >= 0x80
}

func scopeTagByte(b byte) bool {
	return scopeIdentStart(b) || b == '-' || b == '.' || b == ':'
}

func scopeTagName(s string) string {
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s = s[i+1:]
	}
	return strings.ToLower(s)
}

func scopeSection(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if i := strings.IndexByte(line, '#'); i > 0 {
		line = strings.TrimSpace(line[:i])
	}
	if i := strings.IndexByte(line, ';'); i > 0 {
		line = strings.TrimSpace(line[:i])
	}
	name := strings.Trim(line, "[]")
	if len(line) < 3 || line[len(line)-1] != ']' || name == "" {
		return "", false
	}
	for i := 0; i < len(name); i++ {
		if b := name[i]; !scopeIdentStart(b) && !strings.ContainsRune(`.-'" `, rune(b)) {
			return "", false
		}
	}
	return name, true
}

func scopeSplitPath(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == ':' || r == '/' || r == '>' })
}

// scopeWords splits on punctuation and camelCase: "APIKey" -> [api key].
func scopeWords(s string) []string {
	var words []string
	start := -1
	flush := func(end int) {
		if start >= 0 && end > start {
			words = append(words, strings.ToLower(s[start:end]))
		}
		start = -1
	}
	isUpper := func(b byte) bool { return b >= 'A' && b <= 'Z' }
	isLower := func(b byte) bool { return b >= 'a' && b <= 'z' }
	isDigit := func(b byte) bool { return b >= '0' && b <= '9' }
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !isUpper(b) && !isLower(b) && !isDigit(b) {
			flush(i)
			continue
		}
		if start >= 0 && isUpper(b) {
			p := s[i-1]
			if isLower(p) || isDigit(p) || (isUpper(p) && i+1 < len(s) && isLower(s[i+1])) {
				flush(i)
			}
		}
		if start < 0 {
			start = i
		}
	}
	flush(len(s))
	return words
}

func scopeCanon(s string) string  { return strings.Join(scopeWords(s), "_") }
func scopeConcat(s string) string { return strings.Join(scopeWords(s), "") }

func scopeJoin(toks []scopeTok) string {
	parts := make([]string, len(toks))
	for i, t := range toks {
		parts[i] = t.text
	}
	return strings.Join(parts, " ")
}

// scopeStrip lists s and each spelling left by removing neutral suffixes:
// "deepgramclient" -> [deepgramclient deepgram]. Returns nil when s is all
// neutral ("clientoptions").
func scopeStrip(s string) []string {
	if s == "" {
		return nil
	}
	out := []string{s}
	for changed := true; changed; {
		changed = false
		for _, n := range scopeNeutral {
			if strings.HasSuffix(s, n) {
				if s = s[:len(s)-len(n)]; s == "" {
					return nil
				}
				out, changed = append(out, s), true
				break
			}
		}
	}
	return out
}
