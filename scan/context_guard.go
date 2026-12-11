package scan

import (
	"encoding/binary"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/internal/regexspan"
)

// keywordGuard is a necessary condition for a keyword hit to be part of a
// match, so it must accept a hit at the keyword every match contains. A
// rejected hit does not admit its rule. It also loses its search window when
// narrowsWindows reports that plans are measured from the checked keyword.
type keywordGuard interface {
	possible(raw string, start, end int) bool
	narrowsWindows() bool
}

// contextGuard runs a rule's own syntax on both sides of a keyword. Each
// top-level alternative of the regex contains a keyword element. The text
// before a hit must be able to end the syntax preceding that element, and
// the text after it must be able to continue the match.
type contextGuard struct {
	branches []contextBranch
	hasPlans bool
	bound    bool
}

type contextBranch struct {
	words         []string        // folded ASCII keywords that match this branch's keyword element
	patternIDs    []int           // sorted Aho-Corasick pattern IDs corresponding to words
	before, after *lazyGuardDFA   // nil leaves that side unconstrained
	plan          *regexspan.Plan // window measured from this branch's keyword element
}

func (b *contextBranch) acceptsPattern(patternID int) bool {
	for _, id := range b.patternIDs {
		if id == patternID {
			return true
		}
	}
	return false
}

func (b *contextBranch) matchesWord(raw string, start, end int) bool {
	if len(b.words) == 0 {
		return true
	}
	var buf [64]byte
	n := 0
	for _, r := range raw[start:end] {
		c, ok := guardFoldASCII(r)
		if !ok || n >= len(buf) {
			return true
		}
		buf[n] = c
		n++
	}
	word := string(buf[:n])
	for _, w := range b.words {
		if w == word {
			return true
		}
	}
	return false
}

// bindPatterns attaches Aho-Corasick pattern IDs to each branch so per-hit
// dispatch avoids string comparisons.
func (g *contextGuard) bindPatterns(patternIDForWord map[string]int) {
	for i := range g.branches {
		b := &g.branches[i]
		b.patternIDs = b.patternIDs[:0]
		for _, w := range b.words {
			if id, ok := patternIDForWord[w]; ok && !slices.Contains(b.patternIDs, id) {
				b.patternIDs = append(b.patternIDs, id)
			}
		}
		slices.Sort(b.patternIDs)
	}
	g.bound = true
}

// When every branch carries its own plan measured from its own keyword element,
// rejected hits do not need to retain windows. Otherwise a match's window may
// be measured from a different keyword, so rejected hits keep their windows.
func (g *contextGuard) narrowsWindows() bool { return g.hasPlans }

func (g *contextGuard) possible(raw string, start, end int) bool {
	for i := range g.branches {
		branch := &g.branches[i]
		if !branch.matchesWord(raw, start, end) {
			continue
		}
		if branch.before.backward(raw, start) && branch.after.forward(raw, end) {
			return true
		}
	}
	return false
}

// addWindows checks the guard for a keyword/anchor hit and records only the
// accepting branches' plans when hasPlans is true (or fallbackPlan otherwise).
// It reports whether any branch accepted the hit.
func (g *contextGuard) addWindows(patternID int, raw string, start, end int, candidates *ruleCandidates, ruleIndex int, fallbackPlan *regexspan.Plan) bool {
	matched := false
	for i := range g.branches {
		branch := &g.branches[i]
		if g.bound {
			if !branch.acceptsPattern(patternID) {
				continue
			}
		} else if !branch.matchesWord(raw, start, end) {
			continue
		}
		if branch.before.backward(raw, start) && branch.after.forward(raw, end) {
			matched = true
			if g.hasPlans {
				candidates.addWindow(ruleIndex, raw, start, end, branch.plan)
			}
		}
	}
	if !g.hasPlans && fallbackPlan != nil {
		candidates.addWindow(ruleIndex, raw, start, end, fallbackPlan)
	}
	return matched
}

func inferContextGuard(re *syntax.Regexp, keywords []string) *contextGuard {
	if len(keywords) == 0 {
		return nil
	}
	words := make(map[string]bool, len(keywords))
	for _, keyword := range keywords {
		if keyword == "" {
			return nil
		}
		words[strings.ToLower(keyword)] = true
	}
	re = stripCaptures(re)
	// Prefer per-alternative contexts; fall back to the whole expression.
	if re.Op == syntax.OpConcat && len(re.Sub) > 0 {
		for i, sub := range re.Sub {
			if alt := stripCaptures(sub); alt.Op == syntax.OpAlternate {
				if g := contextBranches(re.Sub[:i], alt.Sub, re.Sub[i+1:], words); g != nil {
					return g
				}
			}
		}
	}
	if re.Op == syntax.OpAlternate {
		return contextBranches(nil, re.Sub, nil, words)
	}
	return contextBranches(nil, []*syntax.Regexp{re}, nil, words)
}

type keywordSplit struct {
	before []*syntax.Regexp
	after  []*syntax.Regexp
	words  []string
}

const maxExpandedBranches = 24

func contextBranches(prefix, alternatives, rest []*syntax.Regexp, words map[string]bool) *contextGuard {
	g := &contextGuard{branches: nil, hasPlans: true, bound: false}
	constrained := false
	for _, alternative := range alternatives {
		elements := flattenElements(alternative)
		splits, ok := expandKeywordBranches(elements, words)
		if !ok {
			return nil
		}
		if len(g.branches)+len(splits) > maxExpandedBranches {
			return nil
		}
		for _, split := range splits {
			beforeTotal := split.before
			if len(prefix) > 0 {
				beforeTotal = append(slices.Clone(prefix), split.before...)
			}
			afterTotal := split.after
			if len(rest) > 0 {
				afterTotal = append(slices.Clone(split.after), rest...)
			}

			branch := contextBranch{
				words:      split.words,
				patternIDs: nil,
				before:     nil,
				after:      nil,
				plan:       regexspan.MeasurePlan(beforeTotal, afterTotal),
			}
			if branch.plan == nil {
				g.hasPlans = false
			}
			// Reversal turns the prefix's leading optional syntax into trailing syntax.
			var beforeCands []*syntax.Regexp
			if len(beforeTotal) > 0 {
				if rev := withoutOptionalSuffix(reverseSyntax(concatOf(beforeTotal))); !matchesEmpty(rev) {
					beforeCands = append(beforeCands, rev)
				}
				if len(prefix) > 0 && len(split.before) > 0 {
					if rev := withoutOptionalSuffix(reverseSyntax(concatOf(split.before))); !matchesEmpty(rev) {
						beforeCands = append(beforeCands, rev)
					}
				}
			}
			if len(beforeCands) > 0 {
				branch.before = newLazyGuardDFA(beforeCands)
			}

			var afterCands []*syntax.Regexp
			if len(rest) > 0 {
				// The rest of the regex sharpens the condition when it stays small.
				if full := withoutOptionalSuffix(concatOf(afterTotal)); !matchesEmpty(full) {
					afterCands = append(afterCands, full)
				}
			}
			if len(split.after) > 0 {
				if tail := withoutOptionalSuffix(concatOf(split.after)); !matchesEmpty(tail) {
					afterCands = append(afterCands, tail)
				}
			}
			if len(afterCands) > 0 {
				branch.after = newLazyGuardDFA(afterCands)
			}
			constrained = constrained || branch.before != nil || branch.after != nil
			g.branches = append(g.branches, branch)
		}
	}
	if !constrained {
		return nil
	}
	return g
}

func flattenElements(re *syntax.Regexp) []*syntax.Regexp {
	re = stripCaptures(re)
	if re.Op != syntax.OpConcat {
		return []*syntax.Regexp{re}
	}
	var out []*syntax.Regexp
	for _, sub := range re.Sub {
		s := stripCaptures(sub)
		if s.Op == syntax.OpConcat {
			out = append(out, flattenElements(s)...)
		} else {
			out = append(out, s)
		}
	}
	return out
}

func mergeAdjacentLiterals(elems []*syntax.Regexp) []*syntax.Regexp {
	if len(elems) < 2 {
		return elems
	}
	out := make([]*syntax.Regexp, 0, len(elems))
	for _, e := range elems {
		if len(out) > 0 && e.Op == syntax.OpLiteral && out[len(out)-1].Op == syntax.OpLiteral &&
			(out[len(out)-1].Flags&syntax.FoldCase) == (e.Flags&syntax.FoldCase) {
			merged := *out[len(out)-1]
			merged.Rune = append(slices.Clone(merged.Rune), e.Rune...)
			out[len(out)-1] = &merged
			continue
		}
		out = append(out, e)
	}
	return out
}

func expandKeywordBranches(elements []*syntax.Regexp, words map[string]bool) ([]keywordSplit, bool) {
	if before, after, matchedWords, ok := splitAtKeyword(elements, words); ok {
		return []keywordSplit{{before: before, after: after, words: matchedWords}}, true
	}
	// Distribute over a single inner alternation whose branches each contain a
	// keyword element (e.g. `(?:P(?:ASSW(?:OR)?D|SW)|[_.-]PW)`).
	for i, e := range elements {
		alt := stripCaptures(e)
		if alt.Op != syntax.OpAlternate || len(alt.Sub) == 0 || len(alt.Sub) > maxExpandedBranches {
			continue
		}
		var splits []keywordSplit
		allOK := true
		for _, sub := range alt.Sub {
			if matched, found := keywordElementWords(sub, words); found {
				splits = append(splits, keywordSplit{
					before: slices.Clone(elements[:i]),
					after:  slices.Clone(elements[i+1:]),
					words:  matched,
				})
				continue
			}
			subElems := flattenElements(sub)
			if sb, sa, sw, ok := splitAtKeyword(subElems, words); ok {
				b := append(slices.Clone(elements[:i]), sb...)
				a := append(slices.Clone(sa), elements[i+1:]...)
				splits = append(splits, keywordSplit{before: b, after: a, words: sw})
				continue
			}
			// syntax.Parse factors common prefixes like `passw|psw` into `p(?:assw|sw)`.
			if len(subElems) >= 2 && subElems[0].Op == syntax.OpLiteral {
				if innerAlt := stripCaptures(subElems[1]); innerAlt.Op == syntax.OpAlternate && len(splits)+len(innerAlt.Sub) <= maxExpandedBranches {
					innerOK := true
					for _, inner := range innerAlt.Sub {
						expanded := make([]*syntax.Regexp, 0, 2+len(subElems))
						expanded = append(expanded, subElems[0])
						expanded = append(expanded, flattenElements(inner)...)
						expanded = append(expanded, subElems[2:]...)
						expanded = mergeAdjacentLiterals(expanded)
						sb, sa, sw, ok := splitAtKeyword(expanded, words)
						if !ok {
							innerOK = false
							break
						}
						b := append(slices.Clone(elements[:i]), sb...)
						a := append(slices.Clone(sa), elements[i+1:]...)
						splits = append(splits, keywordSplit{before: b, after: a, words: sw})
					}
					if innerOK {
						continue
					}
				}
			}
			allOK = false
			break
		}
		if allOK && len(splits) > 0 && len(splits) <= maxExpandedBranches {
			return splits, true
		}
	}
	return nil, false
}

// splitAtKeyword returns the syntax on each side of the first keyword
// element. A literal may merge a keyword with adjacent text, as in "secret>";
// it is split around its earliest keyword.
func splitAtKeyword(elements []*syntax.Regexp, words map[string]bool) ([]*syntax.Regexp, []*syntax.Regexp, []string, bool) {
	for i, e := range elements {
		if matched, found := keywordElementWords(e, words); found {
			return elements[:i], elements[i+1:], matched, true
		}
		if pre, post, word, found := splitKeywordLiteral(e, words); found {
			return append(slices.Clone(elements[:i]), pre...), append(post, elements[i+1:]...), []string{word}, true
		}
	}
	return nil, nil, nil, false
}

func splitKeywordLiteral(re *syntax.Regexp, words map[string]bool) ([]*syntax.Regexp, []*syntax.Regexp, string, bool) {
	re = stripCaptures(re)
	if re.Op != syntax.OpLiteral {
		return nil, nil, "", false
	}
	folded := make([]byte, len(re.Rune))
	for i, r := range re.Rune {
		b, ok := guardFoldASCII(r)
		if !ok {
			return nil, nil, "", false
		}
		folded[i] = b
	}
	text := string(folded)
	at, length := -1, 0
	var chosen string
	for w := range words {
		i := strings.Index(text, w)
		if i >= 0 && (at < 0 || i < at || i == at && len(w) > length) {
			at, length, chosen = i, len(w), w
		}
	}
	if at < 0 {
		return nil, nil, "", false
	}
	part := func(runes []rune) []*syntax.Regexp {
		if len(runes) == 0 {
			return nil
		}
		return []*syntax.Regexp{{Op: syntax.OpLiteral, Flags: re.Flags, Rune: slices.Clone(runes)}}
	}
	return part(re.Rune[:at]), part(re.Rune[at+length:]), chosen, true
}

// literalGuard checks a mandatory exact ASCII literal for rules without
// keyword-based search windows. It locates the literal via strings.Index
// and verifies backward/forward guard DFAs around each occurrence.
type literalGuard struct {
	lit    string
	before *lazyGuardDFA
	after  *lazyGuardDFA
	plan   *regexspan.Plan
}

func inferLiteralGuard(re *syntax.Regexp) *literalGuard {
	lit, before, after := regexspan.RequiredExactLiteral(re)
	if len(lit) < 2 {
		return nil
	}
	var beforeCands []*syntax.Regexp
	if len(before) > 0 {
		if rev := withoutOptionalSuffix(reverseSyntax(concatOf(before))); !matchesEmpty(rev) {
			beforeCands = append(beforeCands, rev)
		}
		if last := lastNonEmptyElement(before); last != nil {
			if rev := withoutOptionalSuffix(reverseSyntax(last)); !matchesEmpty(rev) {
				beforeCands = append(beforeCands, rev)
			}
		}
	}
	var afterCands []*syntax.Regexp
	if len(after) > 0 {
		if full := withoutOptionalSuffix(concatOf(after)); !matchesEmpty(full) {
			afterCands = append(afterCands, full)
		}
		if first := firstNonEmptyElement(after); first != nil {
			if head := withoutOptionalSuffix(first); !matchesEmpty(head) {
				afterCands = append(afterCands, head)
			}
		}
	}
	plan := regexspan.MeasurePlan(before, after)
	if len(beforeCands) == 0 && len(afterCands) == 0 && plan == nil {
		return nil
	}
	g := &literalGuard{lit: lit, before: nil, after: nil, plan: plan}
	if len(beforeCands) > 0 {
		g.before = newLazyGuardDFA(beforeCands)
	}
	if len(afterCands) > 0 {
		g.after = newLazyGuardDFA(afterCands)
	}
	return g
}

func lastNonEmptyElement(elems []*syntax.Regexp) *syntax.Regexp {
	for i := len(elems) - 1; i >= 0; i-- {
		if !matchesEmpty(elems[i]) {
			return elems[i]
		}
	}
	return nil
}

func firstNonEmptyElement(elems []*syntax.Regexp) *syntax.Regexp {
	for _, e := range elems {
		if !matchesEmpty(e) {
			return e
		}
	}
	return nil
}

func (g *literalGuard) possible(raw string) bool {
	for pos := 0; pos < len(raw); {
		idx := strings.Index(raw[pos:], g.lit)
		if idx < 0 {
			return false
		}
		start := pos + idx
		end := start + len(g.lit)
		if g.before.backward(raw, start) && g.after.forward(raw, end) {
			return true
		}
		pos = start + 1
	}
	return false
}

func (g *literalGuard) collectWindows(raw string, w *regexspan.Windows) {
	for pos := 0; pos < len(raw); {
		idx := strings.Index(raw[pos:], g.lit)
		if idx < 0 {
			return
		}
		start := pos + idx
		end := start + len(g.lit)
		if g.before.backward(raw, start) && g.after.forward(raw, end) {
			w.Add(raw, start, end, g.plan)
		}
		pos = start + 1
	}
}

// withoutOptionalSuffix drops syntax a match may end without. The guard
// accepts once any match is reachable, so its decisions are unchanged.
func withoutOptionalSuffix(re *syntax.Regexp) *syntax.Regexp {
	switch re.Op {
	case syntax.OpCapture:
		return withoutOptionalSuffix(re.Sub[0])
	case syntax.OpQuest, syntax.OpStar:
		return &syntax.Regexp{Op: syntax.OpEmptyMatch}
	case syntax.OpRepeat:
		if re.Min == 0 {
			return &syntax.Regexp{Op: syntax.OpEmptyMatch}
		}
	case syntax.OpConcat:
		subs := slices.Clone(re.Sub)
		for len(subs) > 0 {
			last := withoutOptionalSuffix(subs[len(subs)-1])
			if last.Op != syntax.OpEmptyMatch {
				subs[len(subs)-1] = last
				break
			}
			subs = subs[:len(subs)-1]
		}
		if len(subs) == 0 {
			return &syntax.Regexp{Op: syntax.OpEmptyMatch}
		}
		return concatOf(subs)
	case syntax.OpAlternate:
		subs := make([]*syntax.Regexp, len(re.Sub))
		for i, sub := range re.Sub {
			if subs[i] = withoutOptionalSuffix(sub); subs[i].Op == syntax.OpEmptyMatch {
				return subs[i]
			}
		}
		return &syntax.Regexp{Op: syntax.OpAlternate, Sub: subs}
	}
	return re
}

// matchesEmpty reports syntax that imposes no condition after the dropping
// of optional suffixes, including zero-width assertions the guard ignores.
func matchesEmpty(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			if !matchesEmpty(sub) {
				return false
			}
		}
		return true
	case syntax.OpCapture:
		return matchesEmpty(re.Sub[0])
	}
	return false
}

func stripCaptures(re *syntax.Regexp) *syntax.Regexp {
	for re.Op == syntax.OpCapture {
		re = re.Sub[0]
	}
	return re
}

func concatOf(subs []*syntax.Regexp) *syntax.Regexp {
	if len(subs) == 1 {
		return subs[0]
	}
	return &syntax.Regexp{Op: syntax.OpConcat, Sub: subs}
}

// The keyword element matches exactly a subset of the keywords that report a hit.
func keywordElementWords(re *syntax.Regexp, words map[string]bool) ([]string, bool) {
	literals, ok := foldedLiterals(re)
	if !ok || len(literals) == 0 {
		return nil, false
	}
	for _, literal := range literals {
		if !words[literal] {
			return nil, false
		}
	}
	return literals, true
}

// reverseSyntax matches the reversed strings of re. Empty-width assertions
// are kept in place; the guard treats them as satisfied.
func reverseSyntax(re *syntax.Regexp) *syntax.Regexp {
	reversed := *re
	switch re.Op {
	case syntax.OpLiteral:
		reversed.Rune = slices.Clone(re.Rune)
		slices.Reverse(reversed.Rune)
	case syntax.OpConcat:
		reversed.Sub = make([]*syntax.Regexp, len(re.Sub))
		for i, sub := range re.Sub {
			reversed.Sub[len(re.Sub)-1-i] = reverseSyntax(sub)
		}
	default:
		if len(re.Sub) > 0 {
			reversed.Sub = make([]*syntax.Regexp, len(re.Sub))
			for i, sub := range re.Sub {
				reversed.Sub[i] = reverseSyntax(sub)
			}
		}
	}
	return &reversed
}

const (
	// Larger programs rarely fit the state limit; skip them before building.
	maxGuardInsts      = 2048
	maxGuardCount      = 8
	maxGuardCountTight = 24
	maxGuardStates     = 1024
	// maxGuardBytes bounds the work per hit. Longer contexts are left to the
	// regex, which still sees the complete window.
	maxGuardBytes = 512
	deadState     = 0
)

// guardDFA recognizes the strings that can begin (or, reversed, end) an
// expression. Empty-width assertions count as satisfied and non-ASCII input
// is accepted, so the DFA over-approximates the expression.
type guardDFA struct {
	classes [utf8.RuneSelf]uint8
	stride  int
	next    []uint16
	accept  []bool
	start   uint16
}

// lazyGuardDFA builds the first candidate expression whose DFA fits.
type lazyGuardDFA struct {
	once       sync.Once
	candidates []*syntax.Regexp
	dfa        *guardDFA
}

func newLazyGuardDFA(candidates []*syntax.Regexp) *lazyGuardDFA {
	return &lazyGuardDFA{candidates: candidates}
}

func (l *lazyGuardDFA) get() *guardDFA {
	l.once.Do(func() {
		for _, candidate := range l.candidates {
			if l.dfa = compileGuardDFA(candidate, maxGuardCountTight, maxGuardCountTight, true); l.dfa != nil {
				break
			}
			if l.dfa = compileGuardDFA(candidate, maxGuardCount, maxGuardCount, true); l.dfa != nil {
				break
			}
			// Relax bounded upper counts (e.g. {0,5}) while keeping lower bounds
			// (e.g. {10,150}) so complex assignment+value expressions fit the state cap.
			if l.dfa = compileGuardDFA(candidate, 4, 10, true); l.dfa != nil {
				break
			}
			if l.dfa = compileGuardDFA(candidate, 4, 4, true); l.dfa != nil {
				break
			}
		}
		l.candidates = nil
	})
	return l.dfa
}

func (l *lazyGuardDFA) forward(raw string, pos int) bool {
	if l == nil {
		return true
	}
	d := l.get()
	if d == nil {
		return true
	}
	state := d.start
	limit := min(len(raw), pos+maxGuardBytes)
	for ; ; pos++ {
		if d.accept[state] {
			return true
		}
		if pos == len(raw) {
			return false
		}
		if pos == limit || raw[pos] >= utf8.RuneSelf {
			return true
		}
		if state = d.next[int(state)*d.stride+int(d.classes[raw[pos]])]; state == deadState {
			return false
		}
	}
}

func (l *lazyGuardDFA) backward(raw string, pos int) bool {
	if l == nil {
		return true
	}
	d := l.get()
	if d == nil {
		return true
	}
	state := d.start
	limit := max(0, pos-maxGuardBytes)
	for ; ; pos-- {
		if d.accept[state] {
			return true
		}
		if pos == 0 {
			return false
		}
		if pos == limit || raw[pos-1] >= utf8.RuneSelf {
			return true
		}
		if state = d.next[int(state)*d.stride+int(d.classes[raw[pos-1]])]; state == deadState {
			return false
		}
	}
}

func compileGuardDFA(re *syntax.Regexp, maxUpper, maxLower int, relaxComplex bool) *guardDFA {
	prog, err := syntax.Compile(relaxCounts(re, maxUpper, maxLower, relaxComplex).Simplify())
	if err != nil || len(prog.Inst) > maxGuardInsts {
		return nil
	}
	n := len(prog.Inst)
	words := (n + 63) / 64

	// consuming[b] is the set of instructions that consume ASCII byte b.
	// Store all 128 bitsets in one flat backing slice to avoid 128 heap allocs.
	consumingBacking := make([]uint64, utf8.RuneSelf*words)
	consuming := make([][]uint64, utf8.RuneSelf)
	for b := range consuming {
		set := consumingBacking[b*words : (b+1)*words]
		for pc := range prog.Inst {
			inst := &prog.Inst[pc]
			var ok bool
			switch inst.Op {
			case syntax.InstRune:
				ok = inst.MatchRune(rune(b))
			case syntax.InstRune1:
				ok = rune(b) == inst.Rune[0]
			case syntax.InstRuneAny:
				ok = true
			case syntax.InstRuneAnyNotNL:
				ok = b != '\n'
			}
			if ok {
				set[pc/64] |= 1 << (pc % 64)
			}
		}
		consuming[b] = set
	}

	// Bytes consumed by the same instructions share a column.
	d := &guardDFA{}
	columns := make(map[string]uint8, 32)
	var representatives []byte
	var keyBuf []byte
	for b := range utf8.RuneSelf {
		keyBuf = appendWords(keyBuf[:0], consuming[b])
		class, ok := columns[string(keyBuf)]
		if !ok {
			class = uint8(len(columns))
			columns[string(keyBuf)] = class
			representatives = append(representatives, byte(b))
		}
		d.classes[b] = class
	}
	d.stride = len(representatives)

	// A state is the sorted set of consuming instructions, plus Match,
	// reachable by following every non-consuming instruction.
	visited := make([]bool, n)
	var stack, touched, closureBuf []uint32
	closure := func(pcs []uint32) []uint32 {
		out := closureBuf[:0]
		stack = append(stack[:0], pcs...)
		for len(stack) > 0 {
			pc := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if visited[pc] {
				continue
			}
			visited[pc] = true
			touched = append(touched, pc)
			inst := &prog.Inst[pc]
			switch inst.Op {
			case syntax.InstAlt, syntax.InstAltMatch:
				stack = append(stack, inst.Arg, inst.Out)
			case syntax.InstCapture, syntax.InstNop, syntax.InstEmptyWidth:
				stack = append(stack, inst.Out)
			case syntax.InstMatch, syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
				out = append(out, pc)
			}
		}
		for _, pc := range touched {
			visited[pc] = false
		}
		touched = touched[:0]
		slices.Sort(out)
		closureBuf = out
		return out
	}

	ids := make(map[string]uint16, 64)
	sets := [][]uint32{nil} // state 0 is dead
	d.accept = []bool{false}
	add := func(pcs []uint32) (uint16, bool) {
		if len(pcs) == 0 {
			return deadState, true
		}
		keyBuf = keyBuf[:0]
		for _, pc := range pcs {
			keyBuf = binary.LittleEndian.AppendUint32(keyBuf, pc)
		}
		if id, ok := ids[string(keyBuf)]; ok {
			return id, true
		}
		if len(sets) >= maxGuardStates {
			return 0, false
		}
		id := uint16(len(sets))
		ids[string(keyBuf)] = id
		sets = append(sets, slices.Clone(pcs))
		d.accept = append(d.accept, slices.ContainsFunc(pcs, func(pc uint32) bool { return prog.Inst[pc].Op == syntax.InstMatch }))
		return id, true
	}
	start, _ := add(closure([]uint32{uint32(prog.Start)}))
	d.start = start
	d.next = make([]uint16, d.stride) // the dead row
	var targets []uint32
	for id := 1; id < len(sets); id++ {
		for _, b := range representatives {
			set := consuming[b]
			targets = targets[:0]
			for _, pc := range sets[id] {
				if set[pc/64]&(1<<(pc%64)) != 0 {
					targets = append(targets, prog.Inst[pc].Out)
				}
			}
			next, ok := add(closure(targets))
			if !ok {
				return nil
			}
			d.next = append(d.next, next)
		}
	}
	return d
}

// syntaxSize counts approximate AST nodes up to cap to identify complex
// repeated subexpressions whose exact duplication would blow up Simplify.
func syntaxSize(re *syntax.Regexp, cap int) int {
	switch re.Op {
	case syntax.OpLiteral:
		return min(cap, max(1, len(re.Rune)))
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 1
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return 0
	default:
		total := 0
		for _, sub := range re.Sub {
			total += syntaxSize(sub, cap-total)
			if total >= cap {
				return cap
			}
		}
		return total
	}
}

// relaxCounts opens long counted repetitions (and repetitions of complex
// subtrees when relaxComplex is true). The accepted language only grows, so
// the guard stays sound while its DFA stays small.
func relaxCounts(re *syntax.Regexp, maxUpper, maxLower int, relaxComplex bool) *syntax.Regexp {
	relaxed := *re
	if len(re.Sub) > 0 {
		relaxed.Sub = make([]*syntax.Regexp, len(re.Sub))
		for i, sub := range re.Sub {
			relaxed.Sub[i] = relaxCounts(sub, maxUpper, maxLower, relaxComplex)
		}
	}
	if re.Op == syntax.OpRepeat {
		if relaxComplex && re.Max != 1 && len(re.Sub) == 1 && syntaxSize(re.Sub[0], 8) > 4 {
			if re.Min == 0 {
				relaxed.Op = syntax.OpStar
				relaxed.Min = 0
				relaxed.Max = -1
			} else {
				relaxed.Op = syntax.OpPlus
				relaxed.Min = 0
				relaxed.Max = -1
			}
		} else if re.Max < 0 || re.Max > maxUpper {
			relaxed.Min = min(re.Min, maxLower)
			relaxed.Max = -1
		}
	}
	return &relaxed
}

func appendWords(dst []byte, words []uint64) []byte {
	for _, w := range words {
		dst = binary.LittleEndian.AppendUint64(dst, w)
	}
	return dst
}
