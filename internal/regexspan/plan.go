// Package regexspan derives conservative search windows around rule keywords.
// A plan is available only when every regex match must contain a keyword and
// the surrounding text has a provable byte or newline bound.
package regexspan

import (
	"regexp/syntax"
	"slices"
	"strings"
	"unicode/utf8"
)

// Plan bounds text before and after a keyword. A negative Before means the
// prefix has unbounded length but contains at most BeforeNewlines newline bytes.
// A negative After means the suffix has unbounded length but contains at most
// Newlines newline bytes.
type Plan struct {
	Before, BeforeNewlines int
	After, Newlines        int
	// RequiredByte is mandatory ASCII punctuation absent from the keywords.
	// Zero means no additional literal requirement was proven.
	RequiredByte byte
	// RequiredExact holds mandatory exact-case ASCII literals of at least 2 bytes
	// not guaranteed by every keyword.
	RequiredExact []string
	// RequiredFolded holds mandatory lowercase ASCII literals of at least 2 bytes
	// (case-insensitive) not guaranteed by every keyword.
	RequiredFolded []string
}

// Compile returns nil when narrowing could omit a match. Keywords remain an
// independent eligibility filter; they need not be literal regex prefixes.
// re must be parsed with syntax.Perl flags and is never modified.
func Compile(re *syntax.Regexp, keywords []string) *Plan {
	if len(keywords) == 0 {
		return nil
	}
	for _, keyword := range keywords {
		if keyword == "" {
			return nil
		}
		for _, r := range keyword {
			if r >= utf8.RuneSelf || r == rune(wildcard[0]) || r == rune(newlineWildcard[0]) {
				return nil
			}
		}
	}
	plan := analyze(re, keywords)
	if plan != nil {
		PopulateRequirements(plan, re, keywords)
	}
	return plan
}

// PopulateRequirements attaches proven mandatory punctuation and literal
// requirements from re that are not already guaranteed by every keyword.
func PopulateRequirements(plan *Plan, re *syntax.Regexp, keywords []string) {
	required := mandatoryPunctuation(re)
	for _, keyword := range keywords {
		for i := range keyword {
			required[keyword[i]] = false
		}
	}
	for b, needed := range required {
		if needed {
			plan.RequiredByte = byte(b)
			break
		}
	}
	plan.RequiredExact, plan.RequiredFolded = RequiredLiterals(re, keywords)
}

// MeasurePlan builds a window plan from the regex syntax preceding and
// following a matched anchor element. Returns nil when either side has neither
// a finite byte bound nor a finite newline bound.
func MeasurePlan(before, after []*syntax.Regexp) *Plan {
	var bw, aw width
	for _, sub := range before {
		w := measure(sub)
		bw.bytes = add(bw.bytes, w.bytes)
		bw.lines = add(bw.lines, w.lines)
	}
	if bw.bytes < 0 && bw.lines < 0 {
		return nil
	}
	for _, sub := range after {
		w := measure(sub)
		aw.bytes = add(aw.bytes, w.bytes)
		aw.lines = add(aw.lines, w.lines)
	}
	if aw.bytes < 0 && aw.lines < 0 {
		return nil
	}
	return &Plan{
		Before:         bw.bytes,
		BeforeNewlines: bw.lines,
		After:          aw.bytes,
		Newlines:       aw.lines,
		RequiredByte:   0,
		RequiredExact:  nil,
		RequiredFolded: nil,
	}
}

func analyze(re *syntax.Regexp, keywords []string) *Plan {
	if literals, ok := literalAlternatives(re); ok {
		return literalPlan(literals, keywords)
	}
	switch re.Op {
	case syntax.OpCapture:
		return analyze(re.Sub[0], keywords)
	case syntax.OpConcat:
		var before width
		for i, sub := range re.Sub {
			end := i + 1
			plan := analyze(sub, keywords)
			// Captures can split a required keyword, e.g. (https?)://.
			// Join only finite literal siblings, preserving capture syntax.
			for plan == nil && end < len(re.Sub) {
				end++
				joined := &syntax.Regexp{Op: syntax.OpConcat, Sub: re.Sub[i:end]}
				literals, ok := literalAlternatives(joined)
				if !ok {
					break
				}
				plan = literalPlan(literals, keywords)
			}
			if plan != nil {
				plan.Before = add(before.bytes, plan.Before)
				plan.BeforeNewlines = add(before.lines, plan.BeforeNewlines)
				for _, suffix := range re.Sub[end:] {
					w := measure(suffix)
					plan.After = add(plan.After, w.bytes)
					plan.Newlines = add(plan.Newlines, w.lines)
				}
				if (plan.Before >= 0 || plan.BeforeNewlines >= 0) && (plan.After >= 0 || plan.Newlines >= 0) {
					return plan
				}
			}
			w := measure(sub)
			before.bytes = add(before.bytes, w.bytes)
			before.lines = add(before.lines, w.lines)
			if before.bytes < 0 && before.lines < 0 {
				break
			}
		}
	case syntax.OpAlternate:
		combined := &Plan{}
		for _, sub := range re.Sub {
			plan := analyze(sub, keywords)
			if plan == nil {
				return nil
			}
			combined.Before = widest(combined.Before, plan.Before)
			combined.BeforeNewlines = widest(combined.BeforeNewlines, plan.BeforeNewlines)
			combined.After = widest(combined.After, plan.After)
			combined.Newlines = widest(combined.Newlines, plan.Newlines)
		}
		return combined
	}
	return nil
}

func literalPlan(literals, keywords []string) *Plan {
	var combined Plan
	for _, literal := range literals {
		lower := strings.ToLower(literal)
		found := false
		for _, keyword := range keywords {
			if index := strings.Index(lower, strings.ToLower(keyword)); index >= 0 {
				head := literal[:index]
				tail := literal[index+len(keyword):]
				combined.Before = max(combined.Before, len(head)*utf8.UTFMax)
				combined.BeforeNewlines = max(combined.BeforeNewlines, strings.Count(head, "\n")+strings.Count(head, newlineWildcard))
				combined.After = max(combined.After, len(tail)*utf8.UTFMax)
				combined.Newlines = max(combined.Newlines, strings.Count(tail, "\n")+strings.Count(tail, newlineWildcard))
				found = true
				break
			}
		}
		if !found {
			return nil
		}
	}
	return &combined
}

// Wide classes and dots expand to one placeholder byte that no keyword may
// contain. A keyword found beside a placeholder is in every expansion, and
// widths count each placeholder as a full rune.
const (
	wildcard        = "\x00"
	newlineWildcard = "\x01" // may also match a newline
)

func wildcardFor(ranges []rune) string {
	for i := 0; i < len(ranges); i += 2 {
		if ranges[i] <= '\n' && '\n' <= ranges[i+1] {
			return newlineWildcard
		}
	}
	return wildcard
}

// syntax.Parse factors alternatives such as access|auth into a(?:ccess|uth).
// Expand only small, entirely literal subtrees to recover those anchors.
func literalAlternatives(re *syntax.Regexp) ([]string, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r >= utf8.RuneSelf {
				return nil, false
			}
		}
		return []string{string(re.Rune)}, true
	case syntax.OpAnyCharNotNL:
		return []string{wildcard}, true
	case syntax.OpAnyChar:
		return []string{newlineWildcard}, true
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return []string{""}, true
	case syntax.OpCapture:
		return literalAlternatives(re.Sub[0])
	case syntax.OpQuest:
		values, ok := literalAlternatives(re.Sub[0])
		return append(values, ""), ok
	case syntax.OpCharClass:
		var values []string
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i+1] >= utf8.RuneSelf || int(re.Rune[i+1]-re.Rune[i])+len(values) >= 16 {
				return []string{wildcardFor(re.Rune)}, true
			}
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				values = append(values, string(r))
			}
		}
		return values, true
	case syntax.OpConcat, syntax.OpAlternate:
		var values []string
		if re.Op == syntax.OpConcat {
			values = []string{""}
		}
		for _, sub := range re.Sub {
			next, ok := literalAlternatives(sub)
			if !ok {
				return nil, false
			}
			if re.Op == syntax.OpAlternate {
				values = append(values, next...)
			} else {
				if len(values)*len(next) > 64 {
					return nil, false
				}
				joined := make([]string, 0, len(values)*len(next))
				for _, prefix := range values {
					for _, suffix := range next {
						if len(prefix)+len(suffix) > 256 {
							return nil, false
						}
						joined = append(joined, prefix+suffix)
					}
				}
				values = joined
			}
			if len(values) > 64 {
				return nil, false
			}
		}
		return values, true
	}
	return nil, false
}

// minAnchorLength keeps anchors selective. The keyword matcher also skips
// binary input only while every pattern has at least three bytes.
const minAnchorLength = 3

// Anchors proposes lowercase ASCII literals, one of which every match of re
// contains. Compile still has to prove that they bound a match. It returns
// nil when no such set of at most 16 literals of three or more bytes exists.
func Anchors(re *syntax.Regexp) []string {
	// A rejected set can still hold short literals; one would disable the
	// keyword matcher's pair skipping for every rule.
	anchors, ok := requiredLiterals(re)
	if !ok {
		return nil
	}
	return anchors
}

func requiredLiterals(re *syntax.Regexp) ([]string, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		literal := make([]byte, 0, len(re.Rune))
		for _, r := range re.Rune {
			if r >= utf8.RuneSelf {
				return nil, false
			}
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
			}
			literal = append(literal, byte(r))
		}
		return []string{string(literal)}, len(literal) >= minAnchorLength
	case syntax.OpCapture, syntax.OpPlus:
		return requiredLiterals(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return requiredLiterals(re.Sub[0])
		}
	case syntax.OpConcat:
		// Any required element will do. Prefer the longest shortest literal.
		var best []string
		for _, sub := range re.Sub {
			if anchors, ok := requiredLiterals(sub); ok && selective(anchors, best) {
				best = anchors
			}
		}
		return best, best != nil
	case syntax.OpAlternate:
		var anchors []string
		for _, sub := range re.Sub {
			next, ok := requiredLiterals(sub)
			if !ok {
				return nil, false
			}
			for _, anchor := range next {
				if !slices.Contains(anchors, anchor) {
					anchors = append(anchors, anchor)
				}
			}
		}
		return anchors, len(anchors) <= 16
	}
	return nil, false
}

func selective(anchors, than []string) bool {
	if than == nil {
		return true
	}
	shortest := func(values []string) int {
		return len(slices.MinFunc(values, func(a, b string) int { return len(a) - len(b) }))
	}
	if a, b := shortest(anchors), shortest(than); a != b {
		return a > b
	}
	return len(anchors) < len(than)
}

type width struct{ bytes, lines int }

func measure(re *syntax.Regexp) width {
	switch re.Op {
	case syntax.OpLiteral:
		return width{len(re.Rune) * utf8.UTFMax, countNewlines(re.Rune)}
	case syntax.OpCharClass:
		lines := 0
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i] <= '\n' && '\n' <= re.Rune[i+1] {
				lines = 1
			}
		}
		return width{utf8.UTFMax, lines}
	case syntax.OpAnyChar:
		return width{utf8.UTFMax, 1}
	case syntax.OpAnyCharNotNL:
		return width{utf8.UTFMax, 0}
	case syntax.OpCapture, syntax.OpQuest:
		return measure(re.Sub[0])
	case syntax.OpStar, syntax.OpPlus, syntax.OpRepeat:
		w := measure(re.Sub[0])
		count := -1
		if re.Op == syntax.OpRepeat {
			count = re.Max
		}
		return width{multiply(w.bytes, count), multiply(w.lines, count)}
	case syntax.OpConcat:
		var total width
		for _, sub := range re.Sub {
			w := measure(sub)
			total.bytes = add(total.bytes, w.bytes)
			total.lines = add(total.lines, w.lines)
		}
		return total
	case syntax.OpAlternate:
		var total width
		for _, sub := range re.Sub {
			w := measure(sub)
			total.bytes = widest(total.bytes, w.bytes)
			total.lines = widest(total.lines, w.lines)
		}
		return total
	default:
		return width{}
	}
}

func countNewlines(runes []rune) int {
	count := 0
	for _, r := range runes {
		if r == '\n' {
			count++
		}
	}
	return count
}

// Saturation also bounds work on adversarial nested repetitions.
const limit = 1 << 20

func add(a, b int) int {
	if a < 0 || b < 0 || a > limit-b {
		return -1
	}
	return a + b
}

func multiply(a, b int) int {
	if a == 0 || b == 0 {
		return 0
	}
	if a < 0 || b < 0 || a > limit/b {
		return -1
	}
	return a * b
}

func widest(a, b int) int {
	if a < 0 || b < 0 {
		return -1
	}
	return max(a, b)
}

type Span struct{ Start, End int }

const maxWindows = 256

// Windows accumulates merged ranges for one rule and one input. Keyword
// callbacks must be ordered by their end offsets, as in Aho-Corasick traversal.
type Windows struct {
	Spans []Span
	// Cache newline searches across keywords on the same line. Without this,
	// dense keywords in a long minified line would cause quadratic rescanning.
	firstNewline, lastNewline      int
	prevCurrLineStart, prevLineEnd int
	prevLineResult                 int
	prevLineNewlines               int
	hasPrevLine, hasNextLine       bool
	nextLineNewlines               int
}

func (w *Windows) Add(text string, start, end int, plan *Plan) {
	if len(w.Spans) == 1 && w.Spans[0].Start == 0 && w.Spans[0].End == len(text) {
		return
	}
	if plan.Before >= 0 {
		start = max(0, start-plan.Before-utf8.UTFMax)
	} else {
		if !w.hasPrevLine || start < w.prevCurrLineStart || start > w.prevLineEnd || w.prevLineNewlines != plan.BeforeNewlines {
			prev := strings.LastIndexByte(text[:start], '\n')
			currLineStart := prev + 1
			w.prevLineEnd = len(text)
			if next := strings.IndexByte(text[start:], '\n'); next >= 0 {
				w.prevLineEnd = start + next
			}
			lineStart := currLineStart
			for range plan.BeforeNewlines {
				if prev <= 0 {
					lineStart = 0
					break
				}
				prev = strings.LastIndexByte(text[:prev], '\n')
				lineStart = prev + 1
			}
			w.prevCurrLineStart = currLineStart
			w.prevLineResult = lineStart
			w.prevLineNewlines = plan.BeforeNewlines
			w.hasPrevLine = true
		}
		start = max(0, w.prevLineResult-utf8.UTFMax)
	}
	if plan.After >= 0 {
		end = min(len(text), end+plan.After+utf8.UTFMax)
	} else {
		if !w.hasNextLine || end > w.firstNewline || w.nextLineNewlines != plan.Newlines {
			first := strings.IndexByte(text[end:], '\n')
			w.firstNewline, w.lastNewline = len(text), len(text)
			if first >= 0 {
				w.firstNewline = end + first
				w.lastNewline = w.firstNewline
				for range plan.Newlines {
					next := strings.IndexByte(text[w.lastNewline+1:], '\n')
					if next < 0 {
						w.lastNewline = len(text)
						break
					}
					w.lastNewline += next + 1
				}
			}
			w.nextLineNewlines = plan.Newlines
			w.hasNextLine = true
		}
		end = min(len(text), w.lastNewline+1+utf8.UTFMax)
	}
	// Padding preserves empty-width assertions and avoids introducing UTF-8
	// decoding boundaries that were not present in the original input.
	for start > 0 && !utf8.RuneStart(text[start]) {
		start--
	}
	for end < len(text) && !utf8.RuneStart(text[end]) {
		end++
	}
	for len(w.Spans) > 0 {
		last := w.Spans[len(w.Spans)-1]
		if last.End < start {
			break
		}
		start, end = min(start, last.Start), max(end, last.End)
		w.Spans = w.Spans[:len(w.Spans)-1]
	}
	w.Spans = append(w.Spans, Span{start, end})
	// Bound retained scratch for arbitrarily large SDK fragments.
	if len(w.Spans) > maxWindows {
		w.Spans = w.Spans[:1]
		w.Spans[0] = Span{0, len(text)}
	}
}

func (w *Windows) Reset() {
	if cap(w.Spans) > 64 {
		w.Spans = nil
	} else {
		w.Spans = w.Spans[:0]
	}
	w.firstNewline, w.lastNewline = 0, 0
	w.prevCurrLineStart, w.prevLineEnd, w.prevLineResult = 0, 0, 0
	w.prevLineNewlines, w.nextLineNewlines = 0, 0
	w.hasPrevLine, w.hasNextLine = false, false
}

// RequiredLiterals returns mandatory exact-case and case-folded ASCII literals
// (of at least 2 bytes) that every match of re must contain and that are not
// already guaranteed by every keyword. Redundant substrings are pruned.
func RequiredLiterals(re *syntax.Regexp, keywords []string) ([]string, []string) {
	var exact, folded []string
	exacts, foldeds := mandatoryLiterals(re)
	lowerKeywords := make([]string, len(keywords))
	for i, k := range keywords {
		lowerKeywords[i] = strings.ToLower(k)
	}
	covered := func(lit string) bool {
		if len(lowerKeywords) == 0 {
			return false
		}
		low := strings.ToLower(lit)
		for _, kw := range lowerKeywords {
			if !strings.Contains(kw, low) {
				return false
			}
		}
		return true
	}
	var candExact []string
	for _, lit := range exacts {
		if len(lit) < 2 {
			continue
		}
		// Case-insensitive keywords only guarantee punctuation-only exact literals.
		hasAlpha := false
		for i := range len(lit) {
			b := lit[i]
			if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') {
				hasAlpha = true
				break
			}
		}
		if !hasAlpha && covered(lit) {
			continue
		}
		if !slices.Contains(candExact, lit) {
			candExact = append(candExact, lit)
		}
	}
	// Prune exact literals that are substrings of another exact literal.
	for i, lit := range candExact {
		redundant := false
		for j, other := range candExact {
			if i != j && len(other) >= len(lit) && strings.Contains(other, lit) {
				redundant = true
				break
			}
		}
		if !redundant {
			exact = append(exact, lit)
		}
	}
	// Prefer longest literals first so the most selective check runs first.
	slices.SortFunc(exact, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})

	var candFolded []string
	for _, lit := range foldeds {
		if len(lit) < 2 || covered(lit) {
			continue
		}
		coveredByExact := false
		for _, ex := range exact {
			if strings.Contains(strings.ToLower(ex), lit) {
				coveredByExact = true
				break
			}
		}
		if coveredByExact || slices.Contains(candFolded, lit) {
			continue
		}
		candFolded = append(candFolded, lit)
	}
	for i, lit := range candFolded {
		redundant := false
		for j, other := range candFolded {
			if i != j && len(other) >= len(lit) && strings.Contains(other, lit) {
				redundant = true
				break
			}
		}
		if !redundant {
			folded = append(folded, lit)
		}
	}
	slices.SortFunc(folded, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	return exact, folded
}

// mandatoryLiterals collects ASCII literal substrings required by every match
// of re, distinguishing exact-case literals (no FoldCase or punctuation-only)
// from case-insensitive literals.
func mandatoryLiterals(re *syntax.Regexp) ([]string, []string) {
	var exact, folded []string
	switch re.Op {
	case syntax.OpLiteral:
		if len(re.Rune) < 2 {
			return nil, nil
		}
		isExact := re.Flags&syntax.FoldCase == 0
		buf := make([]byte, 0, len(re.Rune))
		low := make([]byte, 0, len(re.Rune))
		hasAlpha := false
		for _, r := range re.Rune {
			if r >= utf8.RuneSelf {
				return nil, nil
			}
			b := byte(r)
			buf = append(buf, b)
			if b >= 'A' && b <= 'Z' {
				hasAlpha = true
				low = append(low, b+('a'-'A'))
			} else {
				if b >= 'a' && b <= 'z' {
					hasAlpha = true
				}
				low = append(low, b)
			}
		}
		if isExact || !hasAlpha {
			return []string{string(buf)}, nil
		}
		return nil, []string{string(low)}
	case syntax.OpCapture, syntax.OpPlus:
		return mandatoryLiterals(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return mandatoryLiterals(re.Sub[0])
		}
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			e, f := mandatoryLiterals(sub)
			exact = append(exact, e...)
			folded = append(folded, f...)
		}
		return exact, folded
	case syntax.OpAlternate:
		if len(re.Sub) == 0 {
			return nil, nil
		}
		exact, folded = mandatoryLiterals(re.Sub[0])
		if len(exact) == 0 && len(folded) == 0 {
			return nil, nil
		}
		for _, sub := range re.Sub[1:] {
			e, f := mandatoryLiterals(sub)
			exact = intersectStrings(exact, e)
			folded = intersectStrings(folded, f)
			if len(exact) == 0 && len(folded) == 0 {
				return nil, nil
			}
		}
		return exact, folded
	}
	return nil, nil
}

func intersectStrings(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	var out []string
	for _, x := range a {
		if slices.Contains(b, x) && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// RequiredExactLiteral returns the longest mandatory exact-case ASCII literal
// of at least 2 bytes in re, along with the syntax preceding and following it
// when it appears in a top-level concatenation.
func RequiredExactLiteral(re *syntax.Regexp) (string, []*syntax.Regexp, []*syntax.Regexp) {
	var lit string
	var before, after []*syntax.Regexp
	re = stripCap(re)
	if re.Op != syntax.OpConcat {
		return "", nil, nil
	}
	for i, sub := range re.Sub {
		s := stripCap(sub)
		if s.Op == syntax.OpLiteral && len(s.Rune) >= 2 {
			if l, ok := exactASCIILiteral(s); ok && len(l) > len(lit) {
				lit = l
				before = re.Sub[:i]
				after = re.Sub[i+1:]
			}
			continue
		}
		// Also descend one level into a captured concatenation (e.g. ([A-Za-z0-9+/]{86}==)).
		if s.Op == syntax.OpConcat {
			for j, inner := range s.Sub {
				in := stripCap(inner)
				if in.Op == syntax.OpLiteral && len(in.Rune) >= 2 {
					if l, ok := exactASCIILiteral(in); ok && len(l) > len(lit) {
						lit = l
						before = append(slices.Clone(re.Sub[:i]), s.Sub[:j]...)
						after = append(slices.Clone(s.Sub[j+1:]), re.Sub[i+1:]...)
					}
				}
			}
		}
	}
	return lit, before, after
}

func stripCap(re *syntax.Regexp) *syntax.Regexp {
	for re.Op == syntax.OpCapture {
		re = re.Sub[0]
	}
	return re
}

func exactASCIILiteral(re *syntax.Regexp) (string, bool) {
	isExact := re.Flags&syntax.FoldCase == 0
	buf := make([]byte, 0, len(re.Rune))
	hasAlpha := false
	for _, r := range re.Rune {
		if r >= utf8.RuneSelf {
			return "", false
		}
		b := byte(r)
		if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') {
			hasAlpha = true
		}
		buf = append(buf, b)
	}
	if !isExact && hasAlpha {
		return "", false
	}
	return string(buf), true
}

// ContainsFoldASCII reports whether text contains lowerLit (an all-lowercase
// ASCII literal of length >= 1), treating ASCII case as equivalent and
// conservatively returning true if lowerLit can fold to a present Unicode rune.
func ContainsFoldASCII(text, lowerLit string) bool {
	m := len(lowerLit)
	if m == 0 {
		return true
	}
	if len(text) < m {
		return false
	}
	hasSOrK := false
	anchorIdx := -1
	for i := range m {
		b := lowerLit[i]
		if b == 's' || b == 'k' {
			hasSOrK = true
		}
		if anchorIdx < 0 && !(b >= 'a' && b <= 'z') {
			anchorIdx = i
		}
	}
	if anchorIdx >= 0 {
		// Jump directly to the exact non-letter byte via SIMD IndexByte.
		anchor := lowerLit[anchorIdx]
		tailLen := m - 1 - anchorIdx
		for i := 0; i < len(text); {
			j := strings.IndexByte(text[i:], anchor)
			if j < 0 {
				return false
			}
			pos := i + j
			if pos >= anchorIdx && pos+tailLen < len(text) &&
				equalFoldASCII(text[pos-anchorIdx:pos], lowerLit[:anchorIdx]) &&
				equalFoldASCII(text[pos+1:pos+1+tailLen], lowerLit[anchorIdx+1:]) {
				return true
			}
			if hasSOrK {
				// '\u017f' (2B) and '\u212a' (3B) expand each rune to at most 3 bytes.
				lo := max(0, pos-3*anchorIdx)
				hi := min(len(text), pos+1+3*tailLen)
				for k := lo; k < hi; k++ {
					if text[k] >= utf8.RuneSelf {
						return true
					}
				}
			}
			i = pos + 1
		}
		return false
	}
	// All bytes of lowerLit are lowercase ASCII letters ('a'..'z').
	c0 := lowerLit[0]
	limit := len(text) - m
	for i := 0; i <= limit; i++ {
		b := text[i]
		if (b | 0x20) == c0 {
			if equalFoldASCII(text[i+1:i+m], lowerLit[1:]) {
				return true
			}
		} else if hasSOrK && b >= utf8.RuneSelf {
			return true
		}
	}
	if hasSOrK {
		for i := limit + 1; i < len(text); i++ {
			if text[i] >= utf8.RuneSelf {
				return true
			}
		}
	}
	return false
}

func equalFoldASCII(s, lower string) bool {
	for i := 0; i < len(lower); i++ {
		b := s[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != lower[i] {
			return false
		}
	}
	return true
}

// mandatoryPunctuation intersects alternatives and ignores optional syntax.
// Only ASCII punctuation is selected, so Unicode case folding cannot change it.
func mandatoryPunctuation(re *syntax.Regexp) (required [128]bool) {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r >= '!' && r <= '~' && !(r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z') {
				required[r] = true
			}
		}
	case syntax.OpCapture, syntax.OpPlus:
		return mandatoryPunctuation(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return mandatoryPunctuation(re.Sub[0])
		}
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			next := mandatoryPunctuation(sub)
			for b := range required {
				required[b] = required[b] || next[b]
			}
		}
	case syntax.OpAlternate:
		if len(re.Sub) > 0 {
			required = mandatoryPunctuation(re.Sub[0])
			for _, sub := range re.Sub[1:] {
				next := mandatoryPunctuation(sub)
				for b := range required {
					required[b] = required[b] && next[b]
				}
			}
		}
	}
	return required
}
