package regexspan

import (
	"bytes"
	"context"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode/utf8"
)

// Boundary describes possible starts that can affect a cut for one regex.
type Boundary struct {
	RuleID string
	// Every match contains one of Anchors within AnchorWidth bytes of its start.
	Anchors              []string
	AnchorWidth          int
	width, lines         int
	start, at, after     *regexp.Regexp
	beginText, assertion bool
	prefixWidth          int
	required             *regexp.Regexp
	tail                 []reach
	gap                  *reluctantGap
	hasAssertion         bool
}

// CompileBoundary derives the possible starts and bounds of one content regex.
func CompileBoundary(id, expr string) (Boundary, error) {
	t, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return Boundary{}, err
	}
	w := measure(t)
	p := Boundary{RuleID: id, width: w.bytes, lines: w.lines}
	p.assertions(t)
	// If a probe encounters malformed UTF-8, a required literal near the
	// start can still prove this candidate impossible for either backend.
	anchors := Anchors(t)
	p.AnchorWidth = w.bytes
	if bound := Compile(t, anchors); bound != nil {
		longest := 0
		for _, word := range anchors {
			longest = max(longest, len(word))
		}
		p.AnchorWidth = bound.Before + utf8.UTFMax*longest
	}
	if len(anchors) > 0 && p.AnchorWidth > 0 {
		p.Anchors = slices.Clone(anchors)
		for i := range anchors {
			anchors[i] = regexp.QuoteMeta(anchors[i])
		}
		p.required, err = regexp.Compile("(?i:" + strings.Join(anchors, "|") + ")")
		if err != nil {
			return Boundary{}, err
		}
	}
	if !p.hasAssertion && p.width < 0 {
		p.gap = compileGap(t)
	}
	// The preceding rune gives assertions their actual left context. Both
	// probes are anchored: a failure settles this start alone.
	if p.at, err = regexp.Compile(`\A(?:` + expr + `)`); err != nil {
		return Boundary{}, err
	}
	if p.after, err = regexp.Compile(`\A(?s:.)(?:` + expr + `)`); err != nil {
		return Boundary{}, err
	}
	// A newline cut contains the first rune of every possible crossing match
	// to its left. Retain longer literal prefixes up to the first newline.
	first, _ := starts(t)
	if first != nil {
		p.start, err = regexp.Compile(first.String())
		p.prefixWidth = measure(first).bytes
		if len(p.Anchors) == 0 && p.prefixWidth > 0 {
			p.Anchors = Anchors(first)
			p.AnchorWidth = p.prefixWidth
		}
	}
	if p.width < 0 && p.lines < 0 {
		p.tail = reaches(t, nil)
	}
	return p, err
}

// starts returns possible nonempty prefixes and whether t may be empty.
func starts(t *syntax.Regexp) (*syntax.Regexp, bool) {
	switch t.Op {
	case syntax.OpConcat, syntax.OpAlternate:
		alts := &syntax.Regexp{Op: syntax.OpAlternate}
		empty := t.Op == syntax.OpConcat
		for _, sub := range t.Sub {
			first, nullable := starts(sub)
			if first != nil {
				alts.Sub = append(alts.Sub, first)
			}
			if t.Op == syntax.OpConcat && !nullable {
				empty = false
				break
			}
			empty = empty || nullable
		}
		if len(alts.Sub) == 0 {
			return nil, empty
		}
		return alts, empty
	case syntax.OpCapture, syntax.OpPlus, syntax.OpStar, syntax.OpQuest, syntax.OpRepeat:
		first, nullable := starts(t.Sub[0])
		return first, nullable || t.Op == syntax.OpStar || t.Op == syntax.OpQuest || t.Op == syntax.OpRepeat && t.Min == 0
	case syntax.OpLiteral:
		lit := *t
		if end := slices.Index(t.Rune, '\n'); end >= 0 {
			lit.Rune = t.Rune[:end+1]
		}
		return &lit, false
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return t, false
	default:
		return nil, true
	}
}

// Each part of a possible match consumes at most width bytes, or stops at an
// excluded byte. Making every part optional also bounds *prefixes* of matches:
// the newline at the cut may occur anywhere in the expression.
type reach struct {
	width int
	stop  byte
	class *syntax.Inst
}

func reaches(t *syntax.Regexp, parts []reach) []reach {
	if w := measure(t).bytes; w >= 0 {
		return append(parts, reach{width: w})
	}
	switch t.Op {
	case syntax.OpConcat, syntax.OpAlternate, syntax.OpCapture, syntax.OpQuest:
		for _, sub := range t.Sub {
			parts = reaches(sub, parts)
			if parts == nil {
				return nil
			}
		}
		return parts
	case syntax.OpStar, syntax.OpPlus, syntax.OpRepeat:
		body := t.Sub[0]
		if body.Op == syntax.OpCharClass {
			r := body.Rune
			// The complement of one ASCII byte can skip a long run in bulk.
			if len(r) == 4 && r[0] == 0 && r[2] == r[1]+2 && r[2] < utf8.RuneSelf && r[3] == utf8.MaxRune {
				return append(parts, reach{stop: byte(r[1] + 1)})
			}
			return append(parts, reach{class: &syntax.Inst{Op: syntax.InstRune, Rune: r, Arg: uint32(body.Flags & syntax.FoldCase)}})
		}
		if body.Op == syntax.OpAnyCharNotNL {
			return append(parts, reach{stop: '\n'})
		}
	}
	return nil
}

func (p *Boundary) assertions(t *syntax.Regexp) {
	switch t.Op {
	case syntax.OpEndText, syntax.OpEndLine:
		p.hasAssertion = true
	case syntax.OpBeginText:
		p.hasAssertion = true
		p.beginText = true
		p.assertion = true
	case syntax.OpBeginLine, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		p.hasAssertion = true
		p.assertion = true
	}
	for _, sub := range t.Sub {
		p.assertions(sub)
	}
}

// Before returns cut if both sides preserve the original matches and captures,
// or the position of a start that prevents splitting here. After a newline,
// only an absolute start assertion can distinguish the right side from a new
// fragment. A rule that cannot consume a newline cannot cross that cut.
func (p *Boundary) Before(ctx context.Context, data []byte, cut int) (int, error) {
	newline := data[cut-1] == '\n'
	if p.beginText || !newline && p.assertion {
		ok := p.sameAt(data, cut, cut, true)
		if !ok {
			return cut - 1, nil
		}
	}
	if newline && p.lines == 0 {
		return cut, nil
	}
	left := data[:cut]
	lo := 0
	if p.width >= 0 {
		lo = max(0, cut-p.width)
	}
	if p.lines >= 0 {
		pos := cut
		for n := range p.lines + 1 {
			index := bytes.LastIndexByte(left[lo:pos], '\n')
			if index < 0 {
				break
			}
			pos = lo + index
			if n == p.lines {
				lo = pos + 1
			}
		}
	}
	if len(p.tail) != 0 {
		pos := cut
		for i := len(p.tail) - 1; i >= 0 && pos > lo; i-- {
			part := p.tail[i]
			switch {
			case part.class != nil:
				for pos > lo {
					r, n := utf8.DecodeLastRune(data[lo:pos])
					if !part.class.MatchRune(r) {
						break
					}
					pos -= n
				}
			case part.stop != 0:
				pos = lo + bytes.LastIndexByte(data[lo:pos], part.stop) + 1
			default:
				pos = max(lo, pos-part.width)
				for pos > lo && pos < cut && !utf8.RuneStart(data[pos]) {
					pos--
				}
			}
		}
		lo = pos
	}
	// A bound can land inside a rune. Include the whole rune when testing
	// starts; its byte position never becomes an emitted boundary here.
	for lo > 0 && lo < cut && !utf8.RuneStart(data[lo]) {
		lo--
	}
	search := left
	if !newline {
		search = data[:cut+min(len(data)-cut, max(0, p.prefixWidth))]
	}
	for i := lo; i < cut; {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if p.start != nil && (newline || p.prefixWidth >= 0 && p.prefixWidth <= len(data)-cut) {
			idx := p.start.FindIndex(search[i:])
			if idx == nil || i+idx[0] >= cut {
				break
			}
			i += idx[0]
		}
		if !p.sameAt(data, i, cut, false) {
			return i, nil
		}
		_, size := utf8.DecodeRune(left[i:])
		i += size
	}
	return cut, nil
}

// A regexp reading from an io.RuneReader can decide without observing EOF.
// A decision made with unread bytes is final for every possible continuation.
func (p *Boundary) sameAt(data []byte, start, cut int, right bool) bool {
	probe, offset := p.at, start
	if start > 0 {
		_, size := utf8.DecodeLastRune(data[:start])
		offset -= size
		probe = p.after
	}
	var rd bytes.Reader
	end := len(data)
	g := p.gap
	short := g != nil && !right && cut-start > 2*(g.header+g.trailer+utf8.UTFMax)
	if short {
		end = start + g.header + 2*g.trailer + utf8.UTFMax
	}
	rd.Reset(data[offset:end])
	whole := probe.FindReaderSubmatchIndex(&rd)
	read := end - rd.Len()
	if short && rd.Len() == 0 {
		return g.settled(data[start:cut])
	}
	// RE2 and Go can disagree about malformed runes. Do not use a Go
	// decision as evidence past invalid bytes.
	if rd.Len() == 0 || !utf8.Valid(data[offset:read]) {
		return p.absentAt(data, start)
	}
	if !right && read < cut {
		return true
	}
	if whole != nil && !right && offset+whole[1] > cut {
		return false
	}
	if right {
		rd.Reset(data[cut:])
		part := p.at.FindReaderSubmatchIndex(&rd)
		if rd.Len() == 0 || !utf8.Valid(data[cut:len(data)-rd.Len()]) {
			return p.absentAt(data, start)
		}
		if whole == nil || part == nil {
			return whole == nil && part == nil
		}
		whole[0] = cut - offset
		for i, v := range whole {
			if v >= 0 {
				whole[i] = offset + v - cut
			}
		}
		return slices.Equal(whole, part)
	}
	return slices.Equal(whole, probe.FindSubmatchIndex(data[offset:cut]))
}

func (p *Boundary) absentAt(data []byte, start int) bool {
	if p.start != nil && p.prefixWidth > 0 && p.prefixWidth <= len(data)-start {
		idx := p.start.FindIndex(data[start : start+p.prefixWidth])
		if idx == nil || idx[0] != 0 {
			return true
		}
	}
	return p.required != nil && p.AnchorWidth <= len(data)-start &&
		!p.required.Match(data[start:start+p.AnchorWidth])
}
