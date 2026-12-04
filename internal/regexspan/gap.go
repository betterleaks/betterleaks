package regexspan

import (
	"bytes"
	"regexp"
	"regexp/syntax"
	"slices"
	"unicode/utf8"
)

// For H .*? T with bounded header and trailer, every viable header can end at
// the same trailer once the minimum body length is satisfied. An early trailer
// therefore settles every alternative before a cut. Requiring a literal in T
// lets us skip long bodies using bytes.Index.
type reluctantGap struct {
	header, trailer int
	literal         []byte
	end             *regexp.Regexp
}

func compileGap(t *syntax.Regexp) *reluctantGap {
	for t.Op == syntax.OpCapture {
		t = t.Sub[0]
	}
	if t.Op != syntax.OpConcat {
		return nil
	}
	for i, part := range t.Sub {
		if i+1 == len(t.Sub) || part.Flags&syntax.NonGreedy == 0 {
			continue
		}
		n := 0
		switch part.Op {
		case syntax.OpStar:
		case syntax.OpPlus:
			n = 1
		case syntax.OpRepeat:
			if part.Max >= 0 {
				continue
			}
			n = part.Min
		default:
			continue
		}
		atom := part.Sub[0]
		if atom.Op != syntax.OpAnyChar && !(atom.Op == syntax.OpCharClass && slices.Equal(atom.Rune, []rune{0, utf8.MaxRune})) {
			continue
		}
		tail := &syntax.Regexp{Op: syntax.OpConcat, Sub: t.Sub[i+1:]}
		h := measure(&syntax.Regexp{Op: syntax.OpConcat, Sub: t.Sub[:i]}).bytes
		w := measure(tail).bytes
		if h < 0 || w <= 0 {
			continue
		}
		last := tail
		for last.Op == syntax.OpConcat || last.Op == syntax.OpCapture {
			last = last.Sub[len(last.Sub)-1]
		}
		if last.Op != syntax.OpLiteral {
			continue
		}
		lit, err := regexp.Compile(last.String())
		if err != nil {
			return nil
		}
		prefix, _ := lit.LiteralPrefix()
		end, err := regexp.Compile(tail.String())
		if prefix == "" || err != nil {
			continue
		}
		return &reluctantGap{h + n*utf8.UTFMax, w, []byte(prefix), end}
	}
	return nil
}

func (g *reluctantGap) settled(body []byte) bool {
	// Leave room for all trailer alternatives following its earliest start.
	end := len(body) - g.trailer - utf8.UTFMax
	for from := g.header; from < end; {
		at := bytes.Index(body[from:end], g.literal)
		if at < 0 {
			return false
		}
		at += from
		hi := min(end, at+g.trailer)
		lo := max(g.header, at-g.trailer)
		for lo < hi && !utf8.RuneStart(body[lo]) {
			lo++
		}
		for hi > lo && !utf8.RuneStart(body[hi]) {
			hi--
		}
		if g.end.Match(body[lo:hi]) {
			return utf8.Valid(body)
		}
		from = at + len(g.literal)
	}
	return false
}
