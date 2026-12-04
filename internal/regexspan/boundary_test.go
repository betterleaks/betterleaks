package regexspan

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	blregexp "github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
)

// Compare every capture on both sides of every approved cut, including when
// the boundary checker had only a prefix of the final input available.
func TestApprovedCuts(t *testing.T) {
	for _, expr := range []string{
		`(?s)BEGIN(.*?)END`, `(?s)BEGIN(.*)END`, `a\n(?:b\n)?c`,
		`a(?:\nx|\n\z)`, `(?:\A|\b)(?i:ſ)[\s_-]*(key)\b`,
		`(?m)^a.*$|\AEND`, `(END\n)?\b\w+`, `a?\n?`,
		`\n(\z|\B)`, `\A(?:a|\nb)|END`, `[^{}]*\{[^}]+\}`,
		`a[^\n]*\n\n(?:b[^:]*:|[^}]+\})x`, `(?i)s\nKEY`,
	} {
		t.Run(expr, func(t *testing.T) {
			p, err := CompileBoundary("test", expr)
			if err != nil {
				t.Fatal(err)
			}
			engines := []blregexp.Engine{blregexp.Stdlib{}, re2.RE2{}}
			for _, engine := range engines {
				ref, err := engine.Compile(expr)
				if err != nil {
					t.Fatal(err)
				}
				for _, input := range []string{
					"a\n\nb\nc\n\na\nEND\nBEGIN\nsecret\n\nEND\nend\n",
					"𐀀\nſ\nKEY\n s___\nkey\na\nx\na\n\xff\nEND\n",
					"\na\n\n{b\n:}\nx\nBEGIN\nEND\nmore\nEND\n",
				} {
					want := matches(ref, input, 0)
					for cut := range len(input) {
						if cut+1 < len(input) && !utf8.RuneStart(input[cut+1]) {
							continue
						}
						for end := cut + 2; end <= len(input); end++ {
							before, err := p.Before(t.Context(), []byte(input[:end]), cut+1)
							if err != nil {
								t.Fatal(err)
							}
							if before != cut+1 {
								continue
							}
							got := append(matches(ref, input[:cut+1], 0), matches(ref, input[cut+1:], cut+1)...)
							if !slices.EqualFunc(got, want, slices.Equal[[]int]) {
								t.Fatalf("%s cut=%d available=%d: got %v want %v", engine.Version(), cut+1, end, got, want)
							}
						}
					}
				}
			}
		})
	}
}

func matches(r blregexp.CompiledRegexp, s string, offset int) [][]int {
	var out [][]int
	for _, m := range r.FindAllStringSubmatchIndex(s, -1) {
		if m[0] == m[1] {
			continue
		}
		for i, v := range m {
			if v >= 0 {
				m[i] += offset
			}
		}
		out = append(out, m)
	}
	return out
}

func FuzzApprovedCut(f *testing.F) {
	f.Add(`(?s)A(.*?)B`, "A\nB\n\nC\n", uint16(2), uint16(5))
	f.Add(`(?m)^a|\n\z`, "a\n\na", uint16(1), uint16(3))
	f.Fuzz(func(t *testing.T, expr, input string, offset, look uint16) {
		if len(expr) > 128 || len(input) > 1024 || len(input) == 0 {
			return
		}
		ref, err := regexp.Compile(expr)
		if err != nil {
			return
		}
		cut := 1 + int(offset)%len(input)
		if cut == len(input) || !utf8.RuneStart(input[cut]) {
			return
		}
		end := cut + 1 + int(look)%(len(input)-cut)
		p, err := CompileBoundary("fuzz", expr)
		if err != nil {
			return
		}
		before, err := p.Before(t.Context(), []byte(input[:end]), cut)
		if err != nil {
			t.Fatal(err)
		}
		if before != cut {
			return
		}
		got := append(matches(ref, input[:cut], 0), matches(ref, input[cut:], cut)...)
		if want := matches(ref, input, 0); !slices.EqualFunc(got, want, slices.Equal[[]int]) {
			t.Fatalf("cut=%d available=%d: got %v want %v", cut, end, got, want)
		}
	})
}

func TestReluctantGap(t *testing.T) {
	expr := `(?s)(?:A|A.{0,5})(.{0,2}).{3,}?((?:☃|x)?END)`
	p, err := CompileBoundary("multi", expr)
	if err != nil || p.gap == nil {
		t.Fatalf("compile gap: %v", err)
	}
	ref := regexp.MustCompile(expr)
	for _, mid := range []string{"", "xEND", "☃END", "END"} {
		input := "A" + strings.Repeat("αβ", 60) + mid + strings.Repeat("☃", 100) + "END tail"
		want := matches(ref, input, 0)
		for cut := 1; cut < len(input); cut++ {
			if !utf8.RuneStart(input[cut]) {
				continue
			}
			before, err := p.Before(t.Context(), []byte(input), cut)
			if err != nil {
				t.Fatal(err)
			}
			if before == cut {
				got := append(matches(ref, input[:cut], 0), matches(ref, input[cut:], cut)...)
				if !slices.EqualFunc(got, want, slices.Equal[[]int]) {
					t.Fatalf("cut=%d: got %v want %v", cut, got, want)
				}
			}
		}
	}
}
