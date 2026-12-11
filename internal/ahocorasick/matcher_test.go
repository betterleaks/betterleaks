package ahocorasick

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/stretchr/testify/require"
)

func TestVisit(t *testing.T) {
	m := Compile([]string{"he", "she", "hers", "his"}, true)
	var got [][3]int
	m.Visit("aHiS uSHers", func(id, start, end int) bool {
		got = append(got, [3]int{id, start, end})
		return true
	})
	require.Equal(t, [][3]int{{3, 1, 4}, {1, 6, 9}, {0, 7, 9}, {2, 7, 11}}, got)
}

func TestVisitUnicodeSimpleFoldOffsets(t *testing.T) {
	m := Compile([]string{"key", "secret"}, true)
	var got [][3]int
	m.Visit("KEY ſecret", func(id, start, end int) bool {
		got = append(got, [3]int{id, start, end})
		return true
	})
	require.Equal(t, [][3]int{{0, 0, len("KEY")}, {1, len("KEY "), len("KEY ſecret")}}, got)
}

func TestVisitStableIDsAndStop(t *testing.T) {
	m := Compile([]string{"x", "x"}, false)
	var ids []int
	m.Visit("xx", func(id, _, _ int) bool {
		ids = append(ids, id)
		return len(ids) < 2
	})
	require.Equal(t, []int{0, 1}, ids)
}

func TestVisitConcurrent(t *testing.T) {
	m := Compile([]string{"needle"}, true)
	for i := range 8 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			for range 100 {
				matches := 0
				m.Visit("NEEDLE needle", func(_, _, _ int) bool { matches++; return true })
				require.Equal(t, 2, matches)
			}
		})
	}
}

func TestVisitASCIIAllocations(t *testing.T) {
	m := Compile([]string{"needle"}, true)
	allocs := testing.AllocsPerRun(100, func() {
		m.Visit("haystack NEEDLE haystack", func(_, _, _ int) bool { return true })
	})
	require.Zero(t, allocs)
}

func TestVisitPrefixPairsAndFoldedOffsets(t *testing.T) {
	long := strings.Repeat("a", 150)
	raw := "\xffxſKey!xSKey!Keſk!K" + long + "ſ!\xc5\xe2key"
	for _, patterns := range [][]string{
		{"xskey", "skey", "key", "kesk", long, "k" + long + "s", "key"},
		{"xskey", "sk", "k"}, // short keywords disable pair skipping
	} {
		for _, folded := range []bool{false, true} {
			m := Compile(patterns, folded)
			expected := regexpMatches(raw, patterns, folded)
			for offset := range 24 {
				prefix := strings.Repeat("!", 32+offset)
				for _, limit := range []int{1, len(expected)} {
					var got [][3]int
					m.Visit(prefix+raw, func(id, start, end int) bool {
						got = append(got, [3]int{id, start - len(prefix), end - len(prefix)})
						return len(got) < limit
					})
					require.Equal(t, expected[:limit], got, "folded=%t offset=%d limit=%d", folded, offset, limit)
				}
			}
		}
	}
}

func TestVisitAcrossProbeIntervals(t *testing.T) {
	m := Compile([]string{"needle"}, true)
	for offset := range 8 {
		// Start in dense prefixes, then cross into sparse data and back.
		dense := strings.Repeat("ne", 2048)
		first := dense[:len(dense)-offset]
		second := first + "needle" + strings.Repeat("!", 4096)
		raw := second + "NEEDLE" + dense
		var got [][2]int
		m.Visit(raw, func(_, start, end int) bool {
			got = append(got, [2]int{start, end})
			return true
		})
		require.Equal(t, [][2]int{{len(first), len(first) + 6}, {len(second), len(second) + 6}}, got)
	}
}

// Search each literal independently. Advance one byte past its start so
// overlapping occurrences survive, then order matches as Visit promises.
func regexpMatches(raw string, patterns []string, folded bool) [][3]int {
	var matches [][3]int
	for id, p := range patterns {
		pattern := regexp.QuoteMeta(p)
		if folded {
			pattern = "(?i)" + pattern
		}
		re := regexp.MustCompile(pattern)
		for offset := 0; offset < len(raw); {
			idx := re.FindStringIndex(raw[offset:])
			if idx == nil {
				break
			}
			start := offset + idx[0]
			matches = append(matches, [3]int{id, start, offset + idx[1]})
			offset = start + 1
		}
	}
	// Terminals precede inherited suffixes. Duplicates retain registration order.
	slices.SortStableFunc(matches, func(a, b [3]int) int {
		if a[2] != b[2] {
			return a[2] - b[2]
		}
		return a[1] - b[1]
	})
	return matches
}

func FuzzVisitMatchesRegexp(f *testing.F) {
	patterns := []string{"sks", "ksk", "sks", "key", "\x00\x1b\x7f", "\v\f\t"}
	exact, folded := Compile(patterns, false), Compile(patterns, true)

	f.Add("ſKſKſ 雪 💾 e\u0301 KeY")
	f.Add("\xc5\xe2\x84\x00\x1b\x7f\xff\v\f\t")
	noise := make([]byte, 8192)
	rng := rand.New(rand.NewPCG(42, 19))
	for i := range noise {
		noise[i] = byte(rng.Uint32())
	}
	for _, offset := range []int{0, 7, 63, 64, 4095, 4096} {
		f.Add(string(noise[:offset]) + "ſKſKſ" + string(noise[offset:offset+64]))
	}

	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 16<<10 {
			t.Skip()
		}
		for _, m := range []*Matcher{exact, folded} {
			var got [][3]int
			m.Visit(raw, func(id, start, end int) bool {
				got = append(got, [3]int{id, start, end})
				return true
			})
			require.Equal(t, regexpMatches(raw, patterns, m == folded), got)
		}
	})
}

func TestVisitDense4Boundaries(t *testing.T) {
	patterns := []string{"secret_token", "token", "key", "skey", "ksks"}
	for _, folded := range []bool{false, true} {
		m := Compile(patterns, folded)
		// Dense filler forces dense mode so visitDense4 runs across 4096-byte chunks.
		filler := strings.Repeat("ke", 2048) // 4096 bytes of dense prefixes
		for _, inject := range []string{
			"secret_token",
			"ſecret_token",
			"Key",
			"KſKſ",
			"smart—quote’token",
			strings.Repeat("key", 60), // >128 hits in a single lane forces fallback
		} {
			for _, pos := range []int{0, 1020, 1023, 1024, 1025, 2044, 2048, 3068, 3072, 4090} {
				raw := filler[:pos] + inject + filler[pos:]
				want := regexpMatches(raw, patterns, folded)
				var got [][3]int
				m.Visit(raw, func(id, start, end int) bool {
					got = append(got, [3]int{id, start, end})
					return true
				})
				require.Equal(t, want, got, "folded=%t inject=%q pos=%d", folded, inject, pos)
				if len(want) > 2 {
					var early [][3]int
					m.Visit(raw, func(id, start, end int) bool {
						early = append(early, [3]int{id, start, end})
						return len(early) < 2
					})
					require.Equal(t, want[:2], early, "early stop folded=%t inject=%q pos=%d", folded, inject, pos)
				}
			}
		}
	}
}

func BenchmarkDefaultMatcher(b *testing.B) {
	cfg, err := config.Default()
	require.NoError(b, err)
	seen := make(map[string]bool)
	var patterns []string
	for _, r := range cfg.Rules {
		if r.SkipReport {
			continue
		}
		for _, k := range r.Keywords {
			k = strings.ToLower(k)
			if !seen[k] {
				seen[k] = true
				patterns = append(patterns, k)
			}
		}
	}
	slices.Sort(patterns)
	m := Compile(patterns, true)
	pairCount := 0
	if m.prefixPairs != nil {
		for _, v := range m.prefixPairs {
			if v != 0 {
				pairCount++
			}
		}
	}
	b.Logf("patterns=%d states=%d shift=%d transBytes=%d prefixPairs=%d/65536 (%.2f%%)",
		len(patterns), len(m.outputs), m.shift, len(m.transitions)*4, pairCount, 100*float64(pairCount)/65536)

	// 1. Realistic dense source code (100 KiB)
	codeLine := "func processRequest(ctx context.Context, req *http.Request) (*Response, error) { return handle(ctx, req.Header, req.URL.Path) }\n"
	code := strings.Repeat(codeLine, (100<<10)/len(codeLine))

	// 2. Compressed binary / pack data (100 KiB PRNG bytes)
	rng := rand.New(rand.NewPCG(1, 2))
	binBuf := make([]byte, 100<<10)
	for i := range binBuf {
		binBuf[i] = byte(rng.Uint32())
	}
	binaryData := string(binBuf)

	// 3. Dense source with realistic keyword hits (100 KiB)
	hitLine := "const configValue = map[string]string{\"user_id\": id, \"token_count\": count, \"access_level\": level, \"api_version\": ver}\n"
	hitCode := strings.Repeat(hitLine, (100<<10)/len(hitLine))

	for _, tc := range []struct {
		name string
		data string
	}{
		{"SourceNoHits", code},
		{"SourceWithHits", hitCode},
		{"BinaryPack", binaryData},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(int64(len(tc.data)))
			b.ResetTimer()
			var hits int
			for range b.N {
				m.Visit(tc.data, func(_, _, _ int) bool {
					hits++
					return true
				})
			}
			_ = hits
		})
	}
}
