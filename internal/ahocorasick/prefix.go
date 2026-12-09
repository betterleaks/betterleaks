package ahocorasick

import (
	"slices"
)

type prefixPairs [1 << 16]byte

// A three-byte prefix starting at i or i+1 must contain the pair at i+1.
// Check four independent pairs at a time to skip eight impossible starts
// without fetching a DFA transition for each byte.
func compilePrefixPairs(patterns []string, foldASCII bool) *prefixPairs {
	if len(patterns) == 0 || slices.ContainsFunc(patterns, func(p string) bool { return len(p) < 3 }) {
		return nil
	}
	pairs := new(prefixPairs)
	if !foldASCII {
		for _, p := range patterns {
			for i := range 2 {
				pairs[uint16(p[i])|uint16(p[i+1])<<8] = 1
			}
		}
		return pairs
	}
	// Enumerate exact byte expansions for the first 3 pattern bytes, including
	// ASCII case folding and the two Unicode runes (ſ, K) that simple-fold to
	// ASCII 's' and 'k'. Any match starting at i or i+1 has its s[1:3] or s[0:2]
	// pair at text[i+1:i+3].
	var exp [3][]string
	for _, p := range patterns {
		for j := range 3 {
			exp[j] = foldedByteExpansions(p[j])
		}
		for _, e0 := range exp[0] {
			for _, e1 := range exp[1] {
				for _, e2 := range exp[2] {
					s := e0 + e1 + e2
					pairs[uint16(s[0])|uint16(s[1])<<8] = 1
					pairs[uint16(s[1])|uint16(s[2])<<8] = 1
				}
			}
		}
	}
	return pairs
}

func foldedByteExpansions(b byte) []string {
	b = fold(b, true)
	if b >= 'a' && b <= 'z' {
		lo := string(b)
		hi := string(b - ('a' - 'A'))
		switch b {
		case 's':
			return []string{lo, hi, longS}
		case 'k':
			return []string{lo, hi, kelvinSign}
		default:
			return []string{lo, hi}
		}
	}
	return []string{string(b)}
}

func (pairs *prefixPairs) skip(text string) int {
	if len(text) < 3 {
		return 0
	}
	_ = pairs[0]
	s := text[1:]
	i := 0
	for len(s)-i >= 8 {
		_ = s[i+7]
		w := uint64(s[i]) | uint64(s[i+1])<<8 | uint64(s[i+2])<<16 | uint64(s[i+3])<<24 |
			uint64(s[i+4])<<32 | uint64(s[i+5])<<40 | uint64(s[i+6])<<48 | uint64(s[i+7])<<56
		if pairs[uint16(w)]|pairs[uint16(w>>16)]|pairs[uint16(w>>32)]|pairs[uint16(w>>48)] != 0 {
			break
		}
		i += 8
	}
	for len(s)-i >= 2 {
		if pairs[uint16(s[i])|uint16(s[i+1])<<8] != 0 {
			break
		}
		i += 2
	}
	return i
}

// Sample the next 64 bytes. The result only sets the interval between
// probes; the DFA still consumes every byte in that interval.
func (pairs *prefixPairs) dense(text string) bool {
	if len(text) < 64 {
		return true
	}
	_ = pairs[0]
	_ = text[63]
	var hits int
	for i := 0; i < 64; i += 4 {
		hits += int(pairs[uint16(text[i])|uint16(text[i+1])<<8])
	}
	return hits >= 4
}
