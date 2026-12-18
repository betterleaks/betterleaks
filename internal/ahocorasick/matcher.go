// Package ahocorasick provides the detector's allocation-free keyword matcher.
// Its Aho-Corasick implementation is derived from github.com/RRethy/ahocorasick
// (MIT); see LICENSE.
package ahocorasick

import (
	"math/bits"
	"strings"
	"unicode/utf8"
)

const (
	longS      = "ſ"
	kelvinSign = "K"

	// Packed into transition entries so the hot loop checks for both match
	// outputs and Unicode fold lead bytes with a single sign-bit test.
	specialBit = uint32(1) << 31
	unicodeBit = uint32(1) << 30
	stateMask  = unicodeBit - 1
)

// Matcher is a flat Aho-Corasick DFA. Pattern IDs are their input indexes.
// A compiled Matcher is read-only and safe to use from concurrent scans.
type Matcher struct {
	// transitions is a flattened [state][byte class] table. Values are row
	// offsets (state << shift) OR'd with specialBit when the destination has
	// outputs, or specialBit|unicodeBit on the Unicode fold lead-byte column.
	transitions []uint32
	shift       uint
	classes     [256]byte
	prefixPairs *prefixPairs

	// outputs lists the pattern IDs completed at each state. It includes outputs
	// inherited through failure links, which is how overlapping matches are found.
	outputs [][]uint32

	// lengths stores each pattern's matcher-byte length, indexed by pattern ID.
	// Visit uses it to recover the source start offset of a completed match.
	lengths   []int
	maxLength int

	// foldASCII makes ASCII matching case-insensitive. Visit also recognizes
	// Unicode runes whose simple-fold set contains an ASCII byte.
	foldASCII bool
}

type node struct {
	next map[byte]uint32
	fail uint32
	out  []uint32
}

// Compile builds a matcher. When foldASCII is true, ASCII case is ignored.
func Compile(patterns []string, foldASCII bool) *Matcher {
	nodes := []node{{next: make(map[byte]uint32)}}
	lengths := make([]int, len(patterns))
	maxLength := 0

	var alphabet [256]bool
	for id, pattern := range patterns {
		state := uint32(0)
		lengths[id] = len(pattern)
		maxLength = max(maxLength, len(pattern))
		unreachable := false
		for i := 0; i < len(pattern); i++ {
			b := fold(pattern[i], foldASCII)
			if foldASCII && b >= utf8.RuneSelf {
				unreachable = true
				break
			}
			alphabet[b] = true
			next, ok := nodes[state].next[b]
			if !ok {
				next = uint32(len(nodes))
				nodes[state].next[b] = next
				nodes = append(nodes, node{next: make(map[byte]uint32)})
			}
			state = next
		}
		if !unreachable {
			nodes[state].out = append(nodes[state].out, uint32(id))
		}
	}

	// All bytes absent from the patterns share failure column 0. Each used
	// byte gets its own column. ASCII case folding is baked into the lookup.
	var classes [256]byte
	var representatives []byte
	for b, used := range alphabet {
		if !used {
			representatives = append(representatives, byte(b))
			break
		}
	}
	for b, used := range alphabet {
		if used {
			classes[b] = byte(len(representatives))
			representatives = append(representatives, byte(b))
		}
	}
	unicodeClass := -1
	if foldASCII && len(patterns) > 0 {
		unicodeClass = len(representatives)
		representatives = append(representatives, 0) // sentinel slot; filled below
	}
	shift := uint(bits.Len(uint(max(len(representatives)-1, 0))))
	width := 1 << shift
	// Reorder states in BFS depth order so state 0, depth-1, and depth-2 states
	// (visited >95% of the time) sit contiguously at the start of transitions in L1d.
	remap := make([]uint32, len(nodes))
	order := make([]uint32, 0, len(nodes))
	order = append(order, 0)
	for head := 0; head < len(order); head++ {
		old := order[head]
		for class, b := range representatives {
			if class == unicodeClass {
				continue
			}
			if child, ok := nodes[old].next[b]; ok && child != 0 && remap[child] == 0 {
				remap[child] = uint32(len(order))
				order = append(order, child)
			}
		}
	}
	bfsNodes := make([]node, len(order))
	for newID, oldID := range order {
		n := node{next: nil, fail: 0, out: nodes[oldID].out}
		if len(nodes[oldID].next) > 0 {
			n.next = make(map[byte]uint32, len(nodes[oldID].next))
			for b, child := range nodes[oldID].next {
				n.next[b] = remap[child]
			}
		}
		bfsNodes[newID] = n
	}
	nodes = bfsNodes

	transitions := make([]uint32, len(nodes)*width)
	queue := make([]uint32, 0, len(nodes))
	for b, child := range nodes[0].next {
		transitions[classes[b]] = child << shift
		queue = append(queue, child)
	}
	for len(queue) > 0 {
		state := queue[0]
		queue = queue[1:]
		fail := nodes[state].fail
		if inherited := nodes[fail].out; len(inherited) > 0 {
			nodes[state].out = append(nodes[state].out, inherited...)
		}
		base := int(state) * width
		failBase := int(fail) * width
		for class, b := range representatives {
			if class == unicodeClass {
				continue
			}
			if child, ok := nodes[state].next[b]; ok {
				nodes[child].fail = transitions[failBase+class] >> shift
				transitions[base+class] = child << shift
				queue = append(queue, child)
			} else {
				transitions[base+class] = transitions[failBase+class]
			}
		}
	}

	outputs := make([][]uint32, len(nodes))
	for i := range nodes {
		outputs[i] = nodes[i].out
	}
	// Mark every transition whose destination state has outputs.
	for i, dst := range transitions {
		if len(outputs[dst>>shift]) > 0 {
			transitions[i] = dst | specialBit
		}
	}
	// Sentinel column for UTF-8 lead bytes of longS and kelvinSign: preserve
	// the current state and trigger the cold Unicode check in Visit.
	if unicodeClass >= 0 {
		for s := range len(nodes) {
			transitions[s*width+unicodeClass] = (uint32(s) << shift) | specialBit | unicodeBit
		}
	}
	m := &Matcher{transitions: transitions, shift: shift, outputs: outputs, lengths: lengths, maxLength: maxLength, foldASCII: foldASCII}
	for b := range m.classes {
		if foldASCII && b >= utf8.RuneSelf {
			m.classes[b] = 0
		} else {
			m.classes[b] = classes[fold(byte(b), foldASCII)]
		}
	}
	if unicodeClass >= 0 {
		m.classes[longS[0]] = byte(unicodeClass)
		m.classes[kelvinSign[0]] = byte(unicodeClass)
	}
	m.prefixPairs = compilePrefixPairs(patterns, foldASCII)
	return m
}

// Visit calls fn for every match. Returning false stops traversal.
func (m *Matcher) Visit(text string, fn func(patternID, start, end int) bool) {
	if len(m.lengths) == 0 || len(text) == 0 {
		return
	}
	transitions := m.transitions
	classes := &m.classes
	shift := m.shift
	outputs := m.outputs
	lengths := m.lengths
	prefixPairs := m.prefixPairs

	state := uint32(0)
	var largeStarts []int
	// Sample periodically so dense source text gets a tight DFA loop while
	// sparse stretches can skip pairs. Sampling never changes eligibility.
	nextSample := 0
	sparse := false
	for i := 0; i < len(text); {
		if i >= nextSample {
			nextSample = i + min(4096, len(text)-i)
			sparse = prefixPairs != nil && !prefixPairs.dense(text[i:nextSample])
		}
		end := nextSample
		if sparse {
			if state == 0 {
				i += prefixPairs.skip(text[i:])
				if i >= len(text) {
					break
				}
			}
			// Consume the two possible starts checked by the last pair probe,
			// and keep running in the tight loop while state != 0.
			minEnd := min(i+2, len(text))
			for i < len(text) {
				next := transitions[state+uint32(classes[text[i]])]
				if int32(next) < 0 {
					if next&unicodeBit != 0 {
						prevState := next & stateMask
						b := text[i]
						if b == longS[0] && strings.HasPrefix(text[i:], longS) ||
							b == kelvinSign[0] && strings.HasPrefix(text[i:], kelvinSign) {
							i, state = m.visitUnicode(text, i, prevState, &largeStarts, fn)
						} else {
							state = 0
							i++
						}
					} else {
						i++
						state = next & stateMask
						for _, id := range outputs[state>>shift] {
							if !fn(int(id), i-lengths[id], i) {
								return
							}
						}
					}
					if state == 0 && i >= minEnd {
						break
					}
					continue
				}
				state = next
				i++
				if state == 0 && i >= minEnd {
					break
				}
			}
			continue
		}
		// Dense mode: when the chunk is large enough, scan 4 independent lanes
		// in parallel to hide L1d load-to-use latency across transitions.
		if m.maxLength > 0 && len(outputs[0]) == 0 && end-i >= 4*(m.maxLength+64) {
			if nextI, nextState, stopped, ok := m.visitDense4(text, i, end, state, fn); ok {
				if stopped {
					return
				}
				i, state = nextI, nextState
			}
		}
		chunk := text[:end]
		for i < len(chunk) {
			var next uint32
			for i < len(chunk) {
				if next = transitions[state+uint32(classes[chunk[i]])]; int32(next) < 0 {
					goto handleSpecial
				}
				state = next
				i++
			}
			break
		handleSpecial:
			if next&unicodeBit != 0 {
				prevState := next & stateMask
				b := text[i]
				if b == longS[0] && strings.HasPrefix(text[i:], longS) ||
					b == kelvinSign[0] && strings.HasPrefix(text[i:], kelvinSign) {
					i, state = m.visitUnicode(text, i, prevState, &largeStarts, fn)
				} else {
					state = 0
					i++
				}
			} else {
				i++
				state = next & stateMask
				for _, id := range outputs[state>>shift] {
					if !fn(int(id), i-lengths[id], i) {
						return
					}
				}
			}
		}
	}
}

type laneHit struct {
	relEnd uint32
	state  uint32
}

func isUnicodeFoldAt(text string, pos int) bool {
	b := text[pos]
	if b == longS[0] {
		return pos+1 < len(text) && text[pos+1] == longS[1]
	}
	if b == kelvinSign[0] {
		return pos+2 < len(text) && text[pos+1] == kelvinSign[1] && text[pos+2] == kelvinSign[2]
	}
	return false
}

// visitDense4 scans 4 contiguous sub-ranges of text[start:end] in lockstep so
// out-of-order CPUs overlap 4 independent DFA table-load chains. Match outputs
// are buffered per lane and emitted in exact end-offset order. Returns ok=false
// (having emitted nothing) if an actual Unicode fold rune (ſ, K) or buffer
// overflow occurs.
func (m *Matcher) visitDense4(text string, start, end int, state uint32, fn func(int, int, int) bool) (int, uint32, bool, bool) {
	laneLen := (end - start) / 4
	p0 := start
	p1 := p0 + laneLen
	p2 := p1 + laneLen
	p3 := p2 + laneLen

	maxLen := m.maxLength
	w1, w2, w3 := p1-maxLen, p2-maxLen, p3-maxLen
	if m.foldASCII && (text[w1]|text[w2]|text[w3]) >= utf8.RuneSelf {
		return start, state, false, false
	}

	transitions := m.transitions
	classes := &m.classes
	var s1, s2, s3 uint32
	wt1, wt2, wt3 := text[w1:p1], text[w2:p2], text[w3:p3]
	for k := 0; k < len(wt1); k++ {
		r1 := transitions[s1+uint32(classes[wt1[k]])]
		r2 := transitions[s2+uint32(classes[wt2[k]])]
		r3 := transitions[s3+uint32(classes[wt3[k]])]
		if (r1|r2|r3)&unicodeBit != 0 {
			if r1&unicodeBit != 0 {
				if isUnicodeFoldAt(text, w1+k) {
					return start, state, false, false
				}
				r1 = 0
			}
			if r2&unicodeBit != 0 {
				if isUnicodeFoldAt(text, w2+k) {
					return start, state, false, false
				}
				r2 = 0
			}
			if r3&unicodeBit != 0 {
				if isUnicodeFoldAt(text, w3+k) {
					return start, state, false, false
				}
				r3 = 0
			}
		}
		s1 = r1 & stateMask
		s2 = r2 & stateMask
		s3 = r3 & stateMask
	}

	s0 := state
	t0 := text[p0 : p0+laneLen]
	t1 := text[p1 : p1+laneLen]
	t2 := text[p2 : p2+laneLen]
	t3 := text[p3 : p3+laneLen]

	var h0, h1, h2, h3 [128]laneHit
	n0, n1, n2, n3 := 0, 0, 0, 0
	for k := 0; k < len(t0); k++ {
		r0 := transitions[s0+uint32(classes[t0[k]])]
		r1 := transitions[s1+uint32(classes[t1[k]])]
		r2 := transitions[s2+uint32(classes[t2[k]])]
		r3 := transitions[s3+uint32(classes[t3[k]])]
		if int32(r0|r1|r2|r3) < 0 {
			if (r0|r1|r2|r3)&unicodeBit != 0 {
				if r0&unicodeBit != 0 {
					if isUnicodeFoldAt(text, p0+k) {
						return start, state, false, false
					}
					r0 = 0
				}
				if r1&unicodeBit != 0 {
					if isUnicodeFoldAt(text, p1+k) {
						return start, state, false, false
					}
					r1 = 0
				}
				if r2&unicodeBit != 0 {
					if isUnicodeFoldAt(text, p2+k) {
						return start, state, false, false
					}
					r2 = 0
				}
				if r3&unicodeBit != 0 {
					if isUnicodeFoldAt(text, p3+k) {
						return start, state, false, false
					}
					r3 = 0
				}
			}
			if int32(r0) < 0 {
				r0 &= stateMask
				if n0 == len(h0) {
					return start, state, false, false
				}
				h0[n0] = laneHit{uint32(k + 1), r0}
				n0++
			}
			if int32(r1) < 0 {
				r1 &= stateMask
				if n1 == len(h1) {
					return start, state, false, false
				}
				h1[n1] = laneHit{uint32(k + 1), r1}
				n1++
			}
			if int32(r2) < 0 {
				r2 &= stateMask
				if n2 == len(h2) {
					return start, state, false, false
				}
				h2[n2] = laneHit{uint32(k + 1), r2}
				n2++
			}
			if int32(r3) < 0 {
				r3 &= stateMask
				if n3 == len(h3) {
					return start, state, false, false
				}
				h3[n3] = laneHit{uint32(k + 1), r3}
				n3++
			}
		}
		s0, s1, s2, s3 = r0, r1, r2, r3
	}

	if n0|n1|n2|n3 != 0 {
		shift := m.shift
		outputs := m.outputs
		lengths := m.lengths
		bases := [4]int{p0, p1, p2, p3}
		lanes := [4][]laneHit{h0[:n0], h1[:n1], h2[:n2], h3[:n3]}
		for lane, hits := range lanes {
			base := bases[lane]
			for _, h := range hits {
				pos := base + int(h.relEnd)
				for _, id := range outputs[h.state>>shift] {
					if !fn(int(id), pos-lengths[id], pos) {
						return p3 + laneLen, s3, true, true
					}
				}
			}
		}
	}
	return p3 + laneLen, s3, false, true
}

// Track source offsets while a live prefix can contain a multi-byte fold.
// Return to byte traversal as soon as all subsequent starts are ASCII again.
func (m *Matcher) visitUnicode(text string, offset int, state uint32, largeStarts *[]int, fn func(int, int, int) bool) (int, uint32) {
	var localStarts [128]int
	starts := localStarts[:]
	if m.maxLength > len(starts) {
		if *largeStarts == nil {
			*largeStarts = make([]int, m.maxLength)
		}
		starts = *largeStarts
	}
	lastFoldEnd := offset
	position := 0
	for i := offset; i < len(text); {
		start := i
		b := text[i]
		if b < utf8.RuneSelf {
			i++
		} else {
			switch {
			case strings.HasPrefix(text[i:], longS):
				b = 's'
				i += len(longS)
			case strings.HasPrefix(text[i:], kelvinSign):
				b = 'k'
				i += len(kelvinSign)
			default:
				return i + 1, 0
			}
			lastFoldEnd = i
		}
		starts[position%len(starts)] = start
		position++
		state = m.transitions[int(state)+int(m.classes[b])] & stateMask
		for _, id := range m.outputs[state>>m.shift] {
			pos := position - m.lengths[id]
			// The prefix before offset was consumed one source byte at a time.
			matchStart := offset + pos
			if pos == position {
				matchStart = i // empty pattern
			} else if pos >= 0 {
				matchStart = starts[pos%len(starts)]
			}
			if !fn(int(id), matchStart, i) {
				return len(text), 0
			}
		}
		if state == 0 || i-lastFoldEnd >= m.maxLength {
			return i, state
		}
	}
	return len(text), state
}

func fold(b byte, enabled bool) byte {
	if enabled && b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}
