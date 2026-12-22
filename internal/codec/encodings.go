package codec

import (
	"math"
	"strings"
)

// Lookup tables for byte classification.
var (
	isHexChar    [256]bool // 0-9, A-F, a-f
	isB64Char    [256]byte // 0-9, A-Z, a-z, _, /, +, -  (matches [\w\/+-])
	isWhitespace [256]bool // space, tab, \n, \r, etc.
)

func init() {
	for c := '0'; c <= '9'; c++ {
		isHexChar[c] = true
		isB64Char[c] = 1
	}
	for c := 'A'; c <= 'F'; c++ {
		isHexChar[c] = true
		isB64Char[c] = 1
	}
	for c := 'a'; c <= 'f'; c++ {
		isHexChar[c] = true
		isB64Char[c] = 1
	}
	for c := 'G'; c <= 'Z'; c++ {
		isB64Char[c] = 1
	}
	for c := 'g'; c <= 'z'; c++ {
		isB64Char[c] = 1
	}
	isB64Char['_'] = 1
	isB64Char['/'] = 1
	isB64Char['+'] = 1
	isB64Char['-'] = 1

	isWhitespace[' '] = true
	isWhitespace['\t'] = true
	isWhitespace['\n'] = true
	isWhitespace['\r'] = true
	isWhitespace['\f'] = true
	isWhitespace['\v'] = true
}

var (
	encodings = []*encoding{
		{
			kind:       percentKind,
			decode:     decodePercent,
			precedence: 4,
		},
		{
			kind:       unicodeKind,
			decode:     decodeUnicode,
			precedence: 3,
		},
		{
			kind:       hexKind,
			decode:     decodeHex,
			precedence: 2,
		},
		{
			kind:       base64Kind,
			decode:     decodeBase64,
			precedence: 1,
		},
	}
)

// encodingNames is used to map the encodingKinds to their name
var encodingNames = []string{
	"percent",
	"unicode",
	"hex",
	"base64",
}

// encodingKind can be or'd together to capture all of the unique encodings
// that were present in a segment
type encodingKind int

var (
	// make sure these go up by powers of 2
	percentKind = encodingKind(1)
	unicodeKind = encodingKind(2)
	hexKind     = encodingKind(4)
	base64Kind  = encodingKind(8)
)

func (e encodingKind) String() string {
	i := int(math.Log2(float64(e)))
	if i >= len(encodingNames) {
		return ""
	}
	return encodingNames[i]
}

// kinds returns a list of encodingKinds combined in this one
func (e encodingKind) kinds() []encodingKind {
	kinds := []encodingKind{}

	for i := range encodingNames {
		if kind := int(e) & int(math.Pow(2, float64(i))); kind != 0 {
			kinds = append(kinds, encodingKind(kind))
		}
	}

	return kinds
}

// encodingMatch represents a match of an encoding in the text
type encodingMatch struct {
	encoding *encoding
	startEnd
}

// encoding represent a type of coding supported by the decoder.
type encoding struct {
	// the kind of decoding (e.g. base64, etc)
	kind encodingKind
	// take the match and return the decoded value
	decode func(string) string
	// determine which encoding should win out when two overlap
	precedence int
}

const minBase64Run = 16

// Cache the next possible start of each escape syntax. On long stretches
// without escapes, only uninterrupted runs of 16 or more Base64 bytes can
// produce a match (hex needs at least 32, and uses a subset of the alphabet).
type encodingMarkers struct {
	percent, backslash, codePoint int
}

func (m *encodingMarkers) next(data string, from int) int {
	if m.percent < from {
		m.percent = len(data)
		if j := strings.IndexByte(data[from:], '%'); j >= 0 {
			m.percent = from + j
		}
	}
	if m.backslash < from {
		m.backslash = len(data)
		if j := strings.IndexByte(data[from:], '\\'); j >= 0 {
			m.backslash = from + j
		}
	}
	if m.codePoint < from {
		m.codePoint = len(data)
		// IndexByte uses SIMD and '+' is rarer than 'U' in source code.
		for pos := from + 1; pos < len(data); {
			j := strings.IndexByte(data[pos:], '+')
			if j < 0 {
				break
			}
			pos += j
			if data[pos-1] == 'U' {
				m.codePoint = pos - 1
				break
			}
			pos++
		}
	}
	return min(m.percent, m.backslash, m.codePoint)
}

// findEncodingMatches finds the encoding candidates for one decode pass.
func findEncodingMatches(data string) []encodingMatch {
	return appendEncodingMatches(nil, data)
}

func appendEncodingMatches(all []encodingMatch, data string) []encodingMatch {
	n := len(data)
	if n == 0 {
		return all
	}

	baseLen := len(all)
	i := 0
	markers := encodingMarkers{percent: -1, backslash: -1, codePoint: -1}
	marker := n
	if n >= minBase64Run {
		marker = -1
	}

	for i < n {
		if i > marker {
			marker = markers.next(data, i)
		}
		// Look back from every sixteenth byte. A delimiter proves that every
		// run through that delimiter is too short, and gives the next token
		// a real boundary even if it contains a U+ sequence.
		seg := data[:marker]
		for i+minBase64Run <= len(seg) {
			j := i + minBase64Run - 1
			if isB64Char[seg[j]] == 0 {
				i = j + 1
				continue
			}
			for j--; j >= i && isB64Char[seg[j]] != 0; j-- {
			}
			if j < i {
				break
			}
			i = j + 1
		}
		// Neither '%' nor '\' is a Base64 byte, so any run that starts within
		// the last minBase64Run bytes before one is too short to decode.
		// Shorter inputs never search for markers; there marker is only n.
		if n >= minBase64Run && marker-i < minBase64Run &&
			(marker == n || data[marker] == '%' || data[marker] == '\\') {
			i = marker
		}
		if i == n {
			break
		}
		c := data[i]

		// --- Percent encoding: %XX ---
		if c == '%' && i+2 < n && isHexChar[data[i+1]] && isHexChar[data[i+2]] {
			start := i
			// Scan forward to find the last %XX on this line.
			// The regex `%XX(?:.*%XX)?` is greedy and matches from the first
			// %XX through any chars (except \n) to the last %XX on the line.
			lastPercentEnd := i + 3
			j := i + 3
			for j < n && data[j] != '\n' {
				if data[j] == '%' && j+2 < n && isHexChar[data[j+1]] && isHexChar[data[j+2]] {
					lastPercentEnd = j + 3
				}
				j++
			}
			all = append(all, encodingMatch{
				encoding: encodings[0], // percent
				startEnd: startEnd{start, lastPercentEnd},
			})
			i = lastPercentEnd
			continue
		}

		// --- Unicode code points: U+XXXX ---
		if c == 'U' && i+5 < n && data[i+1] == '+' &&
			isHexChar[data[i+2]] && isHexChar[data[i+3]] &&
			isHexChar[data[i+4]] && isHexChar[data[i+5]] {
			// Check that the next char after the 4 hex digits is whitespace or end.
			// The regex requires (?:\s|$) after each U+XXXX.
			afterHex := i + 6
			if afterHex >= n || isWhitespace[data[afterHex]] {
				start := i
				end := afterHex
				// Consume additional U+XXXX sequences separated by whitespace
				j := afterHex
				for j < n {
					// Skip whitespace between code points
					if !isWhitespace[data[j]] {
						break
					}
					ws := j
					for ws < n && isWhitespace[data[ws]] {
						ws++
					}
					// Check for another U+XXXX
					if ws+5 < n && data[ws] == 'U' && data[ws+1] == '+' &&
						isHexChar[data[ws+2]] && isHexChar[data[ws+3]] &&
						isHexChar[data[ws+4]] && isHexChar[data[ws+5]] {
						nextAfter := ws + 6
						if nextAfter >= n || isWhitespace[data[nextAfter]] {
							end = nextAfter
							j = nextAfter
							continue
						}
					}
					break
				}
				all = append(all, encodingMatch{
					encoding: encodings[1], // unicode
					startEnd: startEnd{start, end},
				})
				i = end
				continue
			}
		}

		// --- Unicode escapes: \uXXXX or \\uXXXX ---
		if c == '\\' {
			matched := false
			// Check for \\uXXXX (double backslash)
			if i+7 < n && data[i+1] == '\\' {
				uc := data[i+2]
				if (uc == 'u' || uc == 'U') &&
					isHexChar[data[i+3]] && isHexChar[data[i+4]] &&
					isHexChar[data[i+5]] && isHexChar[data[i+6]] {
					start := i
					end := i + 7
					// Consume additional \\uXXXX or \uXXXX sequences
					j := end
					for j < n {
						if j+6 < n && data[j] == '\\' && data[j+1] == '\\' {
							uc2 := data[j+2]
							if (uc2 == 'u' || uc2 == 'U') &&
								isHexChar[data[j+3]] && isHexChar[data[j+4]] &&
								isHexChar[data[j+5]] && isHexChar[data[j+6]] {
								end = j + 7
								j = end
								continue
							}
						}
						if j+5 < n && data[j] == '\\' {
							uc2 := data[j+1]
							if (uc2 == 'u' || uc2 == 'U') &&
								isHexChar[data[j+2]] && isHexChar[data[j+3]] &&
								isHexChar[data[j+4]] && isHexChar[data[j+5]] {
								end = j + 6
								j = end
								continue
							}
						}
						break
					}
					all = append(all, encodingMatch{
						encoding: encodings[1], // unicode
						startEnd: startEnd{start, end},
					})
					i = end
					matched = true
				}
			}
			// Check for \uXXXX (single backslash)
			if !matched && i+5 < n {
				uc := data[i+1]
				if (uc == 'u' || uc == 'U') &&
					isHexChar[data[i+2]] && isHexChar[data[i+3]] &&
					isHexChar[data[i+4]] && isHexChar[data[i+5]] {
					start := i
					end := i + 6
					// Consume additional \uXXXX or \\uXXXX sequences
					j := end
					for j < n {
						if j+6 < n && data[j] == '\\' && data[j+1] == '\\' {
							uc2 := data[j+2]
							if (uc2 == 'u' || uc2 == 'U') &&
								isHexChar[data[j+3]] && isHexChar[data[j+4]] &&
								isHexChar[data[j+5]] && isHexChar[data[j+6]] {
								end = j + 7
								j = end
								continue
							}
						}
						if j+5 < n && data[j] == '\\' {
							uc2 := data[j+1]
							if (uc2 == 'u' || uc2 == 'U') &&
								isHexChar[data[j+2]] && isHexChar[data[j+3]] &&
								isHexChar[data[j+4]] && isHexChar[data[j+5]] {
								end = j + 6
								j = end
								continue
							}
						}
						break
					}
					all = append(all, encodingMatch{
						encoding: encodings[1], // unicode
						startEnd: startEnd{start, end},
					})
					i = end
					matched = true
				}
			}
			if matched {
				continue
			}
		}

		// --- Hex / Base64 runs ---
		if isB64Char[c] != 0 {
			start := i
			allHex := isHexChar[c]
			i++
			// Hex is a subset of Base64. Once a non-hex byte occurs,
			// only Base64 membership matters for the rest of the run.
			if allHex {
				for i < n && isHexChar[data[i]] {
					i++
				}
			}
			if i < n && isB64Char[data[i]] != 0 {
				allHex = false
				for i < n && isB64Char[data[i]] != 0 {
					i++
				}
			}
			runLen := i - start
			end := i

			// Count trailing '=' (up to 2) for base64 padding
			eqCount := 0
			for eqCount < 2 && end < n && data[end] == '=' {
				eqCount++
				end++
			}

			if allHex && runLen >= 32 {
				// Emit as hex match (without trailing =)
				all = append(all, encodingMatch{
					encoding: encodings[2], // hex
					startEnd: startEnd{start, start + runLen},
				})
			} else if runLen >= minBase64Run && possibleBase64Prefix(data[start:end]) {
				// Reject impossible Base64 before allocating candidate storage.
				// Higher-precedence failures must still suppress adjacent encodings.
				// Include trailing = in candidates that remain.
				all = append(all, encodingMatch{
					encoding: encodings[3], // base64
					startEnd: startEnd{start, end},
				})
			}
			continue
		}

		i++
	}

	added := all[baseLen:]
	totalMatches := len(added)
	if totalMatches <= 1 {
		return all
	}

	// Compact after checking neighbors; writes cannot reach an unread match.
	filtered := added[:0]
	for i, m := range added {
		if i > 0 {
			prev := added[i-1]
			if m.overlaps(prev.startEnd) && prev.encoding.precedence > m.encoding.precedence {
				continue // skip this one
			}
		}
		if i+1 < totalMatches {
			next := added[i+1]
			if m.overlaps(next.startEnd) && next.encoding.precedence > m.encoding.precedence {
				continue // skip this one
			}
		}
		filtered = append(filtered, m)
	}

	return all[:baseLen+len(filtered)]
}
