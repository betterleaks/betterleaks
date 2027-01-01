package codec

import (
	"encoding/binary"
	"io"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

const (
	minUTF16Run         = 8    // NUL-padded ASCII chars marking UTF-16 start
	minSwappedRun       = 4    // NUL-padded ASCII chars in the opposite byte order
	minASCIIRun         = 20   // plain ASCII bytes marking UTF-16 end
	minASCIITail        = 8    // plain ASCII bytes at EOF marking UTF-16 end
	minASCIIBeforeUTF16 = 10   // plain ASCII bytes before a UTF-16 ASCII run
	byteOrderWindow     = 1024 // initial byte-order scoring window
	maxByteOrderWindow  = 8192 // extended window when initial text is pure ASCII
	// MaxHoldTail is the maximum trailing bytes UTF16Reader holds across a
	// non-EOF read boundary to avoid splitting a UTF-16 start.
	MaxHoldTail = 128
	maxHoldTail = MaxHoldTail
)

// PatchOrder is the UTF-16 byte order observed across a git diff --text file.
type PatchOrder uint8

const (
	PatchOrderUnknown PatchOrder = iota
	PatchOrderLE
	PatchOrderBE
)

// DecodeUTF16 converts UTF-16 text in s to UTF-8 and leaves other bytes intact.
// Mixed-encoding files (e.g. PowerShell >> appending UTF-16 to UTF-8) are
// handled by copying plain bytes until UTF-16 starts, decoding until it ends,
// and repeating. Leading non-ASCII UTF-16 at offset 0 is decoded when it
// precedes recognized UTF-16 text.
func DecodeUTF16(s string) string {
	var d utf16Decoder
	if out, _ := d.decode(nil, s, true); out != nil {
		return string(out)
	}
	return s
}

// DecodeUTF16Patch decodes an added hunk from a plain-header git diff (such as
// git diff --text on UTF-16). Git splits lines after '\n', cutting LE "\n\x00"
// so the trailing NUL spills onto the next line, while BE "\x00\n" stays aligned.
func DecodeUTF16Patch(raw string, startLine int, order PatchOrder) string {
	if strings.IndexByte(raw, 0) < 0 {
		return raw
	}
	decodeFrom := func(s string, start int, bigEndian, stripNUL bool) string {
		out := append(make([]byte, 0, len(s)), s[:start]...)
		d := utf16Decoder{inText: true, bigEndian: bigEndian, started: true}
		if decoded, _ := d.decode(out, s[start:], true); decoded != nil {
			s = string(decoded)
		}
		if stripNUL && strings.HasSuffix(s, "\n\x00") {
			s = s[:len(s)-1]
		}
		return s
	}
	if order == PatchOrderBE {
		if start, _ := findUTF16ForOrder(raw, true, true); start >= 0 {
			return decodeFrom(raw, start, true, false)
		}
		return DecodeUTF16(raw)
	}
	spilledLE := startLine > 1 && strings.HasPrefix(raw, "\x00")
	repairedLE := raw
	if spilledLE {
		repairedLE = raw[1:]
	}
	addedNUL := strings.HasSuffix(repairedLE, "\n")
	if addedNUL {
		repairedLE += "\x00"
	}
	if order == PatchOrderLE {
		if start, _ := findUTF16ForOrder(repairedLE, false, true); start >= 0 {
			return decodeFrom(repairedLE, start, false, addedNUL)
		}
		return DecodeUTF16(raw)
	}
	if repairedLE == raw {
		return DecodeUTF16(raw)
	}
	startRaw, beRaw, bomRaw, _ := findUTF16(raw, true, false)
	startLE, bomLE := findUTF16ForOrder(repairedLE, false, spilledLE)
	switch {
	case startRaw < 0 && startLE < 0:
		return raw
	case startLE < 0 || (bomRaw && !bomLE):
		return DecodeUTF16(raw)
	case startRaw < 0 || (bomLE && !bomRaw):
		return decodeFrom(repairedLE, startLE, false, addedNUL)
	}
	sharedSeam := !spilledLE && beRaw && startRaw == startLE+1 && startLE > 0 && raw[startRaw] == 0 && raw[startLE] < utf8.RuneSelf
	scoreRaw, maxRaw := scoreCandidate(raw[startRaw:], beRaw, false, true)
	scoreLE, maxLE := scoreCandidate(repairedLE[startLE:], false, sharedSeam, true)
	scoreRaw += maxRaw
	scoreLE += maxLE
	if startRaw == 0 {
		scoreRaw += 3
	}
	if startLE == 0 {
		scoreLE += 3
	}
	if scoreRaw > scoreLE || (scoreRaw == scoreLE && !spilledLE) {
		return DecodeUTF16(raw)
	}
	return decodeFrom(repairedLE, startLE, false, addedNUL)
}

func findUTF16ForOrder(s string, bigEndian, allowCJKPrefix bool) (int, bool) {
	if hasBOM(s, bigEndian) {
		return 0, true
	}
	for i := 0; i+2*minUTF16Run <= len(s); i++ {
		if !startsASCII16(s[i:], bigEndian, minUTF16Run) {
			continue
		}
		start, bom := findStart(s, i, bigEndian)
		if !bom && start > 0 && start%2 == 0 &&
			(isUTF16Prefix(s[:start], bigEndian, false) || (allowCJKPrefix && isUTF16Prefix(s[:start], bigEndian, true))) {
			start = 0
		}
		return start, bom
	}
	return -1, false
}

// UTF16Reader applies DecodeUTF16 to a stream. Reads without UTF-16 pass
// through from Source without copying or allocating.
type UTF16Reader struct {
	Source io.Reader

	decoder utf16Decoder
	tailBuf [maxHoldTail]byte
	tailLen int
	buf     []byte
	text    []byte // unread portion of buf
	err     error
}

func (r *UTF16Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		if len(r.text) > 0 {
			return 0, nil
		}
		return 0, r.err
	}
	for len(r.text) == 0 && r.err == nil {
		dst := p
		if len(p) <= r.tailLen {
			dst = make([]byte, 2*maxHoldTail)
		}
		prefix := copy(dst, r.tailBuf[:r.tailLen])
		r.tailLen = 0
		n, err := r.Source.Read(dst[prefix:])
		if n == 0 && err == nil {
			r.tailLen = prefix
			return 0, nil
		}
		raw := dst[:prefix+n]
		if keep, buffered := r.decodeInPlace(raw, err); !buffered {
			r.err = err
			if keep > 0 {
				if len(p) > prefix {
					return keep, err
				}
				r.buf = append(r.buf[:0], raw[:keep]...)
				r.text = r.buf
			}
		}
	}
	n := copy(p, r.text)
	r.text = r.text[n:]
	if n == 0 {
		return 0, r.err
	}
	return n, nil
}

// Decode accepts bytes already read from Source with its error. When buffered
// is false, raw[:keep] holds plain bytes ready in place (any held tail is saved
// in r); when true, decoded bytes are ready via Read.
func (r *UTF16Reader) Decode(raw []byte, err error) (int, bool) {
	if r.tailLen == 0 {
		keep, buffered := r.decodeInPlace(raw, err)
		if !buffered {
			r.err = err
		}
		return keep, buffered
	}
	combined := append(append([]byte(nil), r.tailBuf[:r.tailLen]...), raw...)
	r.tailLen = 0
	if keep, buffered := r.decodeInPlace(combined, err); !buffered {
		r.buf = append(r.buf[:0], combined[:keep]...)
		r.text, r.err = r.buf, err
	}
	return 0, true
}

// Decoded reports whether the reader has decoded any UTF-16 text so far.
func (r *UTF16Reader) Decoded() bool { return r.buf != nil }

func (r *UTF16Reader) decodeInPlace(raw []byte, err error) (int, bool) {
	s := unsafe.String(unsafe.SliceData(raw), len(raw))
	out, tail := r.decoder.decode(r.buf[:0], s, err != nil)
	if out == nil {
		hold := len(tail)
		if hold > 0 {
			r.tailLen = copy(r.tailBuf[:], tail)
		}
		keep := len(raw) - hold
		if keep > 0 {
			r.decoder.started = true
		}
		return keep, false
	}
	r.buf, r.text, r.err = out, out, err
	r.tailLen = copy(r.tailBuf[:], tail)
	return 0, true
}

// partialStart returns how many trailing bytes of s could begin UTF-16 text
// continuing in the next read, without delaying complete short lines.
func partialStart(s string, started bool) int {
	n := len(s)
	if n == 0 {
		return 0
	}
	if !started && (s == "\xff" || s == "\xfe" || s == "\xff\xfe" || s == "\xff\xfe\x00") {
		return n
	}
	lim := max(0, n-maxHoldTail)
	nul := strings.LastIndexByte(s[lim:], 0)
	if nul < 0 {
		if c := s[n-1]; c != '\n' && (isASCIIText(c) || c >= 0xa0) {
			return 1
		}
		return 0
	}
	pos := lim + nul
	for pos > lim {
		if (s[pos-1] == '\n' && (pos < 2 || s[pos-2] != 0) && s[pos] != 0) || (s[pos-1] == 0 && s[pos] == 0) {
			break
		}
		pos--
	}
	cand := pos + strings.IndexByte(s[pos:], 0)
	if cand > pos && (isASCIIText(s[cand-1]) || s[cand-1] >= 0xa0) {
		cand--
	}
	if strings.HasSuffix(s, "\n") || strings.HasSuffix(s, "\n\x00") {
		if cand > 0 && (strings.Count(s[cand:], "\x00") >= 2 || strings.HasSuffix(s, "\n\x00") || strings.HasSuffix(s, "\x00\n")) {
			return n - cand
		}
		return 0
	}
	return n - cand
}

type utf16Decoder struct {
	inText    bool
	bigEndian bool
	started   bool
}

// decode appends decoded UTF-8 from s to out, or returns nil if no UTF-16 was
// decoded. When !atEOF, it also returns trailing bytes that need more input.
func (d *utf16Decoder) decode(out []byte, s string, atEOF bool) ([]byte, string) {
	for unchanged := !d.inText; ; unchanged = false {
		if !d.inText {
			start, bigEndian, hasBOM, minStart := findUTF16(s, atEOF, d.started)
			end := -1
			if start < 0 {
				end = len(s)
				if !atEOF {
					end -= partialStart(s, d.started)
				}
			} else if !atEOF && !hasBOM && len(s)-minStart < maxHoldTail &&
				(minStart > 0 || (!strings.HasSuffix(s, "\n\x00") && !strings.HasSuffix(s, "\x00\n"))) {
				end = minStart
			}
			if end >= 0 {
				if unchanged {
					return nil, s[end:]
				}
				out = append(out, s[:end]...)
				if end > 0 {
					d.started = true
				}
				return out, s[end:]
			}
			if out == nil {
				out = make([]byte, 0, len(s))
			}
			out = append(out, s[:start]...)
			d.started = true
			s = s[start:]
			d.inText, d.bigEndian = true, bigEndian
		}
		newline := "\n\x00"
		if d.bigEndian {
			newline = "\x00\n"
		}
		for d.inText {
			if len(s) < minASCIIRun && !atEOF {
				if i := strings.LastIndex(s, newline); i < 0 || i%2 != 0 {
					return out, s
				}
			}
			r, size := decodeUTF16Rune(s, d.bigEndian)
			d.inText = size > 0
			if size > 0 && r != '\ufeff' {
				out = utf8.AppendRune(out, r)
			}
			s = s[size:]
		}
	}
}

func hasBOM(s string, bigEndian bool) bool {
	if bigEndian {
		return strings.HasPrefix(s, "\xfe\xff")
	}
	// Reject UTF-32LE BOM (\xff\xfe\x00\x00).
	return strings.HasPrefix(s, "\xff\xfe") && (len(s) < 4 || s[2] != 0 || s[3] != 0)
}

// findUTF16 returns where UTF-16 starts in s (or -1), whether it is big-endian,
// whether a BOM confirmed it, and the earliest candidate start.
func findUTF16(s string, atEOF, started bool) (int, bool, bool, int) {
	if !started {
		if !atEOF && (s == "\xff\xfe" || s == "\xff\xfe\x00") {
			return -1, false, false, 0
		}
		if hasBOM(s, false) {
			return 0, false, true, 0
		}
		if hasBOM(s, true) {
			return 0, true, true, 0
		}
	}
	nul := strings.IndexByte(s, 0)
	if nul < 0 {
		return -1, false, false, 0
	}
	// A 16-byte run covers at least one 8-byte window where every other byte is
	// NUL and the remaining bytes are in 0x09..0x7f.
	const (
		evenLanes = 0x00ff00ff00ff00ff
		oddLanes  = 0xff00ff00ff00ff00
		hiBits    = 0x0080008000800080
		minChar   = 0x0077007700770077 // 0x80 - '\t'
	)
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	end := len(b) - 8
	for i := nul &^ 7; i <= end; i += 8 {
		w := binary.LittleEndian.Uint64(b[i:])
		if w&evenLanes != 0 && w&oddLanes != 0 {
			continue
		}
		x := w&evenLanes | w>>8&evenLanes
		if x&hiBits != 0 || (x+minChar)&hiBits != hiBits {
			continue
		}
		for j := max(i-7, 0); j <= i+1; j++ {
			isBE := startsASCII16(s[j:], true, minUTF16Run)
			isLE := j > 0 && startsASCII16(s[j-1:], false, minUTF16Run)
			if isBE || isLE {
				anchorLE := j + 1
				if isLE {
					anchorLE = j - 1
				}
				return chooseByteOrder(s, anchorLE, j, atEOF, started)
			}
		}
	}
	return -1, false, false, 0
}

func chooseByteOrder(s string, anchorLE, anchorBE int, atEOF, started bool) (int, bool, bool, int) {
	startLE, bomLE := findStart(s, anchorLE, false)
	startBE, bomBE := findStart(s, anchorBE, true)
	if bomLE != bomBE {
		if bomLE {
			return startLE, false, true, startLE
		}
		return startBE, true, true, startBE
	}
	// If startBE == startLE+1 after earlier stream bytes and s[startBE] == 0,
	// s[startLE] produces the same ASCII byte either way; don't double-count it.
	sharedSeam := startBE == startLE+1 && (startLE > 0 || started) && s[startBE] == 0 && s[startLE] < utf8.RuneSelf
	scoreLE, _ := scoreCandidate(s[startLE:], false, sharedSeam, atEOF)
	scoreBE, _ := scoreCandidate(s[startBE:], true, false, atEOF)
	if !started {
		if startLE == 0 {
			scoreLE += 3
		}
		if startBE == 0 {
			scoreBE += 3
		}
	}

	var start int
	var bigEndian bool
	switch {
	case scoreBE > scoreLE:
		start, bigEndian = startBE, true
	case scoreLE > scoreBE:
		start, bigEndian = startLE, false
	case sharedSeam && s[startLE] == '\n' && (startLE == 0 || isASCIIText(s[startLE-1])):
		start, bigEndian = startBE, true
	case startBE < startLE:
		start, bigEndian = startBE, true
	default:
		start, bigEndian = startLE, false
	}
	if !started && !bomLE && start > 0 && start%2 == 0 && isUTF16Prefix(s[:start], bigEndian, false) {
		return 0, bigEndian, false, 0
	}
	return start, bigEndian, bomLE, min(startLE, startBE)
}

// findStart walks back from anchor to the earliest BOM or NUL-padded ASCII or
// Latin-1 unit in the same UTF-16 section.
func findStart(s string, anchor int, bigEndian bool) (int, bool) {
	first := anchor
	for i := anchor - 2; i >= 0; i -= 2 {
		r, size := decodeUTF16Rune(s[i:], bigEndian)
		if size == 0 && i >= 2 { // Possible second half of a surrogate pair.
			i -= 2
			if r, size = decodeUTF16Rune(s[i:], bigEndian); size != 4 {
				break
			}
		}
		if size == 0 {
			break
		}
		if r == '\ufeff' {
			return i, true
		}
		if !isUTF16TextRune(r) {
			break
		}
		if r < utf8.RuneSelf || (r >= 0xa0 && r <= 0xff) {
			first = i
		}
	}
	return first, false
}

// isUTF16Prefix reports whether an even-length prefix at offset 0 is pure
// non-ASCII UTF-16 text (or, when patchCJK is true, leading CJK/Kana/Indic
// units in a confirmed UTF-16 git-patch line).
func isUTF16Prefix(prefix string, bigEndian, patchCJK bool) bool {
	if len(prefix) == 0 || len(prefix)%2 != 0 {
		return false
	}
	if patchCJK {
		if strings.HasSuffix(prefix, "\n") || strings.Contains(prefix, "\r\n") ||
			!strings.ContainsFunc(prefix, func(r rune) bool { return r >= utf8.RuneSelf || !isLowerWordByte(byte(r)) }) {
			return false
		}
	} else if (isText(prefix) && !looksIndicUTF16(prefix, bigEndian)) || isLatin1Line(prefix) {
		return false
	}
	for i := 0; i < len(prefix); {
		r, size := decodeUTF16Rune(prefix[i:], bigEndian)
		if size == 0 || !isUTF16TextRune(r) || (patchCJK && !isAsianRune(r)) {
			return false
		}
		i += size
	}
	return true
}

func looksIndicUTF16(s string, bigEndian bool) bool {
	indic := 0
	for i := 0; i+2 <= len(s); i += 2 {
		if r := utf16Unit(s[i:], bigEndian); r >= 0x0900 && r < 0x0e00 {
			indic++
		}
	}
	return len(s) >= 2 && indic*2 >= len(s)/2
}

func isLatin1Line(s string) bool {
	if s[len(s)-1] != '\n' {
		return false
	}
	for i := range len(s) {
		if c := s[i]; !isASCIIText(c) && c < 0xa0 {
			return false
		}
	}
	return true
}

// scoreCandidate scores a candidate UTF-16 reading by valid Unicode, preserved
// newlines/spaces/punctuation/ASCII, absence of NULs/swaps, and alignment,
// returning both the total score and the longest valid ASCII run.
func scoreCandidate(s string, bigEndian, skipFirst, atEOF bool) (int, int) {
	limit, maxLimit := min(len(s), byteOrderWindow), min(len(s), maxByteOrderWindow)
	var score, curASCII, maxASCII, nonASCII int
	var prev rune
	stoppedEarly := false
	i := 0
	for i+2 <= len(s) {
		if i >= limit {
			if nonASCII > 0 || i >= maxLimit {
				break
			}
			limit = min(maxLimit, limit+byteOrderWindow)
		}
		r, size := decodeUTF16Rune(s[i:], bigEndian)
		if size == 0 {
			if utf16Unit(s[i:], bigEndian) == 0 {
				score -= 6
			} else if startsSwappedRun(s[i:], bigEndian) {
				score -= 8
			}
			stoppedEarly = true
			break
		}
		if r != '\ufeff' {
			switch {
			case !isUTF16TextRune(r):
				score -= 6
				curASCII = 0
			case i == 0 && skipFirst:
			case r >= utf8.RuneSelf:
				nonASCII++
				curASCII = 0
			default:
				curASCII++
				maxASCII = max(maxASCII, curASCII)
				switch {
				case r == '\n':
					score += 4
					if prev == '\r' {
						score += 4
					}
				case r == ' ' || r == '\t':
					score += 3
				case r == '\r':
				case isASCIIAlnum(byte(r)):
					score++
				default:
					score += 2
				}
			}
			prev = r
		}
		i += size
	}
	if !stoppedEarly && len(s)-i == 1 && atEOF {
		score -= 5
		if s[i] == 0 {
			score -= 5
		}
	} else if stoppedEarly && i < len(s) && s[i] == 0 && (i+1 == len(s) || s[i+1] != 0) {
		score -= 5
	}
	return score, maxASCII
}

func isUTF16TextRune(r rune) bool {
	if r < utf8.RuneSelf {
		return isASCIIText(byte(r))
	}
	return r > 0x9f && (unicode.IsPrint(r) || unicode.IsSpace(r) || r == '\u200c' || r == '\u200d')
}

func isAsianRune(r rune) bool {
	return (r >= 0x4e00 && r <= 0x9fff) || (r >= 0x3041 && r < 0x3100) || (r >= 0x0900 && r < 0x0e00)
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func isASCIIText(c byte) bool {
	return c >= ' ' && c <= '~' || c == '\t' || c == '\n' || c == '\r'
}

func isLowerWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c == ' ' || c == '_'
}

func startsASCII16(s string, bigEndian bool, n int) bool {
	if len(s) < 2*n {
		return false
	}
	for i := range n {
		if r := utf16Unit(s[2*i:], bigEndian); r >= utf8.RuneSelf || !isASCIIText(byte(r)) {
			return false
		}
	}
	return true
}

func decodeUTF16Rune(s string, bigEndian bool) (rune, int) {
	if len(s) < 2 || startsSwappedRun(s, bigEndian) || startsASCIIRun(s, bigEndian) {
		return 0, 0
	}
	r := utf16Unit(s, bigEndian)
	if r == 0 {
		return 0, 0
	}
	if !utf16.IsSurrogate(r) {
		return r, 2
	}
	if len(s) < 4 {
		return 0, 0
	}
	r = utf16.DecodeRune(r, utf16Unit(s[2:], bigEndian))
	if r == utf8.RuneError {
		return 0, 0
	}
	return r, 4
}

// startsASCIIRun reports whether s begins with plain ASCII rather than UTF-16
// CJK/Kana/Indic whose code-unit bytes happen to be printable ASCII.
func startsASCIIRun(s string, bigEndian bool) bool {
	if len(s) < 4 {
		return false
	}
	repeats := s[:2] == s[2:4] || len(s) >= 8 && s[:4] == s[4:8]
	if repeats && s[0] != s[1] && utf16Unit(s, bigEndian) >= 0x4e00 {
		return false // E.g. U+4E2D ("-N-N"); equal bytes are likely "----".
	}
	kana, indic, cjkKana := 0, 0, 0
	allToken, allLower, allSame, plain := true, true, true, false
	limit := min(len(s), minASCIIRun)
	for i := range limit {
		c := s[i]
		if !isASCIIText(c) {
			pairs := i / 2
			cjkAll := pairs >= 2 && cjkKana == pairs && !allSame && !allLower
			if plain && !cjkAll && c == 0 && (i >= minASCIIBeforeUTF16 || (i >= minASCIITail && s[i-1] == '\n')) {
				return startsASCII16(s[i:], true, minSwappedRun) || (i > 0 && startsASCII16(s[i-1:], false, minSwappedRun))
			}
			return false
		}
		allToken = allToken && (isASCIIAlnum(c) || c == '_' || c == '-' || c == '+' || c == '/' || c == '=' || c == '.' || c == ':')
		allLower = allLower && isLowerWordByte(c)
		allSame = allSame && c == s[0]
		if i%2 == 1 {
			switch r := utf16Unit(s[i-1:], bigEndian); {
			case r < 0x0e00:
				indic++
			case r >= 0x3041 && r < 0x3100:
				kana++
				cjkKana++
			case r >= 0x4e00 && r <= 0x9fff:
				cjkKana++
			}
		}
		n := i + 1
		plain = kana*6 <= n && indic < n/2
		if plain && i > 1 && s[i-1:n] == "\r\n" {
			return true
		}
	}
	if !plain || len(s) < minASCIITail {
		return false
	}
	if pairs := limit / 2; pairs >= 2 && cjkKana == pairs && !allSame {
		if len(s) < minASCIIRun && len(s)%2 == 0 && !allLower {
			return false
		}
		if len(s) >= minASCIIRun && !allToken {
			return false
		}
	}
	return true
}

func startsSwappedRun(s string, bigEndian bool) bool {
	return startsASCII16(s, !bigEndian, minSwappedRun) && s[:2] != s[2:4]
}

func utf16Unit(s string, bigEndian bool) rune {
	if bigEndian {
		return rune(s[0])<<8 | rune(s[1])
	}
	return rune(s[1])<<8 | rune(s[0])
}
