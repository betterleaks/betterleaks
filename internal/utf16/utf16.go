// Package utf16 detects and decodes UTF-16LE and UTF-16BE text streams to UTF-8.
package utf16

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

// Encoding identifies a detected UTF-16 byte order.
type Encoding uint8

const (
	// None reports that the input does not appear to be UTF-16 text.
	None Encoding = iota
	// LittleEndian is UTF-16LE.
	LittleEndian
	// BigEndian is UTF-16BE.
	BigEndian
)

const (
	// SniffBytes is the maximum byte window inspected once UTF-16 begins.
	// It matches Git's binary sniff window and is even.
	SniffBytes = 8000

	// MaxPrefixBytes bounds how far into an input Detect searches for a first
	// NUL byte when detecting UTF-16 appended to a UTF-8 file. It matches
	// chunkpool.BufferSize so detection stays strictly O(1) on multi-MB blobs.
	MaxPrefixBytes = 100 * 1_000

	// minBOMlessBytes is the minimum sample size (4 UTF-16 code units) required
	// to classify BOM-less input as UTF-16.
	minBOMlessBytes = 8

	// minASCIIRun is how many consecutive ASCII bytes mark single-byte UTF-8
	// text inside a UTF-16 stream. Shorter runs also occur in ordinary CJK text.
	minASCIIRun = 16

	// minDecodeDst is the minimum destination buffer capacity required by
	// decoder.decode so an odd ASCII byte followed by a 4-byte UTF-8 rune always
	// fits in one step without stalling.
	minDecodeDst = 8

	maxConsecutiveEmptyReads = 100
)

// Match describes UTF-16 text detected in an input.
// Bytes before Offset are plain text to preserve verbatim; BOMLen (0 or 2)
// bytes at Offset are a byte-order mark to skip; UTF-16 decoding begins at
// Offset + BOMLen.
type Match struct {
	Encoding Encoding
	Offset   int
	BOMLen   int
}

// HasBOM reports whether s starts with a UTF-16 byte-order mark (excluding
// UTF-32LE's FF FE 00 00 prefix).
func HasBOM(s string) bool {
	return len(s) >= 2 &&
		((s[0] == 0xFF && s[1] == 0xFE && !(len(s) >= 4 && s[2] == 0 && s[3] == 0)) ||
			(s[0] == 0xFE && s[1] == 0xFF))
}

// DetectString is like Detect for a string.
func DetectString(s string) Match {
	return DetectPrefix(unsafe.Slice(unsafe.StringData(s), len(s)), false)
}

// Detect inspects data for UTF-16LE or UTF-16BE text (including UTF-16 appended
// after a UTF-8 prefix within MaxPrefixBytes). Total work is strictly O(1).
func Detect(data []byte) Match {
	return DetectPrefix(data, false)
}

// DetectPrefix is like Detect, with truncated indicating that data is a leading
// slice of a larger stream (so a high surrogate ending data is not treated as
// unpaired and trailing length parity is not trusted).
func DetectPrefix(data []byte, truncated bool) Match {
	var none Match
	if isUTF32BOM(data) {
		return none
	}
	if len(data) >= 2 {
		if data[0] == 0xFF && data[1] == 0xFE {
			if detectBOM(data[2:], LittleEndian, false, truncated) {
				return Match{Encoding: LittleEndian, Offset: 0, BOMLen: 2}
			}
			return none
		}
		if data[0] == 0xFE && data[1] == 0xFF {
			if detectBOM(data[2:], BigEndian, false, truncated) {
				return Match{Encoding: BigEndian, Offset: 0, BOMLen: 2}
			}
			return none
		}
	}

	// Without a leading BOM, detection relies on the NUL half of ASCII units.
	z := bytes.IndexByte(data[:min(len(data), MaxPrefixBytes)], 0)
	if z < 0 {
		return none
	}
	if z == 0 {
		// Byte 0 is NUL: could be UTF-16BE ASCII or UTF-16LE starting with a
		// low-zero BMP rune such as U+4E00 ('一') or U+3000 (fullwidth space).
		return detectBOMlessAt(data, 0, truncated).match()
	}

	// Inspect the prefix before z in O(1) to distinguish valid UTF-8 text from
	// mid-file BOMs, binary headers, Latin-1 text, or non-ASCII BOM-less UTF-16.
	badIdx := findNonUTF8Text(data[:z])
	if badIdx >= 0 {
		if m, ok := detectMidFileBOM(data, badIdx, z, truncated); ok {
			// When badIdx == 1 and byte 0 is not a newline, a leading UTF-16LE
			// rune pair can straddle byte 1..2 as FE FF (e.g. U+FE41 + U+00FF).
			// Prefer whole-file BOM-less UTF-16 at offset 0 only when it beats
			// the mid-file BOM candidate (e.g. higher ASCII count or even
			// length parity), so a real 1-byte prefix before a BOM still wins.
			if badIdx == 1 && z < SniffBytes && data[0] != '\n' {
				if c0 := detectBOMlessAt(data, 0, truncated); c0.ok {
					bomRem := data[m.Offset+m.BOMLen:]
					bomTrunc := truncated || len(bomRem) > SniffBytes
					bomCand := bomlessCandidate{
						ok:        true,
						enc:       m.Encoding,
						offset:    m.Offset,
						truncated: bomTrunc,
						even:      len(bomRem)%2 == 0,
						counts:    inspect(bomRem[:min(len(bomRem), SniffBytes)], m.Encoding, 0, bomTrunc),
					}
					if betterCandidate(data, c0, bomCand) {
						return c0.match()
					}
				}
			}
			return m
		}
		var best bomlessCandidate
		if z-badIdx < SniffBytes {
			if cb := detectBOMlessAt(data, badIdx, truncated); cb.ok {
				best = cb
			}
		}
		// A BOM-less UTF-16 file starting with non-ASCII chars whose first byte
		// happens to be ASCII (e.g. '日' = 0x65 0xE5 or 'ਅ' = 0x0A 0x85 in BE,
		// or repeated ASCII-byte Kanji followed by '話' in LE) places badIdx at
		// an odd offset past byte 0, leaving cb misaligned by 1 byte. Compare
		// offset 0 only when badIdx is odd (or cb did not match) and
		// data[:badIdx] does not already look like multi-line or multi-byte
		// UTF-8 text.
		if badIdx > 0 && z < SniffBytes &&
			(!best.ok || badIdx%2 == 1) &&
			(badIdx == 1 || isPureSingleLineASCII(data[:badIdx])) {
			if c0 := detectBOMlessAt(data, 0, truncated); c0.ok && (!best.ok || betterCandidate(data, c0, best)) {
				best = c0
			}
		}
		// If the prefix has only isolated non-UTF-8 high bytes (e.g. Latin-1
		// comments) and no binary control bytes, also evaluate UTF-16 starting
		// at z-1 / z so a Latin-1 comment does not misalign an appended secret.
		// Never let cz displace a valid earlier offset purely because a shifted
		// 8 KB window includes a few extra ASCII units at the far end, or
		// because a non-ASCII UTF-16LE rune's high byte happens to be '\n'.
		if data[badIdx] >= utf8.RuneSelf && !hasBinaryControl(data[:z]) {
			if cz := chooseBOMlessCand(data, z, truncated); cz.ok {
				czLine := cz.offset >= 4 && data[cz.offset-1] == '\n' && isASCIIText(data[cz.offset-2])
				bestLine := best.offset > 0 && data[best.offset-1] == '\n'
				if !best.ok || (czLine && !bestLine) {
					best = cz
				}
			}
		}
		return best.match()
	}

	// data[:z] is valid UTF-8 text with no NUL bytes. Never jump back to offset
	// 0 when z > 1, as that would corrupt the UTF-8 prefix or flip endianness.
	return chooseBOMlessCand(data, z, truncated).match()
}

func detectMidFileBOM(data []byte, badIdx, z int, truncated bool) (Match, bool) {
	var none Match
	rest := data[badIdx:]
	if !isUTF32BOM(rest) && len(rest) >= 2 {
		if rest[0] == 0xFF && rest[1] == 0xFE && detectBOM(rest[2:], LittleEndian, badIdx > 0, truncated) {
			return Match{Encoding: LittleEndian, Offset: badIdx, BOMLen: 2}, true
		}
		if rest[0] == 0xFE && rest[1] == 0xFF && detectBOM(rest[2:], BigEndian, badIdx > 0, truncated) {
			return Match{Encoding: BigEndian, Offset: badIdx, BOMLen: 2}, true
		}
	}
	// A non-UTF-8 high byte earlier in a text file (e.g. a Latin-1 comment)
	// should not hide a UTF-16 BOM appended right before z.
	if data[badIdx] >= utf8.RuneSelf && !hasBinaryControl(data[:z]) {
		if z >= 3 && data[z-3] == 0xFF && data[z-2] == 0xFE && !isUTF32BOM(data[z-3:]) {
			if detectBOM(data[z-1:], LittleEndian, true, truncated) {
				return Match{Encoding: LittleEndian, Offset: z - 3, BOMLen: 2}, true
			}
		}
		if z >= 2 && data[z-2] == 0xFE && data[z-1] == 0xFF {
			if detectBOM(data[z:], BigEndian, true, truncated) {
				return Match{Encoding: BigEndian, Offset: z - 2, BOMLen: 2}, true
			}
		}
	}
	return none, false
}

func isUTF32BOM(b []byte) bool {
	return len(b) >= 4 &&
		((b[0] == 0xFF && b[1] == 0xFE && b[2] == 0 && b[3] == 0) ||
			(b[0] == 0 && b[1] == 0 && b[2] == 0xFE && b[3] == 0xFF))
}

func detectBOM(body []byte, enc Encoding, midFile, truncated bool) bool {
	if len(body) == 0 {
		// On a truncated 2-byte prefix we cannot distinguish FF FE from UTF-32LE.
		return !midFile && !truncated
	}
	if len(body) == 1 {
		return !midFile && !truncated && isASCIIText(body[0])
	}
	isTruncated := truncated || len(body) > SniffBytes
	sample := body[:min(len(body), SniffBytes)]
	maxBad := 0
	if !midFile {
		maxBad = len(sample) / 2 / 10
	}
	s := inspect(sample, enc, maxBad, isTruncated)
	if s.units == 0 {
		return false
	}
	// Reject wrong-endianness ASCII (e.g. FF FE followed by BE 00 'A' 00 'B'),
	// while still allowing valid BOM UTF-16 files with box-drawing dividers
	// (U+2500) or fullwidth spaces (U+3000) when ASCII or other text dominates.
	if s.units >= 2 && s.lowZero > s.ascii && s.lowZero*2 > s.units {
		return false
	}
	// Reject short plain ASCII accidentally prefixed with FF FE / FE FF
	// (fewer than half real UTF-16 ASCII units and either >=70% printable-ASCII
	// byte pairs among non-ASCII units, or >=50% with every byte ASCII/NUL),
	// while keeping valid BOM-prefixed Chinese/CJK files (~35-40% asciiPairs
	// and non-ASCII bytes >= 0x80).
	if nonASCII := s.units - s.ascii; s.ascii*2 < s.units && s.units >= 4 &&
		(s.asciiPairs*10 >= nonASCII*7 || (s.asciiPairs*2 >= nonASCII && allASCIITextOrNUL(sample))) {
		return false
	}
	if midFile {
		if s.bad != 0 {
			return false
		}
		// Accept a real UTF-16 section (including non-ASCII scripts like
		// Japanese/Chinese with <50% ASCII) when UTF-16 code units make up
		// at least half of the post-BOM sniff window (rejecting short embedded
		// metadata like PDF /Title strings inside ASCII documents), or when a
		// >=16-unit mostly-ASCII UTF-16 section is sandwiched before trailing
		// UTF-8 text.
		if s.units >= 4 && s.units*2 >= s.skippedUTF8Bytes {
			return true
		}
		return s.units >= 16 && s.streak >= 4 && s.ascii*2 >= s.units
	}
	if s.units < 4 && s.skippedUTF8Bytes > s.units*2 {
		return false
	}
	return s.bad == 0 ||
		(s.bad*10 <= s.units && s.ascii*2 >= s.units) ||
		(s.units >= 64 && s.bad*100 <= s.units)
}

type bomlessCandidate struct {
	ok        bool
	enc       Encoding
	offset    int
	truncated bool
	even      bool
	counts    unitCounts
}

func (c bomlessCandidate) match() Match {
	if !c.ok {
		return Match{Encoding: None, Offset: 0, BOMLen: 0}
	}
	return Match{Encoding: c.enc, Offset: c.offset, BOMLen: 0}
}

func evalBOMless(data []byte, offset int, enc Encoding, truncated bool) bomlessCandidate {
	var empty bomlessCandidate
	rem := data[offset:]
	if len(rem) < minBOMlessBytes {
		return empty
	}
	isTruncated := truncated || len(rem) > SniffBytes
	sample := rem[:min(len(rem), SniffBytes)]
	s := inspect(sample, enc, 0, isTruncated)
	if s.bad != 0 || s.streak < 4 || s.ascii*2 < s.units || s.lowZero*3 > s.units {
		return empty
	}
	// Reject short embedded UTF-16 snippets inside a much larger ASCII file
	// (such as metadata inside a document), while allowing real UTF-8 -> UTF-16
	// -> UTF-8 sandwich config files.
	if s.units < 16 && s.units*2 < s.skippedUTF8Bytes {
		return empty
	}
	return bomlessCandidate{
		ok:        true,
		enc:       enc,
		offset:    offset,
		truncated: isTruncated,
		even:      len(rem)%2 == 0,
		counts:    s,
	}
}

func detectBOMlessAt(data []byte, offset int, truncated bool) bomlessCandidate {
	le := evalBOMless(data, offset, LittleEndian, truncated)
	be := evalBOMless(data, offset, BigEndian, truncated)
	switch {
	case le.ok && !be.ok:
		return le
	case be.ok && !le.ok:
		return be
	case !le.ok && !be.ok:
		return bomlessCandidate{} //nolint:exhaustruct // Zero sentinel means no match.
	}
	if be.counts.ascii > le.counts.ascii ||
		(be.counts.ascii == le.counts.ascii && be.counts.lowZero < le.counts.lowZero) {
		return be
	}
	return le
}

func betterCandidate(data []byte, a, b bomlessCandidate) bool {
	if a.counts.ascii != b.counts.ascii {
		return a.counts.ascii > b.counts.ascii
	}
	if a.counts.lowZero != b.counts.lowZero {
		return a.counts.lowZero < b.counts.lowZero
	}
	if !a.truncated && !b.truncated && a.even != b.even {
		return a.even
	}
	aLine := a.offset > 0 && data[a.offset-1] == '\n'
	bLine := b.offset > 0 && data[b.offset-1] == '\n'
	if aLine != bLine {
		return aLine
	}
	if a.counts.units != b.counts.units {
		return a.counts.units < b.counts.units
	}
	if a.counts.skippedUTF8Bytes != b.counts.skippedUTF8Bytes {
		return a.counts.skippedUTF8Bytes < b.counts.skippedUTF8Bytes
	}
	return a.offset < b.offset
}

func isPureSingleLineASCII(b []byte) bool {
	for _, c := range b {
		if c >= utf8.RuneSelf || c == '\n' {
			return false
		}
	}
	return true
}

func allASCIITextOrNUL(b []byte) bool {
	for _, c := range b {
		if c != 0 && !isASCIIText(c) {
			return false
		}
	}
	return true
}

func chooseBOMlessCand(data []byte, z int, truncated bool) bomlessCandidate {
	var le bomlessCandidate
	if isASCIIText(data[z-1]) {
		le = evalBOMless(data, z-1, LittleEndian, truncated)
	}
	be := evalBOMless(data, z, BigEndian, truncated)
	switch {
	case le.ok && !be.ok:
		return le
	case be.ok && !le.ok:
		return be
	case !le.ok && !be.ok:
		return bomlessCandidate{} //nolint:exhaustruct // Zero sentinel means no match.
	}
	if le.counts.ascii != be.counts.ascii {
		if be.counts.ascii > le.counts.ascii {
			return be
		}
		return le
	}
	if le.counts.lowZero != be.counts.lowZero {
		if be.counts.lowZero < le.counts.lowZero {
			return be
		}
		return le
	}
	// Only trust length parity when the input was not truncated at SniffBytes.
	if !le.truncated && !be.truncated && le.even != be.even {
		if be.even {
			// When the first NUL is at byte 1 and byte 0 is not a newline,
			// offset 0 LE covers the whole input (e.g. LE with a trailing odd
			// byte) rather than inventing a 1-byte UTF-8 prefix.
			if z == 1 && data[0] != '\n' {
				return le
			}
			return be
		}
		return le
	}
	// A newline immediately preceding the NUL (after at least one earlier byte
	// that isn't also a newline) indicates a UTF-8 line ended right before
	// UTF-16BE's leading NUL.
	if z >= 2 && data[z-1] == '\n' && data[z-2] != '\n' {
		return be
	}
	return le
}

// findNonUTF8Text checks up to SniffBytes at the start and end of b for invalid
// UTF-8 or binary control bytes, returning the byte index of the first defect
// or -1 if both windows are clean UTF-8 text.
func findNonUTF8Text(b []byte) int {
	headLen := min(len(b), SniffBytes)
	// Extend past trailing UTF-8 continuation bytes so a valid multi-byte rune
	// straddling SniffBytes is not split and misreported as invalid.
	for skip := 0; skip < 3 && headLen < len(b) && b[headLen]&0xC0 == 0x80; skip++ {
		headLen++
	}
	if idx := scanUTF8Text(b[:headLen]); idx >= 0 {
		return idx
	}
	if headLen >= len(b) {
		return -1
	}
	tailStart := max(headLen, len(b)-SniffBytes)
	for skip := 0; skip < 3 && tailStart < len(b) && b[tailStart]&0xC0 == 0x80; skip++ {
		tailStart++
	}
	if idx := scanUTF8Text(b[tailStart:]); idx >= 0 {
		return tailStart + idx
	}
	return -1
}

func hasBinaryControl(b []byte) bool {
	headLen := min(len(b), SniffBytes)
	for _, c := range b[:headLen] {
		if c < utf8.RuneSelf && !isASCIIText(c) && c != 0x1B {
			return true
		}
	}
	if len(b) > headLen {
		for _, c := range b[max(headLen, len(b)-SniffBytes):] {
			if c < utf8.RuneSelf && !isASCIIText(c) && c != 0x1B {
				return true
			}
		}
	}
	return false
}

func scanUTF8Text(b []byte) int {
	for i := 0; i < len(b); {
		c := b[i]
		if c < utf8.RuneSelf {
			if !isASCIIText(c) && c != 0x1B {
				return i
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size == 1 {
			return i
		}
		i += size
	}
	return -1
}

type unitCounts struct {
	units            int // complete UTF-16 code units inspected
	ascii            int // ASCII text code units
	streak           int // longest consecutive ASCII text code units
	lowZero          int // non-NUL units with a zero low byte
	asciiPairs       int // non-ASCII units whose two bytes are both printable ASCII (excluding kana)
	bad              int // NULs, binary control chars, unpaired surrogates, noncharacters
	skippedUTF8Bytes int // bytes stepped over as single-byte/UTF-8 runs
}

// inspect counts UTF-16 code units in b, stopping once bad exceeds maxBad so
// binary files are rejected cheaply. Like the decoder, it steps over embedded
// single-byte/UTF-8 runs. When truncated is true, a trailing high surrogate at
// the end of b is not counted as bad.
func inspect(b []byte, enc Encoding, maxBad int, truncated bool) unitCounts {
	var s unitCounts
	d := decoder{enc: enc, inUTF8: false, utf8SawNonASCII: false}
	streak := 0
	for len(b) >= 2 && s.bad <= maxBad {
		if start, _ := d.startsASCII(b); start {
			d.inUTF8, d.utf8SawNonASCII = true, false
			n, _ := d.utf8Run(b, len(b), true)
			d.inUTF8, d.utf8SawNonASCII = false, false
			if n > 0 {
				s.skippedUTF8Bytes += n
				b = b[n:]
				streak = 0
				continue
			}
		}
		u := readUint16(b, enc)
		b = b[2:]
		if u == 0xFEFF {
			continue
		}
		s.units++
		if u < utf8.RuneSelf && isASCIIText(byte(u)) {
			s.ascii++
			streak++
			s.streak = max(s.streak, streak)
			continue
		}
		streak = 0
		switch {
		case u < 0x20 && u != 0x1B, u == 0x7F, u == 0xFFFE, u == 0xFFFF:
			s.bad++
		case u >= 0xD800 && u < 0xDC00:
			if len(b) >= 2 {
				if low := readUint16(b, enc); low < 0xDC00 || low > 0xDFFF {
					s.bad++
					continue
				}
				b = b[2:]
			} else if !truncated {
				s.bad++
			}
		case u >= 0xDC00 && u <= 0xDFFF:
			s.bad++
		case byte(u) == 0:
			s.lowZero++
		default:
			if hi := byte(u >> 8); isASCIIText(byte(u)) && hi >= 0x20 && hi <= 0x7E && hi != '0' {
				s.asciiPairs++
			}
		}
	}
	return s
}

func isASCIIText(b byte) bool {
	return b >= 0x20 && b <= 0x7E || b >= '\t' && b <= '\r'
}

func readUint16(b []byte, enc Encoding) uint16 {
	if enc == LittleEndian {
		return binary.LittleEndian.Uint16(b)
	}
	return binary.BigEndian.Uint16(b)
}

// decoder converts UTF-16 to UTF-8, replacing invalid units with U+FFFD.
//
// Appending to a file can mix encodings: PowerShell's >> adds UTF-16 to a UTF-8
// file, and a POSIX shell's >> adds UTF-8 to a UTF-16 one. Read as UTF-16, that
// single-byte text becomes CJK mojibake and hides secrets, so the decoder
// copies runs of UTF-8 text (starting with >= minASCIIRun ASCII bytes)
// unchanged and realigns when UTF-16 resumes.
type decoder struct {
	enc             Encoding
	inUTF8          bool // src continues an embedded UTF-8 run
	utf8SawNonASCII bool // current UTF-8 run included a valid multi-byte UTF-8 rune
}

// decode converts a prefix of src into dst, returning bytes written and read.
// It stops when dst has fewer than minDecodeDst bytes left or, unless eof, when
// it needs more input from src. dst must have length >= minDecodeDst.
func (d *decoder) decode(dst, src []byte, eof bool) (int, int) {
	written, read := 0, 0
	dstSafe := len(dst) - minDecodeDst
	for written <= dstSafe && read < len(src) {
		if d.inUTF8 {
			rest := src[read:]
			n, more := d.utf8Run(rest, len(dst)-written, eof)
			written += copy(dst[written:], rest[:n])
			read += n
			if !more {
				d.inUTF8 = false
				d.utf8SawNonASCII = false
			} else if n == 0 {
				return written, read
			}
			continue
		}

		// Tight ASCII fast path for the common case (pure ASCII UTF-16).
		if d.enc == LittleEndian {
			for written <= dstSafe && read+2 <= len(src) && src[read+1] == 0 && src[read] < utf8.RuneSelf {
				dst[written] = src[read]
				written++
				read += 2
			}
		} else {
			for written <= dstSafe && read+2 <= len(src) && src[read] == 0 && src[read+1] < utf8.RuneSelf {
				dst[written] = src[read+1]
				written++
				read += 2
			}
		}
		if written > dstSafe || read >= len(src) {
			break
		}

		rest := src[read:]
		if len(rest) < 2 {
			if !eof {
				return written, read
			}
			last := utf8.RuneError
			if isASCIIText(rest[0]) {
				last = rune(rest[0])
			}
			return written + utf8.EncodeRune(dst[written:], last), read + 1
		}

		u := readUint16(rest, d.enc)
		if u == 0xFEFF {
			// Skip embedded BOMs from concatenated UTF-16 streams.
			read += 2
			continue
		}
		if isASCIIText(rest[0]) && isASCIIText(rest[1]) {
			start, short := d.startsASCII(rest)
			if short && !eof {
				return written, read
			}
			if start {
				d.inUTF8 = true
				d.utf8SawNonASCII = false
				continue
			}
		}
		r, size := rune(u), 2
		if utf16.IsSurrogate(r) {
			var low rune
			if len(rest) >= 4 {
				low = rune(readUint16(rest[2:], d.enc))
			} else if !eof {
				return written, read
			}
			if r = utf16.DecodeRune(r, low); r != utf8.RuneError {
				size = 4
			}
		}
		written += utf8.EncodeRune(dst[written:], r)
		read += size
	}
	return written, read
}

// startsASCII reports whether b begins with minASCIIRun bytes of single-byte
// text, and whether b is too short to tell. Bounded to minASCIIRun iterations.
func (d *decoder) startsASCII(b []byte) (bool, bool) {
	high := 1
	if d.enc == BigEndian {
		high = 0
	}
	suspiciousHigh := 0
	sameHigh := 0
	var firstHigh byte
	for i := range minASCIIRun {
		if i == len(b) {
			return false, true
		}
		c := b[i]
		if !isASCIIText(c) {
			return false, false
		}
		if i%2 == high {
			if i < 2 {
				firstHigh = c
			}
			if c == firstHigh {
				sameHigh++
			}
			// Reject high bytes typical of Indic scripts (0x09..0x0D), CJK
			// punctuation/kana ('0'), and Korean Compatibility Jamo ('1').
			if c < 0x20 || c == '0' || c == '1' {
				suspiciousHigh++
			}
		}
	}
	if suspiciousHigh > 2 {
		return false, false
	}
	if sameHigh == minASCIIRun/2 && firstHigh != ' ' && firstHigh != '\t' {
		return false, false
	}
	return true, false
}

// utf8Run returns how many bytes of b (at most limit) to copy as UTF-8, and
// whether the UTF-8 run may continue afterward.
func (d *decoder) utf8Run(b []byte, limit int, eof bool) (int, bool) {
	i := 0
	for i < len(b) && i < limit {
		c := b[i]
		if c < utf8.RuneSelf {
			if !isASCIIText(c) {
				break
			}
			i++
			continue
		}
		if !utf8.FullRune(b[i:]) {
			if !eof {
				// Hold back the incomplete UTF-8 rune until more input arrives.
				return d.emitUTF8Prefix(b, i, false), true
			}
			break
		}
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size == 1 {
			break
		}
		if i+size > limit {
			// b[i:i+size] is already a confirmed valid multi-byte UTF-8 rune,
			// so this run is genuine UTF-8 and needs no even-parity rounding.
			d.utf8SawNonASCII = true
			return i, true
		}
		d.utf8SawNonASCII = true
		i += size
	}

	// Reached output capacity before terminating the run.
	if i == limit && i < len(b) {
		if b[i] == 0 {
			if d.enc == LittleEndian && i > 0 && isASCIIText(b[i-1]) {
				return i - 1, false
			}
			return i, false
		}
		if d.needMoreForBOM(b[i:], eof) {
			return d.emitUTF8Prefix(b, i, false), true
		}
		if d.isMatchingBOM(b[i:]) {
			return i, false
		}
		if !isASCIIText(b[i]) && b[i] < utf8.RuneSelf {
			return d.finishNonZero(i), false
		}
		// Keep even alignment when continuing a pure-ASCII run so a later
		// non-zero termination agrees across arbitrary dst sizes.
		if !d.utf8SawNonASCII {
			return i &^ 1, true
		}
		return i, true
	}

	// Reached the end of available input.
	if i == len(b) {
		if eof {
			return i, false
		}
		return d.emitUTF8Prefix(b, i, true), true
	}

	// Stopped on a non-UTF-8-text byte b[i].
	if b[i] == 0 {
		if d.enc == LittleEndian && i > 0 && isASCIIText(b[i-1]) {
			return i - 1, false
		}
		return i, false
	}
	if d.needMoreForBOM(b[i:], eof) {
		return d.emitUTF8Prefix(b, i, false), true
	}
	if d.isMatchingBOM(b[i:]) {
		return i, false
	}
	return d.finishNonZero(i), false
}

// needMoreForBOM reports whether b at a non-EOF buffer end could still turn
// into (or be disqualified from being) a matching UTF-16 BOM once more bytes
// arrive, including waiting up to 4 bytes to distinguish FF FE from UTF-32LE's
// FF FE 00 00.
func (d *decoder) needMoreForBOM(b []byte, eof bool) bool {
	if eof || len(b) == 0 {
		return false
	}
	if d.enc == BigEndian {
		return len(b) == 1 && b[0] == 0xFE
	}
	if b[0] != 0xFF {
		return false
	}
	if len(b) == 1 {
		return true
	}
	if b[1] != 0xFE {
		return false
	}
	if len(b) == 2 {
		return true
	}
	return len(b) == 3 && b[2] == 0
}

// emitUTF8Prefix returns how many bytes out of b[:i] are safe to emit while
// continuing a UTF-8 run. When holdForLE is true and the encoding is
// LittleEndian, it holds back a trailing ASCII byte in case the next byte is
// NUL; while still pure ASCII it also maintains even parity so streaming and
// one-shot decodes match identically.
func (d *decoder) emitUTF8Prefix(b []byte, i int, holdForLE bool) int {
	if i == 0 {
		return 0
	}
	n := i
	if holdForLE && d.enc == LittleEndian && isASCIIText(b[n-1]) {
		n--
	}
	if !d.utf8SawNonASCII {
		n &^= 1
	}
	return n
}

func (d *decoder) finishNonZero(i int) int {
	if !d.utf8SawNonASCII {
		return i &^ 1
	}
	return i
}

func (d *decoder) isMatchingBOM(b []byte) bool {
	if len(b) < 2 {
		return false
	}
	if d.enc == LittleEndian {
		return b[0] == 0xFF && b[1] == 0xFE && !(len(b) >= 4 && b[2] == 0 && b[3] == 0)
	}
	return b[0] == 0xFE && b[1] == 0xFF
}

// DecodeString decodes a detected UTF-16 string into UTF-8, preserving
// raw[:m.Offset] verbatim and skipping m.BOMLen bytes at m.Offset.
// It returns early with ctx's error if ctx is canceled.
func DecodeString(ctx context.Context, raw string, m Match) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if m.Encoding == None {
		return raw, nil
	}
	body := raw[m.Offset+m.BOMLen:]
	src := unsafe.Slice(unsafe.StringData(body), len(body))
	capHint := m.Offset + len(src)/2 + min(len(src)/8, 64<<10) + minDecodeDst
	out := make([]byte, m.Offset, capHint)
	copy(out, raw[:m.Offset])

	d := decoder{enc: m.Encoding, inUTF8: false, utf8SawNonASCII: false}
	const step = 32 << 10
	for len(src) > 0 {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if cap(out)-len(out) < minDecodeDst {
			grow := max(len(src)/2+minDecodeDst, cap(out)/2)
			next := make([]byte, len(out), len(out)+grow)
			copy(next, out)
			out = next
		}
		dst := out[len(out):min(cap(out), len(out)+step)]
		written, read := d.decode(dst, src, true)
		out = out[:len(out)+written]
		src = src[read:]
	}
	if len(out) == 0 {
		return "", nil
	}
	return unsafe.String(unsafe.SliceData(out), len(out)), nil
}

// Reader streams UTF-16 bytes from an underlying io.Reader as UTF-8.
type Reader struct {
	src     io.Reader
	err     error // from src, returned after all preceding text is decoded
	decoder decoder
	in      []byte
	inBuf   [32 << 10]byte     // 32 KiB input -> up to 16 KiB ASCII output (> smallChunkCopyThreshold)
	rem     [minDecodeDst]byte // holds overflow only when len(p) < minDecodeDst
	remOff  uint8
	remLen  uint8
}

// NewReader returns a streaming UTF-16 to UTF-8 decoder for src. Callers must
// strip any leading BOM first.
func NewReader(src io.Reader, enc Encoding) *Reader {
	return &Reader{src: src, decoder: decoder{enc: enc, inUTF8: false, utf8SawNonASCII: false}} //nolint:exhaustruct // Buffers and error start empty.
}

func (r *Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.remOff < r.remLen {
		n := copy(p, r.rem[r.remOff:r.remLen])
		r.remOff += uint8(n)
		return n, nil
	}
	for emptyReads := 0; ; {
		eof := r.err != nil
		if len(p) >= minDecodeDst {
			written, read := r.decoder.decode(p, r.in, eof)
			r.in = r.in[read:]
			if written > 0 {
				return written, nil
			}
		} else {
			written, read := r.decoder.decode(r.rem[:], r.in, eof)
			r.in = r.in[read:]
			if written > 0 {
				n := copy(p, r.rem[:written])
				r.remOff, r.remLen = uint8(n), uint8(written)
				return n, nil
			}
		}
		if eof {
			return 0, r.err
		}
		rest := copy(r.inBuf[:], r.in)
		n, err := r.src.Read(r.inBuf[rest:])
		r.in, r.err = r.inBuf[:rest+n], err
		if n > 0 {
			emptyReads = 0
		} else if emptyReads++; err == nil && emptyReads > maxConsecutiveEmptyReads {
			return 0, io.ErrNoProgress
		}
	}
}

// AutoReader decodes UTF-16LE and UTF-16BE streams to UTF-8 and passes other
// streams through unmodified. While incoming bytes are clean UTF-8 text it
// streams them without stalling open pipes, continuing to watch for appended
// UTF-16 up to MaxPrefixBytes (matching filesystem and Git scans).
type AutoReader struct {
	src      io.Reader
	resolved io.Reader
	seen     int
	out      []byte
	carry    [3]byte
	carryLen int
	buf      []byte // lazily allocated SniffBytes buffer; released once resolved
}

// NewAutoReader returns a reader that inspects src for UTF-16, including UTF-16
// appended after up to MaxPrefixBytes of clean UTF-8. Its first Read waits only
// for the few leading bytes needed for detection, so an open UTF-8 pipe does
// not stall.
func NewAutoReader(src io.Reader) *AutoReader {
	return &AutoReader{
		src:      src,
		resolved: nil,
		seen:     0,
		out:      nil,
		carry:    [3]byte{},
		carryLen: 0,
		buf:      nil,
	}
}

func (a *AutoReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(a.out) > 0 {
		n := copy(p, a.out)
		a.out = a.out[n:]
		return n, nil
	}
	if a.resolved != nil {
		return a.resolved.Read(p)
	}
	if a.buf == nil {
		a.buf = make([]byte, SniffBytes)
	}

	n := copy(a.buf, a.carry[:a.carryLen])
	a.carryLen = 0
	var err error

	for {
		if a.seen == 0 && n < minBOMlessBytes {
			var nn int
			nn, err = readAtLeastPreserveErr(a.src, a.buf[n:], minBOMlessBytes-n)
			n += nn
		} else {
			var nn int
			nn, err = readOneNonEmpty(a.src, a.buf[n:])
			n += nn
		}

		chunk := a.buf[:n]
		validLen := n
		if err == nil {
			validLen -= trailingIncompleteUTF8(chunk)
		}

		sigIdx := autoUTF16Signal(chunk, validLen, a.seen == 0)
		if sigIdx >= 0 {
			// If the signal lands near the end of a.buf, preserve the already-
			// verified clean UTF-8 prefix and shift the tail near index 0 so we
			// have a full SniffBytes window after sigIdx. Keep 2 bytes before
			// sigIdx (backing up past UTF-8 continuation bytes) to preserve
			// line-boundary cues and avoid splitting multi-byte UTF-8 runes.
			var prefix []byte
			if err == nil && len(a.buf)-sigIdx < 64 {
				keepFrom := max(0, sigIdx-2)
				for keepFrom > 0 && chunk[keepFrom]&0xC0 == 0x80 {
					keepFrom--
				}
				if keepFrom > 0 {
					prefix = bytes.Clone(chunk[:keepFrom])
					n = copy(a.buf, chunk[keepFrom:])
					sigIdx -= keepFrom
				}
			}
			// Once a non-UTF-8 or NUL signal appears (not a clean UTF-8 pipe),
			// top up to SniffBytes so chunked reads match bulk DetectPrefix
			// even on BOM-less UTF-16 starting with long CJK prefixes.
			if err == nil && n < len(a.buf) {
				var nn int
				nn, err = readAtLeastPreserveErr(a.src, a.buf[n:], len(a.buf)-n)
				n += nn
			}
			chunk = a.buf[:n]
			isTruncated := err == nil || !errors.Is(err, io.EOF)
			m := DetectPrefix(chunk, isTruncated)
			// If sigIdx points at a mid-file UTF-16 BOM followed by >SniffBytes
			// of NUL-less non-ASCII UTF-16 (e.g. CJK before a later secret),
			// DetectPrefix returns None because no NUL falls in chunk; validate
			// the BOM directly so stdin matches fs/git on MaxPrefixBytes inputs.
			if m.Encoding == None && sigIdx > 0 && !isUTF32BOM(chunk[sigIdx:]) && len(chunk)-sigIdx >= 2 {
				if chunk[sigIdx] == 0xFF && chunk[sigIdx+1] == 0xFE && detectBOM(chunk[sigIdx+2:], LittleEndian, true, isTruncated) {
					m = Match{Encoding: LittleEndian, Offset: sigIdx, BOMLen: 2}
				} else if chunk[sigIdx] == 0xFE && chunk[sigIdx+1] == 0xFF && detectBOM(chunk[sigIdx+2:], BigEndian, true, isTruncated) {
					m = Match{Encoding: BigEndian, Offset: sigIdx, BOMLen: 2}
				}
			}
			// If detection missed solely because of isolated high bytes (e.g.
			// a Latin-1 comment like '©') with no NULs or binary controls, emit
			// this chunk and keep watching for late UTF-16 up to MaxPrefixBytes.
			if m.Encoding == None && err == nil && a.seen+len(prefix)+n < MaxPrefixBytes &&
				bytes.IndexByte(chunk, 0) < 0 && !hasBinaryControl(chunk) {
				emitLen := n - trailingIncompleteUTF8(chunk)
				if emitLen == n && emitLen > 0 && chunk[emitLen-1] != '\n' && isASCIIText(chunk[emitLen-1]) {
					emitLen--
				}
				if emitLen > 0 {
					a.carryLen = copy(a.carry[:], chunk[emitLen:n])
					a.seen += len(prefix) + emitLen
					if len(prefix) > 0 {
						combined := make([]byte, len(prefix)+emitLen)
						copy(combined, prefix)
						copy(combined[len(prefix):], chunk[:emitLen])
						copied := copy(p, combined)
						if copied < len(combined) {
							a.out = combined[copied:]
						}
						return copied, nil
					}
					copied := copy(p, chunk[:emitLen])
					if copied < emitLen {
						a.out = chunk[copied:emitLen]
					}
					return copied, nil
				}
			}
			return a.resolve(prefix, chunk, m, err, p)
		}

		if err != nil {
			if n == 0 {
				a.buf = nil
				a.resolved = errReader{err: err}
				return 0, err
			}
			a.resolved = io.MultiReader(bytes.NewReader(chunk), errReader{err: err})
			a.buf = nil
			return a.resolved.Read(p)
		}

		if a.seen+n >= MaxPrefixBytes {
			a.resolved = io.MultiReader(bytes.NewReader(chunk), a.src)
			a.buf = nil
			return a.resolved.Read(p)
		}

		emitLen := validLen
		// When the chunk ends on a non-newline ASCII byte, hold back 1 byte so
		// a UTF-16LE sequence split across a chunk boundary (byte | 0x00) stays
		// aligned on the next Read. Newline-terminated pipe writes flush immediately.
		if emitLen == n && emitLen > 0 && chunk[emitLen-1] != '\n' && isASCIIText(chunk[emitLen-1]) {
			emitLen--
		}
		if emitLen == 0 {
			continue
		}

		a.carryLen = copy(a.carry[:], chunk[emitLen:n])
		a.seen += emitLen
		copied := copy(p, chunk[:emitLen])
		if copied < emitLen {
			a.out = chunk[copied:emitLen]
		}
		return copied, nil
	}
}

func (a *AutoReader) resolve(prefix, chunk []byte, m Match, err error, p []byte) (int, error) {
	tail := a.src
	if err != nil {
		tail = errReader{err: err}
	}
	if m.Encoding == None {
		a.resolved = io.MultiReader(bytes.NewReader(chunk), tail)
	} else {
		var decoded io.Reader = NewReader(io.MultiReader(bytes.NewReader(chunk[m.Offset+m.BOMLen:]), tail), m.Encoding)
		if m.Offset > 0 {
			decoded = io.MultiReader(bytes.NewReader(chunk[:m.Offset]), decoded)
		}
		a.resolved = decoded
	}
	if len(prefix) > 0 {
		a.resolved = io.MultiReader(bytes.NewReader(prefix), a.resolved)
	}
	a.buf = nil
	return a.resolved.Read(p)
}

// autoUTF16Signal returns the earliest byte index in chunk[:validLen] that
// could start or signal UTF-16 or binary data (a leading BOM, a NUL byte, a
// binary control byte, or invalid UTF-8), or -1 if the slice is clean UTF-8.
func autoUTF16Signal(chunk []byte, validLen int, atStart bool) int {
	if atStart && len(chunk) >= 2 && (chunk[0] == 0xFF || chunk[0] == 0xFE) {
		return 0
	}
	limit := validLen
	nul := bytes.IndexByte(chunk, 0)
	if nul >= 0 && nul < limit {
		limit = nul
	}
	if idx := scanUTF8Text(chunk[:limit]); idx >= 0 {
		return idx
	}
	return nul
}

// trailingIncompleteUTF8 returns how many trailing bytes (0..3) at the end of b
// form the start of an incomplete valid UTF-8 sequence.
func trailingIncompleteUTF8(b []byte) int {
	for back := 1; back <= 3 && back <= len(b); back++ {
		c := b[len(b)-back]
		if c < utf8.RuneSelf {
			return 0
		}
		if c&0xC0 != 0x80 {
			if !utf8.FullRune(b[len(b)-back:]) && c >= 0xC2 && c <= 0xF4 {
				return back
			}
			return 0
		}
	}
	return 0
}

func readOneNonEmpty(r io.Reader, buf []byte) (int, error) {
	for emptyReads := 0; ; {
		n, err := r.Read(buf)
		if n > 0 || err != nil {
			return n, err
		}
		emptyReads++
		if emptyReads > maxConsecutiveEmptyReads {
			return 0, io.ErrNoProgress
		}
	}
}

func readAtLeastPreserveErr(r io.Reader, buf []byte, minBytes int) (int, error) {
	var n int
	var err error
	for emptyReads := 0; n < minBytes && err == nil; {
		var nn int
		nn, err = r.Read(buf[n:])
		n += nn
		if nn > 0 {
			emptyReads = 0
		} else if emptyReads++; err == nil && emptyReads > maxConsecutiveEmptyReads {
			err = io.ErrNoProgress
		}
	}
	return n, err
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
