// Package utf16 detects and decodes UTF-16LE and UTF-16BE text streams to UTF-8.
package utf16

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	stdutf16 "unicode/utf16"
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
	// SniffBytes is the maximum leading byte window inspected to detect UTF-16.
	// It matches Git's binary sniff window and is even.
	SniffBytes = 8000

	// minBOMlessBytes is the minimum sample size (4 UTF-16 code units) required
	// to classify BOM-less input as UTF-16.
	minBOMlessBytes = 8

	// minASCIIRun is how many consecutive ASCII bytes mark single-byte text
	// inside a UTF-16 stream. Shorter runs also occur in ordinary CJK text.
	minASCIIRun = 16
)

// HasBOM reports whether s starts with a UTF-16 byte-order mark. Input with
// neither a BOM nor a NUL in its first SniffBytes isn't detected as UTF-16.
func HasBOM(s string) bool {
	return strings.HasPrefix(s, "\xFF\xFE") || strings.HasPrefix(s, "\xFE\xFF")
}

// DetectString is like Detect for a string.
func DetectString(s string) (Encoding, int) {
	return Detect(unsafe.Slice(unsafe.StringData(s), len(s)))
}

// Detect inspects up to SniffBytes at the start of an input for UTF-16LE or
// UTF-16BE text, returning the encoding and the BOM length to skip (0 or 2).
func Detect(sample []byte) (Encoding, int) {
	sample = sample[:min(len(sample), SniffBytes)]
	switch {
	case bytes.HasPrefix(sample, []byte{0xFF, 0xFE, 0, 0}), bytes.HasPrefix(sample, []byte{0, 0, 0xFE, 0xFF}):
		return None, 0 // UTF-32
	case bytes.HasPrefix(sample, []byte{0xFF, 0xFE}):
		return detectBOM(sample[2:], LittleEndian)
	case bytes.HasPrefix(sample, []byte{0xFE, 0xFF}):
		return detectBOM(sample[2:], BigEndian)
	}

	// Without a BOM, detection relies on the NUL half of ASCII characters. It
	// needs several in a row, because NULs also separate single-byte records.
	if len(sample) < minBOMlessBytes || bytes.IndexByte(sample, 0) < 0 {
		return None, 0
	}
	for _, enc := range []Encoding{LittleEndian, BigEndian} {
		s := inspect(sample, enc, 0)
		if s.bad == 0 && s.streak >= 4 && s.ascii*2 >= s.units && s.lowZero*10 <= s.units {
			return enc, 0
		}
	}
	return None, 0
}

func detectBOM(body []byte, enc Encoding) (Encoding, int) {
	// Mostly ASCII text can hold a few invalid units. PowerShell writes them
	// when it redirects a program that prints backspaces or NULs.
	maxBad := len(body) / 2 / 10
	s := inspect(body, enc, maxBad)
	if s.bad == 0 || (s.bad*10 <= s.units && s.ascii*2 >= s.units) {
		return enc, 2
	}
	return None, 0
}

type unitCounts struct {
	units   int // complete code units
	ascii   int // ASCII text
	streak  int // most ASCII text units in a row
	lowZero int // non-NUL units with a zero low byte
	bad     int // NULs, binary-like control characters, and unpaired surrogates
}

// inspect counts the code units in b, stopping once more than maxBad are bad so
// that binary files, which have one early, stay cheap. Like the decoder, it
// steps over single-byte text, which says nothing about the rest. A high
// surrogate that ends b isn't bad, because b can be a truncated sample.
func inspect(b []byte, enc Encoding, maxBad int) unitCounts {
	s := unitCounts{units: 0, ascii: 0, streak: 0, lowZero: 0, bad: 0}
	d := decoder{enc: enc, inASCII: false}
	streak := 0
	for len(b) >= 2 && s.bad <= maxBad {
		if start, _ := d.startsASCII(b); start {
			n, _ := d.asciiRun(b, len(b), true)
			b = b[n:]
			streak = 0
			continue
		}
		u := readUint16(b, enc)
		b = b[2:]
		s.units++
		if u < utf8.RuneSelf && isASCIIText(byte(u)) {
			s.ascii++
			streak++
			s.streak = max(s.streak, streak)
			continue
		}
		streak = 0
		switch {
		case u < 0x20 && u != 0x1B, u == 0x7F:
			s.bad++
		case u >= 0xD800 && u < 0xDC00 && len(b) >= 2:
			if low := readUint16(b, enc); low < 0xDC00 || low > 0xDFFF {
				s.bad++
				continue
			}
			b = b[2:]
		case u >= 0xDC00 && u <= 0xDFFF:
			s.bad++
		case byte(u) == 0:
			s.lowZero++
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
// file, and a POSIX shell's adds UTF-8 to a UTF-16 one. Read as UTF-16, that
// single-byte text becomes CJK characters and hides any secret in it, so the
// decoder copies long runs of ASCII bytes unchanged.
type decoder struct {
	enc     Encoding
	inASCII bool // src continues a run of ASCII bytes
}

// decode converts the start of src into dst, returning the bytes written and
// read. It stops when dst is nearly full or, unless eof, when it needs more of
// src to continue. dst must hold at least utf8.UTFMax bytes.
func (d *decoder) decode(dst, src []byte, eof bool) (int, int) {
	written, read := 0, 0
	for len(dst)-written >= utf8.UTFMax && read < len(src) {
		rest := src[read:]
		if d.inASCII {
			n, more := d.asciiRun(rest, len(dst)-written, eof)
			written += copy(dst[written:], rest[:n])
			read += n
			d.inASCII = more
			if more && n == 0 {
				return written, read
			}
			continue
		}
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
		if u < utf8.RuneSelf {
			dst[written] = byte(u)
			written++
			read += 2
			continue
		}
		if isASCIIText(rest[0]) && isASCIIText(rest[1]) {
			start, short := d.startsASCII(rest)
			if short && !eof {
				return written, read
			}
			if start {
				d.inASCII = true
				continue
			}
		}
		r, size := rune(u), 2
		if stdutf16.IsSurrogate(r) {
			var low rune
			if len(rest) >= 4 {
				low = rune(readUint16(rest[2:], d.enc))
			} else if !eof {
				return written, read
			}
			if r = stdutf16.DecodeRune(r, low); r != utf8.RuneError {
				size = 4
			}
		}
		written += utf8.EncodeRune(dst[written:], r)
		read += size
	}
	return written, read
}

// startsASCII reports whether b starts with minASCIIRun bytes of single-byte
// text, and whether b is too short to tell. Both bytes of many CJK
// characters are ASCII too, most often kana, whose high byte is always '0'.
func (d *decoder) startsASCII(b []byte) (bool, bool) {
	high := 1
	if d.enc == BigEndian {
		high = 0
	}
	kana := 0
	for i := range minASCIIRun {
		if i == len(b) {
			return false, true
		}
		if !isASCIIText(b[i]) {
			return false, false
		}
		if i%2 == high && b[i] == '0' {
			kana++
		}
	}
	return kana <= 2, false
}

// asciiRun returns how many bytes of b, up to limit, to copy as ASCII, and
// whether the run may go on after them.
func (d *decoder) asciiRun(b []byte, limit int, eof bool) (int, bool) {
	if len(b) > limit+1 {
		b, eof = b[:limit+1], false
	}
	n := 0
	for n < len(b) && isASCIIText(b[n]) {
		n++
	}
	switch {
	case n == len(b) && eof && n <= limit:
		return n, false
	case n == len(b):
		// Hold back a byte, which can be the low half of a UTF-16LE unit.
		return (n - 1) &^ 1, true
	case b[n] != 0:
		// CJK text can look like ASCII. Keep the alignment it had before.
		return n &^ 1, false
	case d.enc == LittleEndian && n > 0:
		return n - 1, false
	default:
		return n, false
	}
}

// DecodeString decodes a UTF-16 string, skipping bomLen leading bytes, into
// UTF-8. It returns early with ctx's error if ctx is canceled.
func DecodeString(ctx context.Context, raw string, enc Encoding, bomLen int) (string, error) {
	raw = raw[bomLen:]
	src := unsafe.Slice(unsafe.StringData(raw), len(raw))
	d := decoder{enc: enc, inASCII: false}
	var out strings.Builder
	out.Grow(len(src) / 2)
	var buf [8 << 10]byte
	for len(src) > 0 {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		written, read := d.decode(buf[:], src, true)
		out.Write(buf[:written])
		src = src[read:]
	}
	return out.String(), nil
}

// Reader streams UTF-16 bytes from an underlying io.Reader as UTF-8.
type Reader struct {
	src     io.Reader
	err     error // from src, returned after the text before it
	decoder decoder
	in, out []byte // unread parts of the buffers
	inBuf   [16 << 10]byte
	outBuf  [8 << 10]byte
}

// NewReader returns a streaming UTF-16 to UTF-8 decoder for src. Callers must
// strip any leading BOM first.
func NewReader(src io.Reader, enc Encoding) *Reader {
	return &Reader{src: src, decoder: decoder{enc: enc, inASCII: false}} //nolint:exhaustruct // The rest starts empty.
}

func (r *Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for emptyReads := 0; len(r.out) == 0; {
		written, read := r.decoder.decode(r.outBuf[:], r.in, r.err != nil)
		r.out, r.in = r.outBuf[:written], r.in[read:]
		if written > 0 {
			break
		}
		if r.err != nil {
			return 0, r.err
		}
		rest := copy(r.inBuf[:], r.in)
		n, err := r.src.Read(r.inBuf[rest:])
		r.in, r.err = r.inBuf[:rest+n], err
		if n > 0 {
			emptyReads = 0
		} else if emptyReads++; err == nil && emptyReads > 100 {
			return 0, io.ErrNoProgress
		}
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

// AutoReader decodes UTF-16LE and UTF-16BE streams to UTF-8 and passes other
// streams through unmodified.
type AutoReader struct {
	src      io.Reader
	resolved io.Reader
}

// NewAutoReader returns a reader that inspects the start of src for UTF-16. Its
// first Read waits only for the few bytes that detection needs, so a pipe that
// stays open doesn't stall it.
func NewAutoReader(src io.Reader) *AutoReader {
	return &AutoReader{src: src, resolved: nil}
}

func (a *AutoReader) Read(p []byte) (int, error) {
	if a.resolved == nil {
		head := make([]byte, SniffBytes)
		n, err := io.ReadAtLeast(a.src, head, minBOMlessBytes)
		if errors.Is(err, io.ErrUnexpectedEOF) {
			err = io.EOF
		}
		tail := a.src
		if err != nil {
			tail = errReader{err: err}
		}
		enc, bomLen := Detect(head[:n])
		a.resolved = io.MultiReader(bytes.NewReader(head[bomLen:n]), tail)
		if enc != None {
			a.resolved = NewReader(a.resolved, enc)
		}
	}
	return a.resolved.Read(p)
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
