// Package utf16 detects and decodes UTF-16LE and UTF-16BE text streams to UTF-8.
package utf16

import (
	"bytes"
	"context"
	"encoding/binary"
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

	// decodeCancelCheckInterval bounds how many raw bytes DecodeStringContext
	// processes between context cancellation checks.
	decodeCancelCheckInterval = 64 << 10
)

// HasBOM reports whether s starts with a UTF-16LE (FF FE) or UTF-16BE (FE FF)
// byte-order mark. Callers can pair this with a NUL-byte check as a fast
// pre-check before calling Detect or DetectString.
func HasBOM(s string) bool {
	return len(s) >= 2 && ((s[0] == 0xFF && s[1] == 0xFE) || (s[0] == 0xFE && s[1] == 0xFF))
}

// HasBOMBytes reports whether b starts with a UTF-16 byte-order mark.
func HasBOMBytes(b []byte) bool {
	return len(b) >= 2 && ((b[0] == 0xFF && b[1] == 0xFE) || (b[0] == 0xFE && b[1] == 0xFF))
}

// DetectString inspects the leading prefix of s for UTF-16LE or UTF-16BE text.
// Set eof when s holds the entire input rather than a truncated prefix.
func DetectString(s string, eof bool) (Encoding, int) {
	if len(s) < 2 {
		return None, 0
	}
	return Detect(unsafe.Slice(unsafe.StringData(s), len(s)), eof)
}

// Detect inspects the leading prefix of sample for UTF-16LE or UTF-16BE text,
// returning the detected encoding and the BOM length to skip (0 or 2).
// Set eof when sample holds the entire input rather than a truncated prefix.
func Detect(sample []byte, eof bool) (Encoding, int) {
	if len(sample) < 2 {
		return None, 0
	}
	if len(sample) > SniffBytes {
		sample = sample[:SniffBytes]
		eof = false
	}

	b0, b1 := sample[0], sample[1]
	if (b0 == 0xFF && b1 == 0xFE) || (b0 == 0xFE && b1 == 0xFF) {
		// Reject UTF-32LE BOM (FF FE 00 00).
		if b0 == 0xFF && b1 == 0xFE && len(sample) >= 4 && sample[2] == 0x00 && sample[3] == 0x00 {
			return None, 0
		}
		enc := LittleEndian
		if b0 == 0xFE {
			enc = BigEndian
		}
		body := sample[2:]
		if len(body) == 0 {
			return enc, 2
		}
		if eof && len(body)%2 != 0 {
			return None, 0
		}
		if !validUTF16Window(body[:len(body)&^1], enc, eof) {
			return None, 0
		}
		return enc, 2
	}

	// Fast exit: BOM-less UTF-16 detection relies on ASCII-plane NUL bytes.
	if bytes.IndexByte(sample, 0) < 0 {
		return None, 0
	}
	// Reject UTF-32BE BOM (00 00 FE FF).
	if len(sample) >= 4 && sample[0] == 0x00 && sample[1] == 0x00 && sample[2] == 0xFE && sample[3] == 0xFF {
		return None, 0
	}
	if len(sample) < minBOMlessBytes {
		return None, 0
	}
	if eof && len(sample)%2 != 0 {
		return None, 0
	}

	n := len(sample) &^ 1
	units := n / 2
	var leASCII, beASCII int
	var leBadCtrl, beBadCtrl int
	var oddZero, evenZero int
	for i := 0; i < n; i += 2 {
		even, odd := sample[i], sample[i+1]
		if even == 0 && odd == 0 {
			return None, 0
		}
		if odd == 0 {
			oddZero++
			if isASCIITextByte(even) {
				leASCII++
			} else if isBadControlByte(even) {
				leBadCtrl++
			}
		}
		if even == 0 {
			evenZero++
			if isASCIITextByte(odd) {
				beASCII++
			} else if isBadControlByte(odd) {
				beBadCtrl++
			}
		}
	}

	if leBadCtrl == 0 && leASCII >= 4 && leASCII*2 >= units && evenZero*10 <= units &&
		validUTF16Window(sample[:n], LittleEndian, eof) {
		return LittleEndian, 0
	}
	if beBadCtrl == 0 && beASCII >= 4 && beASCII*2 >= units && oddZero*10 <= units &&
		validUTF16Window(sample[:n], BigEndian, eof) {
		return BigEndian, 0
	}
	return None, 0
}

func isASCIITextByte(b byte) bool {
	if b >= 0x20 && b <= 0x7E {
		return true
	}
	switch b {
	case '\t', '\n', '\r', '\f', '\v':
		return true
	}
	return false
}

func isBadControlByte(b byte) bool {
	if b == 0x7F {
		return true
	}
	return b < 0x20 && b != '\t' && b != '\n' && b != '\r' && b != '\f' && b != '\v' && b != 0x1B
}

// validUTF16Window verifies that an even-length slice contains no NUL code
// units, no unpaired surrogates (allowing a trailing high surrogate when !eof),
// and no binary-like C0 control bytes.
func validUTF16Window(b []byte, enc Encoding, eof bool) bool {
	n := len(b)
	for i := 0; i < n; {
		u := readUint16(b[i:], enc)
		if u == 0 {
			return false
		}
		if u < 0x80 && isBadControlByte(byte(u)) {
			return false
		}
		if u >= 0xD800 && u <= 0xDBFF {
			if i+4 > n {
				return !eof
			}
			u2 := readUint16(b[i+2:], enc)
			if u2 < 0xDC00 || u2 > 0xDFFF {
				return false
			}
			i += 4
			continue
		}
		if u >= 0xDC00 && u <= 0xDFFF {
			return false
		}
		i += 2
	}
	return true
}

func readUint16(b []byte, enc Encoding) uint16 {
	if enc == LittleEndian {
		return binary.LittleEndian.Uint16(b)
	}
	return binary.BigEndian.Uint16(b)
}

// DecodeString decodes a UTF-16 string (skipping bomLen leading bytes) into UTF-8.
func DecodeString(raw string, enc Encoding, bomLen int) string {
	decoded, _ := DecodeStringContext(context.Background(), raw, enc, bomLen)
	return decoded
}

// DecodeStringContext decodes a UTF-16 string (skipping bomLen leading bytes)
// into UTF-8, polling ctx for cancellation on large inputs.
func DecodeStringContext(ctx context.Context, raw string, enc Encoding, bomLen int) (string, error) {
	if bomLen > len(raw) {
		return "", nil
	}
	body := raw[bomLen:]
	if len(body) == 0 {
		return "", nil
	}

	var out strings.Builder
	out.Grow(len(body) / 2)

	var scratch [4096]byte
	pos := 0
	flush := func() {
		if pos > 0 {
			out.Write(scratch[:pos])
			pos = 0
		}
	}

	b := unsafe.Slice(unsafe.StringData(body), len(body))
	n := len(b)
	nextCheck := decodeCancelCheckInterval
	for i := 0; i < n; {
		if i >= nextCheck {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			nextCheck = i + decodeCancelCheckInterval
		}
		if pos > len(scratch)-utf8.UTFMax {
			flush()
		}
		if i+2 > n {
			pos += utf8.EncodeRune(scratch[pos:], utf8.RuneError)
			break
		}
		u := readUint16(b[i:], enc)
		if u < utf8.RuneSelf {
			scratch[pos] = byte(u)
			pos++
			i += 2
			continue
		}
		if u >= 0xD800 && u <= 0xDBFF {
			if i+4 <= n {
				u2 := readUint16(b[i+2:], enc)
				if u2 >= 0xDC00 && u2 <= 0xDFFF {
					r := stdutf16.DecodeRune(rune(u), rune(u2))
					pos += utf8.EncodeRune(scratch[pos:], r)
					i += 4
					continue
				}
			}
			pos += utf8.EncodeRune(scratch[pos:], utf8.RuneError)
			i += 2
			continue
		}
		if u >= 0xDC00 && u <= 0xDFFF {
			pos += utf8.EncodeRune(scratch[pos:], utf8.RuneError)
			i += 2
			continue
		}
		pos += utf8.EncodeRune(scratch[pos:], rune(u))
		i += 2
	}
	flush()
	return out.String(), nil
}

// Reader streams UTF-16 bytes from an underlying io.Reader as UTF-8.
// Callers must strip any leading BOM before passing the reader to NewReader.
type Reader struct {
	src    io.Reader
	enc    Encoding
	inBuf  [16 << 10]byte
	inOff  int
	inLen  int
	outBuf [utf8.UTFMax]byte
	outOff int
	outLen int
	eof    bool
	err    error
}

// NewReader returns a streaming UTF-16 to UTF-8 decoder for src.
func NewReader(src io.Reader, enc Encoding) *Reader {
	return &Reader{
		src:    src,
		enc:    enc,
		inBuf:  [16 << 10]byte{},
		inOff:  0,
		inLen:  0,
		outBuf: [utf8.UTFMax]byte{},
		outOff: 0,
		outLen: 0,
		eof:    false,
		err:    nil,
	}
}

func (r *Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.outOff < r.outLen {
		n := copy(p, r.outBuf[r.outOff:r.outLen])
		r.outOff += n
		if r.outOff == r.outLen {
			r.outOff = 0
			r.outLen = 0
		}
		return n, nil
	}

	written := 0
	emitRune := func(rn rune) bool {
		if rn < utf8.RuneSelf {
			if written < len(p) {
				p[written] = byte(rn)
				written++
				return true
			}
			r.outBuf[0] = byte(rn)
			r.outOff = 0
			r.outLen = 1
			return false
		}
		if written+utf8.UTFMax <= len(p) {
			written += utf8.EncodeRune(p[written:], rn)
			return true
		}
		encoded := utf8.EncodeRune(r.outBuf[:], rn)
		copied := copy(p[written:], r.outBuf[:encoded])
		written += copied
		if copied < encoded {
			r.outOff = copied
			r.outLen = encoded
			return false
		}
		return true
	}

	emptyReads := 0
	for {
		// Decode as many complete code points from inBuf as fit in p.
		for written < len(p) && r.inOff < r.inLen {
			avail := r.inLen - r.inOff
			if avail < 2 {
				if !r.eof {
					break
				}
				r.inOff++
				if !emitRune(utf8.RuneError) {
					return written, nil
				}
				continue
			}
			u := readUint16(r.inBuf[r.inOff:], r.enc)
			if u < utf8.RuneSelf {
				r.inOff += 2
				p[written] = byte(u)
				written++
				continue
			}
			if u >= 0xD800 && u <= 0xDBFF {
				if avail < 4 {
					if !r.eof {
						break
					}
					r.inOff += 2
					if !emitRune(utf8.RuneError) {
						return written, nil
					}
					continue
				}
				u2 := readUint16(r.inBuf[r.inOff+2:], r.enc)
				if u2 >= 0xDC00 && u2 <= 0xDFFF {
					r.inOff += 4
					if !emitRune(stdutf16.DecodeRune(rune(u), rune(u2))) {
						return written, nil
					}
					continue
				}
				r.inOff += 2
				if !emitRune(utf8.RuneError) {
					return written, nil
				}
				continue
			}
			if u >= 0xDC00 && u <= 0xDFFF {
				r.inOff += 2
				if !emitRune(utf8.RuneError) {
					return written, nil
				}
				continue
			}
			r.inOff += 2
			if !emitRune(rune(u)) {
				return written, nil
			}
		}

		if written > 0 {
			return written, nil
		}
		if r.err != nil {
			err := r.err
			r.err = nil
			return 0, err
		}
		if r.eof {
			return 0, io.EOF
		}

		// Compact leftover 1..3 bytes to the front before refilling.
		rem := r.inLen - r.inOff
		if rem > 0 && r.inOff > 0 {
			copy(r.inBuf[:rem], r.inBuf[r.inOff:r.inLen])
		}
		r.inOff = 0
		r.inLen = rem

		n, err := r.src.Read(r.inBuf[rem:])
		r.inLen += n
		if err == io.EOF {
			r.eof = true
		} else if err != nil {
			r.err = err
			if r.inLen == 0 {
				r.err = nil
				return 0, err
			}
			// Process any valid code points received before returning err on
			// the next Read. Mark eof so a trailing odd byte/surrogate flushes.
			r.eof = true
		} else if n == 0 {
			emptyReads++
			if emptyReads > 100 {
				return 0, io.ErrNoProgress
			}
		}
	}
}

// AutoReader wraps src and transparently decodes UTF-16LE/UTF-16BE to UTF-8
// based on the first Read, without blocking for extra bytes on pipes or streams.
// Non-UTF-16 streams pass through unmodified.
type AutoReader struct {
	src      io.Reader
	resolved io.Reader
}

// NewAutoReader returns a reader that sniffs the first read from src for UTF-16.
func NewAutoReader(src io.Reader) *AutoReader {
	return &AutoReader{src: src, resolved: nil}
}

func (a *AutoReader) Read(p []byte) (int, error) {
	if a.resolved != nil {
		return a.resolved.Read(p)
	}
	if len(p) == 0 {
		return 0, nil
	}
	var sniff [SniffBytes]byte
	n, err := a.src.Read(sniff[:])
	eof := err == io.EOF
	if n == 0 {
		if err != nil {
			return 0, err
		}
		return 0, nil
	}
	head := make([]byte, n)
	copy(head, sniff[:n])

	var tail io.Reader
	switch {
	case err == nil:
		tail = a.src
	case eof:
		tail = nil
	default:
		tail = errReader{err: err}
	}

	if enc, bomLen := Detect(head, eof); enc != None {
		var raw io.Reader = bytes.NewReader(head[bomLen:])
		if tail != nil {
			raw = io.MultiReader(raw, tail)
		}
		a.resolved = NewReader(raw, enc)
	} else {
		var raw io.Reader = bytes.NewReader(head)
		if tail != nil {
			raw = io.MultiReader(raw, tail)
		}
		a.resolved = raw
	}
	return a.resolved.Read(p)
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
