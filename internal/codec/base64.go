package codec

import (
	"encoding/base64"
)

// likelyBase64Chars is a set of characters that you would expect to find at
// least one of in base64 encoded data. This risks missing about 1% of
// base64 encoded data that doesn't contain these characters, but gives you
// the performance gain of not trying to decode a lot of long symbols in code.
var likelyBase64Chars = make([]bool, 256)

func init() {
	for _, c := range `0123456789+/-_` {
		likelyBase64Chars[c] = true
	}
}

// decodeBase64 decodes base64 encoded printable ASCII characters, including
// those in UTF-16, as in PowerShell's -EncodedCommand.
func decodeBase64(encodedValue string) string {
	// Exit early if it doesn't seem like base64
	if !hasByte(encodedValue, likelyBase64Chars) {
		return ""
	}

	// Most candidates are short identifiers that fail decoding. Both attempts
	// can share stack storage; only successful text needs an owned string.
	var scratch [256]byte
	buffer := scratch[:]
	if size := base64.RawURLEncoding.DecodedLen(len(encodedValue)); size > len(buffer) {
		buffer = make([]byte, size)
	}

	var rawScratch [384]byte
	var raw []byte
	if len(encodedValue) <= len(rawScratch) {
		raw = rawScratch[:len(encodedValue)]
		copy(raw, encodedValue)
	} else {
		raw = []byte(encodedValue)
	}
	for _, encoding := range base64Encodings {
		n, err := encoding.Decode(buffer, raw)
		if err != nil {
			continue
		}
		if n > 1 && maybeUTF16(buffer[0], buffer[1]) {
			if text := DecodeUTF16(string(buffer[:n])); isText(text) {
				return text
			}
			continue
		}
		if isPrintableASCII(buffer[:n]) {
			return string(buffer[:n])
		}
	}

	return ""
}

// base64Encodings covers both alphabets in both padded and unpadded form.
// Producers disagree: Python's base64.urlsafe_b64encode pads the URL-safe
// alphabet, and Java's Base64.getEncoder().withoutPadding() leaves the
// standard alphabet unpadded, so all four appear in real data.
var base64Encodings = [...]*base64.Encoding{
	base64.StdEncoding,
	base64.RawURLEncoding,
	base64.RawStdEncoding,
	base64.URLEncoding,
}

var base64Values [256]byte

func init() {
	for i := range base64Values {
		base64Values[i] = 0xff
	}
	for i, c := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" {
		base64Values[c] = byte(i)
	}
	base64Values['-'], base64Values['_'] = 62, 63
}

// One quartet cheaply rejects most non-candidates; longer lookahead did not
// improve scan time. A failed prefix cannot become printable by decoding more.
// Unknown input characters fall back to the normal decoder (which can ignore
// line breaks); discovery calls this on uninterrupted Base64 alphabet runs.
func possibleBase64Prefix(value string) bool {
	if len(value) < 4 {
		return true
	}
	a, b, c, d := base64Values[value[0]], base64Values[value[1]], base64Values[value[2]], base64Values[value[3]]
	if a|b|c|d == 0xff {
		return true
	}
	first, second, third := a<<2|b>>4, b<<4|c>>2, c<<6|d
	return maybeUTF16(first, second) || printableASCII[first] && printableASCII[second] && printableASCII[third]
}

// maybeUTF16 reports whether UTF-16 text can start with these bytes: a
// byte-order mark, or a character padded with a NUL. Big-endian text needs the
// mark, which Java writes, because other binary data often starts with a NUL.
func maybeUTF16(first, second byte) bool {
	return second == 0 && first != 0 || first == 0xff && second == 0xfe || first == 0xfe && second == 0xff
}
