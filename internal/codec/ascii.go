package codec

import "unicode/utf8"

var printableASCII [256]bool

func init() {
	for b := range len(printableASCII) {
		if '\x08' < b && b < '\x7f' {
			printableASCII[b] = true
		}
	}
}

// isPrintableASCII returns true if all bytes are printable ASCII
func isPrintableASCII(b []byte) bool {
	for _, c := range b {
		if !printableASCII[c] {
			return false
		}
	}

	return true
}

// isText is like isPrintableASCII, but also allows other valid UTF-8 characters.
func isText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for i := range len(s) {
		if c := s[i]; c < utf8.RuneSelf && !printableASCII[c] {
			return false
		}
	}
	return true
}

// hasByte can be used to check if a string has at least one of the provided
// bytes. Note: make sure byteset is long enough to handle the largest byte in
// the string.
func hasByte(data string, byteset []bool) bool {
	for i := 0; i < len(data); i++ {
		if byteset[data[i]] {
			return true
		}
	}
	return false
}
