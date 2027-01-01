package stream

import (
	"bufio"
	"bytes"
)

const (
	maxPeekSize = 25 * 1_000 // 25 KB
	// base64Group is a multiple of 4 Base64 characters even after four more
	// layers of Base64 inside it, each of which is a quarter shorter.
	base64Group = 1024
)

var isWhitespace [256]bool

func init() {
	isWhitespace[' '] = true
	isWhitespace['\t'] = true
	isWhitespace['\n'] = true
	isWhitespace['\r'] = true
}

// readUntilSafeBoundary consumes r until it finds two consecutive `\n`
// characters, up to maxPeekSize bytes beyond initialSize. data must contain the
// initial read. Spare capacity is used for lookahead when available; otherwise
// the chunk grows once before any bytes are appended.
// EOF is returned with the final bytes so the caller need not read again.
// This hopefully avoids splitting. (https://github.com/gitleaks/gitleaks/issues/1651)
func readUntilSafeBoundary(r *bufio.Reader, data []byte, initialSize int, maxPeekSize int) ([]byte, error) {
	if len(data) == 0 {
		return data, nil
	}

	// Does the buffer end in consecutive newlines?
	var (
		lastChar     = data[len(data)-1]
		newlineCount = 0 // Tracks consecutive newlines
	)

	if isWhitespace[lastChar] {
		for i := len(data) - 1; i >= 0; i-- {
			lastChar = data[i]
			if lastChar == '\n' {
				newlineCount++

				// Stop if two consecutive newlines are found
				if newlineCount >= 2 {
					return data, nil
				}
			} else if isWhitespace[lastChar] {
				// The presence of other whitespace characters (`\r`, ` `, `\t`) shouldn't reset the count.
				// (Intentionally do nothing.)
			} else {
				break
			}
		}
	}

	// If not, read ahead until we (hopefully) find some.
	if maxPeekSize > 0 && cap(data)-len(data) < maxPeekSize {
		grown := make([]byte, len(data), len(data)+maxPeekSize)
		copy(grown, data)
		data = grown
	}
	// Seed lookahead from only the final byte to preserve existing chunk boundaries.
	newlineCount = 0
	if data[len(data)-1] == '\n' {
		newlineCount = 1
	}
	for {
		budget := maxPeekSize - (len(data) - initialSize)
		if budget <= 0 {
			return data, nil
		}
		// Inspect available bytes without waiting for a full buffer from a
		// streaming reader. Request one byte to refill an empty buffer.
		peek, err := r.Peek(min(budget, max(1, r.Buffered())))
		consumed := 0
		found := false
		for consumed < len(peek) {
			if newlineCount == 0 {
				// Skip binary data and long lines in the optimized byte search.
				next := bytes.IndexByte(peek[consumed:], '\n')
				if next < 0 {
					consumed = len(peek)
					break
				}
				consumed += next + 1
				newlineCount = 1
				continue
			}
			b := peek[consumed]
			consumed++
			if b == '\n' {
				found = true
				break
			}
			if !isWhitespace[b] {
				newlineCount = 0
			}
		}
		data = append(data, peek[:consumed]...)
		if _, discardErr := r.Discard(consumed); discardErr != nil {
			return data, discardErr
		}
		if found {
			return data, nil
		}
		if err != nil {
			return data, err
		}
	}
}

// finishLine extends a chunk that has no safe boundary, so that it doesn't end
// inside a secret. It reads to the end of the line, or on a long line to the
// end of a token. A chunk can only end inside a Base64 value at a multiple of
// base64Group, so that the next chunk still decodes. It adds less than 2 KiB.
func finishLine(r *bufio.Reader, data []byte) ([]byte, error) {
	if len(data) == 0 || data[len(data)-1] == '\n' {
		return data, nil
	}
	run := 0 // Base64 characters at the end of data
	for run < len(data) && isBase64(data[len(data)-1-run]) {
		run++
	}
	if run > 0 && run%base64Group == 0 {
		return data, nil
	}
	if avail := r.Buffered(); avail > 0 {
		limit := base64Group - run%base64Group
		if peek, _ := r.Peek(min(avail, limit)); len(peek) > 0 {
			if nl := bytes.IndexByte(peek, '\n'); nl >= 0 {
				data = append(data, peek[:nl+1]...)
				_, err := r.Discard(nl + 1)
				return data, err
			}
		}
	}
	for added := 0; data[len(data)-1] != '\n'; added++ {
		if run%base64Group == 0 && (run > 0 || added >= base64Group) {
			break
		}
		c, err := r.ReadByte()
		if err != nil {
			return data, err
		}
		data = append(data, c)
		if isBase64(c) {
			run++
		} else {
			run = 0
		}
	}
	return data, nil
}

func isBase64(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '-' || c == '_'
}
