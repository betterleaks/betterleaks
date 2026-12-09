package codec

import (
	"strings"
	"unsafe"
)

// Decode replaces encoded text and returns segment mappings. Pass the previous
// call's segments as predecessors to preserve original offsets across passes.
func Decode(data string, predecessors []*EncodedSegment) (string, []*EncodedSegment) {
	segments := findEncodedSegments(data, predecessors)

	if len(segments) > 0 {
		var result strings.Builder
		result.Grow(len(data))
		encodedStart := 0
		for _, segment := range segments {
			result.WriteString(data[encodedStart:segment.encoded.start])
			result.WriteString(segment.decodedValue)
			encodedStart = segment.encoded.end
		}

		result.WriteString(data[encodedStart:])
		return result.String(), segments
	}

	return data, segments
}

// DecodeInto is like Decode, but when encoded segments are found it acquires a
// destination buffer via alloc (called with the exact output length) and
// returns a string backed by that buffer. When no segments are found, alloc is
// not called and data is returned unchanged. Callers must not mutate or reuse
// the returned slice while strings derived from the returned string remain live.
func DecodeInto(data string, predecessors []*EncodedSegment, alloc func(size int) []byte) (string, []*EncodedSegment, []byte) {
	segments := findEncodedSegments(data, predecessors)
	if len(segments) == 0 {
		return data, nil, nil
	}

	outLen := len(data)
	for _, segment := range segments {
		outLen += len(segment.decodedValue) - (segment.encoded.end - segment.encoded.start)
	}
	var dst []byte
	if alloc != nil {
		dst = alloc(outLen)
	}
	if cap(dst) < outLen {
		dst = make([]byte, 0, outLen)
	} else {
		dst = dst[:0]
	}

	encodedStart := 0
	for _, segment := range segments {
		dst = append(dst, data[encodedStart:segment.encoded.start]...)
		dst = append(dst, segment.decodedValue...)
		encodedStart = segment.encoded.end
	}
	dst = append(dst, data[encodedStart:]...)
	if len(dst) == 0 {
		return "", segments, dst
	}
	return unsafe.String(unsafe.SliceData(dst), len(dst)), segments, dst
}

// findEncodedSegments finds the encoded segments in the data
func findEncodedSegments(data string, predecessors []*EncodedSegment) []*EncodedSegment {
	var matchBuf [8]encodingMatch
	var encodingMatches []encodingMatch
	if len(predecessors) == 0 {
		encodingMatches = appendEncodingMatches(matchBuf[:0], data)
	} else {
		encodingMatches = appendEncodingMatchesAfterPass(matchBuf[:0], data, predecessors)
	}
	if len(encodingMatches) == 0 {
		return nil
	}

	decodedShift := 0
	var segments []*EncodedSegment
	for _, m := range encodingMatches {
		encodedValue := data[m.start:m.end]
		decodedValue := m.encoding.decode(encodedValue)

		if len(decodedValue) == 0 {
			continue
		}

		if segments == nil {
			segments = make([]*EncodedSegment, 0, len(encodingMatches))
		}

		segment := &EncodedSegment{
			predecessors: predecessors,
			encoded:      m.startEnd,
			decoded: startEnd{
				m.start + decodedShift,
				m.start + decodedShift + len(decodedValue),
			},
			decodedValue: decodedValue,
			encodings:    m.encoding.kind,
			depth:        1,
		}

		// Shift decoded start and ends based on size changes
		decodedShift += len(decodedValue) - len(encodedValue)

		// Adjust depth and encoding if applicable
		if len(segment.predecessors) != 0 {
			// Set the depth based on the predecessors' depth in the previous pass
			segment.depth = 1 + segment.predecessors[0].depth
			// Adjust encodings
			for _, p := range SegmentsWithDecodedOverlap(predecessors, m.start, m.end) {
				segment.encodings |= p.encodings
			}
		}

		segments = append(segments, segment)
	}

	return segments
}

// appendEncodingMatchesAfterPass restricts pass 2+ discovery to lines modified by
// predecessors. Unmodified lines already ran through findEncodingMatches in the
// prior pass and produced no decodable segments (percent, \uXXXX, hex, and
// base64 cannot cross '\n'; if a dirty line contains "U+" we fall back to a
// full scan to preserve cross-line U+XXXX sequences).
func appendEncodingMatchesAfterPass(all []encodingMatch, data string, predecessors []*EncodedSegment) []encodingMatch {
	n := len(data)
	if n == 0 {
		return all
	}
	var ranges [8]startEnd
	dirty := ranges[:0]
	dirtyBytes := 0
	coveredEnd := 0
	for _, p := range predecessors {
		// Predecessors are ordered. At equality the segment ends just after
		// a newline, so decoding may also expose a token on the next line.
		if p.decoded.end < coveredEnd {
			continue
		}
		lo := coveredEnd
		if p.decoded.start > coveredEnd {
			lo += strings.LastIndexByte(data[coveredEnd:p.decoded.start], '\n') + 1
		}
		hi := n
		if nl := strings.IndexByte(data[p.decoded.end:], '\n'); nl >= 0 {
			hi = p.decoded.end + nl + 1
		}
		if len(dirty) > 0 && lo == coveredEnd {
			dirty[len(dirty)-1].end = hi
		} else {
			dirty = append(dirty, startEnd{lo, hi})
		}
		dirtyBytes += hi - lo
		if dirtyBytes >= n/2 {
			return appendEncodingMatches(all, data)
		}
		coveredEnd = hi
		if coveredEnd == n {
			break
		}
	}
	baseLen := len(all)
	for _, r := range dirty {
		sub := data[r.start:r.end]
		if strings.Contains(sub, "U+") {
			return appendEncodingMatches(all[:baseLen], data)
		}
		before := len(all)
		all = appendEncodingMatches(all, sub)
		for i := before; i < len(all); i++ {
			all[i].start += r.start
			all[i].end += r.start
		}
	}
	return all
}
