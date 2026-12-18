package codec

import "sort"

// EncodedSegment represents a portion of text that is encoded in some way.
type EncodedSegment struct {
	// predecessors are all of the segments from the previous decoding pass
	predecessors []*EncodedSegment

	// encoded start/end indices relative to the previous decoding pass.
	encoded startEnd

	// decoded start/end indices in this pass after decoding
	decoded startEnd

	// decodedValue contains the decoded string for this segment
	decodedValue string

	// encodings is the encodings that make up this segment. encodingKind
	// can be or'd together to hold multiple encodings
	encodings encodingKind

	// depth is how many decoding passes it took to decode this segment
	depth int
}

// Decoding returns distinct encoding names and the number of decoding passes.
// Names have a stable order, but do not describe the decoding sequence.
func Decoding(segments []*EncodedSegment) ([]string, int) {
	if len(segments) == 0 {
		return nil, 0
	}

	// Since decoding is done in passes, the depth of all the segments
	// should be the same
	depth := segments[0].depth

	// Collect the encodings from the segments
	encodings := segments[0].encodings
	for i := 1; i < len(segments); i++ {
		encodings |= segments[i].encodings
	}

	kinds := encodings.kinds()
	names := make([]string, len(kinds))
	for i, kind := range kinds {
		names[i] = kind.String()
	}

	return names, depth
}

// CurrentLine returns from the start of the line containing the segments
// to the end of the line where the segment ends.
func CurrentLine(segments []*EncodedSegment, currentRaw string) string {
	// Return the whole thing if no segments are provided
	if len(segments) == 0 {
		return currentRaw
	}

	start := 0
	end := len(currentRaw)

	// Merge the ranges together into a single decoded value
	decoded := segments[0].decoded
	for i := 1; i < len(segments); i++ {
		decoded = decoded.merge(segments[i].decoded)
	}

	// Find the start of the range
	for i := decoded.start; i > -1; i-- {
		c := currentRaw[i]
		if c == '\n' {
			start = i
			break
		}
	}

	// Find the end of the range
	for i := decoded.end; i < end; i++ {
		c := currentRaw[i]
		if c == '\n' {
			end = i
			break
		}
	}

	return currentRaw[start:end]
}

// OriginalRange maps a half-open byte range through all decoding passes.
// Pass all segments from the current pass so preceding replacements account
// for shifts in plaintext offsets. A range inside a segment covers its encoding.
func OriginalRange(segments []*EncodedSegment, start, end int) (int, int) {
	for len(segments) > 0 {
		end = encodedOffset(segments, end, end > start)
		start = encodedOffset(segments, start, false)
		segments = segments[0].predecessors
	}
	return start, end
}

// A boundary strictly inside a decoded segment rounds out to its encoded
// edge. In the gap after a segment, every byte maps one-to-one.
func encodedOffset(segments []*EncodedSegment, offset int, roundUp bool) int {
	i := sort.Search(len(segments), func(i int) bool { return segments[i].decoded.start >= offset })
	if i == 0 {
		return offset
	}
	prev := segments[i-1]
	if offset >= prev.decoded.end {
		return prev.encoded.end + (offset - prev.decoded.end)
	}
	if roundUp {
		return prev.encoded.end
	}
	return prev.encoded.start
}

// SegmentsWithDecodedOverlap returns the segments that intersect or touch the
// match. Decoding an adjacent byte can change a regex word boundary.
func SegmentsWithDecodedOverlap(segments []*EncodedSegment, start, end int) []*EncodedSegment {
	first := sort.Search(len(segments), func(i int) bool { return segments[i].decoded.end >= start })
	last := first
	for last < len(segments) && segments[last].decoded.start <= end {
		last++
	}
	return segments[first:last]
}

// EarlierSegments walks preceding decode passes until [start, end) overlaps a
// decoded segment, returning nil if the range stayed plaintext throughout.
func EarlierSegments(segments []*EncodedSegment, start, end int) []*EncodedSegment {
	for len(segments) > 0 {
		if overlaps := SegmentsWithDecodedOverlap(segments, start, end); len(overlaps) > 0 {
			return overlaps
		}
		end = encodedOffset(segments, end, end > start)
		start = encodedOffset(segments, start, false)
		segments = segments[0].predecessors
	}
	return nil
}
