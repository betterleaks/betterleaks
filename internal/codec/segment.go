package codec

import "sort"

// Segments holds one decode pass and the mapping to earlier passes.
type Segments struct {
	records      []EncodedSegment
	predecessors *Segments
	depth        int
}

// Len returns the number of segments in this pass.
func (s *Segments) Len() int {
	if s == nil {
		return 0
	}
	return len(s.records)
}

// EncodedSegment is the offset mapping for a single encoded region. It must
// remain pointer-free because borrowed scans can put these records in scratch.
type EncodedSegment struct {
	// original start/end indices before decoding
	original startEnd

	// encoded start/end indices relative to the previous decoding pass.
	// If it's a top level segment, original and encoded will be the
	// same.
	encoded startEnd

	// decoded start/end indices in this pass after decoding
	decoded startEnd

	// encodings is the encodings that make up this segment. encodingKind
	// can be or'd together to hold multiple encodings
	encodings encodingKind
}

// Decoding returns distinct encoding names and the number of decoding passes.
// Names have a stable order, but do not describe the decoding sequence.
func Decoding(segments *Segments) ([]string, int) {
	if segments.Len() == 0 {
		return nil, 0
	}

	// Since decoding is done in passes, the depth of all the segments
	// should be the same
	depth := segments.depth

	// Collect the encodings from the segments
	encodings := segments.records[0].encodings
	for i := 1; i < segments.Len(); i++ {
		encodings |= segments.records[i].encodings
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
func CurrentLine(segments *Segments, currentRaw string) string {
	// Return the whole thing if no segments are provided
	if segments.Len() == 0 {
		return currentRaw
	}

	start := 0
	end := len(currentRaw)

	// Merge the ranges together into a single decoded value
	decoded := segments.records[0].decoded
	for i := 1; i < segments.Len(); i++ {
		decoded = decoded.merge(segments.records[i].decoded)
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

// AdjustMatchIndex maps a match index from the current decode pass back to
// its location in the original text
func AdjustMatchIndex(segments *Segments, matchIndex []int) []int {
	// Don't adjust if we're not provided any segments
	if segments.Len() == 0 {
		return matchIndex
	}

	// Map the match to the location in the original text
	match := startEnd{matchIndex[0], matchIndex[1]}

	// Map the match to its orignal location
	adjusted := toOriginal(segments, match)

	// Return the adjusted match index
	return []int{
		adjusted.start,
		adjusted.end,
	}
}

// SegmentsWithDecodedOverlap the segments where the start and end overlap its
// decoded range
func SegmentsWithDecodedOverlap(segments *Segments, start, end int) *Segments {
	records := segments.overlapRecords(start, end)
	if len(records) == 0 {
		return nil
	}
	if len(records) == segments.Len() {
		return segments
	}
	return &Segments{records: records, predecessors: segments.predecessors, depth: segments.depth}
}

func (s *Segments) overlapRecords(start, end int) []EncodedSegment {
	if s == nil {
		return nil
	}
	first := sort.Search(len(s.records), func(i int) bool { return s.records[i].decoded.end >= start })
	last := sort.Search(len(s.records), func(i int) bool { return s.records[i].decoded.start > end })
	if first >= last {
		return nil
	}
	return s.records[first:last]
}

// toOriginal maps a start/end to its start/end in the original text
// the provided start/end should be relative to the segment's decoded value
func toOriginal(predecessors *Segments, decoded startEnd) startEnd {
	if predecessors.Len() == 0 {
		return decoded
	}

	// Map the decoded value one level up where it was encoded
	encoded := startEnd{}

	for _, p := range predecessors.overlapRecords(decoded.start, decoded.end) {
		// If fully contained, return the segments original start/end
		if p.decoded.contains(decoded) {
			return p.original
		}

		// Map the value to be relative to the predecessors's decoded values
		if encoded.end == 0 {
			encoded = p.encoded.add(p.decoded.overflow(decoded))
		} else {
			encoded = encoded.merge(p.encoded.add(p.decoded.overflow(decoded)))
		}
	}

	// Should only get here if the thing passed in wasn't in a decoded
	// value. This shouldn't be the case
	if encoded.end == 0 {
		return decoded
	}

	// Climb up another level
	// Each pass refers to the complete preceding mapping.
	return toOriginal(predecessors.predecessors, encoded)
}
