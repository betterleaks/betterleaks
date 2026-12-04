package codec

import (
	"errors"
	"math"
	"unsafe"
)

type Allocate func(int) ([]byte, error)

// Decode replaces encoded text and returns segment mappings. Pass the previous
// call's segments as predecessors to preserve original offsets across passes.
func Decode(data string, predecessors *Segments) (string, *Segments) {
	out, segments, _ := DecodeIn(data, predecessors, nil)
	return out, segments
}

// DecodeIn keeps the decoded text and segment records in scan-local storage.
func DecodeIn(data string, predecessors *Segments, allocate Allocate) (string, *Segments, error) {
	if len(data) == 0 {
		return data, nil, nil
	}

	count, size := 0, len(data)
	for match := range encodingMatches(data) {
		decoded := match.encoding.decode(nil, data[match.start:match.end])
		if decoded != 0 {
			count++
			size -= match.end - match.start - decoded
		}
	}
	if count == 0 {
		return data, nil, nil
	}

	records, err := AllocateRecords[EncodedSegment](allocate, count)
	if err != nil {
		return "", nil, err
	}
	var result []byte
	if allocate == nil {
		result = make([]byte, size)
	} else if result, err = allocate(size); err != nil {
		return "", nil, err
	}
	segments := &Segments{records: records, predecessors: predecessors, depth: 1}
	if predecessors != nil {
		segments.depth += predecessors.depth
	}

	written, encodedStart, recordIndex := 0, 0, 0
	for match := range encodingMatches(data) {
		decoded := match.encoding.decode(nil, data[match.start:match.end])
		if decoded == 0 {
			continue
		}
		written += copy(result[written:], data[encodedStart:match.start])
		m := &records[recordIndex]
		m.original = toOriginal(predecessors, match.startEnd)
		m.encoded = match.startEnd
		m.decoded = startEnd{written, written + decoded}
		m.encodings = match.encoding.kind
		for _, prior := range predecessors.overlapRecords(match.start, match.end) {
			m.encodings |= prior.encodings
		}

		match.encoding.decode(result[written:], data[match.start:match.end])
		written += decoded
		encodedStart = match.end
		recordIndex++
	}
	copy(result[written:], data[encodedStart:])

	return unsafe.String(unsafe.SliceData(result), len(result)), segments, nil
}

// AllocateRecords packs pointer-free records into byte-addressable scratch.
func AllocateRecords[T int | EncodedSegment](allocate Allocate, count int) ([]T, error) {
	if count == 0 {
		return nil, nil
	}
	if allocate == nil {
		return make([]T, count), nil
	}
	var record T
	size := int(unsafe.Sizeof(record))
	alignment := int(unsafe.Alignof(record))
	padding := alignment - 1
	if count > (math.MaxInt-padding)/size {
		return nil, errors.New("scan workspace records exceed addressable size")
	}
	data, err := allocate(count*size + padding)
	if err != nil {
		return nil, err
	}
	address := uintptr(unsafe.Pointer(unsafe.SliceData(data)))
	misalignment := int(address % uintptr(alignment))
	start := (alignment - misalignment) % alignment
	return unsafe.Slice((*T)(unsafe.Pointer(&data[start])), count), nil
}
