package redact

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/stretchr/testify/require"
)

func sortSpanValues(sv []scan.SpanValue) []scan.SpanValue {
	out := slices.Clone(sv)
	slices.SortFunc(out, func(a, b scan.SpanValue) int {
		return cmp.Or(
			cmp.Compare(a.Start, b.Start),
			cmp.Compare(a.End, b.End),
			cmp.Compare(a.Value, b.Value),
		)
	})
	return out
}

func TestFindRepeatSpansIndexAndACEquivalence(t *testing.T) {
	// Include 1-byte, 2-byte, self-overlapping, overlapping, shared >16-byte
	// prefix with same and differing lengths, and non-UTF-8/NUL binary needles.
	needles := []repeatNeedle{
		{text: "a", value: "a"},
		{text: "xy", value: "xy"},
		{text: "ABA", value: "ABA"},
		{text: "ABCD", value: "ABCD"},
		{text: "CDEF", value: "CDEF"},
		{text: "shared_prefix_123456_one", value: "shared_prefix_123456_one"},
		{text: "shared_prefix_123456_two", value: "shared_prefix_123456_two"},
		{text: "shared_prefix_123456_longer_value", value: "shared_prefix_123456_longer_value"},
		{text: "\x00bin\xff", value: "\x00bin\xff"},
	}

	raw := strings.Join([]string{
		"header a xy xyx ABABA ABCDEF",
		"shared_prefix_123456_miss shared_prefix_123456_one shared_prefix_123456_two shared_prefix_123456_longer_value",
		"binary \x00bin\xff and \x00bin\xff end",
		strings.Repeat("filler text 0123456789 ", 250),
		"tail ABABA shared_prefix_123456_longer_value ABCDEF",
	}, "\n")

	// Pretend a few spans are already detected (including one that another needle straddles).
	firstABCD := strings.Index(raw, "ABCD")
	firstBin := strings.Index(raw, "\x00bin\xff")
	detected := []scan.SpanValue{
		{Span: scan.Span{Start: firstABCD, End: firstABCD + 4}, Value: "ABCD"},
		{Span: scan.Span{Start: firstBin, End: firstBin + len("\x00bin\xff")}, Value: "\x00bin\xff"},
	}

	gotIndex, err := findRepeatSpansIndex(raw, detected, needles, -1)
	require.NoError(t, err)
	gotAC, err := findRepeatSpansAC(raw, detected, needles, -1)
	require.NoError(t, err)
	require.Equal(t, sortSpanValues(gotIndex), sortSpanValues(gotAC))
	require.NotEmpty(t, gotAC)

	// Both paths must enforce the remaining match budget identically.
	_, err = findRepeatSpansIndex(raw, detected, needles, 3)
	require.ErrorIs(t, err, scan.ErrSpanMatchLimit)
	_, err = findRepeatSpansAC(raw, detected, needles, 3)
	require.ErrorIs(t, err, scan.ErrSpanMatchLimit)
	_, err = findRepeatSpansIndex(raw, detected, needles, 0)
	require.ErrorIs(t, err, scan.ErrSpanMatchLimit)
	_, err = findRepeatSpansAC(raw, detected, needles, 0)
	require.ErrorIs(t, err, scan.ErrSpanMatchLimit)
}

func TestFindRepeatSpansACMultiBatchAndAllBytes(t *testing.T) {
	// Generate enough distinct patterns using all 256 byte values so batching
	// splits into multiple DFAs under acMaxDFABytes.
	const count = 2500
	needles := make([]repeatNeedle, 0, count+1)
	var allBytes [256]byte
	for i := range allBytes {
		allBytes[i] = byte(i)
	}
	for i := range 16 {
		chunk := string(allBytes[i*16 : (i+1)*16])
		needles = append(needles, repeatNeedle{text: chunk, value: chunk})
	}
	for i := range count {
		text := fmt.Sprintf("P%04d_SECRET_VALUE_%04d", i, i)
		needles = append(needles, repeatNeedle{text: text, value: text})
	}

	raw := strings.Join([]string{
		string(allBytes[:]),
		"hit0=" + needles[16].text,
		"hitMid=" + needles[len(needles)/2].text,
		"hitLast=" + needles[len(needles)-1].text,
	}, "\n")

	gotIndex, err := findRepeatSpansIndex(raw, nil, needles, -1)
	require.NoError(t, err)
	gotAC, err := findRepeatSpansAC(raw, nil, needles, -1)
	require.NoError(t, err)
	require.Equal(t, sortSpanValues(gotIndex), sortSpanValues(gotAC))
	require.Len(t, gotAC, 16+3)
}
