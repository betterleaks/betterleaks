package scan

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"sort"

	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/sources"
)

// Span is a half-open byte range in the original fragment.
type Span struct{ Start, End int }

// ScanSpans returns the raw values selected by content rules and their
// components after configured filters, allow markers, and minimum confidence.
// It preserves non-subsumed overlapping captures and omits fingerprints,
// ignored fingerprints, provider checks, and decoding.
// Sources remain responsible for applying their prefilter.
// A nil or zero-value Scanner returns an error.
func (s *Scanner) ScanSpans(ctx context.Context, fragment sources.Fragment) ([]Span, error) {
	if s == nil || s.workerSlots == nil {
		return nil, errors.New("scanner must be constructed with New")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.workerSlots.Acquire(ctx, 1); err != nil {
		return nil, err
	}
	defer s.workerSlots.Release(1)
	var spans []Span
	_, err := s.detect(ctx, fragment, nil, &spans)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return spans, nil
}

// A match borrows its value from the regex input. Keep its capture offset
// alongside the finding while filters and component proximity are evaluated.
type ruleMatch struct {
	report.Finding
	value Span
}

// Config validation checks the group index. An absent explicit capture has no
// value. Group zero falls back to the trimmed full match.
func captureSpan(indexes []int, group int, full Span) Span {
	if group > 0 {
		i := 2 * group
		if indexes[i] < 0 {
			return Span{}
		}
		return Span{indexes[i], indexes[i+1]}
	}
	for i := 2; i < len(indexes); i += 2 {
		if indexes[i+1] > indexes[i] {
			return Span{indexes[i], indexes[i+1]}
		}
	}
	return full
}

func (s Span) appendTo(dst *[]Span) {
	if s.Start < s.End {
		*dst = append(*dst, s)
	}
}

// mergeSpans returns sorted, non-overlapping intervals covering dst and src.
func mergeSpans(dst, src []Span) []Span {
	dst = append(dst, src...)
	if len(dst) <= 1 {
		return dst
	}
	slices.SortFunc(dst, func(a, b Span) int { return cmp.Compare(a.Start, b.Start) })
	out := dst[:1]
	for _, s := range dst[1:] {
		if last := &out[len(out)-1]; s.Start <= last.End {
			last.End = max(last.End, s.End)
		} else {
			out = append(out, s)
		}
	}
	return out
}

// spanCovered reports whether candidate is completely enclosed by an interval
// in sorted, non-overlapping spans.
func spanCovered(spans []Span, candidate Span) bool {
	if len(spans) == 0 || candidate.Start >= candidate.End {
		return false
	}
	i := sort.Search(len(spans), func(i int) bool { return spans[i].Start > candidate.Start }) - 1
	return i >= 0 && candidate.End <= spans[i].End
}
