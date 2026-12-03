package scan

import (
	"context"

	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/sources"
)

// Span is a half-open byte range in the original fragment.
type Span struct{ Start, End int }

// ScanSpans returns the raw values selected by content rules and their
// components after configured filters. It preserves overlapping captures and
// omits report-only suppression, fingerprints, provider checks and decoding.
// Sources remain responsible for applying their prefilter.
func (s *Scanner) ScanSpans(ctx context.Context, fragment sources.Fragment) ([]Span, error) {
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
