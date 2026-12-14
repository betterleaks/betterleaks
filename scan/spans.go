package scan

import (
	"cmp"
	"context"
	"errors"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/betterleaks/betterleaks/v2/internal/codec"
	"github.com/betterleaks/betterleaks/v2/internal/limits"
	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/sources"
)

// Span is a half-open byte range in the original fragment.
type Span struct{ Start, End int }

// SpanValue pairs an original byte range with its captured plaintext value.
// With decoding enabled, Start and End cover the original encoded bytes while
// Value holds the decoded secret.
type SpanValue struct {
	Span
	Value string
}

// ScanSpans returns original byte ranges for values selected by content rules
// and their components after configured filters, allow markers, and minimum confidence.
// It preserves non-subsumed overlapping captures and omits fingerprints,
// ignored fingerprints, and provider checks. With decoding enabled, each
// encoded segment touched by a value is included in full.
// Sources remain responsible for applying their prefilter.
// A nil or zero-value Scanner returns an error.
func (s *Scanner) ScanSpans(ctx context.Context, fragment sources.Fragment) ([]Span, error) {
	c, err := s.collectSpans(ctx, fragment, false)
	return c.spans, err
}

// ScanSpanValues works like [Scanner.ScanSpans] and returns each accepted span
// paired with its captured plaintext value.
func (s *Scanner) ScanSpanValues(ctx context.Context, fragment sources.Fragment) ([]SpanValue, error) {
	c, err := s.collectSpans(ctx, fragment, true)
	return c.values, err
}

func (s *Scanner) collectSpans(ctx context.Context, fragment sources.Fragment, withValues bool) (spanCollector, error) {
	if s == nil || s.workerSlots == nil {
		return spanCollector{}, errors.New("scanner must be constructed with New")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.workerSlots.Acquire(ctx); err != nil {
		return spanCollector{}, err
	}
	defer s.workerSlots.Release()
	collector := spanCollector{
		spans: nil, values: nil, withValues: withValues,
		bounded: s.maxSpanMatches > 0, remaining: s.maxSpanMatches,
	}
	_, err := s.detect(ctx, fragment, nil, &collector)
	if err != nil {
		return spanCollector{}, err
	}
	if err := ctx.Err(); err != nil {
		return spanCollector{}, err
	}
	if collector.bounded {
		if remaining := limits.SpanBudgetFrom(ctx); remaining != nil {
			*remaining = collector.remaining
		}
	}
	return collector, nil
}

// Keep the capture offsets in this pass's regex input until component
// proximity and specificity have been evaluated.
type ruleMatch struct {
	report.Finding
	value   Span
	decoded bool // overlapped a segment decoded in the current pass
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

// ErrSpanMatchLimit indicates that a span scan exceeded WithMaxSpanMatches.
var ErrSpanMatchLimit = errors.New("span scan exceeds the regex match limit")

type spanCollector struct {
	bounded    bool
	remaining  int
	spans      []Span
	values     []SpanValue
	withValues bool
}

// Ask the engine for one match beyond the remaining budget so overflow is
// detected before allocating all indexes. Ordinary finding scans have no collector.
func (c *spanCollector) find(re *regexp.Regexp, raw string, submatches bool) ([][]int, error) {
	n := -1
	if c != nil && c.bounded && c.remaining < math.MaxInt {
		n = c.remaining + 1
	}
	var matches [][]int
	if submatches {
		matches = re.FindAllStringSubmatchIndex(raw, n)
	} else {
		matches = re.FindAllStringIndex(raw, n)
	}
	if c != nil && c.bounded {
		if len(matches) > c.remaining {
			return nil, ErrSpanMatchLimit
		}
		c.remaining -= len(matches)
	}
	return matches, nil
}

func (c *spanCollector) add(span Span) {
	if span.Start < span.End {
		c.spans = append(c.spans, span)
	}
}

// Map only accepted captures back to the source. During detection distinct
// captures inside one encoded segment still need distinct offsets.
func (c *spanCollector) finishPass(first int, raw string, segments []*codec.EncodedSegment) {
	if first == len(c.spans) || (len(segments) == 0 && !c.withValues) {
		return
	}
	if len(segments) == 0 {
		c.values = slices.Grow(c.values, len(c.spans)-first)
		for _, capture := range c.spans[first:] {
			c.values = append(c.values, SpanValue{Span: capture, Value: raw[capture.Start:capture.End]})
		}
		c.spans = c.spans[:0]
		return
	}
	if c.withValues {
		seen := make(map[SpanValue]struct{}, len(c.values)+len(c.spans)-first)
		for _, sv := range c.values {
			seen[sv] = struct{}{}
		}
		c.values = slices.Grow(c.values, len(c.spans)-first)
		for _, capture := range c.spans[first:] {
			start, end := codec.OriginalRange(segments, capture.Start, capture.End)
			sv := SpanValue{Span: Span{Start: start, End: end}, Value: raw[capture.Start:capture.End]}
			if _, dup := seen[sv]; dup {
				continue
			}
			sv.Value = strings.Clone(sv.Value)
			seen[sv] = struct{}{}
			c.values = append(c.values, sv)
		}
		c.spans = c.spans[:0]
		return
	}
	seen := make(map[Span]struct{}, len(c.spans))
	for _, span := range c.spans[:first] {
		seen[span] = struct{}{}
	}
	out := first
	for _, capture := range c.spans[first:] {
		start, end := codec.OriginalRange(segments, capture.Start, capture.End)
		span := Span{Start: start, End: end}
		if _, dup := seen[span]; dup {
			continue
		}
		seen[span] = struct{}{}
		c.spans[out] = span
		out++
	}
	c.spans = c.spans[:out]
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
