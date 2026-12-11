//go:build cgo && betterleaks_ffi

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
)

type textSpan struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// Return byte ranges in the original UTF-8 input, never captured values.
func (s *nativeScanner) spans(input, attributeJSON []byte) ([]byte, error) {
	attrs, err := textAttributes(input, attributeJSON, s.maxInputBytes)
	if err != nil {
		return nil, err
	}
	if s.prefilter != nil && s.prefilter(attrs) {
		return []byte("[]"), nil
	}
	spans, err := s.scanner.ScanSpans(context.Background(), sources.Fragment{Raw: string(input), Attributes: attrs, StartLine: 1})
	if errors.Is(err, scan.ErrSpanMatchLimit) {
		return nil, &apiError{statusLimit, err}
	}
	if err != nil {
		return nil, &apiError{statusScan, err}
	}
	slices.SortFunc(spans, func(a, b scan.Span) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End))
	})
	spans = slices.Compact(spans)
	if len(spans) > s.maxFindings {
		return nil, failure(statusLimit, "span count exceeds max_findings")
	}
	out := make([]textSpan, len(spans))
	for i, v := range spans {
		out[i] = textSpan{Start: v.Start, End: v.End}
	}
	// At most 100,000 pairs of offsets into a 64 MiB buffer.
	return json.Marshal(out)
}
