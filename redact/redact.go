// Package redact replaces the secret values detected by Betterleaks in text.
package redact

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/prefilter"
)

// Redactor is safe for concurrent use. Its zero value is not usable.
type Redactor struct {
	scanner *scan.Scanner
	skip    sources.PrefilterFunc
}

// New uses the embedded Betterleaks rules and RE2.
func New() (*Redactor, error) {
	cfg, err := config.Default()
	if err != nil {
		return nil, err
	}
	return NewWithConfig(cfg, nil)
}

// NewWithConfig snapshots cfg. A nil engine selects RE2.
func NewWithConfig(cfg *config.Config, engine regexp.Engine) (*Redactor, error) {
	if engine == nil {
		engine = re2.RE2{}
	}
	s, err := scan.New(cfg, scan.WithRegexEngine(engine), scan.WithPrecompile())
	if err != nil {
		return nil, err
	}
	skip, err := prefilter.Compile(cfg.PrefilterExpr, prefilter.Options{RegexEngine: engine})
	if err != nil {
		return nil, err
	}
	return &Redactor{scanner: s, skip: skip}, nil
}

// String redacts one complete message, including multiline matches.
// Unchanged messages are returned without copying their bytes.
func (r *Redactor) String(src string) (string, error) {
	return r.Fragment(context.Background(), sources.Fragment{Raw: src})
}

// Fragment redacts one complete message with source attributes such as path.
// A source excluded by the configured prefilter passes through unchanged.
func (r *Redactor) Fragment(ctx context.Context, f sources.Fragment) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if r.skip != nil && r.skip(f.Attributes) {
		return f.Raw, nil
	}
	spans, err := r.scanner.ScanSpans(ctx, f)
	if err != nil {
		return "", err
	}
	if len(spans) == 0 {
		return f.Raw, nil
	}
	slices.SortFunc(spans, func(a, b scan.Span) int { return cmp.Compare(a.Start, b.Start) })
	var out strings.Builder
	last := 0
	for i := 0; i < len(spans); {
		span := spans[i]
		i++
		for i < len(spans) && spans[i].Start < span.End {
			span.End = max(span.End, spans[i].End)
			i++
		}
		out.WriteString(f.Raw[last:span.Start])
		out.WriteString("[REDACTED]")
		last = span.End
	}
	out.WriteString(f.Raw[last:])
	return out.String(), nil
}
