// Package redact replaces secret values detected by Betterleaks in text.
//
// Redactors are silent by default, use Go's standard-library regex engine
// unless configured with [WithRegexEngine], compile regexes lazily unless
// [WithPrecompile] is supplied, and are safe for concurrent use.
package redact

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"runtime"
	"slices"
	"strings"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/prefilter"
)

// DefaultReplacement replaces each detected secret value unless overridden with
// [WithReplacement].
const DefaultReplacement = "[REDACTED]"

type options struct {
	cfg               *config.Config
	hasConfig         bool
	regexEngine       regexp.Engine
	workers           int
	replacement       string
	minimumConfidence string
	precompile        bool
	logger            *slog.Logger
}

// Option configures a [Redactor] during construction.
type Option struct {
	apply func(*options) error
}

// WithConfig snapshots cfg instead of loading the embedded default rules.
func WithConfig(cfg *config.Config) Option {
	return Option{apply: func(o *options) error {
		if cfg == nil {
			return errors.New("config is required")
		}
		o.cfg = cfg
		o.hasConfig = true
		return nil
	}}
}

// WithRegexEngine selects the engine for detection regexes, path regexes,
// finding filters, and source prefilters. The default is [regexp.Stdlib].
// Engine is retained and must support concurrent use.
func WithRegexEngine(engine regexp.Engine) Option {
	return Option{apply: func(o *options) error {
		if engine == nil {
			return errors.New("regex engine is required")
		}
		o.regexEngine = engine
		return nil
	}}
}

// WithWorkers limits concurrent detection and streaming workers.
// Zero uses runtime.GOMAXPROCS(0) at construction.
func WithWorkers(workers int) Option {
	return Option{apply: func(o *options) error {
		if workers < 0 {
			return errors.New("workers must be non-negative")
		}
		o.workers = workers
		return nil
	}}
}

// WithReplacement sets the string substituted for each detected secret span.
// An empty string removes detected values. The default is [DefaultReplacement].
func WithReplacement(replacement string) Option {
	return Option{apply: func(o *options) error {
		o.replacement = replacement
		return nil
	}}
}

// WithMinimumConfidence suppresses classified matches below confidence
// (for example, [scan.ConfidenceMedium] or [scan.ConfidenceHigh]).
func WithMinimumConfidence(value string) Option {
	return Option{apply: func(o *options) error {
		o.minimumConfidence = value
		return nil
	}}
}

// WithPrecompile compiles detection and path regexes during construction
// instead of on first use.
func WithPrecompile() Option {
	return Option{apply: func(o *options) error {
		o.precompile = true
		return nil
	}}
}

// WithLogger directs diagnostics to logger. Redactors are silent by default.
func WithLogger(logger *slog.Logger) Option {
	return Option{apply: func(o *options) error {
		o.logger = logger
		return nil
	}}
}

// Redactor replaces detected secret values in text and streams. It is safe for
// concurrent use. Its zero value is not usable; construct one with [New].
type Redactor struct {
	scanner     *scan.Scanner
	skip        sources.PrefilterFunc
	replacement string
	workers     int
}

// New creates a Redactor using the embedded Betterleaks rules and Go's
// standard-library regex engine unless overridden by options. Input-controlled
// allow markers (betterleaks:allow, gitleaks:allow) are ignored.
func New(opts ...Option) (*Redactor, error) {
	settings := options{replacement: DefaultReplacement}
	for _, opt := range opts {
		if opt.apply == nil {
			return nil, errors.New("redact option is invalid")
		}
		if err := opt.apply(&settings); err != nil {
			return nil, err
		}
	}
	cfg := settings.cfg
	if !settings.hasConfig {
		var err error
		cfg, err = config.Default(config.WithLogger(settings.logger))
		if err != nil {
			return nil, err
		}
	}
	workers := settings.workers
	if workers == 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	scanOpts := []scan.Option{
		scan.WithWorkers(workers),
		scan.WithAllowSignatures(),
		scan.WithMinimumConfidence(settings.minimumConfidence),
		scan.WithLogger(settings.logger),
	}
	if settings.regexEngine != nil {
		scanOpts = append(scanOpts, scan.WithRegexEngine(settings.regexEngine))
	}
	if settings.precompile {
		scanOpts = append(scanOpts, scan.WithPrecompile())
	}
	s, err := scan.New(cfg, scanOpts...)
	if err != nil {
		return nil, err
	}
	skip, err := prefilter.Compile(cfg.PrefilterExpr, prefilter.Options{
		RegexEngine: settings.regexEngine,
		Logger:      settings.logger,
	})
	if err != nil {
		return nil, err
	}
	return &Redactor{
		scanner:     s,
		skip:        skip,
		replacement: settings.replacement,
		workers:     workers,
	}, nil
}

// String redacts one complete message, including multiline matches.
// Unchanged messages are returned without copying their bytes.
func (r *Redactor) String(src string) (string, error) {
	return r.Fragment(context.Background(), sources.Fragment{Raw: src})
}

// Bytes redacts one complete byte slice, including multiline matches.
// An unchanged slice is returned directly and aliases src.
func (r *Redactor) Bytes(src []byte) ([]byte, error) {
	spans, err := r.detectSpans(context.Background(), sources.Fragment{Raw: string(src)})
	if err != nil {
		return nil, err
	}
	if len(spans) == 0 {
		return src, nil
	}
	out := make([]byte, 0, len(src))
	last := 0
	for _, span := range spans {
		out = append(out, src[last:span.Start]...)
		out = append(out, r.replacement...)
		last = span.End
	}
	return append(out, src[last:]...), nil
}

// Fragment redacts one complete message with source attributes such as path.
// A source excluded by the configured prefilter passes through unchanged.
func (r *Redactor) Fragment(ctx context.Context, f sources.Fragment) (string, error) {
	spans, err := r.detectSpans(ctx, f)
	if err != nil {
		return "", err
	}
	if len(spans) == 0 {
		return f.Raw, nil
	}
	var out strings.Builder
	out.Grow(len(f.Raw))
	last := 0
	for _, span := range spans {
		out.WriteString(f.Raw[last:span.Start])
		out.WriteString(r.replacement)
		last = span.End
	}
	out.WriteString(f.Raw[last:])
	return out.String(), nil
}

func (r *Redactor) detectSpans(ctx context.Context, f sources.Fragment) ([]scan.Span, error) {
	if r == nil || r.scanner == nil {
		return nil, errors.New("redactor must be constructed with New")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.skip != nil && r.skip(f.Attributes) {
		return nil, nil
	}
	spans, err := r.scanner.ScanSpans(ctx, f)
	if err != nil || len(spans) == 0 {
		return nil, err
	}
	slices.SortFunc(spans, func(a, b scan.Span) int { return cmp.Compare(a.Start, b.Start) })
	merged := spans[:1]
	for _, span := range spans[1:] {
		if last := &merged[len(merged)-1]; span.Start < last.End {
			last.End = max(last.End, span.End)
		} else {
			merged = append(merged, span)
		}
	}
	return merged, nil
}
