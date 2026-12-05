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
	"strconv"
	"strings"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/fingerprint"
	"github.com/betterleaks/betterleaks/v2/internal/limits"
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
	maxDecodeDepth    int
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
// Each {n} expands to the value's number in first-appearance order, starting
// at 1 for each message or stream. Other text is literal.
// An empty string removes detected values. The default is [DefaultReplacement].
func WithReplacement(replacement string) Option {
	return Option{apply: func(o *options) error {
		o.replacement = replacement
		return nil
	}}
}

// WithMaxDecodeDepth limits recursive decoding passes. The default is five.
// Zero disables decoding. Redaction replaces any encoded segment containing a secret.
func WithMaxDecodeDepth(depth int) Option {
	return Option{apply: func(o *options) error {
		o.maxDecodeDepth = depth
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
	numbered    bool
	workers     int
}

// New creates a Redactor using the embedded Betterleaks rules and Go's
// standard-library regex engine unless overridden by options. Input-controlled
// allow markers (betterleaks:allow, gitleaks:allow) are ignored.
func New(opts ...Option) (*Redactor, error) {
	settings := options{replacement: DefaultReplacement, maxDecodeDepth: limits.DefaultDecodeDepth}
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
		scan.WithMaxDecodeDepth(settings.maxDecodeDepth),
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
		numbered:    strings.Contains(settings.replacement, "{n}"),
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
	raw := string(src)
	matches, err := r.detectSpans(context.Background(), sources.Fragment{Raw: raw})
	if err != nil {
		return nil, err
	}
	if len(matches.spans) == 0 {
		return src, nil
	}
	labels := r.newLabels()
	out := make([]byte, 0, len(src))
	last := 0
	for _, span := range matches.spans {
		out = append(out, src[last:span.Start]...)
		out = append(out, r.label(raw, span, matches.decoded, labels)...)
		last = span.End
	}
	return append(out, src[last:]...), nil
}

// Fragment redacts one complete message with source attributes such as path.
// A source excluded by the configured prefilter passes through unchanged.
func (r *Redactor) Fragment(ctx context.Context, f sources.Fragment) (string, error) {
	matches, err := r.detectSpans(ctx, f)
	if err != nil {
		return "", err
	}
	return r.render(f.Raw, matches, r.newLabels()), nil
}

func (r *Redactor) render(raw string, matches redactionSpans, labels map[fingerprint.Hash]string) string {
	if len(matches.spans) == 0 {
		return raw
	}
	var out strings.Builder
	out.Grow(len(raw))
	last := 0
	for _, span := range matches.spans {
		out.WriteString(raw[last:span.Start])
		out.WriteString(r.label(raw, span, matches.decoded, labels))
		last = span.End
	}
	out.WriteString(raw[last:])
	return out.String()
}

func (r *Redactor) newLabels() map[fingerprint.Hash]string {
	if r.numbered {
		return make(map[fingerprint.Hash]string)
	}
	return nil
}

func (r *Redactor) label(raw string, span scan.Span, decoded map[scan.Span]string, labels map[fingerprint.Hash]string) string {
	if labels == nil {
		return r.replacement
	}
	value := decoded[span]
	if value == "" {
		value = raw[span.Start:span.End]
	}
	key := fingerprint.Sum([]byte(value))
	if label, ok := labels[key]; ok {
		return label
	}
	label := strings.ReplaceAll(r.replacement, "{n}", strconv.Itoa(len(labels)+1))
	labels[key] = label
	return label
}

type redactionSpans struct {
	spans   []scan.Span
	decoded map[scan.Span]string
}

func (r *Redactor) detectSpans(ctx context.Context, f sources.Fragment) (redactionSpans, error) {
	var matches redactionSpans
	if r == nil || r.scanner == nil {
		return matches, errors.New("redactor must be constructed with New")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return matches, err
	}
	if r.skip != nil && r.skip(f.Attributes) {
		return matches, nil
	}
	var visit func(scan.Span, string)
	if r.numbered {
		// Decoded captures live only until this fragment is written. The
		// stream-wide label table retains only digests and rendered labels.
		decoded := make(map[scan.Span]string)
		matches.decoded = decoded
		visit = func(span scan.Span, value string) {
			if value == f.Raw[span.Start:span.End] {
				return // Plaintext identities can be read directly from the output span.
			}
			if previous, ok := decoded[span]; ok && previous != value {
				// An indivisible segment with several distinct captures uses
				// its original bytes as the identity.
				value = ""
			}
			decoded[span] = value
		}
	}
	spans, err := r.scanner.ScanSpansWithValues(ctx, f, visit)
	if err != nil || len(spans) == 0 {
		return redactionSpans{}, err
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
	matches.spans = merged
	return matches, nil
}
