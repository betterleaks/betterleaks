// Package redact replaces secret values detected by Betterleaks in text.
//
// Redactors are silent by default, use Go's standard-library regex engine
// unless configured with [WithRegexEngine], compile regexes lazily unless
// [WithPrecompile] is supplied, and are safe for concurrent use.
package redact

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"runtime"
	"strconv"
	"strings"

	"github.com/betterleaks/betterleaks/v2/config"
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
	maxSpanMatches    int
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

// WithMaxSpanMatches bounds matches examined per fragment during span
// collection, across rules, components, decoding passes, and repeated
// occurrences of detected values. Zero is unlimited.
func WithMaxSpanMatches(limit int) Option {
	return Option{apply: func(o *options) error {
		if limit < 0 {
			return errors.New("maximum span matches must be non-negative")
		}
		o.maxSpanMatches = limit
		return nil
	}}
}

// WithMaxDecodeDepth limits recursive decoding passes. The default is five.
// Zero disables decoding. Redaction replaces any encoded segment containing a secret.
func WithMaxDecodeDepth(depth int) Option {
	return Option{apply: func(o *options) error {
		if depth < 0 {
			return errors.New("maximum decode depth must be non-negative")
		}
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
	scanner        *scan.Scanner
	skip           sources.PrefilterFunc
	replacement    string
	numbered       bool
	workers        int
	maxSpanMatches int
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
		scan.WithMaxSpanMatches(settings.maxSpanMatches),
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
		scanner:        s,
		skip:           skip,
		replacement:    settings.replacement,
		numbered:       strings.Contains(settings.replacement, "{n}"),
		workers:        workers,
		maxSpanMatches: settings.maxSpanMatches,
	}, nil
}

// String redacts one complete message, including multiline matches and
// literal repetitions of detected values within the message.
// Unchanged messages are returned without copying their bytes.
func (r *Redactor) String(src string) (string, error) {
	return r.Fragment(context.Background(), sources.Fragment{Raw: src})
}

// Bytes redacts one complete byte slice, including multiline matches and
// literal repetitions of detected values within the slice.
// An unchanged slice is returned directly and aliases src.
func (r *Redactor) Bytes(src []byte) ([]byte, error) {
	matches, err := r.detectSpans(context.Background(), sources.Fragment{Raw: string(src)})
	if err != nil {
		return nil, err
	}
	if len(matches.spans) == 0 {
		return src, nil
	}
	labels := r.newLabels()
	out := make([]byte, 0, len(src))
	last := 0
	for i, span := range matches.spans {
		out = append(out, src[last:span.Start]...)
		out = append(out, r.label(matches.keys, i, labels)...)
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
	if len(matches.spans) == 0 {
		return f.Raw, nil
	}
	return r.render(f.Raw, matches, r.newLabels()), nil
}

type labelTable map[[sha256.Size]byte]string

func (r *Redactor) render(raw string, matches redaction, labels labelTable) string {
	if len(matches.spans) == 0 {
		return raw
	}
	var out strings.Builder
	out.Grow(len(raw))
	// strings.Builder writes always succeed.
	_ = r.renderTo(&out, raw, matches, labels)
	return out.String()
}

// WriteFragment detects a complete message before writing the redacted text.
// A writer error stops rendering immediately and may leave a prefix in dst.
func (r *Redactor) WriteFragment(ctx context.Context, dst io.Writer, f sources.Fragment) error {
	if dst == nil {
		return errors.New("redact: destination writer is nil")
	}
	matches, err := r.detectSpans(ctx, f)
	if err != nil {
		return err
	}
	return r.renderTo(dst, f.Raw, matches, r.newLabels())
}

func (r *Redactor) renderTo(dst io.Writer, raw string, matches redaction, labels labelTable) error {
	last := 0
	for i, span := range matches.spans {
		if err := writeText(dst, raw[last:span.Start]); err != nil {
			return err
		}
		if err := writeText(dst, r.label(matches.keys, i, labels)); err != nil {
			return err
		}
		last = span.End
	}
	return writeText(dst, raw[last:])
}

func (r *Redactor) newLabels() labelTable {
	if r.numbered {
		return make(labelTable)
	}
	return nil
}

func (r *Redactor) label(keys [][sha256.Size]byte, i int, labels labelTable) string {
	if labels == nil {
		return r.replacement
	}
	if label, ok := labels[keys[i]]; ok {
		return label
	}
	label := strings.ReplaceAll(r.replacement, "{n}", strconv.Itoa(len(labels)+1))
	labels[keys[i]] = label
	return label
}

type redaction struct {
	spans []scan.Span
	keys  [][sha256.Size]byte // parallel to spans when Redactor.numbered is true
}

func (r *Redactor) detectSpans(ctx context.Context, f sources.Fragment) (redaction, error) {
	if r == nil || r.scanner == nil {
		return redaction{}, errors.New("redactor must be constructed with New")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return redaction{}, err
	}
	if r.skip != nil && r.skip(f.Attributes) {
		return redaction{}, nil
	}
	remaining := -1
	scanCtx := ctx
	if r.maxSpanMatches > 0 {
		remaining = r.maxSpanMatches
		scanCtx = limits.WithSpanBudget(ctx, &remaining)
	}
	matches, err := r.scanner.ScanSpanValues(scanCtx, f)
	if err != nil || len(matches) == 0 {
		return redaction{}, err
	}
	detected := mergeSpanValues(f.Raw, matches)
	needles := collectRepeatNeedles(f.Raw, matches, detected)
	repeats, err := findRepeatSpans(f.Raw, detected, needles, remaining)
	if err != nil {
		return redaction{}, err
	}
	final := detected
	if len(repeats) > 0 {
		final = mergeSpanValues(f.Raw, append(detected, repeats...))
	}
	spans := make([]scan.Span, len(final))
	var keys [][sha256.Size]byte
	if r.numbered {
		keys = make([][sha256.Size]byte, len(final))
	}
	for i, m := range final {
		spans[i] = m.Span
		if r.numbered {
			keys[i] = hashValue(m.Value)
		}
	}
	return redaction{spans: spans, keys: keys}, nil
}

func hashValue(s string) [sha256.Size]byte {
	var buf [256]byte
	if len(s) <= len(buf) {
		return sha256.Sum256(buf[:copy(buf[:], s)])
	}
	return sha256.Sum256([]byte(s))
}
