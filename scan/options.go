package scan

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/betterleaks/betterleaks/v2/fingerprint"
	"github.com/betterleaks/betterleaks/v2/internal/confidence"
	"github.com/betterleaks/betterleaks/v2/internal/contextwindow"
	"github.com/betterleaks/betterleaks/v2/regexp"
)

// Minimum confidence classifications accepted by a scanner.
const (
	ConfidenceAny    = ""
	ConfidenceLow    = "low"
	ConfidenceMedium = "medium"
	ConfidenceHigh   = "high"
)

type scannerOptions struct {
	regexEngine         regexp.Engine
	workers             int
	maxSpanMatches      int
	maxDecodeDepth      int
	matchContext        contextwindow.Spec
	minimumConfidence   string
	allowSignatures     []string
	ignoredFingerprints []fingerprint.Hash
	countCommits        bool
	fingerprintKey      []byte
	precompile          bool
	redact              uint
	redactMetadata      bool
	logger              *slog.Logger
}

// Option configures a Scanner during construction. Options are created by the
// With... functions in this package.
type Option struct {
	apply func(*scannerOptions) error
}

// WithRegexEngine selects the engine for detection regexes, path regexes, and
// finding filter helpers. The default is regexp.Stdlib. Engine is retained and
// must support concurrent use. Source prefilters are configured separately.
func WithRegexEngine(engine regexp.Engine) Option {
	return Option{apply: func(options *scannerOptions) error {
		if engine == nil {
			return errors.New("regex engine is required")
		}
		options.regexEngine = engine
		return nil
	}}
}

// WithFingerprintKey selects HMAC-SHA-256 for match fingerprints and ignore matching.
// The key must be non-empty and is copied when this option is created. Omit this
// option to use ordinary SHA-256. Rule and config hashes are unaffected.
// Changing the key invalidates existing keyed fingerprints and ignore entries.
func WithFingerprintKey(key []byte) Option {
	key = slices.Clone(key)
	return Option{apply: func(options *scannerOptions) error {
		if len(key) == 0 {
			return errors.New("fingerprint key must not be empty")
		}
		options.fingerprintKey = key
		return nil
	}}
}

// WithIgnoredFingerprints suppresses findings with an ignored primary secret
// and excludes ignored component matches, independent of rule, source, or location.
// Hashes identify exact Match.Value bytes, including non-secret component values.
// A primary is suppressed if a required component has no remaining matches.
// Ignored optional components are treated as absent. Filtering precedes validation
// and analysis and applies to Scan and ScanString.
// The hashes are copied; repeated options add to the ignored set. Their mode must
// match the scanner: HMAC requires WithFingerprintKey; plain SHA-256 requires no key.
func WithIgnoredFingerprints(hashes ...fingerprint.Hash) Option {
	hashes = slices.Clone(hashes)
	return Option{apply: func(options *scannerOptions) error {
		options.ignoredFingerprints = append(options.ignoredFingerprints, hashes...)
		return nil
	}}
}

// WithCommitCount makes Scan count the distinct Git commits whose patch
// fragments it scans, reported as ScanSummary.CommitsScanned. The count keeps
// one entry per commit until the scan ends, so it suits a scan of one
// repository. Without it, CommitsScanned stays zero.
func WithCommitCount() Option {
	return Option{apply: func(options *scannerOptions) error {
		options.countCommits = true
		return nil
	}}
}

// WithWorkers limits concurrent detection across all Scan and ScanString
// calls on the same Scanner. Workers start as needed; source I/O and result
// handlers do not occupy worker slots. Zero uses 4 * GOMAXPROCS at construction.
func WithWorkers(workers int) Option {
	return Option{apply: func(options *scannerOptions) error {
		if workers < 0 {
			return errors.New("workers must be non-negative")
		}
		options.workers = workers
		return nil
	}}
}

// WithMaxSpanMatches bounds regex matches examined per fragment during span
// collection, across rules, components, and decoding passes. Zero is unlimited.
func WithMaxSpanMatches(limit int) Option {
	return Option{apply: func(options *scannerOptions) error {
		if limit < 0 {
			return errors.New("maximum span matches must be non-negative")
		}
		options.maxSpanMatches = limit
		return nil
	}}
}

// WithMaxDecodeDepth limits recursive decoding passes. The default is zero,
// which scans only the original text.
func WithMaxDecodeDepth(depth int) Option {
	return Option{apply: func(options *scannerOptions) error {
		if depth < 0 {
			return errors.New("maximum decode depth must be non-negative")
		}
		options.maxDecodeDepth = depth
		return nil
	}}
}

// WithMatchContext configures the context captured around each finding using
// the same grammar as the CLI --match-context flag. The captured text is stored
// in Finding.Match.Context and available to local filter expressions as finding.context.
// By default, no surrounding context is retained.
func WithMatchContext(spec string) Option {
	return Option{apply: func(options *scannerOptions) error {
		parsed, err := contextwindow.Parse(spec)
		if err != nil {
			return fmt.Errorf("match context: %w", err)
		}
		options.matchContext = parsed
		return nil
	}}
}

// WithRedaction masks, at percent, every credential value reported from a
// fragment wherever it appears in the source text of that fragment's findings:
// each full match, line, and context. A finding's text can contain other
// findings' values. Values and captures are kept for validation; mask them with
// [report.Finding.RedactedCopy] at the same percent before output. Zero
// disables masking.
func WithRedaction(percent uint) Option {
	return Option{apply: func(options *scannerOptions) error {
		if percent > 100 {
			return fmt.Errorf("redaction percent %d exceeds 100", percent)
		}
		options.redact = percent
		return nil
	}}
}

// WithRedactedMetadata extends WithRedaction to shared source attributes and
// paths before findings from a fragment are delivered to the handler.
func WithRedactedMetadata() Option {
	return Option{apply: func(options *scannerOptions) error {
		options.redactMetadata = true
		return nil
	}}
}

// WithMinimumConfidence suppresses classified findings below confidence.
func WithMinimumConfidence(value string) Option {
	return Option{apply: func(options *scannerOptions) error {
		parsed, err := confidence.Parse(value)
		if err != nil {
			return err
		}
		options.minimumConfidence = parsed
		return nil
	}}
}

// WithAllowSignatures replaces the default betterleaks:allow and gitleaks:allow
// markers. Matching is a case-sensitive literal substring check on finding lines;
// markers need not appear inside comments. No signatures disables suppression.
// Empty strings are rejected by New. The slice is copied when the option is
// created; repeated options replace the list, with the last option taking effect.
func WithAllowSignatures(signatures ...string) Option {
	signatures = slices.Clone(signatures)
	return Option{apply: func(options *scannerOptions) error {
		for _, signature := range signatures {
			if signature == "" {
				return errors.New("allow signatures must not be empty")
			}
		}
		options.allowSignatures = signatures
		return nil
	}}
}

// WithLogger directs scanner diagnostics to logger. Scanners are silent
// unless a logger is supplied.
func WithLogger(logger *slog.Logger) Option {
	return Option{apply: func(options *scannerOptions) error {
		options.logger = logger
		return nil
	}}
}

// WithPrecompile compiles detection and path regexes during construction instead
// of on first use. Finding filters always compile during construction. Provider
// expressions are never compiled by the scanner.
func WithPrecompile() Option {
	return Option{apply: func(options *scannerOptions) error {
		options.precompile = true
		return nil
	}}
}
