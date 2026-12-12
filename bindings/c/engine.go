//go:build cgo && betterleaks_ffi

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/analyze"
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/fingerprint"
	"github.com/betterleaks/betterleaks/v2/pipeline"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/filesystem"
	"github.com/betterleaks/betterleaks/v2/sources/prefilter"
	"github.com/betterleaks/betterleaks/v2/version"
)

const (
	abiVersion        = 1
	statusInvalid     = 1
	statusConfig      = 2
	statusScan        = 3
	statusLimit       = 4
	statusInternal    = 5
	statusCancelled   = 6
	maxOptionsBytes   = 8 << 20
	maxAttributeBytes = 1 << 20
	maxInputBytes     = 64 << 20
	maxResultBytes    = 64 << 20
	maxWorkers        = 1024 // The scanner sizes per-call result queues from this value.
	defaultInputBytes = 8 << 20
	defaultFindings   = 10_000
)

type apiError struct {
	status int32
	err    error
}

func (e *apiError) Error() string { return e.err.Error() }
func (e *apiError) Unwrap() error { return e.err }

func failure(status int32, message string) error {
	return &apiError{status: status, err: errors.New(message)}
}

type engineOptions struct {
	ConfigTOML     *string `json:"config_toml"`
	ConfigPath     string  `json:"config_path"`
	Workers        int     `json:"workers"`
	MaxDecodeDepth int     `json:"max_decode_depth"`
	MaxInputBytes  int     `json:"max_input_bytes"`
}

type scannerOptions struct {
	engineOptions
	MinimumConfidence   string   `json:"minimum_confidence"`
	MatchContext        string   `json:"match_context"`
	AllowSignatures     []string `json:"allow_signatures"`
	IgnoredFingerprints []string `json:"ignored_fingerprints"`
	FingerprintKey      *string  `json:"fingerprint_key"`
	Validate            bool     `json:"validate"`
	Analyze             bool     `json:"analyze"`
	Redact              bool     `json:"redact"`
	MaxFindings         int      `json:"max_findings"`
}

type nativeScanner struct {
	scanner       *scan.Scanner // Span scans use discovery only.
	runner        *pipeline.Pipeline
	prefilter     sources.PrefilterFunc
	configHash    string
	maxInputBytes int
	maxFindings   int
	mask          uint
}

var scanners = make(registry[*nativeScanner])

func decodeObject(data []byte, value any) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' || !utf8.Valid(data) {
		return errors.New("expected a UTF-8 JSON object")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected data after JSON object")
	}
	return nil
}

func (options engineOptions) loadConfig() (*config.Config, error) {
	if options.MaxInputBytes < 1 || options.MaxInputBytes > maxInputBytes {
		return nil, failure(statusInvalid, "max_input_bytes must be between 1 and 67108864")
	}
	if options.Workers < 0 || options.Workers > maxWorkers {
		return nil, failure(statusInvalid, "workers must be between 0 and 1024")
	}
	if options.MaxDecodeDepth < 0 {
		return nil, failure(statusInvalid, "max_decode_depth must be non-negative")
	}
	var cfg *config.Config
	var err error
	switch {
	case options.ConfigTOML != nil:
		cfg, err = config.ParseTOMLString(*options.ConfigTOML, options.ConfigPath)
	case options.ConfigPath != "":
		cfg, err = config.LoadFile(options.ConfigPath)
	default:
		cfg, err = config.Default()
	}
	if err != nil {
		return nil, &apiError{statusConfig, err}
	}
	return cfg, nil
}

func newScanner(data []byte) (*nativeScanner, error) {
	options := scannerOptions{engineOptions: engineOptions{MaxInputBytes: defaultInputBytes}, MaxFindings: defaultFindings}
	if len(data) > 0 {
		if err := decodeObject(data, &options); err != nil {
			return nil, &apiError{statusInvalid, fmt.Errorf("scanner options: %w", err)}
		}
	}
	if options.MaxFindings < 1 || options.MaxFindings > 100_000 {
		return nil, failure(statusInvalid, "max_findings must be between 1 and 100000")
	}
	cfg, err := options.loadConfig()
	if err != nil {
		return nil, err
	}
	var mask uint
	if options.Redact {
		mask = 100
	}
	engine := re2.RE2{}
	skip, err := prefilter.Compile(cfg.PrefilterExpr, prefilter.Options{RegexEngine: engine})
	if err != nil {
		return nil, &apiError{statusConfig, err}
	}
	opts := []scan.Option{
		scan.WithRegexEngine(engine), scan.WithPrecompile(), scan.WithWorkers(options.Workers),
		scan.WithMaxSpanMatches(maxRedactionMatches), scan.WithMaxDecodeDepth(options.MaxDecodeDepth), scan.WithRedaction(mask), scan.WithRedactedMetadata(),
		scan.WithMinimumConfidence(options.MinimumConfidence),
	}
	if options.MatchContext != "" {
		opts = append(opts, scan.WithMatchContext(options.MatchContext))
	}
	// An explicit empty list disables the default inline markers.
	if options.AllowSignatures != nil {
		opts = append(opts, scan.WithAllowSignatures(options.AllowSignatures...))
	}
	if options.FingerprintKey != nil {
		key, err := base64.StdEncoding.Strict().DecodeString(*options.FingerprintKey)
		if err != nil || len(key) == 0 {
			return nil, failure(statusInvalid, "fingerprint_key must encode a nonempty key in base64")
		}
		opts = append(opts, scan.WithFingerprintKey(key))
	}
	if len(options.IgnoredFingerprints) > 0 {
		hashes := make([]fingerprint.Hash, len(options.IgnoredFingerprints))
		for i, value := range options.IgnoredFingerprints {
			hash, err := fingerprint.Parse(value)
			if err != nil {
				return nil, &apiError{statusInvalid, fmt.Errorf("invalid ignored_fingerprints entry at index %d", i)}
			}
			hashes[i] = hash
		}
		opts = append(opts, scan.WithIgnoredFingerprints(hashes...))
	}
	scanner, err := scan.New(cfg, opts...)
	if err != nil {
		return nil, &apiError{statusConfig, err}
	}
	var analyzer *analyze.Analyzer
	var pipelineOptions []pipeline.Option
	if options.Validate || options.Analyze {
		analyzer, err = analyze.New(cfg, analyze.WithRegexEngine(engine), analyze.WithPrecompile())
		if err != nil {
			return nil, &apiError{statusConfig, err}
		}
		if !options.Analyze {
			pipelineOptions = append(pipelineOptions, pipeline.WithValidationOnly())
		}
	}
	runner, err := pipeline.New(scanner, analyzer, pipelineOptions...)
	if err != nil {
		return nil, &apiError{statusConfig, err}
	}
	return &nativeScanner{
		scanner: scanner, runner: runner, prefilter: skip, configHash: cfg.Hash(),
		maxInputBytes: options.MaxInputBytes, maxFindings: options.MaxFindings, mask: mask,
	}, nil
}

type scanSummary struct {
	Warnings       uint64           `json:"warnings,omitempty"`
	BytesInspected uint64           `json:"bytes_inspected"`
	SourceSummary  *sources.Summary `json:"source_summary,omitempty"`
	Findings       int              `json:"findings"`
}

type scanResponse struct {
	SchemaVersion int              `json:"schema_version"`
	EngineVersion string           `json:"engine_version"`
	ConfigHash    string           `json:"config_hash"`
	Findings      []report.Finding `json:"findings"`
	Summary       scanSummary      `json:"summary"`
}

func textAttributes(input, attributeJSON []byte, limit int) (map[string]string, error) {
	if len(input) > limit {
		return nil, failure(statusLimit, "input exceeds max_input_bytes")
	}
	if !utf8.Valid(input) {
		return nil, failure(statusInvalid, "input must be valid UTF-8")
	}
	attributes := map[string]string{}
	if len(attributeJSON) > 0 {
		if err := decodeObject(attributeJSON, &attributes); err != nil {
			return nil, &apiError{statusInvalid, fmt.Errorf("source attributes: %w", err)}
		}
	}
	return attributes, nil
}

func (s *nativeScanner) inputLimit() int { return s.maxInputBytes }

func (s *nativeScanner) process(input, attributeJSON []byte) ([]byte, error) {
	attributes, err := textAttributes(input, attributeJSON, s.maxInputBytes)
	if err != nil {
		return nil, err
	}
	return s.scanSource(&sources.Reader{
		Content: bytes.NewReader(input), Attributes: attributes, Prefilter: s.prefilter,
	})
}

func (s *nativeScanner) scanFile(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, &apiError{statusScan, err}
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, &apiError{statusScan, err}
	}
	if !info.Mode().IsRegular() {
		return nil, failure(statusInvalid, "scan_file requires a regular file")
	}
	if info.Size() > int64(s.maxInputBytes) {
		return nil, failure(statusLimit, "file exceeds max_input_bytes")
	}
	// A regular file can grow after Stat. Check the extra byte before
	// returning a result so a truncated scan cannot look complete.
	reader := &io.LimitedReader{R: file, N: int64(s.maxInputBytes) + 1}
	result, err := s.scanSource(&filesystem.File{
		Content: reader, Path: path, Prefilter: s.prefilter, StrictArchives: true,
	})
	if reader.N == 0 {
		return nil, failure(statusLimit, "file exceeds max_input_bytes")
	}
	return result, err
}

func (s *nativeScanner) scanSource(source sources.Source) ([]byte, error) {
	response := scanResponse{
		SchemaVersion: abiVersion,
		EngineVersion: version.Version,
		ConfigHash:    s.configHash,
		Findings:      []report.Finding{},
	}
	summary, err := s.run(context.Background(), source, func(finding report.Finding) error {
		response.Findings = append(response.Findings, finding)
		return nil
	})
	if err != nil {
		return nil, err
	}
	response.Summary = summary
	if s.mask != 0 {
		for i := range response.Findings {
			response.Findings[i] = response.Findings[i].Clone()
		}
		report.RedactSourceMetadata(response.Findings, s.mask)
		for i := range response.Findings {
			response.Findings[i].Redact(s.mask)
		}
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		return nil, &apiError{statusInternal, err}
	}
	if len(encoded) > maxResultBytes {
		return nil, failure(statusLimit, "serialized results exceed 64 MiB")
	}
	return encoded, nil
}

func (s *nativeScanner) run(ctx context.Context, source sources.Source, handler scan.Handler) (scanSummary, error) {
	count := 0
	summary, err := s.runner.Scan(ctx, source, func(f report.Finding) error {
		if count == s.maxFindings {
			return failure(statusLimit, "scan exceeds max_findings")
		}
		count++
		return handler(f)
	})
	if err != nil {
		var api *apiError
		if errors.As(err, &api) {
			return scanSummary{}, api
		}
		return scanSummary{}, &apiError{statusScan, err}
	}
	var sourceSummary *sources.Summary
	if !summary.SourceSummary.Empty() {
		cloned := summary.SourceSummary.Clone()
		sourceSummary = &cloned
	}
	return scanSummary{
		BytesInspected: summary.BytesInspected,
		SourceSummary:  sourceSummary,
		Findings:       summary.EmittedFindings,
		Warnings:       0,
	}, nil
}
