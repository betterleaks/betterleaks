//go:build cgo && betterleaks_ffi

package main

import (
	"context"
	"errors"

	"github.com/betterleaks/betterleaks/v2/internal/limits"
	"github.com/betterleaks/betterleaks/v2/redact"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
)

const maxRedactionMatches = 100_000

type nativeRedactor struct {
	redactor      *redact.Redactor
	maxInputBytes int
}

var redactors = make(registry[*nativeRedactor])

func newRedactor(data []byte) (*nativeRedactor, error) {
	options := struct {
		engineOptions
		Replacement       string `json:"replacement"`
		MinimumConfidence string `json:"minimum_confidence"`
	}{engineOptions: engineOptions{MaxInputBytes: defaultInputBytes, MaxDecodeDepth: limits.DefaultDecodeDepth}, Replacement: redact.DefaultReplacement}
	if len(data) != 0 {
		if err := decodeObject(data, &options); err != nil {
			return nil, &apiError{statusInvalid, err}
		}
	}
	cfg, err := options.loadConfig()
	if err != nil {
		return nil, err
	}
	r, err := redact.New(redact.WithConfig(cfg), redact.WithRegexEngine(re2.RE2{}), redact.WithPrecompile(),
		redact.WithMaxSpanMatches(maxRedactionMatches), redact.WithWorkers(options.Workers), redact.WithReplacement(options.Replacement),
		redact.WithMaxDecodeDepth(options.MaxDecodeDepth), redact.WithMinimumConfidence(options.MinimumConfidence))
	if err != nil {
		return nil, &apiError{statusConfig, err}
	}
	return &nativeRedactor{r, options.MaxInputBytes}, nil
}

// Stop large replacements from expanding a short message into an oversized allocation.
type limitedText []byte

func (b *limitedText) WriteString(s string) (int, error) {
	if len(s) > maxResultBytes-len(*b) {
		return 0, failure(statusLimit, "redacted text exceeds 64 MiB")
	}
	*b = append(*b, s...)
	return len(s), nil
}
func (b *limitedText) Write(data []byte) (int, error) { return b.WriteString(string(data)) }

func (r *nativeRedactor) inputLimit() int { return r.maxInputBytes }

func (r *nativeRedactor) process(input, attrs []byte) ([]byte, error) {
	attributes, err := textAttributes(input, attrs, r.maxInputBytes)
	if err != nil {
		return nil, err
	}
	var out limitedText
	err = r.redactor.WriteFragment(context.Background(), &out, sources.Fragment{Raw: string(input), Attributes: attributes})
	if err != nil {
		if errors.Is(err, scan.ErrSpanMatchLimit) {
			return nil, &apiError{statusLimit, err}
		}
		var api *apiError
		if errors.As(err, &api) {
			return nil, api
		}
		return nil, &apiError{statusScan, err}
	}
	return out, nil
}
