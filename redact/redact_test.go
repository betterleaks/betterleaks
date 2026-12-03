package redact_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/redact"
	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/stretchr/testify/require"
)

func TestCaptureSpans(t *testing.T) {
	cfg := &config.Config{
		PrefilterExpr: `attributes["path"] == "ignored.log"`,
		FilterExpr:    `finding.secret == "public"`,
		Rules: []config.Rule{
			{ID: "assignment", Regex: `(key)=(\w+)`, ValueGroup: 2, Keywords: []string{"key="}, FilterExpr: `finding.secret == "example"`},
			{ID: "left", Regex: `a(bcd)`, Specificity: 10},
			{ID: "right", Regex: `cdef`},
			{ID: "newline", Regex: "\nBEGIN[^!]*!\n"},
			{ID: "optional", Regex: `(absent)?optional`, ValueGroup: 1},
			{ID: "scoped", Path: `\.log$`, Regex: "SCOPED"},
		},
	}
	for _, engine := range []regexp.Engine{re2.RE2{}, regexp.Stdlib{}} {
		t.Run(engine.Version(), func(t *testing.T) {
			r, err := redact.NewWithConfig(cfg, engine)
			require.NoError(t, err)
			input := "\xffkey key=key key=example key=public abcdef\nBEGIN🦖\x00\nend!\noptional key=value gitleaks:allow SCOPED"
			want := "\xffkey key=[REDACTED] key=example key=public a[REDACTED]\n[REDACTED]\noptional key=[REDACTED] gitleaks:allow "
			got, err := r.String(input)
			require.NoError(t, err)
			require.Equal(t, want+"SCOPED", got)
			for path, expected := range map[string]string{"ignored.log": input, "application.log": want + "[REDACTED]"} {
				got, err = r.Fragment(t.Context(), sources.Fragment{Raw: input, Attributes: map[string]string{"path": path}})
				require.NoError(t, err)
				require.Equal(t, expected, got)
			}
		})
	}
}

func TestRequiredComponents(t *testing.T) {
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "key", Regex: `key=(\d+)`, Components: []config.Component{{RuleID: "part"}}},
		{ID: "part", Regex: `part=(\d+)`, SkipReport: true},
	}}
	r, err := redact.NewWithConfig(cfg, nil)
	require.NoError(t, err)
	for input, want := range map[string]string{
		"key=12": "key=12", "part=12": "part=12",
		"key=12" + strings.Repeat(" part=34", 120): "key=[REDACTED]" + strings.Repeat(" part=[REDACTED]", 120),
	} {
		got, err := r.String(input)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
}

func TestStream(t *testing.T) {
	r, err := redact.NewWithConfig(&config.Config{Rules: []config.Rule{{ID: "token", Regex: "TOKEN"}}}, nil)
	require.NoError(t, err)
	var input strings.Builder
	for i := range 100 {
		fmt.Fprintf(&input, "%03d TOKEN%s\n\n", i, strings.Repeat(".", 4200))
	}
	var dst strings.Builder
	err = r.RedactSource(t.Context(), &dst, &sources.Reader{Content: strings.NewReader(input.String())}, 4)
	require.NoError(t, err)
	require.Equal(t, strings.ReplaceAll(input.String(), "TOKEN", "[REDACTED]"), dst.String())

	broken := errors.New("reader failed")
	err = r.Redact(t.Context(), io.Discard, io.MultiReader(strings.NewReader("TOKEN\n\n"), iotest.ErrReader(broken)))
	require.ErrorIs(t, err, broken)
	err = r.RedactSource(t.Context(), shortWriter{}, &sources.Reader{Content: strings.NewReader(input.String())}, 3)
	require.ErrorIs(t, err, io.ErrShortWrite)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dst.Reset()
	err = r.RedactSource(ctx, &dst, &sources.Reader{Content: strings.NewReader(input.String())}, 3)
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, dst.String())
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, nil }

func TestFilterError(t *testing.T) {
	r, err := redact.NewWithConfig(&config.Config{Rules: []config.Rule{{ID: "token", Regex: "secret=([a-z]+)", FilterExpr: "int(finding.secret) > 1"}}}, nil)
	require.NoError(t, err)
	got, err := r.String("secret=sensitive")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "sensitive")
	require.Empty(t, got)
}

func BenchmarkString(b *testing.B) {
	r, err := redact.New()
	require.NoError(b, err)
	for _, tc := range []struct{ name, input string }{
		{"Small", "INFO served request in 3ms"},
		{"Clean", strings.Repeat("INFO served request in 3ms\n", 4096)},
		{"Tokens", strings.Repeat("GITHUB_TOKEN=ghp_aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5\n", 32)}, // betterleaks:allow (synthetic benchmark token)
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(int64(len(tc.input)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := r.String(tc.input); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
