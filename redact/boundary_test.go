package redact_test

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/redact"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/stretchr/testify/require"
)

func TestProtectedMultiline(t *testing.T) {
	cfg, err := config.Default()
	require.NoError(t, err)
	boundary, err := scan.NewChunkReader(cfg, 256<<10)
	require.NoError(t, err)
	r, err := redact.NewWithConfig(cfg, nil)
	require.NoError(t, err)
	s, err := scan.New(cfg, scan.WithRegexEngine(re2.RE2{}))
	require.NoError(t, err)

	// An orphan opener precedes more than the pending budget of ordinary text.
	// The real key then spans more than a normal fragment, including blank lines.
	key := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("sYNthEtiC0123456789\n\n", 7200) + "-----END PRIVATE KEY-----"
	before := "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("event completed.\n", 18000)
	pad := strings.Repeat("log message\n", 13000)
	input := before + key + "\n" + pad
	source := &sources.Reader{Content: iotest.OneByteReader(strings.NewReader(input)), ReadChunks: boundary}
	var out strings.Builder
	require.NoError(t, r.RedactSource(t.Context(), &out, source, 3))
	require.Equal(t, before+"[REDACTED]\n"+pad, out.String())

	want := s.ScanString(input)
	require.Len(t, want, 1)
	source.Content = strings.NewReader(input)
	var got []report.Finding
	summary, err := s.Scan(t.Context(), source, func(f report.Finding) error { got = append(got, f); return nil })
	require.NoError(t, err)
	require.EqualValues(t, len(input), summary.BytesInspected)
	require.Len(t, got, 1)
	require.Equal(t, want[0].Location, got[0].Location)
	require.Equal(t, key, got[0].Match.Value)
}

func TestProtectedStreamFailure(t *testing.T) {
	cfg := &config.Config{Rules: []config.Rule{{ID: "message", Regex: `(?s)OPEN(.*?)CLOSE`}}}
	b, err := scan.NewChunkReader(cfg, 128)
	require.NoError(t, err)
	r, err := redact.NewWithConfig(cfg, nil)
	require.NoError(t, err)
	broken := errors.New("input failed")
	open := "OPEN\n" + strings.Repeat("sensitive\n", 30)
	for _, tc := range []struct {
		r     io.Reader
		cause error
	}{
		{strings.NewReader(open), nil},
		{io.MultiReader(strings.NewReader(open[:100]), iotest.ErrReader(broken)), broken},
	} {
		var out strings.Builder
		err = r.RedactSource(t.Context(), &out, &sources.Reader{Content: tc.r, ReadChunks: b}, 2)
		if tc.cause == nil {
			require.ErrorIs(t, err, sources.ErrNoSafeBoundary)
		} else {
			require.ErrorIs(t, err, tc.cause)
		}
		require.Empty(t, out.String())
	}
	for _, n := range []int{127, 128, 129} {
		var out strings.Builder
		in := "OPEN" + strings.Repeat("x", n-4)
		err = r.RedactSource(t.Context(), &out, &sources.Reader{Content: strings.NewReader(in), ReadChunks: b}, 1)
		if n > 128 {
			require.Error(t, err)
			require.Empty(t, out.String())
		} else {
			require.NoError(t, err)
			require.Equal(t, in, out.String())
		}
	}
}

func TestProtectedSingleLine(t *testing.T) {
	cfg := &config.Config{Rules: []config.Rule{{ID: "identifier", Regex: `TAG=(λ{12})`, ValueGroup: 1}, {ID: "absolute", Regex: `\AFAKE`}}}
	boundary, err := scan.NewChunkReader(cfg, 128)
	require.NoError(t, err)
	s, err := scan.New(cfg)
	require.NoError(t, err)
	r, err := redact.NewWithConfig(cfg, nil)
	require.NoError(t, err)
	for split := 0; split < 28; split++ {
		start := strings.Repeat("x", 90-split)
		token := strings.Repeat("λ", 12)
		input := start + "TAG=" + token + strings.Repeat("FAKE", 200)
		source := &sources.Reader{Content: strings.NewReader(input), ReadChunks: boundary}
		var dst strings.Builder
		require.NoError(t, r.RedactSource(t.Context(), &dst, source, 2))
		require.Equal(t, start+"TAG=[REDACTED]"+strings.Repeat("FAKE", 200), dst.String())
		source.Content = strings.NewReader(input)
		var hits []report.Location
		_, err = s.Scan(t.Context(), source, func(f report.Finding) error { hits = append(hits, f.Location); return nil })
		require.NoError(t, err)
		require.Equal(t, []report.Location{s.ScanString(input)[0].Location}, hits)
	}
}

func BenchmarkStreamBoundaries(b *testing.B) {
	cfg, err := config.Default()
	if err != nil {
		b.Fatal(err)
	}
	r, err := redact.NewWithConfig(cfg, nil)
	if err != nil {
		b.Fatal(err)
	}
	input := strings.Repeat("INFO request completed method=GET status=200 elapsed_ms=12\n", 1<<17)
	for name, limit := range map[string]int{"ordinary": 0, "protected": 16 << 20} {
		b.Run(name, func(b *testing.B) {
			read, err := scan.NewChunkReader(cfg, limit)
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(len(input)))
			b.ReportAllocs()
			for b.Loop() {
				source := &sources.Reader{Content: strings.NewReader(input), ReadChunks: read}
				if err := r.RedactSource(b.Context(), io.Discard, source, 0); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
