package redact_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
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
	"github.com/betterleaks/betterleaks/v2/scan"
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
			r, err := redact.New(redact.WithConfig(cfg), redact.WithRegexEngine(engine))
			require.NoError(t, err)
			input := "\xffkey key=key key=example key=public abcdef\nBEGIN🦖\x00\nend!\noptional key=value gitleaks:allow SCOPED"
			want := "\xffkey key=[REDACTED] key=example key=public a[REDACTED]\n[REDACTED]\noptional key=[REDACTED] gitleaks:allow "
			got, err := r.String(input)
			require.NoError(t, err)
			require.Equal(t, want+"SCOPED", got)
			gotBytes, err := r.Bytes([]byte(input))
			require.NoError(t, err)
			require.Equal(t, want+"SCOPED", string(gotBytes))
			for path, expected := range map[string]string{"ignored.log": input, "application.log": want + "[REDACTED]"} {
				got, err = r.Fragment(t.Context(), sources.Fragment{Raw: input, Attributes: map[string]string{"path": path}})
				require.NoError(t, err)
				require.Equal(t, expected, got)
			}
		})
	}
}

func TestOptionsAndGuards(t *testing.T) {
	var zero redact.Redactor
	_, err := zero.String("x")
	require.Error(t, err)
	_, err = zero.Bytes([]byte("x"))
	require.Error(t, err)
	require.Error(t, zero.Redact(t.Context(), io.Discard, strings.NewReader("x")))

	_, err = redact.New(redact.Option{})
	require.Error(t, err)
	_, err = redact.New(redact.WithConfig(nil))
	require.Error(t, err)
	_, err = redact.New(redact.WithRegexEngine(nil))
	require.Error(t, err)
	_, err = redact.New(redact.WithWorkers(-1))
	require.Error(t, err)
	_, err = redact.New(redact.WithMaxDecodeDepth(-1))
	require.Error(t, err)
	_, err = redact.New(redact.WithMinimumConfidence("bogus"))
	require.Error(t, err)

	cfg := &config.Config{Rules: []config.Rule{
		{ID: "high", Regex: `HIGH`, Confidence: scan.ConfidenceHigh},
		{ID: "low", Regex: `LOW`, Confidence: scan.ConfidenceLow},
	}}
	r, err := redact.New(
		redact.WithConfig(cfg),
		redact.WithReplacement("***"),
		redact.WithMinimumConfidence(scan.ConfidenceHigh),
		redact.WithPrecompile(),
	)
	require.NoError(t, err)

	got, err := r.String("HIGH LOW")
	require.NoError(t, err)
	require.Equal(t, "*** LOW", got)

	clean := []byte("clean text")
	out, err := r.Bytes(clean)
	require.NoError(t, err)
	require.Equal(t, &clean[0], &out[0])

	require.Error(t, r.RedactSource(t.Context(), nil, &sources.Reader{Content: strings.NewReader("x")}))
	require.Error(t, r.RedactSource(t.Context(), io.Discard, nil))
}

func TestDecodedCaptureSpans(t *testing.T) {
	const value = "SENSITIVE-CREDENTIAL"
	const plain = "key=" + value
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	cfg := &config.Config{Rules: []config.Rule{{
		ID: "key", Regex: `key=(SENSITIVE-CREDENTIAL|PUBLIC-CREDENTIAL)`,
		FilterExpr: `finding.secret == "PUBLIC-CREDENTIAL"`,
	}}}
	r, err := redact.New(redact.WithConfig(cfg), redact.WithReplacement("***"))
	require.NoError(t, err)
	clean := b64("key=PUBLIC-CREDENTIAL")
	for _, tc := range []struct{ name, input, want string }{
		{"mixed", "é " + clean + " | " + b64(plain) + " | " + plain + "\r\n", "é " + clean + " | *** | key=***\r\n"},
		{"several hits in one blob", b64(plain + "\n" + plain), "***"},
		{"nested", "arg=" + b64(hex.EncodeToString([]byte(plain))), "arg=***"},
		{"encoded value only", "key=" + hex.EncodeToString([]byte(value)), "key=***"},
		{"partly encoded value", "key=SENS%49TIVE-CREDENTIAL!", "key=***!"},
		{"unicode", `key=SENS\u0049TIVE-CREDENTIAL!`, "key=***!"},
		{"decoded label, plain capture", "k%2565y=" + value + " " + value, "k%2565y=*** " + value},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := r.String(tc.input)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
	shallow, err := redact.New(redact.WithConfig(cfg), redact.WithMaxDecodeDepth(1))
	require.NoError(t, err)
	nested := b64(hex.EncodeToString([]byte(plain)))
	got, err := shallow.String(nested)
	require.NoError(t, err)
	require.Equal(t, nested, got)
}

func TestNumberedReplacements(t *testing.T) {
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "first", Regex: `key=(FIRST)`, Specificity: 10},
		{ID: "token", Regex: `key=([A-Z]+)`, FilterExpr: `finding.secret == "PUBLIC"`},
	}}
	r, err := redact.New(redact.WithConfig(cfg), redact.WithReplacement("<{n}/{n}>"))
	require.NoError(t, err)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	one := b64("payload key=FIRST key=FIRST")
	oneHex := hex.EncodeToString([]byte("payload key=FIRST"))
	both := b64("payload key=FIRST key=SECOND")
	input := strings.Join([]string{"key=PUBLIC", one, oneHex, "key=FI%52ST", "key=SECOND", "key=FIRST", both, both, "key=THIRD"}, " ")
	want := "key=PUBLIC <1/1> <1/1> key=<1/1> key=<2/2> key=<1/1> <3/3> <3/3> key=<4/4>"
	got, err := r.String(input)
	require.NoError(t, err)
	require.Equal(t, want, got)
	gotBytes, err := r.Bytes([]byte(input))
	require.NoError(t, err)
	require.Equal(t, want, string(gotBytes))

	// A reusable Redactor starts a fresh table for each independent call,
	// including streams processed concurrently.
	for _, value := range []string{"FIRST", "SECOND", "THIRD"} {
		t.Run(value, func(t *testing.T) {
			t.Parallel()
			var dst strings.Builder
			err := r.Redact(t.Context(), &dst, strings.NewReader("key="+value))
			require.NoError(t, err)
			require.Equal(t, "key=<1/1>", dst.String())
		})
	}
}

func TestNumberedComponentsAndOverlaps(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	blob := b64("payload sec=VAL")
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "pair", Regex: `key=(\d+)`, Components: []config.Component{{RuleID: "part"}}},
		{ID: "part", Regex: `part=(\d+)`, SkipReport: true},
		{ID: "left", Regex: `ABC`},
		{ID: "right", Regex: `BCD`},
		{ID: "rep1", Regex: `x(AAA)`},
		{ID: "rep2", Regex: `xA(AAA)`},
		{ID: "rep3", Regex: `y(AAA)`},
		{ID: "dec", Regex: `sec=([A-Z]+)`},
		{ID: "rawblob", Regex: blob},
	}}
	r, err := redact.New(redact.WithConfig(cfg), redact.WithReplacement("[{n}]"))
	require.NoError(t, err)
	// The component appears before the primary and has the same value as the
	// second primary. Overlapping matches cover one original range, even when
	// both captures have the same text ("AAA" in "xAAAA" != "AAA" in "yAAA").
	// A span matched both as plaintext (rawblob) and decoded (dec=VAL) falls
	// back to its original bytes instead of colliding with plaintext sec=VAL.
	got, err := r.String("xAAAA yAAA ABCD part=34 key=12 key=34 ABCD sec=VAL " + blob)
	require.NoError(t, err)
	require.Equal(t, "x[1] y[2] [3] part=[4] key=[5] key=[4] [3] sec=[6] [7]", got)
}

func TestRequiredComponents(t *testing.T) {
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "key", Regex: `key=(\d+)`, Components: []config.Component{{RuleID: "part"}}},
		{ID: "part", Regex: `part=(\d+)`, SkipReport: true},
	}}
	r, err := redact.New(redact.WithConfig(cfg))
	require.NoError(t, err)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	key := b64("payload key=12")
	part := b64("payload part=34")
	nestedKey := b64(hex.EncodeToString([]byte("payload00 key=12")))
	nestedPart := b64(hex.EncodeToString([]byte("payload00 part=34")))
	for input, want := range map[string]string{
		"key=12":                 "key=12",
		"part=12":                "part=12",
		key:                      key,
		key + " & " + part:       "[REDACTED] & [REDACTED]",
		key + " part=34":         "[REDACTED] part=[REDACTED]",
		"key=12 " + part:         "key=[REDACTED] [REDACTED]",
		"part=34 " + key:         "part=[REDACTED] [REDACTED]",
		key + " & " + nestedPart: "[REDACTED] & [REDACTED]",
		nestedKey + " & " + part: "[REDACTED] & [REDACTED]",
		"key=12" + strings.Repeat(" part=34", 120): "key=[REDACTED]" + strings.Repeat(" part=[REDACTED]", 120),
	} {
		got, err := r.String(input)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}

	// Windowed proximity and numbered placeholders must also work across mixed
	// plaintext and encoded components, using original fragment offsets.
	winCfg := &config.Config{Rules: []config.Rule{
		{ID: "key", Regex: `key=(\d+)`, Components: []config.Component{{RuleID: "part", Within: "2L"}}},
		{ID: "part", Regex: `part=(\d+)`, SkipReport: true},
	}}
	rn, err := redact.New(redact.WithConfig(winCfg), redact.WithReplacement("[{n}]"))
	require.NoError(t, err)
	got, err := rn.String(key + "\npart=34\n\n\nkey=12\n" + part + "\n\n\n" + key + "\n\n\npart=99")
	require.NoError(t, err)
	require.Equal(t, "[1]\npart=[2]\n\n\nkey=[1]\n[2]\n\n\n"+key+"\n\n\npart=99", got)

	// Component rules with context-only or non-exhaustive keywords must still
	// redact when their match appears in a decoded segment beside an unchanged primary.
	kwCfg := &config.Config{Rules: []config.Rule{
		{ID: "key", Regex: `key=(\d+)`, Keywords: []string{"key="}, Components: []config.Component{{RuleID: "part", Within: "2L"}}},
		{ID: "part", Regex: `account[_. -]*id=(\d+)`, Keywords: []string{"account_id"}, SkipReport: true},
	}}
	rk, err := redact.New(redact.WithConfig(kwCfg))
	require.NoError(t, err)
	got, err = rk.String("key=12\n" + b64("payload account.id=99"))
	require.NoError(t, err)
	require.Equal(t, "key=[REDACTED]\n[REDACTED]", got)
}

func TestStream(t *testing.T) {
	r, err := redact.New(
		redact.WithConfig(&config.Config{Rules: []config.Rule{{ID: "token", Regex: "TOKEN"}}}),
		redact.WithWorkers(4),
	)
	require.NoError(t, err)
	var input strings.Builder
	for i := range 100 {
		fmt.Fprintf(&input, "%03d TOKEN%s\n\n", i, strings.Repeat(".", 4200))
	}
	var dst strings.Builder
	err = r.Redact(t.Context(), &dst, strings.NewReader(input.String()))
	require.NoError(t, err)
	require.Equal(t, strings.ReplaceAll(input.String(), "TOKEN", "[REDACTED]"), dst.String())

	broken := errors.New("reader failed")
	err = r.Redact(t.Context(), io.Discard, io.MultiReader(strings.NewReader("TOKEN\n\n"), iotest.ErrReader(broken)))
	require.ErrorIs(t, err, broken)
	err = r.Redact(t.Context(), shortWriter{}, strings.NewReader(input.String()))
	require.ErrorIs(t, err, io.ErrShortWrite)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dst.Reset()
	err = r.Redact(ctx, &dst, strings.NewReader(input.String()))
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, dst.String())
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, nil }

type twoFragmentFailSource struct {
	proceed <-chan struct{}
	ctxDone chan<- <-chan struct{}
	err     error
}

func (s twoFragmentFailSource) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	s.ctxDone <- ctx.Done()
	if err := yield(sources.Fragment{Raw: "first"}, nil); err != nil {
		return err
	}
	<-s.proceed
	if err := yield(sources.Fragment{Raw: "second"}, nil); err != nil {
		return err
	}
	return s.err
}

type gatedWriter struct {
	firstStarted chan struct{}
	releaseFirst chan struct{}
	writes       []string
}

func (w *gatedWriter) Write(p []byte) (int, error) {
	if len(w.writes) == 0 {
		close(w.firstStarted)
		<-w.releaseFirst
	}
	w.writes = append(w.writes, string(p))
	return len(p), nil
}

func TestStreamReadErrorCancelsInFlightWork(t *testing.T) {
	r, err := redact.New(
		redact.WithConfig(&config.Config{Rules: []config.Rule{{ID: "token", Regex: "TOKEN"}}}),
		redact.WithWorkers(2),
	)
	require.NoError(t, err)
	broken := errors.New("boom")

	w := &gatedWriter{
		firstStarted: make(chan struct{}),
		releaseFirst: make(chan struct{}),
	}
	proceed := make(chan struct{})
	ctxDoneCh := make(chan (<-chan struct{}), 1)
	done := make(chan error, 1)
	go func() {
		done <- r.RedactSource(t.Context(), w, twoFragmentFailSource{proceed: proceed, ctxDone: ctxDoneCh, err: broken})
	}()
	gctxDone := <-ctxDoneCh
	// First fragment is now inside Write; let source yield "second" and fail.
	<-w.firstStarted
	close(proceed)
	// RedactSource must cancel the errgroup context immediately on readErr.
	<-gctxDone
	close(w.releaseFirst)
	require.ErrorIs(t, <-done, broken)
	require.Equal(t, []string{"first"}, w.writes)
}

func TestFilterError(t *testing.T) {
	r, err := redact.New(redact.WithConfig(&config.Config{Rules: []config.Rule{{ID: "token", Regex: "secret=([a-z]+)", FilterExpr: "int(finding.secret) > 1"}}}))
	require.NoError(t, err)
	const plain = "secret=sensitive"
	for _, input := range []string{plain, base64.StdEncoding.EncodeToString([]byte(plain))} {
		got, err := r.String(input)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "sensitive")
		require.Empty(t, got)
	}
}

func BenchmarkString(b *testing.B) {
	for _, engine := range []regexp.Engine{regexp.Stdlib{}, re2.RE2{}} {
		b.Run(engine.Version(), func(b *testing.B) {
			r, err := redact.New(redact.WithRegexEngine(engine))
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
		})
	}
}

func BenchmarkStringNumbered(b *testing.B) {
	r, err := redact.New(redact.WithReplacement("[REDACTED_{n}]"))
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
