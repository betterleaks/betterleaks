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
			input := "\xffkey key=secret key=example key=public abcdef\nBEGIN🦖\x00\nend!\noptional key=value gitleaks:allow SCOPED"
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

	// A string is already text. A stream may still need decoding.
	const mixed = "\xff\xfek\x00e\x00y\x00=\x00H\x00I\x00G\x00H\x00\n\x00HIGH HIGH\n"
	got, err = r.String(mixed)
	require.NoError(t, err)
	require.Equal(t, strings.ReplaceAll(mixed, "HIGH", "***"), got)
	var streamed strings.Builder
	require.NoError(t, r.Redact(t.Context(), &streamed, strings.NewReader(mixed)))
	require.Equal(t, "key=***\n*** ***\n", streamed.String())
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
		{"decoded label, plain capture", "k%2565y=" + value + " other", "k%2565y=*** other"},
		{"decoded label, plain capture repeats", "k%2565y=" + value + " " + value, "k%2565y=*** ***"},
		{"encoded value repeats plain and encoded", "key=SENS%49TIVE-CREDENTIAL!\nBearer SENS%49TIVE-CREDENTIAL\nBearer " + value, "key=***!\nBearer ***\nBearer ***"},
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
	// plaintext and encoded components, using original fragment offsets. An
	// out-of-window unmatched key stays intact, while an identical repeat of a
	// matched key is redacted with the same number.
	winCfg := &config.Config{Rules: []config.Rule{
		{ID: "key", Regex: `key=(\d+)`, Components: []config.Component{{RuleID: "part", Within: "2L"}}},
		{ID: "part", Regex: `part=(\d+)`, SkipReport: true},
	}}
	rn, err := redact.New(redact.WithConfig(winCfg), redact.WithReplacement("[{n}]"))
	require.NoError(t, err)
	otherKey := b64("payload key=56")
	got, err := rn.String(key + "\npart=34\n\n\nkey=12\n" + part + "\n\n\n" + otherKey + "\n\n\npart=99\n\n\n" + key)
	require.NoError(t, err)
	require.Equal(t, "[1]\npart=[2]\n\n\nkey=[1]\n[2]\n\n\n"+otherKey+"\n\n\npart=99\n\n\n[1]", got)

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

func TestRepeatedSecretValues(t *testing.T) {
	t.Run("default rules", func(t *testing.T) {
		r, err := redact.New(redact.WithMinimumConfidence(scan.ConfidenceHigh))
		require.NoError(t, err)
		rn, err := redact.New(redact.WithMinimumConfidence(scan.ConfidenceHigh), redact.WithReplacement("[REDACTED_{n}]"))
		require.NoError(t, err)

		basicCred := "admin:" + "Hunter2Secret99"
		bearerTok := "cfcabd11c7ed9a41" + "b1a3e063c32d5114"
		for _, tc := range []struct {
			name, input, want, wantNumbered string
		}{
			{
				name:         "curl -u secret repeated before match",
				input:        "PASS=" + basicCred + " && curl -u " + basicCred + " https://example.com",
				want:         "PASS=[REDACTED] && curl -u [REDACTED] https://example.com",
				wantNumbered: "PASS=[REDACTED_1] && curl -u [REDACTED_1] https://example.com",
			},
			{
				name:         "curl -H bearer repeated before and after match",
				input:        `TOKEN=` + bearerTok + ` && curl -H "Authorization: Bearer ` + bearerTok + `" https://example.com && echo Bearer ` + bearerTok,
				want:         `TOKEN=[REDACTED] && curl -H "Authorization: Bearer [REDACTED]" https://example.com && echo Bearer [REDACTED]`,
				wantNumbered: `TOKEN=[REDACTED_1] && curl -H "Authorization: Bearer [REDACTED_1]" https://example.com && echo Bearer [REDACTED_1]`,
			},
			{
				name:         "unquoted curl -H bearer repeated before match",
				input:        "TOKEN=" + bearerTok + " && curl -H Authorization: Bearer " + bearerTok + " https://example.com",
				want:         "TOKEN=[REDACTED] && curl -H Authorization: Bearer [REDACTED] https://example.com",
				wantNumbered: "TOKEN=[REDACTED_1] && curl -H Authorization: Bearer [REDACTED_1] https://example.com",
			},
			{
				name:         "quoted header after unquoted scheme header",
				input:        `curl -H Authorization:Negotiate -H "X-Api-Key: ` + bearerTok + `" https://example.com ` + bearerTok,
				want:         `curl -H Authorization:Negotiate -H "X-Api-Key: [REDACTED]" https://example.com [REDACTED]`,
				wantNumbered: `curl -H Authorization:Negotiate -H "X-Api-Key: [REDACTED_1]" https://example.com [REDACTED_1]`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, err := r.String(tc.input)
				require.NoError(t, err)
				require.Equal(t, tc.want, got)

				gotBytes, err := r.Bytes([]byte(tc.input))
				require.NoError(t, err)
				require.Equal(t, tc.want, string(gotBytes))

				gotNum, err := rn.String(tc.input)
				require.NoError(t, err)
				require.Equal(t, tc.wantNumbered, gotNum)
			})
		}
	})

	t.Run("overlaps decoded and numbering", func(t *testing.T) {
		b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
		cfg := &config.Config{Rules: []config.Rule{
			{ID: "kv", Regex: `key=([A-Za-z0-9_:-]+)`, FilterExpr: `finding.secret == "PUBLIC"`},
			{ID: "alt", Regex: `a=([A-Za-z0-9_]+)`},
			{ID: "partial", Regex: `x=(ABCD)`},
			{ID: "low", Regex: `low=([A-Za-z0-9_]+)`, Confidence: scan.ConfidenceLow},
		}}
		r, err := redact.New(redact.WithConfig(cfg), redact.WithMinimumConfidence(scan.ConfidenceMedium), redact.WithReplacement("<{n}>"))
		require.NoError(t, err)

		encSingle := b64("payload key=ENCSECRET")
		encBoth := b64("payload key=FIRST key=SECOND")
		for _, tc := range []struct{ name, input, want string }{
			{
				name:  "before and after",
				input: "Bearer tok12345; key=tok12345; echo prefixtok12345suffix tok12345tok12345",
				want:  "Bearer <1>; key=<1>; echo prefix<1>suffix <1><1>",
			},
			{
				name:  "filtered and low confidence values do not propagate",
				input: "key=PUBLIC PUBLIC low=LOWVAL LOWVAL key=REAL REAL",
				want:  "key=PUBLIC PUBLIC low=LOWVAL LOWVAL key=<1> <1>",
			},
			{
				name:  "longest value wins on prefix and suffix overlap",
				input: "key=SECRET a=SECRET_LONG a=LONG use SECRET_LONG and SECRET and LONG",
				want:  "key=<1> a=<2> a=<3> use <2> and <1> and <3>",
			},
			{
				name:  "straddling repeat merges with detected span",
				input: "key=BCDE x=ABCDE",
				want:  "key=<1> x=<2>",
			},
			{
				name:  "self overlapping repeat matches non overlapping left to right",
				input: "key=ABA ABABA",
				want:  "key=<1> <1>BA",
			},
			{
				name:  "distinct overlapping repeats merge",
				input: "key=ABCD key=CDEF ABCDEF",
				want:  "key=<1> key=<2> <3>",
			},
			{
				name:  "decoded secret repeats in plaintext and encoded form",
				input: encSingle + " Bearer ENCSECRET and " + encSingle,
				want:  "<1> Bearer <1> and <1>",
			},
			{
				name:  "percent encoded value repeats plain and encoded",
				input: "key=FI%52ST\nBearer FI%52ST\nBearer FIRST",
				want:  "key=<1>\nBearer <1>\nBearer <1>",
			},
			{
				name:  "multi secret encoded blob repeats plaintext values",
				input: encBoth + " FIRST SECOND " + encBoth,
				want:  "<1> <2> <3> <1>",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, err := r.String(tc.input)
				require.NoError(t, err)
				require.Equal(t, tc.want, got)
			})
		}

		// Replacement text matching a detected secret must not recurse or corrupt output.
		literalCfg := &config.Config{Rules: []config.Rule{{ID: "r", Regex: `key=(\[REDACTED\])`}}}
		rl, err := redact.New(redact.WithConfig(literalCfg))
		require.NoError(t, err)
		got, err := rl.String("key=[REDACTED] [REDACTED]")
		require.NoError(t, err)
		require.Equal(t, "key=[REDACTED] [REDACTED]", got)
	})

	t.Run("many distinct secrets exercise multi-pattern matcher", func(t *testing.T) {
		cfg := &config.Config{Rules: []config.Rule{{ID: "kv", Regex: `key=([A-Za-z0-9_]+)`}}}
		r, err := redact.New(redact.WithConfig(cfg), redact.WithReplacement("<{n}>"))
		require.NoError(t, err)
		var input, want strings.Builder
		for i := range 20 {
			secret := fmt.Sprintf("shared_prefix_0123456789_%02d", i)
			if i%3 == 0 {
				secret += "_extra"
			}
			fmt.Fprintf(&input, "key=%s ", secret)
			fmt.Fprintf(&want, "key=<%d> ", i+1)
		}
		// Pad past 4 KiB to trigger the Aho-Corasick path.
		pad := strings.Repeat("ordinary log line without secrets\n", 150)
		input.WriteString(pad)
		want.WriteString(pad)
		for i := 19; i >= 0; i-- {
			secret := fmt.Sprintf("shared_prefix_0123456789_%02d", i)
			if i%3 == 0 {
				secret += "_extra"
			}
			fmt.Fprintf(&input, "Bearer %s\n", secret)
			fmt.Fprintf(&want, "Bearer <%d>\n", i+1)
		}
		got, err := r.String(input.String())
		require.NoError(t, err)
		require.Equal(t, want.String(), got)
	})

	t.Run("max span matches bounds combined regex and repeated matches", func(t *testing.T) {
		cfg := &config.Config{Rules: []config.Rule{{
			ID:         "kv",
			Regex:      `key=([A-Za-z0-9_]+)`,
			FilterExpr: `finding.secret == "PUBLIC"`,
		}}}
		r, err := redact.New(redact.WithConfig(cfg), redact.WithMaxSpanMatches(3))
		require.NoError(t, err)

		got, err := r.String("key=abc abc abc")
		require.NoError(t, err)
		require.Equal(t, "key=[REDACTED] [REDACTED] [REDACTED]", got)

		got, err = r.String("key=abc abc abc abc")
		require.ErrorIs(t, err, scan.ErrSpanMatchLimit)
		require.Empty(t, got)

		// Filtered regex matches consume the same budget as accepted and repeated matches.
		got, err = r.String("key=PUBLIC key=abc abc")
		require.NoError(t, err)
		require.Equal(t, "key=PUBLIC key=[REDACTED] [REDACTED]", got)

		got, err = r.String("key=PUBLIC key=abc abc abc")
		require.ErrorIs(t, err, scan.ErrSpanMatchLimit)
		require.Empty(t, got)

		// Enforce the combined budget on the Aho-Corasick multi-needle path too.
		rAC, err := redact.New(redact.WithConfig(cfg), redact.WithMaxSpanMatches(8))
		require.NoError(t, err)
		pad := strings.Repeat("ordinary text line\n", 320)
		// 1 filtered + 6 accepted = 7 regex matches; 1 repeat fits (8), 2 repeats exceed (9).
		acBase := "key=PUBLIC key=S1_VAL key=S2_VAL key=S3_VAL key=S4_VAL key=S5_VAL key=S6_VAL " + pad
		got, err = rAC.String(acBase + "S1_VAL")
		require.NoError(t, err)
		require.True(t, strings.HasSuffix(got, "[REDACTED]"))

		got, err = rAC.String(acBase + "S1_VAL S2_VAL")
		require.ErrorIs(t, err, scan.ErrSpanMatchLimit)
		require.Empty(t, got)
	})

	t.Run("streaming repeat masking is per fragment", func(t *testing.T) {
		cfg := &config.Config{Rules: []config.Rule{{ID: "kv", Regex: `key=([A-Za-z0-9]+)`}}}
		r, err := redact.New(redact.WithConfig(cfg), redact.WithWorkers(2))
		require.NoError(t, err)
		var dst strings.Builder
		src := sliceSource{
			{Raw: "key=SECRET123 Bearer SECRET123\n"},
			{Raw: "Bearer SECRET123\n"},
		}
		require.NoError(t, r.RedactSource(t.Context(), &dst, src))
		require.Equal(t, "key=[REDACTED] Bearer [REDACTED]\nBearer SECRET123\n", dst.String())
	})
}

type sliceSource []sources.Fragment

func (s sliceSource) Fragments(_ context.Context, yield sources.FragmentsFunc) error {
	for _, f := range s {
		if err := yield(f, nil); err != nil {
			return err
		}
	}
	return nil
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
