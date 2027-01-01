package scan_test

import (
	"encoding/base64"
	"encoding/hex"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	_ "github.com/betterleaks/betterleaks/v2/rules"
	_ "github.com/betterleaks/betterleaks/v2/rules/generic"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/stretchr/testify/require"
)

// The default rule fixtures carry the expected values independently of the
// scanner. Every reported value, including every component, needs a raw span.
func TestDefaultCaptureSpans(t *testing.T) {
	t.Parallel()
	cfg, err := rulebuilder.Config()
	require.NoError(t, err)
	s, err := scan.New(cfg, scan.WithRegexEngine(re2.RE2{}), scan.WithAllowSignatures())
	require.NoError(t, err)
	type fixture struct {
		ruleID string
		tc     config.RuleTest
	}
	var fixtures []fixture
	for _, rule := range cfg.Rules {
		if rule.Regex == "" {
			continue // path findings have no public value
		}
		for _, tc := range rule.Tests {
			if len(tc.Expect) == 0 || tc.Mode == "match" {
				continue // standalone component probes have no public value
			}
			fixtures = append(fixtures, fixture{ruleID: rule.ID, tc: tc})
		}
	}
	workers := min(len(fixtures), max(1, runtime.GOMAXPROCS(0)))
	var next atomic.Int64
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for {
				idx := int(next.Add(1) - 1)
				if idx >= len(fixtures) {
					return
				}
				f := fixtures[idx]
				spans, err := s.ScanSpans(t.Context(), sources.Fragment{
					Raw:               f.tc.Input,
					Attributes:        f.tc.Attributes,
					StartLine:         0,
					StartColumnOffset: 0,
				})
				if err != nil {
					t.Errorf("%s/%s: %v", f.ruleID, f.tc.Name, err)
					continue
				}
				covered := func(secret string) bool {
					for _, span := range spans {
						if strings.Contains(f.tc.Input[span.Start:span.End], secret) {
							return true
						}
					}
					return false
				}
				for _, want := range f.tc.Expect {
					if want.Secret != "" && !covered(want.Secret) {
						t.Errorf("%s/%s: missing primary span", f.ruleID, f.tc.Name)
					}
					for _, set := range want.ComponentSets {
						for id, value := range set {
							if value != "" && !covered(value) {
								t.Errorf("%s/%s: missing %s span", f.ruleID, f.tc.Name, id)
							}
						}
					}
				}
			}
		}()
	}
	wg.Wait()
	t.Logf("checked %d positive content fixtures", len(fixtures))
}

func TestScanSpansOptionsAndGuards(t *testing.T) {
	var zero scan.Scanner
	_, err := zero.ScanSpans(t.Context(), sources.Fragment{Raw: "x"})
	require.Error(t, err)
	_, err = zero.ScanSpanValues(t.Context(), sources.Fragment{Raw: "x"})
	require.Error(t, err)

	cfg := &config.Config{Rules: []config.Rule{
		{ID: "high", Regex: `HIGH`, Confidence: scan.ConfidenceHigh, Specificity: 10},
		// Covered by "high": its failing filter must be skipped rather than returning an error.
		{ID: "low-covered", Regex: `HIGH`, Confidence: scan.ConfidenceLow, Specificity: 0, FilterExpr: `int(finding.secret) > 0`},
		{ID: "low", Regex: `LOW`, Confidence: scan.ConfidenceLow},
		{ID: "promoted", Regex: `PROMO`, Confidence: scan.ConfidenceLow, FilterExpr: `let _ = setConfidence("high"); false`},
	}}

	s, err := scan.New(cfg, scan.WithMinimumConfidence(scan.ConfidenceHigh))
	require.NoError(t, err)
	spans, err := s.ScanSpans(t.Context(), sources.Fragment{Raw: "HIGH LOW PROMO\nHIGH gitleaks:allow"})
	require.NoError(t, err)
	require.Equal(t, []scan.Span{{0, 4}, {9, 14}}, spans)

	sNoAllow, err := scan.New(cfg, scan.WithMinimumConfidence(scan.ConfidenceHigh), scan.WithAllowSignatures())
	require.NoError(t, err)
	spans, err = sNoAllow.ScanSpans(t.Context(), sources.Fragment{Raw: "HIGH gitleaks:allow"})
	require.NoError(t, err)
	require.Equal(t, []scan.Span{{0, 4}}, spans)
}

func TestScanSpansAcrossDecodedSegments(t *testing.T) {
	const value = "ALPHA::BRAVO"
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "pair", Regex: value},
		{ID: "suffix", Regex: "(VISIBLE)=ready"},
	}}
	s, err := scan.New(cfg, scan.WithMaxDecodeDepth(2), scan.WithAllowSignatures())
	require.NoError(t, err)
	left := hex.EncodeToString([]byte("left padding ALPHA"))
	right := base64.StdEncoding.EncodeToString([]byte("BRAVO right padding"))
	encoded := left + "::" + right
	raw := value + "\n" + encoded + "\nVISIBLE%253Dready!"
	spans, err := s.ScanSpans(t.Context(), sources.Fragment{Raw: raw, StartLine: 17, StartColumnOffset: 42})
	require.NoError(t, err)
	// The plain occurrence is emitted once. The second match crosses two
	// encodings. The last capture ends exactly where a nested escape starts.
	var values []string
	for _, span := range spans {
		values = append(values, raw[span.Start:span.End])
	}
	require.ElementsMatch(t, []string{value, encoded, "VISIBLE"}, values)

	spanValues, err := s.ScanSpanValues(t.Context(), sources.Fragment{Raw: raw, StartLine: 17, StartColumnOffset: 42})
	require.NoError(t, err)
	var pairs [][2]string
	for _, sv := range spanValues {
		pairs = append(pairs, [2]string{raw[sv.Start:sv.End], sv.Value})
	}
	require.ElementsMatch(t, [][2]string{
		{value, value},
		{encoded, value},
		{"VISIBLE", "VISIBLE"},
	}, pairs)
}

func TestScanSpansComponentDeduplication(t *testing.T) {
	// Fragment-wide component: N primaries x N components must yield 2*N spans, not N + N^2.
	wideCfg := &config.Config{Rules: []config.Rule{
		{ID: "key", Regex: `key=(\d+)`, Components: []config.Component{{RuleID: "part"}}},
		{ID: "part", Regex: `part=(\d+)`, SkipReport: true},
	}}
	s, err := scan.New(wideCfg)
	require.NoError(t, err)
	const n = 500
	input := strings.Repeat("key=12 part=34\n", n)
	spans, err := s.ScanSpans(t.Context(), sources.Fragment{Raw: input})
	require.NoError(t, err)
	require.Len(t, spans, 2*n)

	// Windowed component shared by multiple primaries must be emitted once, and
	// a rejected primary must not emit its matched components.
	winCfg := &config.Config{Rules: []config.Rule{
		{ID: "key", Regex: `key=(\d+)`, Components: []config.Component{
			{RuleID: "part", Within: "3L"},
			{RuleID: "req", Within: "1L"},
		}},
		{ID: "part", Regex: `part=(\d+)`, SkipReport: true},
		{ID: "req", Regex: `req=(\d+)`, SkipReport: true},
	}}
	sw, err := scan.New(winCfg)
	require.NoError(t, err)
	// First two primaries share part=11 and both have req; third has part=22 without req.
	winInput := "key=1 req=1\npart=11\nkey=2 req=2\n\n\n\nkey=3\npart=22\n"
	spans, err = sw.ScanSpans(t.Context(), sources.Fragment{Raw: winInput})
	require.NoError(t, err)
	// Expected unique spans: key=1, req=1, part=11 (once!), key=2, req=2 -> 5 spans total.
	require.Len(t, spans, 5)
	for _, sp := range spans {
		require.NotEqual(t, "22", winInput[sp.Start:sp.End])
		require.NotEqual(t, "3", winInput[sp.Start:sp.End])
	}

	// Mixed plaintext and encoded components must match without duplicating
	// already-emitted plaintext spans when an unrelated encoded blob is present.
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	dec, err := scan.New(wideCfg, scan.WithMaxDecodeDepth(2))
	require.NoError(t, err)
	encKey := b64("payload key=12")
	unrelated := b64("unrelated encoded text")

	mixed := encKey + " part=34"
	spanValues, err := dec.ScanSpanValues(t.Context(), sources.Fragment{Raw: mixed})
	require.NoError(t, err)
	require.Equal(t, []scan.SpanValue{
		{Span: scan.Span{Start: 0, End: len(encKey)}, Value: "12"},
		{Span: scan.Span{Start: len(encKey) + len(" part="), End: len(mixed)}, Value: "34"},
	}, spanValues)

	plainWithUnrelated := "key=12 part=34 " + unrelated
	spans, err = dec.ScanSpans(t.Context(), sources.Fragment{Raw: plainWithUnrelated})
	require.NoError(t, err)
	require.Equal(t, []scan.Span{{4, 6}, {12, 14}}, spans)

	// A plaintext match touching an encoded segment boundary must not be
	// duplicated across passes, while distinct decoded values on one encoded
	// segment stay distinct in ScanSpanValues and collapse once in ScanSpans.
	edgeCfg := &config.Config{Rules: []config.Rule{
		{ID: "plain", Regex: `SECRET!`},
		{ID: "kv", Regex: `k=([A-Z]+)`},
	}}
	edgeScanner, err := scan.New(edgeCfg, scan.WithMaxDecodeDepth(2))
	require.NoError(t, err)
	twoInOne := b64("payload k=ALPHA k=BRAVO")
	boundary := "SECRET!" + unrelated + " " + twoInOne
	spans, err = edgeScanner.ScanSpans(t.Context(), sources.Fragment{Raw: boundary})
	require.NoError(t, err)
	require.Equal(t, []scan.Span{
		{Start: 0, End: len("SECRET!")},
		{Start: len("SECRET!") + len(unrelated) + 1, End: len(boundary)},
	}, spans)
	spanValues, err = edgeScanner.ScanSpanValues(t.Context(), sources.Fragment{Raw: boundary})
	require.NoError(t, err)
	blobSpan := scan.Span{Start: len("SECRET!") + len(unrelated) + 1, End: len(boundary)}
	require.Equal(t, []scan.SpanValue{
		{Span: scan.Span{Start: 0, End: len("SECRET!")}, Value: "SECRET!"},
		{Span: blobSpan, Value: "ALPHA"},
		{Span: blobSpan, Value: "BRAVO"},
	}, spanValues)
}

func TestSpanMatchBudget(t *testing.T) {
	cfg, err := config.ParseTOMLString(`
[[rules]]
id="first"
regex='(x)'
[[rules]]
id="second"
regex='y'
`, "")
	require.NoError(t, err)
	s, err := scan.New(cfg, scan.WithMaxSpanMatches(2))
	require.NoError(t, err)
	tooMany := sources.Fragment{Raw: "x y y", StartLine: 1, StartColumnOffset: 0, Attributes: nil}
	spans, err := s.ScanSpans(t.Context(), tooMany)
	require.ErrorIs(t, err, scan.ErrSpanMatchLimit)
	require.Empty(t, spans)
	vals, err := s.ScanSpanValues(t.Context(), tooMany)
	require.ErrorIs(t, err, scan.ErrSpanMatchLimit)
	require.Empty(t, vals)
	exact := tooMany
	exact.Raw = "x y"
	vals, err = s.ScanSpanValues(t.Context(), exact)
	require.NoError(t, err)
	require.Len(t, vals, 2)
}
