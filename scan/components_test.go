package scan

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/ruletiming"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildComponentSets(t *testing.T) {
	for _, tc := range []struct {
		name        string
		groups      []int
		limit, want int
		truncated   bool
	}{
		{"empty", nil, 100, 0, false},
		{"single", []int{1}, 100, 1, false},
		{"cartesian product", []int{2, 1}, 100, 2, false},
		{"requested cap", []int{3, 3}, 5, 5, true},
		{"exact cap", []int{100}, 100, 100, false},
		{"hard cap", []int{101}, 1000, 100, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var input []report.ComponentFinding
			for group, count := range tc.groups {
				for value := range count {
					input = append(input, report.ComponentFinding{
						RuleID: fmt.Sprint(group), Match: report.Match{Value: fmt.Sprint(value)},
						Location: report.Location{StartLine: value + 1},
					})
				}
			}
			sets, truncated := buildComponentSets(input, tc.limit)
			require.Len(t, sets, tc.want)
			require.Equal(t, tc.truncated, truncated)
			if tc.want == 0 {
				require.Nil(t, sets)
			}
			seen := make(map[string]bool)
			for _, set := range sets {
				require.Len(t, set.Components, len(tc.groups), "one component per rule")
				var values []string
				for group, component := range set.Components {
					require.Equal(t, fmt.Sprint(group), component.RuleID)
					require.Contains(t, input, component, "retain the original match and location")
					values = append(values, component.Match.Value)
				}
				key := strings.Join(values, ":")
				require.False(t, seen[key], "duplicate combination %s", key)
				seen[key] = true
			}
		})
	}
}

func TestBuildComponentSetsOwnEncodings(t *testing.T) {
	input := []report.ComponentFinding{
		{RuleID: "account", Encodings: []string{"base64"}, DecodeDepth: 1},
		{RuleID: "region", Match: report.Match{Value: "east"}},
		{RuleID: "region", Match: report.Match{Value: "west"}},
	}
	sets, _ := buildComponentSets(input, 100)
	require.Len(t, sets, 2)
	sets[0].Components[0].Encodings[0] = "changed"
	assert.Equal(t, []string{"base64"}, sets[1].Components[0].Encodings)
	assert.Equal(t, []string{"base64"}, input[0].Encodings)
}

func TestScannerFindingsOwnComponentCaptures(t *testing.T) {
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "primary", Regex: `primary-[a-z]+`, Components: []config.Component{{RuleID: "account"}, {RuleID: "region"}}},
		{ID: "account", Regex: `account=(?P<account>[a-z]+)`, SkipReport: true},
		{ID: "region", Regex: `region-[a-z]+`, SkipReport: true},
	}}
	const raw = "primary-first\nprimary-second\naccount=acme\nregion-east\nregion-west"
	for _, method := range []string{"ScanString", "Scan"} {
		t.Run(method, func(t *testing.T) {
			scanner := mustNew(t, cfg)
			var findings []report.Finding
			accept := func(finding report.Finding) error {
				require.Len(t, finding.ComponentSets, 2)
				if len(findings) == 0 {
					finding.ComponentSets[0].Components[0].Match.Captures["account"] = "changed"
				}
				findings = append(findings, finding)
				return nil
			}
			switch method {
			case "ScanString":
				for _, finding := range scanner.ScanString(raw) {
					require.NoError(t, accept(finding))
				}
			case "Scan":
				_, err := scanner.Scan(t.Context(), &sources.Reader{Content: strings.NewReader(raw)}, accept)
				require.NoError(t, err)
			}
			require.Len(t, findings, 2)
			for i, finding := range findings {
				for j, set := range finding.ComponentSets {
					want := "acme"
					if i == 0 && j == 0 {
						want = "changed"
					}
					assert.Equal(t, want, set.Components[0].Match.Captures["account"], "finding %d set %d", i, j)
				}
			}
		})
	}
}

func BenchmarkComponentSets(b *testing.B) {
	for _, captures := range []bool{false, true} {
		b.Run(fmt.Sprintf("captures=%t", captures), func(b *testing.B) {
			var candidates []report.ComponentFinding
			for group := range 3 {
				for value := range 10 {
					match := report.Match{Value: fmt.Sprint(value)}
					if captures {
						match.Captures = map[string]string{"value": match.Value}
					}
					candidates = append(candidates, report.ComponentFinding{RuleID: fmt.Sprint(group), Match: match})
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				sets, truncated := buildComponentSets(candidates, 100)
				if len(sets) != 100 || !truncated {
					b.Fatal("expected 100 retained combinations and truncation")
				}
			}
		})
	}
}

func TestComponentProximityUsesOriginalFragmentOffsets(t *testing.T) {
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "primary-a", Regex: `PRIMARYA`, Components: []config.Component{{RuleID: "component", Within: "10C"}}},
		{ID: "primary-b", Regex: `PRIMARYB`, Components: []config.Component{{RuleID: "component", Within: "10C"}}},
		{ID: "component", Regex: `COMPONENT[AB]`, SkipReport: true},
	}}
	scanner := mustNew(t, cfg, WithMaxDecodeDepth(2))
	for depth := range 3 {
		t.Run(fmt.Sprintf("decode_depth=%d", depth), func(t *testing.T) {
			lines := []string{"PRIMARYA COMPONENTA", strings.Repeat(".", 80), "PRIMARYB COMPONENTB", ""}
			for range depth {
				lines[0] = base64.StdEncoding.EncodeToString([]byte(lines[0]))
				lines[2] = base64.StdEncoding.EncodeToString([]byte(lines[2]))
			}
			findings := scanner.detectFragment(t.Context(), sources.Fragment{Raw: strings.Join(lines, "\n"), StartLine: 41})
			require.Len(t, findings, 2)
			for i, finding := range findings {
				require.Len(t, finding.ComponentSets, 1)
				component := finding.ComponentSets[0].Components[0]
				assert.Equal(t, 41+i*2, finding.Location.StartLine)
				assert.Equal(t, finding.Location.StartLine, component.Location.StartLine)
				assert.Equal(t, fmt.Sprintf("COMPONENT%c", 'A'+i), component.Match.Value)
				assert.Equal(t, depth, finding.DecodeDepth)
				assert.Equal(t, depth, component.DecodeDepth)
				if depth > 0 {
					assert.Equal(t, []string{"base64"}, finding.Encodings)
					assert.Equal(t, []string{"base64"}, component.Encodings)
				} else {
					assert.Empty(t, finding.Encodings)
					assert.Empty(t, component.Encodings)
				}
			}
		})
	}
}

func TestExprAttributesUseCanonicalPathWithoutMutatingFinding(t *testing.T) {
	f := report.Finding{Location: report.Location{Path: "current.env"}, Attributes: map[string]string{"path": "stale.env", "application": "service"}}
	attrs := exprAttributes(f)
	require.Equal(t, "current.env", attrs["path"])
	attrs["application"] = "changed"
	require.Equal(t, "service", f.Attributes["application"])
	f.SetAttr(sources.AttrPath, "new.env")
	require.Equal(t, "new.env", f.Location.Path)
	require.NotContains(t, f.Attributes, sources.AttrPath)
}

func TestMixedPlaintextAndEncodedComponents(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "primary", Regex: `key=(\d+)`, Components: []config.Component{{RuleID: "part", Within: "2L"}}},
		{ID: "part", Regex: `part=(\d+)`, SkipReport: true},
	}}
	scanner := mustNew(t, cfg, WithMaxDecodeDepth(2))
	encKey := b64("payload key=12")
	encPart := b64("payload part=34")
	nestedPart := b64(hex.EncodeToString([]byte("payload00 part=34")))
	unrelated := b64("just some unrelated text")

	for _, tc := range []struct {
		name           string
		raw            string
		wantPrimaryDep int
		wantPrimaryEnc []string
		wantCompDep    int
		wantCompEnc    []string
	}{
		{"encoded primary + plain component", encKey + "\npart=34", 1, []string{"base64"}, 0, nil},
		{"plain primary + encoded component", "key=12\n" + encPart, 0, nil, 1, []string{"base64"}},
		{"depth1 primary + depth2 component", encKey + "\n" + nestedPart, 1, []string{"base64"}, 2, []string{"hex", "base64"}},
		{"plain both + unrelated base64", "key=12\npart=34\n" + unrelated, 0, nil, 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings := scanner.detectFragment(t.Context(), sources.Fragment{Raw: tc.raw})
			require.Len(t, findings, 1)
			f := findings[0]
			assert.Equal(t, "12", f.Match.Value)
			assert.Equal(t, tc.wantPrimaryDep, f.DecodeDepth)
			assert.Equal(t, tc.wantPrimaryEnc, f.Encodings)
			require.Len(t, f.ComponentSets, 1)
			require.Len(t, f.ComponentSets[0].Components, 1)
			comp := f.ComponentSets[0].Components[0]
			assert.Equal(t, "34", comp.Match.Value)
			assert.Equal(t, tc.wantCompDep, comp.DecodeDepth)
			assert.Equal(t, tc.wantCompEnc, comp.Encodings)
		})
	}

	// A plaintext primary that already matched a plaintext component must not
	// be emitted a second time when another component appears after decoding;
	// instead the existing finding receives the combined component sets.
	findings := scanner.detectFragment(t.Context(), sources.Fragment{Raw: "key=12 part=34\n" + b64("payload part=56")})
	require.Len(t, findings, 1)
	require.Len(t, findings[0].ComponentSets, 2)
	var compValues []string
	for _, set := range findings[0].ComponentSets {
		require.Len(t, set.Components, 1)
		compValues = append(compValues, set.Components[0].Match.Value)
	}
	assert.ElementsMatch(t, []string{"34", "56"}, compValues)

	// Same for an optional component that only appears on a later decode pass.
	optCfg := &config.Config{Rules: []config.Rule{
		{ID: "primary", Regex: `key=(\d+)`, Components: []config.Component{{RuleID: "opt", Optional: true, Within: "2L"}}},
		{ID: "opt", Regex: `opt=(\d+)`, SkipReport: true},
	}}
	optScanner := mustNew(t, optCfg, WithMaxDecodeDepth(2))
	optFindings := optScanner.detectFragment(t.Context(), sources.Fragment{Raw: "key=12\n" + b64("payload opt=78")})
	require.Len(t, optFindings, 1)
	require.Len(t, optFindings[0].ComponentSets, 1)
	assert.Equal(t, "78", optFindings[0].ComponentSets[0].Components[0].Match.Value)

	// A component rule whose keywords are absent from the decoded text (such as
	// context-only or non-exhaustive keywords like cloudflare-account-id.1 on
	// account.id=...) must still match when assembled with an unchanged primary.
	kwCfg := &config.Config{Rules: []config.Rule{
		{ID: "primary", Regex: `key=(\d+)`, Keywords: []string{"key="}, Components: []config.Component{{RuleID: "part", Within: "2L"}}},
		{ID: "part", Regex: `account[_. -]*id=(\d+)`, Keywords: []string{"account_id"}, SkipReport: true},
	}}
	kwScanner := mustNew(t, kwCfg, WithMaxDecodeDepth(2))
	kwFindings := kwScanner.detectFragment(t.Context(), sources.Fragment{Raw: "key=12\n" + b64("payload account.id=99")})
	require.Len(t, kwFindings, 1)
	require.Len(t, kwFindings[0].ComponentSets, 1)
	assert.Equal(t, "99", kwFindings[0].ComponentSets[0].Components[0].Match.Value)
}

func TestComponentContextSpans(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("payload part=34"))
	key := base64.StdEncoding.EncodeToString([]byte("payload key=12"))
	for _, tc := range []struct {
		name, raw, within string
		primary, part     Span
	}{
		{"plain", "key=12 part=34", "", Span{4, 6}, Span{12, 14}},
		{"window", "key=12\npart=34", "2L", Span{4, 6}, Span{12, 14}},
		{"decoded component", "key=12 " + encoded, "", Span{4, 6}, Span{7, 7 + len(encoded)}},
		{"decoded primary", key + " part=34", "2L", Span{0, len(key)}, Span{len(key) + 6, len(key) + 8}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{Rules: []config.Rule{
				{ID: "primary", Regex: `key=(\d+)`, Components: []config.Component{{RuleID: "part", Within: tc.within}}},
				{ID: "part", Regex: `part=(\d+)`, SkipReport: true},
			}}
			s := mustNew(t, cfg, WithMaxDecodeDepth(1))
			frag := sources.Fragment{Raw: tc.raw, StartLine: 2, StartColumnOffset: 3, ComponentContext: "part=11\nπ " + tc.raw + " part=56\n"}
			spans, err := s.ScanSpans(t.Context(), frag)
			require.NoError(t, err)
			assert.ElementsMatch(t, []Span{tc.primary, tc.part}, spans)
			values, err := s.ScanSpanValues(t.Context(), frag)
			require.NoError(t, err)
			assert.ElementsMatch(t, []SpanValue{{tc.primary, "12"}, {tc.part, "34"}}, values)
		})
	}
}

func TestComponentContextMatchBudget(t *testing.T) {
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "primary", Regex: `key=(\d+)`, Components: []config.Component{{RuleID: "part"}}},
		{ID: "part", Regex: `part=(\d+)`, SkipReport: true},
	}}
	frag := sources.Fragment{Raw: "key=12", StartLine: 2, ComponentContext: "part=11\nkey=12\npart=34"}
	s := mustNew(t, cfg, WithMaxSpanMatches(2))
	_, err := s.ScanSpans(t.Context(), frag)
	assert.ErrorIs(t, err, ErrSpanMatchLimit)
	_, err = s.ScanSpanValues(t.Context(), frag)
	assert.ErrorIs(t, err, ErrSpanMatchLimit)
	values, err := mustNew(t, cfg, WithMaxSpanMatches(3)).ScanSpanValues(t.Context(), frag)
	require.NoError(t, err)
	require.Equal(t, []SpanValue{{Span{4, 6}, "12"}}, values)
}

func TestComponentContextReuse(t *testing.T) {
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "primary", Regex: `key=(\d+)`, Components: []config.Component{{RuleID: "part"}}},
		{ID: "part", Regex: `part=(?P<num>\d+)`, Path: `\.txt$`, FilterExpr: `attributes["group"] == "skip"`, SkipReport: true},
	}}
	s := mustNew(t, cfg, WithMaxDecodeDepth(1), WithWorkers(4))
	full := base64.StdEncoding.EncodeToString([]byte("payload part=34")) + "\nkey=12\ngap\nkey=56\n"
	first := sources.Fragment{Raw: "key=12\n", StartLine: 2, ComponentContext: full, Attributes: map[string]string{sources.AttrPath: "a.txt"}}
	second := first
	second.Raw, second.StartLine = "key=56\n", 4
	other := first
	other.Attributes = map[string]string{sources.AttrPath: "b.log"}
	filtered := first
	filtered.Attributes = map[string]string{sources.AttrPath: "a.txt", "group": "skip"}
	changed := first
	changed.ComponentContext = "part=78\nkey=12\n"
	timings := ruletiming.NewCollector()
	var got []string
	_, err := s.Scan(ruletiming.WithCollector(t.Context(), timings), fragmentSource{fragments: []sources.Fragment{first, other, second, changed, filtered}}, func(f report.Finding) error {
		c := f.ComponentSets[0].Components[0]
		got = append(got, f.Match.Value+":"+c.Match.Captures["num"])
		c.Match.Captures["num"] = "changed"
		return nil
	})
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"12:34", "56:34", "12:78"}, got)
	var hits uint64
	for _, timing := range timings.Snapshot() {
		if timing.RuleID == "part" {
			hits = timing.Hits
		}
	}
	// Two passes per distinct attribute set, plus one for the changed plaintext file.
	require.Equal(t, uint64(7), hits)
}

func BenchmarkComponentContextHunks(b *testing.B) {
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "primary", Regex: `key=(\d+)`, Components: []config.Component{{RuleID: "part"}}},
		{ID: "part", Regex: `part=(\d+)`, SkipReport: true},
	}}
	s, err := New(cfg, WithMaxDecodeDepth(1), WithWorkers(4))
	require.NoError(b, err)
	full := base64.StdEncoding.EncodeToString([]byte("payload part=34")) + "\n" + strings.Repeat("key=12\ngap\n", 32) + strings.Repeat("word ", 52428)
	var src fragmentSource
	for i := range 32 {
		src.fragments = append(src.fragments, sources.Fragment{Raw: "key=12\n", StartLine: 2 + 2*i, ComponentContext: full, Attributes: map[string]string{sources.AttrPath: "a.txt"}})
	}
	b.ReportAllocs()
	for b.Loop() {
		count := 0
		_, err := s.Scan(b.Context(), src, func(f report.Finding) error {
			if f.ComponentSets[0].Components[0].Match.Value == "34" {
				count++
			}
			return nil
		})
		if err != nil || count != 32 {
			b.Fatalf("got %d, err %v", count, err)
		}
	}
}

func TestComponentContextResolution(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

	t.Run("unbounded and line-windowed components resolved from ComponentContext", func(t *testing.T) {
		cfg := &config.Config{Rules: []config.Rule{
			{ID: "unbounded", Regex: `tok=(\d+)`, Components: []config.Component{{RuleID: "host"}}},
			{ID: "nearby", Regex: `near=(\d+)`, Components: []config.Component{{RuleID: "host", Within: "3L"}}},
			{ID: "cols", Regex: `col=(\d+)`, Components: []config.Component{{RuleID: "host", Within: "20C"}}},
			{ID: "host", Regex: `host=([a-z0-9.]+)`, SkipReport: true},
		}}
		scanner := mustNew(t, cfg)

		// Primary secret on line 6; host on line 1 (5 lines away) and old primary on line 2.
		full := "host=example.test\ntok=9999\nfiller3\nfiller4\nfiller5\ntok=1234\n"
		findings := scanner.detectFragment(t.Context(), sources.Fragment{
			Raw:              "tok=1234\n",
			StartLine:        6,
			ComponentContext: full,
		})
		// Only the primary inside Raw (line 6) is reported — never tok=9999 from ComponentContext.
		require.Len(t, findings, 1)
		assert.Equal(t, "1234", findings[0].Match.Value)
		assert.Equal(t, 6, findings[0].Location.StartLine)
		require.Len(t, findings[0].ComponentSets, 1)
		require.Len(t, findings[0].ComponentSets[0].Components, 1)
		assert.Equal(t, "example.test", findings[0].ComponentSets[0].Components[0].Match.Value)
		assert.Equal(t, 1, findings[0].ComponentSets[0].Components[0].Location.StartLine)

		// Line-windowed component: 2 lines away (within 3L) matches, 5 lines away does not.
		nearFull := "host=example.test\nfiller2\nnear=11\nfiller4\nfiller5\nnear=22\n"
		nearOK := scanner.detectFragment(t.Context(), sources.Fragment{
			Raw:              "near=11\n",
			StartLine:        3,
			ComponentContext: nearFull,
		})
		require.Len(t, nearOK, 1)
		assert.Equal(t, "11", nearOK[0].Match.Value)

		nearFar := scanner.detectFragment(t.Context(), sources.Fragment{
			Raw:              "near=22\n",
			StartLine:        6,
			ComponentContext: nearFull,
		})
		assert.Empty(t, nearFar)

		// Column-windowed (ModeCols) component across line boundary uses ComponentContext offsets.
		colFull := "host=a.io\ncol=55\n"
		colOK := scanner.detectFragment(t.Context(), sources.Fragment{
			Raw:              "col=55\n",
			StartLine:        2,
			ComponentContext: colFull,
		})
		require.Len(t, colOK, 1)
		assert.Equal(t, "55", colOK[0].Match.Value)
	})

	t.Run("encoded components and encoded primaries with ComponentContext", func(t *testing.T) {
		cfg := &config.Config{Rules: []config.Rule{
			{ID: "primary", Regex: `key=(\d+)`, Components: []config.Component{{RuleID: "part"}}},
			{ID: "part", Regex: `part=(\d+)`, SkipReport: true},
		}}
		scanner := mustNew(t, cfg, WithMaxDecodeDepth(2))

		// Plaintext primary in hunk, encoded component in earlier unchanged line.
		encPart := b64("payload part=34")
		unrelated := b64("unrelated stuff")
		full1 := encPart + "\nfiller\nkey=12\n" + unrelated + "\n"
		f1 := scanner.detectFragment(t.Context(), sources.Fragment{
			Raw:              "key=12\n" + unrelated + "\n",
			StartLine:        3,
			ComponentContext: full1,
		})
		require.Len(t, f1, 1)
		assert.Equal(t, "12", f1[0].Match.Value)
		require.Len(t, f1[0].ComponentSets, 1)
		assert.Equal(t, "34", f1[0].ComponentSets[0].Components[0].Match.Value)
		assert.Equal(t, 1, f1[0].ComponentSets[0].Components[0].DecodeDepth)

		// Encoded primary in hunk, plaintext component in earlier unchanged line.
		encKey := b64("payload key=77")
		full2 := "part=88\nfiller\n" + encKey + "\n"
		f2 := scanner.detectFragment(t.Context(), sources.Fragment{
			Raw:              encKey + "\n",
			StartLine:        3,
			ComponentContext: full2,
		})
		require.Len(t, f2, 1)
		assert.Equal(t, "77", f2[0].Match.Value)
		assert.Equal(t, 1, f2[0].DecodeDepth)
		require.Len(t, f2[0].ComponentSets, 1)
		assert.Equal(t, "88", f2[0].ComponentSets[0].Components[0].Match.Value)
	})

	t.Run("ScanSpans stays within Raw bounds when ComponentContext is set", func(t *testing.T) {
		cfg := &config.Config{Rules: []config.Rule{
			{ID: "primary", Regex: `key=(\d+)`, Components: []config.Component{{RuleID: "part"}}},
			{ID: "part", Regex: `part=(\d+)`, SkipReport: true},
		}}
		scanner := mustNew(t, cfg)
		frag := sources.Fragment{
			Raw:              "key=12\n",
			StartLine:        4,
			ComponentContext: "part=99\nline2\nline3\nkey=12\n",
		}
		spans, err := scanner.ScanSpanValues(t.Context(), frag)
		require.NoError(t, err)
		require.Len(t, spans, 1)
		assert.Equal(t, "12", spans[0].Value)
		assert.LessOrEqual(t, spans[0].End, len(frag.Raw))
	})
}
