package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedact(t *testing.T) {
	tests := []struct {
		findings []Finding
		redact   bool
	}{
		{
			redact: true,
			findings: []Finding{
				{
					Match: Match{Full: "line containing secret", Value: "secret"},
				},
			}},
	}
	for _, test := range tests {
		for _, f := range test.findings {
			f.Redact(100)
			assert.Equal(t, "REDACTED", f.Match.Value)
			assert.Equal(t, "line containing REDACTED", f.Match.Full)
		}
	}
}

func TestRedact_ComponentSets(t *testing.T) {
	f := Finding{
		Match: Match{Full: "line containing secret", Value: "secret"},

		Analysis: Analysis{
			Identity: &AnalysisIdentity{ID: "comp-secret-1"},
			Metadata: map[string]any{"scope": "comp-secret-2", "notes": []string{"primary=secret"}},
		},
		ComponentSets: []ComponentSet{
			{
				Analysis: Analysis{
					Debug: map[string]any{"echo": "comp-secret-2"},
				},
				Components: []ComponentFinding{
					{
						RuleID: "rule-a", Match: Match{Value: "comp-secret-1", Full: "match comp-secret-1 here", Captures: map[string]string{"token": "comp-secret-1", "label": "safe"}, Line: "line comp-secret-1 here"},
					},
					{RuleID: "rule-b", Match: Match{Value: "comp-secret-2", Full: "match comp-secret-2 here"}},
				},
			},
		},
	}
	f.Redact(100)
	assert.Equal(t, "REDACTED", f.Match.Value)
	assert.Equal(t, "REDACTED", f.ComponentSets[0].Components[0].Match.Value)
	assert.Equal(t, "line REDACTED here", f.ComponentSets[0].Components[0].Match.Line)
	assert.Equal(t, "match REDACTED here", f.ComponentSets[0].Components[0].Match.Full)
	assert.Equal(t, "REDACTED", f.ComponentSets[0].Components[0].Match.Captures["token"])
	assert.Equal(t, "REDACTED", f.ComponentSets[0].Components[0].Match.Captures["label"])
	assert.Equal(t, "REDACTED", f.ComponentSets[0].Components[1].Match.Value)
	assert.Equal(t, "match REDACTED here", f.ComponentSets[0].Components[1].Match.Full)
	assert.Equal(t, []string{"primary=[redacted]"}, f.Analysis.Metadata["notes"])
	assert.Equal(t, "[redacted]", f.Analysis.Metadata["scope"])
	require.NotNil(t, f.Analysis.Identity)
	assert.Equal(t, "[redacted]", f.Analysis.Identity.ID)
	assert.Equal(t, "[redacted]", f.ComponentSets[0].Analysis.Debug["echo"])
}

func TestRedactSourceTextMasksNeighbors(t *testing.T) {
	first, second := "first-private-value", "second-private-value"
	line := first + " " + second
	findings := []Finding{
		{Match: Match{Full: first, Value: first, Line: line}},
		{Match: Match{Full: second, Value: second, Line: line, Context: line}},
	}
	RedactSourceText(findings, 50)
	require.Equal(t, first, findings[0].Match.Value, "values are kept for validation")
	masked := MaskSecret(first, 50) + " " + MaskSecret(second, 50)
	for _, finding := range findings {
		redacted := finding.RedactedCopy(50)
		require.Equal(t, masked, redacted.Match.Line)
		require.NotContains(t, redacted.Match.Context, second)
	}
}

func TestRedactSourceTextMasksExtraSecretsOnSingleFinding(t *testing.T) {
	suppressed := "suppressed-secret-value"
	reported := "reported-secret-value"
	line := "client=" + suppressed + "\nsecret=" + reported
	findings := []Finding{{
		Match: Match{
			Full:        line,
			Value:       reported,
			Line:        line,
			Context:     line,
			ValueOffset: strings.Index(line, reported) + 1,
		},
	}}

	RedactSourceText(findings, 100, suppressed)
	require.Equal(t, reported, findings[0].Match.Value, "values are kept for validation")
	wantLine := "client=REDACTED\nsecret=REDACTED"
	require.Equal(t, wantLine, findings[0].Match.Full)
	require.Equal(t, wantLine, findings[0].Match.Line)
	require.Equal(t, wantLine, findings[0].Match.Context)
	require.Equal(t, strings.LastIndex(wantLine, "REDACTED")+1, findings[0].Match.ValueOffset)

	redacted := findings[0].RedactedCopy(100)
	require.Equal(t, "REDACTED", redacted.Match.Value)
	require.Equal(t, wantLine, redacted.Match.Line)
	require.Equal(t, strings.LastIndex(wantLine, "REDACTED")+1, redacted.Match.ValueOffset)
}

func TestRedactValueOffsetClearsWhenOverlappingSecretCrossesBounds(t *testing.T) {
	short, long := "test-token", "test-token-companion"
	line := long
	f := Finding{
		Match: Match{
			Full:        long,
			Value:       short,
			Line:        line,
			ValueOffset: 1,
		},
		ComponentSets: []ComponentSet{{
			Components: []ComponentFinding{{
				RuleID: "comp",
				Match:  Match{Full: long, Value: long, Line: line, ValueOffset: 1},
			}},
		}},
	}
	redacted := f.RedactedCopy(100)
	require.Equal(t, "REDACTED", redacted.Match.Line)
	require.Equal(t, 0, redacted.Match.ValueOffset, "overlapping longer secret must not leak or keep stale offset")
	require.Equal(t, 1, redacted.ComponentSets[0].Components[0].Match.ValueOffset)
}

func TestRedact_RepeatedComponentValues(t *testing.T) {
	// When the same ComponentFinding pointer appears in multiple sets (Cartesian product),
	// partial redaction (percent < 100) must only mask the secret once.
	shared := ComponentFinding{
		RuleID: "rule-a", Match: Match{Value: "abcdefghij", Full: "found abcdefghij here", Captures: map[string]string{"token": "abcdefghij"}, Line: "line abcdefghij here"},
	}
	f := Finding{
		Match: Match{Full: "primary", Value: "primary"},
		ComponentSets: []ComponentSet{
			{Components: []ComponentFinding{shared}},
			{Components: []ComponentFinding{shared}},
		},
	}
	f.Redact(75)
	// Each combination is masked once, without changing the source value.
	for _, set := range f.ComponentSets {
		component := set.Components[0]
		assert.Equal(t, "ab...", component.Match.Value)
		assert.Equal(t, "line ab... here", component.Match.Line)
		assert.Equal(t, "found ab... here", component.Match.Full)
		assert.Equal(t, "ab...", component.Match.Captures["token"])
	}
	assert.Equal(t, "abcdefghij", shared.Match.Value)

}

func TestCloneSeparatesComponentCaptures(t *testing.T) {
	component := ComponentFinding{RuleID: "part", Match: Match{Value: "value", Captures: map[string]string{"region": "original"}}}
	f := Finding{ComponentSets: []ComponentSet{
		{Components: []ComponentFinding{component}},
		{Components: []ComponentFinding{component}},
	}}
	copy := f.Clone()
	copy.ComponentSets[0].Components[0].Match.Captures["region"] = "changed"
	copy.ComponentSets[0].Components[0].Optional = true
	require.Equal(t, "original", f.ComponentSets[0].Components[0].Match.Captures["region"])
	require.Equal(t, "original", copy.ComponentSets[1].Components[0].Match.Captures["region"])
	require.False(t, f.ComponentSets[0].Components[0].Optional)
	require.False(t, copy.ComponentSets[1].Components[0].Optional)
}

func TestMask(t *testing.T) {

	tests := map[string]struct {
		finding Finding
		percent uint
		expect  Finding
	}{
		"normal secret": {
			finding: Finding{Match: Match{Full: "line containing secret", Value: "secret"}},
			expect:  Finding{Match: Match{Full: "line containing se...", Value: "se..."}},
			percent: 75,
		},
		"empty secret": {
			finding: Finding{Match: Match{Full: "line containing", Value: ""}},
			expect:  Finding{Match: Match{Full: "line containing", Value: ""}},
			percent: 75,
		},
		"short secret": {
			finding: Finding{Match: Match{Full: "line containing", Value: "ss"}},
			expect:  Finding{Match: Match{Full: "line containing", Value: "..."}},
			percent: 75,
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			f := test.finding
			e := test.expect
			f.Redact(test.percent)
			assert.Equal(t, e.Match.Value, f.Match.Value)
			assert.Equal(t, e.Match.Full, f.Match.Full)
		})
	}
}

func TestMaskSecret(t *testing.T) {

	tests := map[string]struct {
		secret  string
		percent uint
		expect  string
	}{
		"normal masking":  {secret: "secret", percent: 75, expect: "se..."},
		"high masking":    {secret: "secret", percent: 90, expect: "s..."},
		"low masking":     {secret: "secret", percent: 10, expect: "secre..."},
		"invalid masking": {secret: "secret", percent: 1000, expect: "..."},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			got := MaskSecret(test.secret, test.percent)
			assert.Equal(t, test.expect, got)
		})
	}
}

func TestFindingJSONSchema(t *testing.T) {
	f := Finding{
		RuleID:      "generic-credential-uri",
		Description: "Detected a password embedded in a service connection URI.",
		Confidence:  "low",
		Match: Match{Full: "https://user:pass@host.", Value: "pass", Captures: map[string]string{
			"host":     "host.",
			"password": "pass",
			"scheme":   "https",
			"uri":      "https://user:pass@host.",
			"username": "user",
		}},
		Location: Location{
			Path:        "sources/scm/clone.go",
			StartLine:   189,
			EndLine:     189,
			StartColumn: 56,
			EndColumn:   78,
		},
		Attributes: map[string]string{"resource": "fs.content"},
		Analysis:   Analysis{Severity: SeverityHigh, Identity: &AnalysisIdentity{ID: "user-1", Username: "octocat"}, Capabilities: []Capability{CapabilityRead, CapabilityManageUsers}, Metadata: map[string]any{"permissions": []any{"read_job"}, "notes": []any{"Only the returned permissions were inspected."}}, Status: ValidationStatusValid, StatusReason: "Authenticated", StatusMetadata: map[string]any{"project_id": "project-1"}},
		Tags:       []string{},
	}

	data, err := json.Marshal(f)
	require.NoError(t, err)

	var got map[string]any
	require.NoError(t, json.Unmarshal(data, &got))
	assert.Equal(t, "generic-credential-uri", got["rule_id"])
	assert.Equal(t, "low", got["confidence"])
	assert.Equal(t, map[string]any{
		"path":         "sources/scm/clone.go",
		"start_line":   float64(189),
		"end_line":     float64(189),
		"start_column": float64(56),
		"end_column":   float64(78),
	}, got["location"])
	assert.Equal(t, map[string]any{
		"status":          "valid",
		"status_reason":   "Authenticated",
		"status_metadata": map[string]any{"project_id": "project-1"},
		"severity":        "high",
		"identity":        map[string]any{"id": "user-1", "username": "octocat"},
		"capabilities":    []any{"read", "manage_users"},
		"metadata":        map[string]any{"permissions": []any{"read_job"}, "notes": []any{"Only the returned permissions were inspected."}},
	}, got["analysis"])
	assert.NotContains(t, got["attributes"], "confidence")
	assert.NotContains(t, got, "validation")
	assert.NotContains(t, got, "secret")
	assert.NotContains(t, got, "captureGroups")
	assert.Equal(t, f.Match.Full, got["match"].(map[string]any)["full"])
	assert.Equal(t, f.Match.Value, got["match"].(map[string]any)["value"])
	assert.NotContains(t, got["attributes"], "path")
	assert.NotContains(t, got, "StartLine")
	assert.NotContains(t, got, "ValidationStatus")
	assert.NotContains(t, got, "schema_version")
	assert.NotContains(t, got, "tags")
	f.Tags = nil
	withoutTags, err := json.Marshal(f)
	require.NoError(t, err)
	assert.Equal(t, data, withoutTags, "nil and empty tags are both omitted")

	var roundTrip Finding
	require.NoError(t, json.Unmarshal(data, &roundTrip))
	assert.Equal(t, f, roundTrip)
}

func TestFindingDecodingMetadata(t *testing.T) {
	for _, decoded := range []bool{false, true} {
		t.Run(fmt.Sprintf("decoded=%t", decoded), func(t *testing.T) {
			f := Finding{Tags: []string{"custom"}, ComponentSets: []ComponentSet{{Components: []ComponentFinding{{}}}}}
			if decoded {
				f.Encodings, f.DecodeDepth = []string{"percent", "base64"}, 3
				f.ComponentSets[0].Components[0].Encodings = []string{"hex"}
				f.ComponentSets[0].Components[0].DecodeDepth = 1
			}
			data, err := json.Marshal(f)
			require.NoError(t, err)
			var wire map[string]any
			require.NoError(t, json.Unmarshal(data, &wire))
			if decoded {
				assert.Equal(t, []any{"percent", "base64"}, wire["encodings"])
				assert.Equal(t, float64(3), wire["decode_depth"])
			} else {
				assert.NotContains(t, string(data), "encodings")
				assert.NotContains(t, string(data), "decode_depth")
			}
			assert.Equal(t, []any{"custom"}, wire["tags"])
			var got Finding
			require.NoError(t, json.Unmarshal(data, &got))
			assert.Equal(t, f, got)
			if decoded {
				clone := f.Clone()
				clone.Encodings[0] = "changed"
				clone.ComponentSets[0].Components[0].Encodings[0] = "changed"
				assert.Equal(t, []string{"percent", "base64"}, f.Encodings)
				assert.Equal(t, []string{"hex"}, f.ComponentSets[0].Components[0].Encodings)
			}
		})
	}
}

func TestFindingJSONOmitsInternalAttributes(t *testing.T) {
	f := Finding{
		Location: Location{Path: "secrets.txt"},
		Attributes: map[string]string{
			sources.AttrFSFirstFragment: "true",
		},
	}

	data, err := json.Marshal(f)
	require.NoError(t, err)

	var got map[string]any
	require.NoError(t, json.Unmarshal(data, &got))
	assert.NotContains(t, got, "attributes")
	assert.Equal(t, map[string]any{"path": "secrets.txt"}, got["location"])
	assert.Equal(t, "true", f.Attributes[sources.AttrFSFirstFragment], "marshaling must not mutate the finding")
}

func TestFindingJSONMatchContext(t *testing.T) {
	for _, context := range []string{"", "before\nsource line\nafter"} {
		t.Run(fmt.Sprintf("context=%q", context), func(t *testing.T) {
			match := Match{Full: "match", Value: "value", Line: "source line", Context: context}
			finding := Finding{
				Match:         match,
				ComponentSets: []ComponentSet{{Components: []ComponentFinding{{RuleID: "part", Match: match}}}},
			}
			data, err := json.Marshal(finding)
			require.NoError(t, err)
			var wire map[string]any
			require.NoError(t, json.Unmarshal(data, &wire))
			require.NotContains(t, wire, "match_context")
			require.NotContains(t, wire, "line")
			component := wire["component_sets"].([]any)[0].(map[string]any)["components"].([]any)[0].(map[string]any)
			require.NotContains(t, component, "line")
			for _, value := range []any{wire["match"], component["match"]} {
				matchWire := value.(map[string]any)
				require.NotContains(t, matchWire, "line")
				if context == "" {
					require.NotContains(t, matchWire, "context", "Line must not become default context")
				} else {
					require.Equal(t, context, matchWire["context"])
				}
			}
			var restored Finding
			require.NoError(t, json.Unmarshal(data, &restored))
			for _, restoredMatch := range []Match{restored.Match, restored.ComponentSets[0].Components[0].Match} {
				require.Equal(t, context, restoredMatch.Context)
				require.Empty(t, restoredMatch.Line)
			}
			require.Equal(t, "source line", finding.Match.Line, "serialization must not mutate the original")
		})
	}
}

func TestSetAttributesPromotesConfidence(t *testing.T) {
	attrs := map[string]string{
		sources.AttrPath: "secrets.txt",
		"confidence":     "high",
	}
	var f Finding
	f.SetAttributes(attrs)

	assert.Equal(t, "high", f.Confidence)
	assert.Equal(t, "high", f.Attr("confidence"))
	assert.Equal(t, "secrets.txt", f.Attr(sources.AttrPath))
	assert.NotContains(t, f.Attributes, "confidence")
	assert.Contains(t, attrs, "confidence", "the caller's map must not be mutated")
}

func TestRedactMasksCaptureGroups(t *testing.T) {
	f := Finding{
		Match: Match{Value: "supersecret", Full: "key=supersecret", Captures: map[string]string{
			"token": "supersecret",
			"user":  "alice",
		}, Line: "api key=supersecret here"},
	}
	f.Redact(100)

	if f.Match.Captures["token"] != "REDACTED" {
		t.Errorf("capture group holding the secret must be redacted, got %q", f.Match.Captures["token"])
	}
	if f.Match.Captures["user"] != "REDACTED" {
		t.Errorf("all captures should be masked, got %q", f.Match.Captures["user"])
	}
}

func TestRedactPartiallyMasksCaptureGroups(t *testing.T) {
	f := Finding{
		Match: Match{Value: "abcdefghij", Captures: map[string]string{"t": "abcdefghij"}},
	}
	f.Redact(50)
	if want := MaskSecret("abcdefghij", 50); f.Match.Captures["t"] != want {
		t.Errorf("capture group should be partially masked to %q, got %q", want, f.Match.Captures["t"])
	}
}

func TestRedactedCopyDoesNotMutateOriginal(t *testing.T) {
	component := ComponentFinding{
		Match: Match{Full: "component-secret", Value: "component-secret", Captures: map[string]string{"token": "component-secret"}},
	}
	original := Finding{
		Match:         Match{Full: "primary-secret", Value: "primary-secret", Captures: map[string]string{"token": "primary-secret"}},
		ComponentSets: []ComponentSet{{Components: []ComponentFinding{component}}},
	}

	redacted := original.RedactedCopy(100)

	require.Equal(t, "REDACTED", redacted.Match.Value)
	require.Equal(t, "REDACTED", redacted.Match.Captures["token"])
	require.Equal(t, "REDACTED", redacted.ComponentSets[0].Components[0].Match.Value)
	require.Equal(t, "primary-secret", original.Match.Value)
	require.Equal(t, "primary-secret", original.Match.Captures["token"])
	require.Equal(t, "component-secret", component.Match.Value)
	require.Equal(t, "component-secret", component.Match.Captures["token"])
}

func TestRedactedCopySanitizesValidation(t *testing.T) {
	for _, percent := range []uint{50, 100} {
		primary, component := "test-token", "test-token-companion"
		validation := Analysis{
			Status: ValidationStatusValid,
			Metadata: map[string]any{
				"notes":    []string{primary + " " + component},
				"req_url":  "https://example.invalid/?token=" + primary,
				"req_body": component,
				"resp_body": []any{map[string]any{
					component: []string{primary, component},
				}},
				"headers": map[string]string{"echo": component},
				"status":  200,
				"empty":   "",
			},
		}
		original := Finding{
			Match:    Match{Value: primary},
			Analysis: validation,
			ComponentSets: []ComponentSet{{
				Analysis:   validation,
				Components: []ComponentFinding{{Match: Match{Value: component}}},
			}},
		}
		before, err := json.Marshal(original)
		require.NoError(t, err)
		redacted := original.RedactedCopy(percent)
		encoded, err := json.Marshal(redacted)
		require.NoError(t, err)
		if percent == 100 {
			assert.NotContains(t, string(encoded), primary)
			assert.NotContains(t, string(encoded), component)
		}
		for _, got := range []Analysis{redacted.Analysis, redacted.ComponentSets[0].Analysis} {
			encoded, err := json.Marshal(got)
			require.NoError(t, err)
			assert.NotContains(t, string(encoded), primary)
			assert.NotContains(t, string(encoded), component)
			assert.Equal(t, ValidationStatusValid, got.Status)
			assert.Equal(t, []string{"[redacted] [redacted]"}, got.Metadata["notes"])
			assert.Equal(t, "[redacted]", got.Metadata["req_body"])
			assert.Equal(t, 200, got.Metadata["status"])
			assert.NotContains(t, got.Metadata, "empty")
		}
		after, err := json.Marshal(original)
		require.NoError(t, err)
		assert.Equal(t, string(before), string(after), "redaction must not mutate shared results")
	}
}

func TestMaskSecretMultibyteUTF8(t *testing.T) {
	secret := "日本語パスワード" // 8 runes, 24 bytes

	// At 70% the old byte-based slice cut at byte 7 (inside the 3rd rune),
	// producing invalid UTF-8. The rune-based mask keeps whole runes.
	got := MaskSecret(secret, 70)
	if !utf8.ValidString(got) {
		t.Fatalf("masked multi-byte secret is not valid UTF-8: %q", got)
	}
	if want := string([]rune(secret)[:2]) + "..."; got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestRedactedCopyMasksCompanionValuesAcrossMatches(t *testing.T) {
	const primary, companion = "test-token", "test-token-companion"
	shared := ComponentFinding{Match: Match{Full: primary + " " + companion, Value: companion, Captures: map[string]string{"both": primary + " " + companion}, Line: primary + " " + companion, Context: primary + " " + companion}}
	finding := Finding{
		Match:         Match{Full: primary + " " + companion, Value: primary, Captures: map[string]string{"companion": companion}, Line: primary + " " + companion, Context: primary + " " + companion},
		ComponentSets: []ComponentSet{{Components: []ComponentFinding{shared}}, {Components: []ComponentFinding{shared}}},
	}
	for _, percent := range []uint{50, 100} {
		redacted := finding.RedactedCopy(percent)
		want := "REDACTED"
		if percent < 100 {
			want = "test-..."
		}
		require.Equal(t, want, redacted.Match.Full)
		require.Equal(t, want, redacted.Match.Line)
		require.Equal(t, want, redacted.Match.Context)
		require.Equal(t, want, redacted.Match.Captures["companion"])
		require.Equal(t, want, redacted.ComponentSets[0].Components[0].Match.Value)
		require.Equal(t, want, redacted.ComponentSets[0].Components[0].Match.Captures["both"])
		for _, set := range redacted.ComponentSets {
			require.Equal(t, want, set.Components[0].Match.Line)
			require.Equal(t, want, set.Components[0].Match.Context)
		}

	}
	require.Equal(t, companion, shared.Match.Value)
	require.Equal(t, primary+" "+companion, shared.Match.Line)
	require.Equal(t, primary+" "+companion, shared.Match.Context)
	require.Equal(t, primary+" "+companion, finding.Match.Context)
	require.Equal(t, companion, finding.Match.Captures["companion"])
}

func TestPathOnlyRedactionPreservesEmptyValue(t *testing.T) {
	finding := Finding{Match: Match{Full: "file detected: service.env"}, Location: Location{Path: "service.env"}}
	require.Equal(t, finding, finding.RedactedCopy(100))
	data, err := json.Marshal(finding)
	require.NoError(t, err)
	var wire map[string]any
	require.NoError(t, json.Unmarshal(data, &wire))
	require.Equal(t, map[string]any{"path": "service.env"}, wire["location"])
	require.NotContains(t, wire, "analysis")
}

func TestRedactDoesNotRewriteLocationPath(t *testing.T) {
	// Regression test for #696: the secret value ("postgres") also appears in
	// the file name, and redaction must not rewrite the reported path, or the
	// report points at a file that does not exist.
	newFinding := func() Finding {
		return Finding{
			RuleID: "generic-credential-uri",
			Match: Match{
				Full:  "postgres://postgres:postgres@db.internal:5432/app",
				Value: "postgres",
				Line:  `conn = "postgres://postgres:postgres@db.internal:5432/app"`,
			},
			Attributes: map[string]string{"note": "uses postgres"},
			Location:   Location{Path: "postgres_store.py"},
			ComponentSets: []ComponentSet{{Components: []ComponentFinding{{
				RuleID:   "component",
				Match:    Match{Value: "postgres"},
				Location: Location{Path: "postgres_store.py"},
			}}}},
		}
	}

	finding := newFinding()
	finding.Redact(100)
	require.Equal(t, "postgres_store.py", finding.Location.Path)
	require.Equal(t, "postgres_store.py", finding.ComponentSets[0].Components[0].Location.Path)
	require.Equal(t, "REDACTED", finding.Match.Value)
	require.NotContains(t, finding.Match.Full, "postgres")

	findings := []Finding{newFinding()}
	RedactSourceMetadata(findings, 100)
	require.Equal(t, "postgres_store.py", findings[0].Location.Path)
	require.Equal(t, "postgres_store.py", findings[0].ComponentSets[0].Components[0].Location.Path)
	require.Equal(t, "uses REDACTED", findings[0].Attributes["note"], "attributes must still be masked")
}

func TestRedactedCopySanitizesSourceAndCaptureMaterial(t *testing.T) {
	primary, secondary, companion := "private-primary-value", "private-secondary-value", "private-component-value"
	original := Finding{
		RuleID: "generic-rule", Description: "rule description", Confidence: "high",
		Match:      Match{Full: primary, Value: primary, Captures: map[string]string{"secondary": secondary}, Context: companion},
		Attributes: map[string]string{"git.message": "fix " + primary + "\n" + secondary, "custom.attr": secondary},
		Location:   Location{Path: primary + ".env"}, Tags: []string{"custom-tag"},
		ComponentSets: []ComponentSet{{Components: []ComponentFinding{{RuleID: "component", Match: Match{Value: companion, Captures: map[string]string{"secondary": secondary}}, Location: Location{Path: secondary}}}}},
		Analysis:      Analysis{Status: ValidationStatusValid, StatusReason: secondary, StatusMetadata: map[string]any{"echo": primary}, Metadata: map[string]any{secondary: []any{companion}}},
	}
	redacted := original.RedactedCopy(100)
	data, err := json.Marshal(redacted)
	require.NoError(t, err)
	// Location paths are not redacted (#696): the report must point at the
	// real file, even when a secret value appears in the path itself.
	require.Equal(t, primary+".env", redacted.Location.Path)
	require.Equal(t, secondary, redacted.ComponentSets[0].Components[0].Location.Path)
	// Everywhere else, no secret material may survive: check the JSON with
	// the two (intentionally unredacted) location paths removed.
	sanitized := strings.ReplaceAll(string(data), `"path":"`+primary+`.env"`, `"path":""`)
	sanitized = strings.ReplaceAll(sanitized, `"path":"`+secondary+`"`, `"path":""`)
	for _, value := range []string{primary, secondary, companion} {
		require.NotContains(t, sanitized, value)
	}
	require.Equal(t, "fix "+primary+"\n"+secondary, original.Attributes["git.message"])
	require.Equal(t, secondary, original.Attributes["custom.attr"])
	require.Equal(t, secondary, original.Match.Captures["secondary"])
	require.Equal(t, primary, original.Analysis.StatusMetadata["echo"])
	require.Equal(t, secondary, original.ComponentSets[0].Components[0].Location.Path)
}

func TestRedactPreservesSchemaFieldsAndMapKeys(t *testing.T) {
	original := Finding{
		RuleID:      "generic-credential-uri",
		Description: "Detected a password embedded in a service connection URI, which may expose direct access to the referenced service.",
		Confidence:  "medium",
		Tags:        []string{"uri", "auth"},
		Match: Match{
			Full:  "postgres://u:pw@h:5432/db",
			Value: "pw",
			Line:  `conn = "postgres://u:pw@h:5432/db"`,
			Captures: map[string]string{
				"host":     "h",
				"password": "pw",
				"scheme":   "postgres",
				"uri":      "postgres://u:pw@h:5432/db",
				"username": "u",
			},
		},
		Attributes: map[string]string{
			sources.AttrResource:       sources.ResourceFileContent,
			sources.AttrGitSHA:         "0123456789abcdef",
			sources.AttrGitAuthorEmail: "dev@example.com",
		},
		Location: Location{Path: "app.py"},
		ComponentSets: []ComponentSet{{
			Components: []ComponentFinding{{
				RuleID: "auth-host-component",
				Match: Match{
					Full:     "h",
					Value:    "h",
					Captures: map[string]string{"host": "h", "user": "u"},
				},
			}},
		}},
	}

	redacted := original.RedactedCopy(100)
	assert.Equal(t, original.RuleID, redacted.RuleID)
	assert.Equal(t, original.Description, redacted.Description)
	assert.Equal(t, original.Confidence, redacted.Confidence)
	assert.Equal(t, original.Tags, redacted.Tags)
	assert.Equal(t, map[string]string{
		"host":     "REDACTED",
		"password": "REDACTED",
		"scheme":   "REDACTED",
		"uri":      "REDACTED",
		"username": "REDACTED",
	}, redacted.Match.Captures)
	assert.Contains(t, redacted.Attributes, sources.AttrResource)
	assert.Contains(t, redacted.Attributes, sources.AttrGitSHA)
	assert.Contains(t, redacted.Attributes, sources.AttrGitAuthorEmail)
	assert.Len(t, redacted.Attributes, len(original.Attributes))

	comp := redacted.ComponentSets[0].Components[0]
	assert.Equal(t, "auth-host-component", comp.RuleID)
	assert.Equal(t, map[string]string{"host": "REDACTED", "user": "REDACTED"}, comp.Match.Captures)

	findings := []Finding{original.Clone()}
	RedactSourceMetadata(findings, 100)
	assert.Contains(t, findings[0].Attributes, sources.AttrResource)
	assert.Contains(t, findings[0].Attributes, sources.AttrGitSHA)
	assert.Contains(t, findings[0].Attributes, sources.AttrGitAuthorEmail)
	assert.Len(t, findings[0].Attributes, len(original.Attributes))
}

//nolint:exhaustruct // Only the fields relevant to message reporting are set.
func TestGitMessageReporting(t *testing.T) {
	message := "Subject\n\nBody contains SECRET_BODY\r\n" + strings.Repeat("Long stack trace\r\n", 100)
	for _, resource := range []string{sources.ResourceGitCommitMessage, sources.ResourceGitPatchContent} {
		t.Run(resource, func(t *testing.T) {
			f := Finding{
				Match:      Match{Full: "SECRET_BODY", Value: "SECRET_BODY", Line: "Body contains SECRET_BODY"},
				Location:   Location{StartLine: 3, EndLine: 3, StartColumn: 15, EndColumn: 26},
				Attributes: map[string]string{sources.AttrResource: resource, sources.AttrGitMessage: message},
			}
			original := f.Clone()
			for _, redact := range []uint{0, 100} {
				visible := f
				if redact != 0 {
					visible = f.RedactedCopy(redact)
				}
				data, err := json.Marshal(visible)
				require.NoError(t, err)
				var decoded Finding
				require.NoError(t, json.Unmarshal(data, &decoded))
				require.Equal(t, "Subject...", decoded.Attr(sources.AttrGitMessage))
				require.Equal(t, f.Location, decoded.Location)
				var out bytes.Buffer
				require.NoError(t, WritePretty(&out, f, PrettyOptions{NoColor: true, Redact: redact}))
				require.Contains(t, out.String(), "git.message ...... Subject...\n")
				require.Contains(t, out.String(), "│ 3 │ Body contains "+visible.Match.Value)
				require.NotContains(t, out.String(), "Long stack trace")
				require.NotContains(t, out.String(), `\r\n`)
				if redact != 0 {
					require.NotContains(t, out.String(), "SECRET_BODY")
					require.NotContains(t, string(data), "SECRET_BODY")
				}
			}
			require.Equal(t, original, f, "reporting must not mutate source attributes")
		})
	}
}
