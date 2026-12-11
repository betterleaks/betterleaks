package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWritePrettyEscapesMetadataControls(t *testing.T) {
	f := Finding{
		RuleID:   "test",
		Match:    Match{Value: "token", Full: "token", Line: "token"},
		Location: Location{Path: "/file\nforged\r\x1b[2J", StartLine: 1},
		Attributes: map[string]string{
			"custom.author":  "Team\nforged\r\x1b[2J\x1b]0;title\a",
			"arbitrary\nkey": "tab\tbackspace\bhidden\u202etext",
			"printable":      `Team "One" — path\name`,
		},
	}
	original := f.Clone()
	for _, noColor := range []bool{false, true} {
		var out bytes.Buffer
		require.NoError(t, WritePretty(&out, f, PrettyOptions{NoColor: noColor}))
		for _, unsafe := range []string{"\nforged", "\r", "\x1b[2J", "\x1b]0;title", "\a", "\t", "\b", "\u202e", "arbitrary\nkey"} {
			require.NotContains(t, out.String(), unsafe)
		}
		require.Contains(t, out.String(), `Team\nforged\r\x1b[2J\x1b]0;title\a`)
		require.Contains(t, out.String(), `arbitrary\nkey`)
		require.Contains(t, out.String(), `tab\tbackspace\bhidden\u202etext`)
		require.Contains(t, out.String(), f.Attributes["printable"])
	}
	require.Equal(t, original, f)
	data, err := json.Marshal(f)
	require.NoError(t, err)
	var decoded Finding
	require.NoError(t, json.Unmarshal(data, &decoded))
	require.Equal(t, f.Attributes, decoded.Attributes, "structured reports preserve the original values")
}

func TestWritePrettyBinarySnippet(t *testing.T) {
	const secret = "token-example"
	prefix := secret + strings.Repeat("x", 120) + "\x00\xff\x1b[2J\r\b"
	f := Finding{
		RuleID:   "test",
		Match:    Match{Full: secret, Value: secret, Line: prefix + secret + "\x00tail"},
		Location: Location{StartLine: 236634, StartColumn: len(prefix) + 1},
	}
	original := f.Clone()
	var out bytes.Buffer
	require.NoError(t, WritePretty(&out, f, PrettyOptions{NoColor: true}))
	assert.True(t, utf8.Valid(out.Bytes()))
	assert.Contains(t, out.String(), "⟨binary⟩ "+secret+" ⟨binary⟩ tail")
	assert.Contains(t, out.String(), "│ 236634 │ …")
	assert.NotContains(t, out.String(), "encoding")
	assert.NotContains(t, out.String(), "line ....")
	assert.NotContains(t, out.String(), "column ....")
	assert.NotContains(t, out.String(), "\x00")
	assert.NotContains(t, out.String(), "\x1b")
	rows := strings.Split(out.String(), "\n")
	require.Len(t, strings.Split(rows[2], secret), 2, "window must contain only the second occurrence")
	assert.Contains(t, rows[3], strings.Repeat("^", len(secret)))
	assert.Equal(t, displayWidth(rows[2][:strings.Index(rows[2], secret)]),
		displayWidth(rows[3][:strings.Index(rows[3], "^")]), "caret must align with the secret")
	assert.Equal(t, original, f)
}

func TestWritePrettyChunkedLineHighlightsOwnOccurrence(t *testing.T) {
	const secret = "token-example"
	line := "a=" + secret + " b=" + secret
	f := Finding{
		RuleID: "test",
		Match:  Match{Full: secret, Value: secret, Line: line, LineColumnOffset: 1000},
		// The first occurrence, as a column in the full source line.
		Location: Location{StartLine: 1, StartColumn: 1000 + 3},
	}
	var out bytes.Buffer
	require.NoError(t, WritePretty(&out, f, PrettyOptions{NoColor: true}))
	rows := strings.Split(out.String(), "\n")
	caret := -1
	for i, row := range rows {
		if strings.Contains(row, "^") {
			caret = i
			break
		}
	}
	require.Positive(t, caret, out.String())
	text := rows[caret-1]
	first := strings.Index(text, secret)
	require.GreaterOrEqual(t, first, 0, out.String())
	assert.Equal(t, displayWidth(text[:first]), displayWidth(rows[caret][:strings.Index(rows[caret], "^")]),
		"caret must point at the first occurrence")
}

func TestWritePrettyDecodedValue(t *testing.T) {
	for _, line := range []string{"unrelated binary prefix\x00dG9rZW4=", "token also appears elsewhere"} {
		f := Finding{
			Match:       Match{Full: "api_key=token", Value: "token", Line: line},
			Location:    Location{StartLine: 42, StartColumn: 200},
			Tags:        []string{},
			Encodings:   []string{"base64"},
			DecodeDepth: 1,
		}
		original := f.Clone()
		var out bytes.Buffer
		require.NoError(t, WritePretty(&out, f, PrettyOptions{NoColor: true}))
		assert.Contains(t, out.String(), "│ 42 │ api_key=token\n│    │         ^^^^^\n")
		assert.NotContains(t, out.String(), "decoded value:")
		assert.Contains(t, out.String(), "encoding ...... base64")
		assert.NotContains(t, out.String(), "line ....")
		assert.NotContains(t, out.String(), "column ....")
		assert.NotContains(t, out.String(), "source:")
		assert.NotContains(t, out.String(), "unrelated binary prefix")
		out.Reset()
		require.NoError(t, WritePretty(&out, f, PrettyOptions{NoColor: true, Redact: 100}))
		assert.Contains(t, out.String(), "│ 42 │ api_key=REDACTED\n│    │         ^^^^^^^^\n")
		assert.NotContains(t, out.String(), "token")
		assert.Equal(t, original, f, "preview must not change report values or coordinates")
	}
}

func TestWritePrettyMissingSourceValue(t *testing.T) {
	f := Finding{Match: Match{Value: "token\x00\xff\n\x1b[2J"}}
	var out bytes.Buffer
	require.NoError(t, WritePretty(&out, f, PrettyOptions{NoColor: true}))
	assert.Contains(t, out.String(), `value: "token\x00\xff\n\x1b[2J"`)
	assert.True(t, utf8.Valid(out.Bytes()))
}

func TestWritePrettyRuleTagsDoNotImplyDecoding(t *testing.T) {
	f := Finding{
		Match:    Match{Line: "api_key=token", Full: "token", Value: "token"},
		Location: Location{StartLine: 42, StartColumn: 9},
		Tags:     []string{"decoded:base64", "decode-depth:1"},
	}
	var out bytes.Buffer
	require.NoError(t, WritePretty(&out, f, PrettyOptions{NoColor: true}))
	assert.Contains(t, out.String(), "│ 42 │ api_key=token")
	assert.NotContains(t, out.String(), "encoding")
}

func TestWritePrettyBinarySecretBytes(t *testing.T) {
	secret := "tok\x00\xffen"
	f := Finding{
		Match: Match{Full: secret, Value: secret, Line: "before\x00\xff" + secret + "\x00after"},
	}
	var out bytes.Buffer
	require.NoError(t, WritePretty(&out, f, PrettyOptions{NoColor: true}))
	assert.Contains(t, out.String(), `before ⟨binary⟩ tok\x00\xffen ⟨binary⟩ after`)
	assert.Contains(t, out.String(), strings.Repeat("^", len(`tok\x00\xffen`)))
	out.Reset()
	require.NoError(t, WritePretty(&out, f, PrettyOptions{NoColor: true, Redact: 100}))
	assert.Contains(t, out.String(), "before ⟨binary⟩ REDACTED ⟨binary⟩ after")
	assert.Contains(t, out.String(), "^^^^^^^^")
	assert.NotContains(t, out.String(), "tok")
}

func TestWritePrettyDecodedEncodings(t *testing.T) {
	f := Finding{
		Match:       Match{Full: "api_key=" + strings.Repeat("x", 120), Value: strings.Repeat("x", 120)},
		Tags:        []string{},
		Encodings:   []string{"base64", "percent"},
		DecodeDepth: 2,
	}
	var out bytes.Buffer
	require.NoError(t, WritePretty(&out, f, PrettyOptions{NoColor: true, Width: 60}))
	assert.Contains(t, out.String(), "encoding ...... base64, percent")
	assert.NotContains(t, out.String(), "line ....")
	assert.NotContains(t, out.String(), "column ....")
	assert.NotContains(t, out.String(), "decode-depth")
	assert.Contains(t, out.String(), ". (120 bytes)")
	assert.Contains(t, out.String(), "…")
}

type failingPrettyWriter struct {
	err   error
	calls int
}

func (w *failingPrettyWriter) Write([]byte) (int, error) {
	w.calls++
	return 0, w.err
}

func TestWritePrettyReportsWriterError(t *testing.T) {
	want := errors.New("output disconnected")
	w := &failingPrettyWriter{err: want}
	err := WritePretty(w, simpleFinding, PrettyOptions{})
	require.ErrorIs(t, err, want)
	require.Equal(t, 1, w.calls, "do not continue writing after failure")
	require.Error(t, WritePretty(nil, simpleFinding, PrettyOptions{}))
}

func TestWritePrettyKeepsMetadataAligned(t *testing.T) {
	var out bytes.Buffer
	f := simpleFinding
	f.Confidence = "high"
	require.NoError(t, WritePretty(&out, f, PrettyOptions{NoColor: true}))
	require.Contains(t, out.String(), "│   path ............ auth.py\n│   confidence ...... HIGH\n│ attributes:")
}

func TestPrintPrettyAnalysisMetadata(t *testing.T) {
	var output bytes.Buffer

	finding := Finding{Analysis: Analysis{
		Severity: SeverityHigh,
		Metadata: map[string]any{
			"permissions": []any{"create_access_request", "read_personal_access_token"},
		},
	}}
	require.NoError(t, WritePretty(&output, finding, PrettyOptions{NoColor: true}))
	assert.Contains(t, output.String(), "metadata.permissions")
	assert.Contains(t, output.String(), "[create_access_request, read_personal_access_token]")
}

func TestPrintComponentFindingsOmitsAnalysis(t *testing.T) {
	var output bytes.Buffer

	finding := Finding{ComponentSets: []ComponentSet{{
		Components: []ComponentFinding{{
			RuleID:   "cloudflare-account-id.1",
			Match:    Match{Value: "account-id"},
			Location: Location{StartLine: 3},
		}},
		Analysis: Analysis{Severity: SeverityHigh, Capabilities: []Capability{CapabilityRead, CapabilityWrite}, Status: ValidationStatusValid},
	}}}
	require.NoError(t, WritePretty(&output, finding, PrettyOptions{NoColor: true}))
	assert.Contains(t, output.String(), "cloudflare-account-id.1:3")
	assert.NotContains(t, output.String(), "analysis")
	assert.NotContains(t, output.String(), "read, write")
}

func TestGitLocalOnlyPresentation(t *testing.T) {
	var f Finding
	f.RuleID = "test"
	f.Match.Value, f.Match.Full, f.Match.Line = "token", "token", "token"
	f.Attributes = map[string]string{"resource": "git.blob", "git.blob_sha": strings.Repeat("a", 40)}
	var out bytes.Buffer
	var options PrettyOptions
	options.NoColor = true
	require.NoError(t, WritePretty(&out, f, options))
	require.Contains(t, out.String(), "local only")
	require.Empty(t, f.Attr("url"))
	data, err := json.Marshal(f)
	require.NoError(t, err)
	require.NotContains(t, string(data), "local only")
	f.Attributes["url"] = "https://github.com/owner/repo/commit/abc"
	out.Reset()
	require.NoError(t, WritePretty(&out, f, options))
	require.NotContains(t, out.String(), "local only")
	require.Contains(t, out.String(), f.Attr("url"))
}

func TestWritePrettyRedactedMultiLineCaretPointsAtOwnSecret(t *testing.T) {
	const (
		clientID = "RFbD56TI2smTyVsGd5Xav0yu"
		secret   = "45251d310b5dc8c8cdd6b830c2e499"
	)
	snippet := "plaid.open(\n  api_key={\n    \"clientId\": \"" + clientID + "\",\n    \"secret\": \"" + secret + "\","
	for _, percent := range []uint{50, 100} {
		t.Run(fmt.Sprintf("redact=%d", percent), func(t *testing.T) {
			findings := []Finding{
				{
					RuleID: "plaid-client-id",
					Match: Match{
						Full:        snippet[:strings.Index(snippet, ",\n")],
						Value:       clientID,
						Line:        snippet[:strings.Index(snippet, "\n    \"secret\"")],
						ValueOffset: strings.Index(snippet, clientID) + 1,
					},
					Location: Location{StartLine: 1, EndLine: 3, StartColumn: 1, EndColumn: 41},
				},
				{
					RuleID: "plaid-secret-key",
					Match: Match{
						Full:        snippet[:len(snippet)-1],
						Value:       secret,
						Line:        snippet,
						ValueOffset: strings.Index(snippet, secret) + 1,
					},
					Location: Location{StartLine: 1, EndLine: 4, StartColumn: 1, EndColumn: 46},
				},
			}
			RedactSourceText(findings, percent)

			var out bytes.Buffer
			require.NoError(t, WritePretty(&out, findings[1], PrettyOptions{NoColor: true, Redact: percent}))
			got := out.String()
			require.NotContains(t, got, clientID)
			require.NotContains(t, got, secret)

			maskedSecret := "REDACTED"
			maskedClient := "REDACTED"
			if percent < 100 {
				maskedSecret = MaskSecret(secret, percent)
				maskedClient = MaskSecret(clientID, percent)
			}
			want := "│ 1 │ plaid.open(\n" +
				"│ 2 │   api_key={\n" +
				"│ 3 │     \"clientId\": \"" + maskedClient + "\",\n" +
				"│ 4 │     \"secret\": \"" + maskedSecret + "\",\n" +
				"│   │                " + strings.Repeat("^", len(maskedSecret)) + "\n"
			require.Contains(t, got, want)
		})
	}
}
