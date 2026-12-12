package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"github.com/betterleaks/betterleaks/v2/fingerprint"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestJSONWriterContract(t *testing.T) {
	for _, format := range []struct {
		name  string
		new   func(io.Writer) (FindingWriter, error)
		write func(io.Writer, []Finding) error
		empty string
	}{
		{"json", NewJSONWriter, WriteJSON, "[]\n"},
		{"jsonl", NewJSONLWriter, WriteJSONL, ""},
	} {
		for _, count := range []int{0, 2} {
			t.Run(fmt.Sprintf("%s/findings=%d", format.name, count), func(t *testing.T) {
				_, err := format.new(nil)
				require.Error(t, err)
				output, err := os.CreateTemp(t.TempDir(), "report")
				require.NoError(t, err)
				t.Cleanup(func() { _ = output.Close() })
				writer, err := format.new(output)
				require.NoError(t, err)
				var want []Finding
				for i := range count {
					finding := simpleFinding
					finding.RuleID = fmt.Sprintf("rule-%d", i)
					want = append(want, finding)
					require.NoError(t, writer.WriteFinding(finding))
					data, err := os.ReadFile(output.Name())
					require.NoError(t, err)
					require.Contains(t, string(data), finding.RuleID, "findings must be written before Close")
				}
				require.NoError(t, writer.Close())
				finished, err := os.ReadFile(output.Name())
				require.NoError(t, err)
				require.NoError(t, writer.Close())
				require.Error(t, writer.WriteFinding(simpleFinding))
				unchanged, err := os.ReadFile(output.Name())
				require.NoError(t, err)
				assert.Equal(t, finished, unchanged)
				_, err = output.WriteString("caller still owns output")
				require.NoError(t, err)

				var batch bytes.Buffer
				require.NoError(t, format.write(&batch, want))
				assert.Equal(t, string(finished), batch.String())
				if count == 0 {
					assert.Equal(t, format.empty, string(finished))
					batch.Reset()
					require.NoError(t, format.write(&batch, []Finding{}))
					assert.Equal(t, format.empty, batch.String())
					return
				}
				var got []Finding
				if format.name == "json" {
					require.NoError(t, json.Unmarshal(finished, &got))
					assert.NotContains(t, string(finished), `"schema_version"`)
				} else {
					for _, line := range bytes.Split(bytes.TrimSpace(finished), []byte("\n")) {
						var record struct {
							SchemaVersion string  `json:"schema_version"`
							Finding       Finding `json:"finding"`
						}
						require.NoError(t, json.Unmarshal(line, &record))
						assert.Equal(t, SchemaVersion, record.SchemaVersion)
						got = append(got, record.Finding)
					}
				}
				assert.Equal(t, want, got)
			})
		}
	}
}

func TestJSONWritersPropagateOutputErrors(t *testing.T) {
	want := errors.New("output disconnected")
	for _, write := range []func(io.Writer, []Finding) error{WriteJSON, WriteJSONL} {
		require.ErrorIs(t, write(&failingPrettyWriter{err: want}, []Finding{simpleFinding}), want)
	}
}

func TestReportsSummarizeComponentAnalysis(t *testing.T) {
	analysis := Analysis{
		Status: ValidationStatusValid, Severity: SeverityHigh,
		StatusReason:   "Authenticated",
		Identity:       &AnalysisIdentity{Username: "owner"},
		Capabilities:   []Capability{CapabilityWrite},
		Metadata:       map[string]any{"acl": []string{"search", "addObject"}, "notes": []string{"Permissions outside these indexes were not inspected."}},
		StatusMetadata: map[string]any{"username": "owner"},
		Debug:          map[string]any{"validation": "diagnostics"},
	}
	finding := Finding{
		RuleID: "composite", Match: Match{Value: "primary-secret"}, Analysis: analysis,
		ComponentSets: []ComponentSet{
			{Components: []ComponentFinding{
				{RuleID: "part", Match: Match{Value: "component-secret"}, Location: Location{StartLine: 10}},
				{RuleID: "region", Optional: true, Match: Match{Value: "us-east-1"}, Location: Location{StartLine: 11}},
			}, Analysis: analysis},
			{Analysis: Analysis{Status: ValidationStatusInvalid, StatusReason: "Unauthorized"}},
			{Analysis: Analysis{Metadata: map[string]any{"notes": []string{"No provider result"}}}},
		},
	}
	finding.Match.Fingerprint = fingerprint.Format(fingerprint.Sum([]byte(finding.Match.Value)))
	for i := range finding.ComponentSets[0].Components {
		m := &finding.ComponentSets[0].Components[i].Match
		m.Fingerprint = fingerprint.Format(fingerprint.Sum([]byte(m.Value)))
	}
	original := finding.Clone()
	for _, redact := range []bool{false, true} {
		for _, format := range []string{"json", "jsonl", "credential"} {
			t.Run(fmt.Sprintf("%s/redact=%t", format, redact), func(t *testing.T) {
				input := finding
				if redact {
					input = input.RedactedCopy(100)
				}
				var output bytes.Buffer
				switch format {
				case "json":
					require.NoError(t, WriteJSON(&output, []Finding{input}))
				case "jsonl":
					require.NoError(t, WriteJSONL(&output, []Finding{input}))
				case "credential":
					require.NoError(t, (CredentialReporter{Format: CredentialReportFormatJSONL}).Write(&output, NewCredentialReport(input, nil)))
				}
				var record map[string]any
				if format == "json" {
					var records []map[string]any
					require.NoError(t, json.Unmarshal(output.Bytes(), &records))
					require.Len(t, records, 1)
					record = records[0]
				} else {
					require.NoError(t, json.Unmarshal(output.Bytes(), &record))
				}
				if format == "jsonl" {
					assert.Equal(t, SchemaVersion, record["schema_version"])
					record = record["finding"].(map[string]any)
				}
				if format != "credential" {
					assert.NotContains(t, record, "schema_version")
				}
				expected, err := json.Marshal(analysis)
				require.NoError(t, err)
				actual, err := json.Marshal(record["analysis"])
				require.NoError(t, err)
				assert.JSONEq(t, string(expected), string(actual), "parent retains full analysis")
				sets := record["component_sets"].([]any)
				require.Len(t, sets, 3)
				assert.Equal(t, map[string]any{"status": "valid", "severity": "high"}, sets[0].(map[string]any)["analysis"])
				assert.Equal(t, map[string]any{"status": "invalid"}, sets[1].(map[string]any)["analysis"])
				assert.NotContains(t, sets[2].(map[string]any), "analysis")
				components := sets[0].(map[string]any)["components"].([]any)
				require.Len(t, components, 2)
				assert.NotContains(t, components[0].(map[string]any), "optional")
				assert.Equal(t, true, components[1].(map[string]any)["optional"])
				if format != "credential" {
					assert.Contains(t, components[0].(map[string]any), "location")
					assert.Equal(t, finding.Match.Fingerprint, record["match"].(map[string]any)["fingerprint"])
					for i, component := range components {
						assert.Equal(t, finding.ComponentSets[0].Components[i].Match.Fingerprint, component.(map[string]any)["match"].(map[string]any)["fingerprint"])
					}
				}
				if redact {
					assert.NotContains(t, output.String(), "primary-secret")
					assert.NotContains(t, output.String(), "component-secret")
				}
				assert.Equal(t, original, finding, "reporting must not mutate the analyzer's results")
			})
		}
	}
}

var simpleFinding = Finding{
	Description: "",
	RuleID:      "test-rule",
	Confidence:  "medium",
	Match:       Match{Full: "line containing secret", Value: "a secret"},
	Location: Location{
		Path:        "auth.py",
		StartLine:   1,
		EndLine:     2,
		StartColumn: 1,
		EndColumn:   2,
	},
	Attributes: map[string]string{
		sources.AttrGitSHA:         "0000000000000000",
		sources.AttrGitAuthorName:  "John Doe",
		sources.AttrGitAuthorEmail: "johndoe@gmail.com",
		sources.AttrGitDate:        "10-19-2003",
		sources.AttrGitMessage:     "opps",
	},
}

func TestWriteJSON(t *testing.T) {
	var output bytes.Buffer
	require.NoError(t, WriteJSON(&output, []Finding{simpleFinding}))
	want, err := os.ReadFile("../testdata/expected/report/json_simple.json")
	require.NoError(t, err)
	assert.JSONEq(t, string(want), output.String())
}

func TestScanMetadataMatchesJSONSchema(t *testing.T) {
	rawSchema, err := os.ReadFile("../docs/schemas/findings.schema.json")
	require.NoError(t, err)
	var schema struct {
		Defs map[string]struct {
			Required   []string       `json:"required"`
			Properties map[string]any `json:"properties"`
		} `json:"$defs"`
		Examples []json.RawMessage `json:"examples"`
	}
	require.NoError(t, json.Unmarshal(rawSchema, &schema))
	require.NotEmpty(t, schema.Examples)
	for i, example := range schema.Examples {
		var doc struct {
			SchemaVersion string       `json:"schema_version"`
			Scan          ScanMetadata `json:"scan"`
			Findings      []Finding    `json:"findings"`
		}
		dec := json.NewDecoder(bytes.NewReader(example))
		dec.DisallowUnknownFields()
		require.NoError(t, dec.Decode(&doc), "example %d must decode strictly into ScanMetadata", i)
		assert.Equal(t, SchemaVersion, doc.SchemaVersion)
	}

	now := time.Date(2026, 9, 23, 17, 0, 0, 0, time.UTC)
	full := ScanMetadata{
		State:              ScanStateComplete,
		Source:             ScanSource{Type: "git", Targets: []string{"."}},
		Started:            now,
		Finished:           now.Add(time.Second),
		BetterleaksVersion: "v2.0.0",
		ConfigHash:         "0000000000000000000000000000000000000000000000000000000000000000",
		Summary: ScanSummary{
			BytesScanned:  123,
			SourceSummary: &sources.Summary{Counts: map[string]uint64{sources.SummaryCommits: 4}},
		},
	}
	encoded, err := json.Marshal(full)
	require.NoError(t, err)

	var scanObj map[string]any
	require.NoError(t, json.Unmarshal(encoded, &scanObj))
	for k := range scanObj {
		assert.Contains(t, schema.Defs["scan"].Properties, k, "unexpected scan key %q", k)
	}
	for _, req := range schema.Defs["scan"].Required {
		assert.Contains(t, scanObj, req, "missing required scan key %q", req)
	}

	summaryObj, ok := scanObj["summary"].(map[string]any)
	require.True(t, ok)
	for k := range summaryObj {
		assert.Contains(t, schema.Defs["scanSummary"].Properties, k, "unexpected summary key %q", k)
	}
	for _, req := range schema.Defs["scanSummary"].Required {
		assert.Contains(t, summaryObj, req, "missing required summary key %q", req)
	}

	sourceSummaryObj, ok := summaryObj["source_summary"].(map[string]any)
	require.True(t, ok)
	for k := range sourceSummaryObj {
		assert.Contains(t, schema.Defs["sourceSummary"].Properties, k, "unexpected source_summary key %q", k)
	}

	// Without SourceSummary, source_summary must be omitted while required keys remain present.
	full.Summary.SourceSummary = nil
	encoded, err = json.Marshal(full)
	require.NoError(t, err)
	var withoutSource map[string]any
	require.NoError(t, json.Unmarshal(encoded, &withoutSource))
	summaryObj = withoutSource["summary"].(map[string]any)
	assert.NotContains(t, summaryObj, "source_summary")
	for _, req := range schema.Defs["scanSummary"].Required {
		assert.Contains(t, summaryObj, req, "missing required summary key %q", req)
	}
}
