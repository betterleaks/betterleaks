//go:build cgo && betterleaks_ffi

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
)

const testConfig = `
[[rules]]
id = "example"
description = "Example token"
regex = '''example_[a-f0-9]{32}'''
keywords = ["example_"]
`

const testToken = "example_0123456789abcdef0123456789abcdef"

func scannerForTest(t *testing.T, cfg string, extra map[string]any) *nativeScanner {
	t.Helper()
	options := map[string]any{"config_toml": cfg, "workers": 2}
	for key, value := range extra {
		options[key] = value
	}
	encoded, err := json.Marshal(options)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newScanner(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMatchesGoSDK(t *testing.T) {
	input := "é\x00TOKEN=" + testToken + "\n"
	native := scannerForTest(t, testConfig, nil)
	encoded, err := native.process([]byte(input), []byte(`{"path":"config.env"}`))
	if err != nil {
		t.Fatal(err)
	}
	var response scanResponse
	if err := json.Unmarshal(encoded, &response); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ParseTOMLString(testConfig, "")
	if err != nil {
		t.Fatal(err)
	}
	scanner, err := scan.New(cfg, scan.WithRegexEngine(re2.RE2{}))
	if err != nil {
		t.Fatal(err)
	}
	var expected []report.Finding
	summary, err := scanner.Scan(context.Background(), &sources.Reader{
		Content: strings.NewReader(input), Attributes: map[string]string{"path": "config.env"},
	}, func(f report.Finding) error { expected = append(expected, f); return nil })
	if err != nil {
		t.Fatal(err)
	}
	// Compare report semantics, including custom marshaling and omitted fields.
	want, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(response.Findings)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != string(got) || response.Summary.BytesInspected != summary.BytesInspected {
		t.Fatalf("native response differs from Go SDK: %s vs %s", got, want)
	}
	if len(response.Findings) != 1 || response.Findings[0].Match.Value != testToken {
		t.Fatalf("unexpected findings: %d", len(response.Findings))
	}
}

func TestLimitsAndErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts string
		code int32
	}{
		{"unknown option", `{"wokers":1}`, statusInvalid},
		{"null options", `null`, statusInvalid},
		{"trailing value", `{} {}`, statusInvalid},
		{"invalid config", `{"config_toml":"not = [valid"}`, statusConfig},
		{"regex compilation", `{"config_toml":"[[rules]]\nid='broken'\nregex='('"}`, statusConfig},
		{"input limit", `{"max_input_bytes":0}`, statusInvalid},
		{"finding limit", `{"max_findings":100001}`, statusInvalid},
		{"worker limit", `{"workers":1025}`, statusInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newScanner([]byte(tc.opts))
			var api *apiError
			if !errors.As(err, &api) || api.status != tc.code {
				t.Fatalf("expected status %d, got %v", tc.code, err)
			}
		})
	}
	s := scannerForTest(t, testConfig, map[string]any{"max_findings": 1, "max_input_bytes": 100})
	for _, tc := range []struct {
		input, attrs []byte
		status       int32
	}{
		{[]byte(strings.Repeat("x", 101)), nil, statusLimit},
		{[]byte(testToken + " " + testToken), nil, statusLimit},
		{[]byte{0xff}, nil, statusInvalid},
		{nil, []byte(`[]`), statusInvalid},
		{nil, []byte(`{"path":3}`), statusInvalid},
	} {
		result, err := s.process(tc.input, tc.attrs)
		var api *apiError
		if result != nil || !errors.As(err, &api) || api.status != tc.status {
			t.Fatalf("expected no partial result and status %d, got %s, %v", tc.status, result, err)
		}
	}
	// Limit errors must not poison reuse of the same scanner.
	if _, err := s.process([]byte(testToken), nil); err != nil {
		t.Fatal(err)
	}
}

func TestPrefilterAndHandleLifetime(t *testing.T) {
	s := scannerForTest(t, "prefilter = '''attributes[\"path\"] == \"ignored.env\"'''\n"+testConfig, nil)
	encoded, err := s.process([]byte(testToken), []byte(`{"path":"ignored.env"}`))
	if err != nil {
		t.Fatal(err)
	}
	var response scanResponse
	if err := json.Unmarshal(encoded, &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Findings) != 0 || response.Summary.BytesInspected != 0 {
		t.Fatal("source prefilter was not applied")
	}
	handle, err := scanners.add(s)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := scanners.get(handle)
	if err != nil || retained != s {
		t.Fatal("registered scanner cannot be retrieved")
	}
	if scanners.remove(handle) == nil || scanners.remove(handle) != nil {
		t.Fatal("handle deletion must succeed exactly once")
	}
	if _, err := scanners.get(handle); err == nil {
		t.Fatal("deleted handle remains accessible")
	}
	if _, err := retained.process([]byte(testToken), []byte(`{"path":"included.env"}`)); err != nil {
		t.Fatalf("in-flight reference invalidated by deletion: %v", err)
	}
}

func TestConcurrentScans(t *testing.T) {
	s := scannerForTest(t, testConfig, nil)
	handle, err := scanners.add(s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { scanners.remove(handle) })
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			for range 25 {
				scanner, err := scanners.get(handle)
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := scanner.process([]byte(testToken), nil); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	group.Wait()
}

func TestScanFileUsesFilesystemSource(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.env")
	cfgPath := filepath.Join(dir, "rules.toml")
	if err := os.WriteFile(cfgPath, []byte(testConfig+"\npath = 'config[.]env$'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	configJSON, err := json.Marshal(scannerOptions{engineOptions: engineOptions{ConfigPath: cfgPath, MaxInputBytes: len(testToken)}, MaxFindings: 1})
	if err != nil {
		t.Fatal(err)
	}
	s, err := newScanner(configJSON)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(testToken), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := s.scanFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var response scanResponse
	if err := json.Unmarshal(result, &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Findings) != 1 || response.Findings[0].Location.Path != path ||
		response.Summary.BytesInspected != uint64(len(testToken)) {
		t.Fatalf("unexpected file scan: %+v", response)
	}
	for _, tc := range []struct {
		path   string
		status int32
	}{
		{dir, statusInvalid}, {filepath.Join(dir, "missing"), statusScan}, {cfgPath, statusLimit},
	} {
		result, err := s.scanFile(tc.path)
		var api *apiError
		if result != nil || !errors.As(err, &api) || api.status != tc.status {
			t.Fatalf("scanFile(%q) returned %s, %v", tc.path, result, err)
		}
	}
}

func TestNativeRedactor(t *testing.T) {
	options, err := json.Marshal(map[string]any{
		"config_toml": "prefilter = '''attributes[\"path\"] == \"skip.env\"'''\n" + testConfig,
		"replacement": "secret-{n}", "max_input_bytes": len(testToken),
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := newRedactor(options)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ attrs, want string }{
		{`{"path":"skip.env"}`, testToken}, {`{"path":"keep.env"}`, "secret-1"},
	} {
		got, err := r.process([]byte(testToken), []byte(tc.attrs))
		if err != nil || string(got) != tc.want {
			t.Fatalf("got %q, %v", got, err)
		}
	}
	repeatOpts, err := json.Marshal(map[string]any{
		"config_toml": "[[rules]]\nid = 'kv'\nregex = 'KEY=([A-Za-z0-9:]+)'\n",
		"replacement": "secret-{n}",
	})
	if err != nil {
		t.Fatal(err)
	}
	rr, err := newRedactor(repeatOpts)
	if err != nil {
		t.Fatal(err)
	}
	gotRepeat, err := rr.process([]byte("Bearer admin:Hunter2Secret99 && KEY=admin:Hunter2Secret99"), nil)
	if err != nil || string(gotRepeat) != "Bearer secret-1 && KEY=secret-1" {
		t.Fatalf("repeat redaction got %q, %v", gotRepeat, err)
	}
	for _, input := range [][]byte{{0xff}, []byte(testToken + "x")} {
		if out, err := r.process(input, nil); out != nil || err == nil {
			t.Fatal("invalid input did not fail")
		}
	}
}

func TestReportMasksSharedMetadataAcrossFragments(t *testing.T) {
	other := "example_abcdef0123456789abcdef0123456789"
	input := []byte(testToken + "\n" + strings.Repeat("abc\n", 65536) + other + "\n")
	attrs, err := json.Marshal(map[string]string{"path": other, "note": testToken + " value=" + other})
	if err != nil {
		t.Fatal(err)
	}
	scanner := scannerForTest(t, testConfig, map[string]any{"redact": true})
	data, err := scanner.process(input, attrs)
	if err != nil {
		t.Fatal(err)
	}
	var response scanResponse
	if err := json.Unmarshal(data, &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Findings) != 2 || strings.Contains(string(data), testToken) || strings.Contains(string(data), other) {
		t.Fatal("expected both findings with secrets masked throughout the report")
	}
	for _, f := range response.Findings {
		if f.Attributes["note"] != "REDACTED value=REDACTED" {
			t.Fatalf("expected preserved attribute key with masked values, got %#v", f.Attributes)
		}
	}
}

func TestRedactorLimitsAndReuse(t *testing.T) {
	for _, tc := range []struct{ name, cfg, replacement, input, reuseInput string }{
		{"output", "[[rules]]\nid='dense'\nregex='x'", strings.Repeat("a", 1<<20), strings.Repeat("x", 65), "x"},
		{"spans", "[[rules]]\nid='dense'\nregex='x'", "*", strings.Repeat("x", maxRedactionMatches+1), "x"},
		{"numbered", "[[rules]]\nid='dense'\nregex='x'", "{n}", strings.Repeat("x", maxRedactionMatches+1), "x"},
		{"repeats", "[[rules]]\nid='single'\nregex='key=(x)'", "*", "key=x " + strings.Repeat("x", maxRedactionMatches), "key=x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts, err := json.Marshal(map[string]any{"config_toml": tc.cfg, "replacement": tc.replacement, "max_decode_depth": 0})
			if err != nil {
				t.Fatal(err)
			}
			r, err := newRedactor(opts)
			if err != nil {
				t.Fatal(err)
			}
			out, err := r.process([]byte(tc.input), nil)
			var api *apiError
			if !errors.As(err, &api) || api.status != statusLimit || out != nil {
				t.Fatalf("got %d bytes, error %v", len(out), err)
			}
			out, err = r.process([]byte(tc.reuseInput), nil)
			wantReuse := strings.Replace(tc.reuseInput, "x", strings.ReplaceAll(tc.replacement, "{n}", "1"), 1)
			if err != nil || string(out) != wantReuse {
				t.Fatalf("reuse got %q, error %v", out, err)
			}
		})
	}
}
