package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseJSONLReportAndParity(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.jsonl")
	b := filepath.Join(dir, "b.jsonl")
	c := filepath.Join(dir, "c.jsonl")
	d := filepath.Join(dir, "d.jsonl")

	f1 := `{"schema_version":"1","finding":{"rule_id":"github-pat","match":{"fingerprint":"aaa"},"location":{"path":"a.env","start_line":1,"end_line":1,"start_column":1,"end_column":40},"attributes":{"resource":"fs.content"}}}`
	f2 := `{"schema_version":"1","finding":{"rule_id":"stripe-access-token","match":{"fingerprint":"bbb"},"location":{"path":"b.env","start_line":2,"end_line":2,"start_column":1,"end_column":35},"attributes":{"resource":"fs.content"},"component_sets":[{"components":[{"rule_id":"acct","match":{"fingerprint":"comp-1"},"location":{"path":"b.env","start_line":1,"end_line":1,"start_column":1,"end_column":10}}]}]}}`
	f2ChangedComp := `{"schema_version":"1","finding":{"rule_id":"stripe-access-token","match":{"fingerprint":"bbb"},"location":{"path":"b.env","start_line":2,"end_line":2,"start_column":1,"end_column":35},"attributes":{"resource":"fs.content"},"component_sets":[{"components":[{"rule_id":"acct","match":{"fingerprint":"comp-2"},"location":{"path":"b.env","start_line":1,"end_line":1,"start_column":1,"end_column":10}}]}]}}`
	scanTwo := `{"schema_version":"1","scan":{"state":"complete","bytes_scanned":1024,"num_findings":2}}`
	scanOne := `{"schema_version":"1","scan":{"state":"complete","bytes_scanned":1024,"num_findings":1}}`

	if err := os.WriteFile(a, []byte(f1+"\n"+f2+"\n"+scanTwo+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Reversed finding order must yield identical parity digest.
	if err := os.WriteFile(b, []byte(f2+"\n"+f1+"\n"+scanTwo+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c, []byte(f1+"\n"+scanOne+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Same finding count and same component set count (1), different component fingerprint.
	if err := os.WriteFile(d, []byte(f1+"\n"+f2ChangedComp+"\n"+scanTwo+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ra, err := parseJSONLReport(a)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := parseJSONLReport(b)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := parseJSONLReport(c)
	if err != nil {
		t.Fatal(err)
	}
	rd, err := parseJSONLReport(d)
	if err != nil {
		t.Fatal(err)
	}

	if ra.parityDigest != rb.parityDigest {
		t.Fatalf("reordered findings produced different digests: %s vs %s", ra.parityDigest, rb.parityDigest)
	}
	if ra.parityDigest == rd.parityDigest {
		t.Fatalf("component fingerprint change produced identical digest: %s", ra.parityDigest)
	}

	ma := sampleMetrics{wallDuration: 0, userDuration: 0, peakRSSBytes: 0, bytesScanned: ra.bytesScanned, numFindings: ra.numFindings, parityDigest: ra.parityDigest, ruleCounts: ra.ruleCounts}
	mb := sampleMetrics{wallDuration: 0, userDuration: 0, peakRSSBytes: 0, bytesScanned: rb.bytesScanned, numFindings: rb.numFindings, parityDigest: rb.parityDigest, ruleCounts: rb.ruleCounts}
	mc := sampleMetrics{wallDuration: 0, userDuration: 0, peakRSSBytes: 0, bytesScanned: rc.bytesScanned, numFindings: rc.numFindings, parityDigest: rc.parityDigest, ruleCounts: rc.ruleCounts}
	md := sampleMetrics{wallDuration: 0, userDuration: 0, peakRSSBytes: 0, bytesScanned: rd.bytesScanned, numFindings: rd.numFindings, parityDigest: rd.parityDigest, ruleCounts: rd.ruleCounts}

	if matched, err := checkParity("order-test", ma, mb, false); err != nil || !matched {
		t.Fatalf("unexpected parity result: matched=%t err=%v", matched, err)
	}
	matched, err := checkParity("diff-test", ma, mc, false)
	if matched || err == nil || !strings.Contains(err.Error(), "stripe-access-token:1->0") {
		t.Fatalf("expected rule diff error, got matched=%t err=%v", matched, err)
	}
	matched, err = checkParity("comp-diff", ma, md, false)
	if matched || err == nil || !strings.Contains(err.Error(), "finding parity mismatch") {
		t.Fatalf("expected component parity mismatch error, got matched=%t err=%v", matched, err)
	}
	matched, err = checkParity("diff-allowed", ma, mc, true)
	if matched || err != nil {
		t.Fatalf("expected allowed diff without error, got matched=%t err=%v", matched, err)
	}
}

func TestPrepareRepoRefusesUnmanagedDirectory(t *testing.T) {
	cacheDir := t.TempDir()
	pinsDir := filepath.Join(cacheDir, ".pins")
	if err := os.MkdirAll(pinsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Simulate an existing developer checkout under BENCH_CACHE without a pin marker.
	existing := filepath.Join(cacheDir, "betterleaks")
	if err := os.MkdirAll(filepath.Join(existing, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(existing, "uncommitted.txt")
	if err := os.WriteFile(sentinel, []byte("precious work\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	spec := repoSpec{
		Name:        "betterleaks",
		Tier:        "small",
		URL:         "https://example.invalid/betterleaks.git",
		Commit:      strings.Repeat("a", 40),
		Description: "test",
	}
	err := prepareRepo(cacheDir, pinsDir, "", spec, true)
	if err == nil || !strings.Contains(err.Error(), "unmanaged path") {
		t.Fatalf("expected refusal for unmanaged path, got: %v", err)
	}
	got, readErr := os.ReadFile(sentinel)
	if readErr != nil || string(got) != "precious work\n" {
		t.Fatalf("unmanaged directory was modified: err=%v content=%q", readErr, string(got))
	}
}

func TestSanitizedCLIEnv(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"HOME=/Users/dev",
		"BETTERLEAKS_VALIDATE=true",
		"BETTERLEAKS_ANALYZE=1",
		"BETTERLEAKS_CONFIG=/tmp/custom.toml",
		"BETTERLEAKS_CONFIG_TOML=[[rules]]",
		"BETTERLEAKS_IGNORE_FILE=/tmp/.ignore",
		"BETTERLEAKS_FINGERPRINT_HMAC_KEY=secret",
		"betterleaks_validate=true",
		"GIT_OBJECT_DIRECTORY=/tmp/other",
		"GIT_DIR=/tmp/other.git",
		"KEEP_ME=1",
	}
	got := sanitizedCLIEnv(in)
	want := []string{"PATH=/usr/bin", "HOME=/Users/dev", "KEEP_ME=1"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("sanitized env = %v, want %v", got, want)
	}
}
