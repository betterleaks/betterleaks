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

	f1 := `{"schema_version":"1","finding":{"rule_id":"github-pat","match":{"fingerprint":"aaa"},"location":{"path":"a.env","start_line":1,"end_line":1,"start_column":1,"end_column":40},"attributes":{"resource":"fs.content"}}}`
	f2 := `{"schema_version":"1","finding":{"rule_id":"stripe-access-token","match":{"fingerprint":"bbb"},"location":{"path":"b.env","start_line":2,"end_line":2,"start_column":1,"end_column":35},"attributes":{"resource":"fs.content"}}}`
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

	if ra.parityDigest != rb.parityDigest {
		t.Fatalf("reordered findings produced different digests: %s vs %s", ra.parityDigest, rb.parityDigest)
	}
	ma := sampleMetrics{wallDuration: 0, userDuration: 0, peakRSSBytes: 0, bytesScanned: ra.bytesScanned, numFindings: ra.numFindings, parityDigest: ra.parityDigest, ruleCounts: ra.ruleCounts}
	mb := sampleMetrics{wallDuration: 0, userDuration: 0, peakRSSBytes: 0, bytesScanned: rb.bytesScanned, numFindings: rb.numFindings, parityDigest: rb.parityDigest, ruleCounts: rb.ruleCounts}
	mc := sampleMetrics{wallDuration: 0, userDuration: 0, peakRSSBytes: 0, bytesScanned: rc.bytesScanned, numFindings: rc.numFindings, parityDigest: rc.parityDigest, ruleCounts: rc.ruleCounts}

	if matched, err := checkParity("order-test", ma, mb, false); err != nil || !matched {
		t.Fatalf("unexpected parity result: matched=%t err=%v", matched, err)
	}
	matched, err := checkParity("diff-test", ma, mc, false)
	if matched || err == nil || !strings.Contains(err.Error(), "stripe-access-token:1->0") {
		t.Fatalf("expected rule diff error, got matched=%t err=%v", matched, err)
	}
	matched, err = checkParity("diff-allowed", ma, mc, true)
	if matched || err != nil {
		t.Fatalf("expected allowed diff without error, got matched=%t err=%v", matched, err)
	}
}
