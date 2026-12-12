//go:build cgo && betterleaks_ffi

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/betterleaks/betterleaks/v2/sources"
)

func TestSourceOptions(t *testing.T) {
	for _, raw := range []string{`{}`, `{"git":{},"directory":{}}`, `{"git":{"url":"x"}}`, `{"git":{},"timeout_ms":-1}`, `{"directory":{"follow_symlinks":true}}`} {
		if _, err := parseSourceOptions([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	o, err := parseSourceOptions([]byte(`{"git":{"commits":[]}}`))
	if err != nil || !o.Strict || o.Git.Commits == nil {
		t.Fatalf("lost explicit empty selection: %+v %v", o, err)
	}
}

func TestSourceCoverage(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "large.txt"), []byte(testToken), 0600); err != nil {
		t.Fatal(err)
	}
	s := scannerForTest(t, testConfig, map[string]any{"max_input_bytes": 8})
	for _, strict := range []bool{true, false} {
		c, err := s.start([]byte(dir), sourceOptions{Directory: &struct{}{}, Strict: strict})
		if err != nil {
			t.Fatal(err)
		}
		data, err := c.next()
		c.cancel()
		if strict {
			if err == nil || data != nil || !strings.Contains(err.Error(), "incomplete scan") {
				t.Fatalf("expected strict failure: %s %v", data, err)
			}
			continue
		}
		var result scanResponse
		if err != nil || json.Unmarshal(data, &result) != nil || result.Summary.Warnings != 1 {
			t.Fatalf("expected warning: %s %v", data, err)
		}
	}
}

func TestSourceStopWithBlockedProducer(t *testing.T) {
	s := scannerForTest(t, testConfig, nil)
	input := []byte("diff --git a/test b/test\n--- a/test\n+++ b/test\n@@ -0,0 +1,50 @@\n" + strings.Repeat("+"+testToken+"\n", 50))
	for _, ms := range []int64{0, 10} {
		c, err := s.start(input, sourceOptions{Diff: &struct{}{}, TimeoutMS: ms})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.cancel)
		if ms == 0 {
			if _, err := c.next(); err != nil {
				t.Fatal(err)
			}
			c.cancel()
		}
		select {
		case <-c.ctx.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("source did not cancel")
		}
		var api *apiError
		if data, err := c.next(); data != nil || !errors.As(err, &api) || api.status != statusCancelled {
			t.Fatalf("expected cancellation: %v", err)
		}
		deadline := time.After(5 * time.Second)
	drain:
		for {
			select {
			case _, ok := <-c.findings:
				if !ok {
					break drain
				}
			case <-deadline:
				t.Fatal("producer did not stop")
			}
		}
	}
}

func TestCursorCountsWholeResponses(t *testing.T) {
	s := scannerForTest(t, testConfig, nil)
	run := func(limit int) (int, error) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c := &cursor{ctx: ctx, cancel: cancel, findings: make(chan []byte, 1)}
		src := &sources.Reader{Content: strings.NewReader(testToken + " " + testToken)}
		go c.run(s, src, true, new(warnings), limit)
		total := 0
		for {
			data, err := c.next()
			if err != nil {
				return total, err
			}
			total += len(data)
			var chunk struct {
				Summary  *scanSummary      `json:"summary"`
				Findings []json.RawMessage `json:"findings"`
			}
			if err := json.Unmarshal(data, &chunk); err != nil {
				t.Fatal(err)
			}
			if chunk.Summary != nil {
				if chunk.Summary.Findings != 2 {
					t.Fatalf("got %d findings", chunk.Summary.Findings)
				}
				return total, nil
			}
			if len(chunk.Findings) != 1 {
				t.Fatalf("unexpected chunk: %s", data)
			}
		}
	}
	size, err := run(maxResultBytes)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := run(size); err != nil || n != size {
		t.Fatalf("exact boundary: %d bytes, %v", n, err)
	}
	var api *apiError
	if n, err := run(size - 1); !errors.As(err, &api) || api.status != statusLimit || n > size-1 {
		t.Fatalf("over boundary: %d bytes, %v", n, err)
	}
}

type summaryTestSource struct {
	content string
	counts  map[string]uint64
}

func (s summaryTestSource) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	rec := sources.SummaryRecorderFromContext(ctx)
	for k, v := range s.counts {
		rec.Add(k, v)
	}
	return yield(sources.Fragment{Raw: s.content}, nil)
}

func TestScanSummaryIncludesSourceSummary(t *testing.T) {
	s := scannerForTest(t, testConfig, nil)

	// Sources without counters omit source_summary.
	raw, err := s.scanSource(&sources.Reader{Content: strings.NewReader(testToken)})
	if err != nil {
		t.Fatal(err)
	}
	var plain scanResponse
	if err := json.Unmarshal(raw, &plain); err != nil {
		t.Fatal(err)
	}
	if plain.Summary.SourceSummary != nil {
		t.Fatalf("expected nil source_summary, got %+v", plain.Summary.SourceSummary)
	}

	// Sources with counters populate summary.source_summary.counts.
	raw, err = s.scanSource(summaryTestSource{
		content: testToken,
		counts:  map[string]uint64{sources.SummaryCommits: 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	var withSummary scanResponse
	if err := json.Unmarshal(raw, &withSummary); err != nil {
		t.Fatal(err)
	}
	if withSummary.Summary.SourceSummary == nil || withSummary.Summary.SourceSummary.Count(sources.SummaryCommits) != 3 {
		t.Fatalf("expected commits=3 in source_summary, got %+v", withSummary.Summary.SourceSummary)
	}
}
