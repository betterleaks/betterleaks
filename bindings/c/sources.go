//go:build cgo && betterleaks_ffi

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/filesystem"
	"github.com/betterleaks/betterleaks/v2/sources/gitpatch"
	"github.com/betterleaks/betterleaks/v2/sources/gogit"
	"github.com/betterleaks/betterleaks/v2/version"
)

type gitOptions struct {
	Revision   string   `json:"revision"`
	Commits    []string `json:"commits"`
	MaxCommits int      `json:"max_commits"`
	Include    []string `json:"include"`
	Exclude    []string `json:"exclude"`
}

type sourceOptions struct {
	Container *containerOptions `json:"container"`
	Git       *gitOptions       `json:"git"`
	Directory *struct{}         `json:"directory"`
	Diff      *struct{}         `json:"git_diff"`
	Strict    bool              `json:"strict"`
	TimeoutMS int64             `json:"timeout_ms"`
}

func (options sourceOptions) inputLimit(scanner *nativeScanner) int {
	if options.Diff != nil {
		return scanner.maxInputBytes
	}
	return maxAttributeBytes
}

// Capture coverage signals without forwarding repository content or paths to
// the host's logger. Sources may report warnings from several workers.
type warnings struct {
	count atomic.Uint64
}

func (w *warnings) Enabled(_ context.Context, level slog.Level) bool { return level >= slog.LevelWarn }
func (w *warnings) Handle(_ context.Context, _ slog.Record) error    { w.count.Add(1); return nil }
func (w *warnings) WithAttrs([]slog.Attr) slog.Handler               { return w }
func (w *warnings) WithGroup(string) slog.Handler                    { return w }

func parseSourceOptions(raw []byte) (sourceOptions, error) {
	o := sourceOptions{Strict: true}
	if err := decodeObject(raw, &o); err != nil {
		return o, &apiError{statusInvalid, err}
	}
	count := 0
	for _, present := range []bool{o.Git != nil, o.Directory != nil, o.Diff != nil, o.Container != nil} {
		if present {
			count++
		}
	}
	if count != 1 {
		return o, failure(statusInvalid, "select exactly one source")
	}
	if o.TimeoutMS < 0 || o.TimeoutMS > int64((1<<63-1)/time.Millisecond) {
		return o, failure(statusInvalid, "timeout_ms is outside the supported range")
	}
	return o, nil
}

func (s *nativeScanner) source(input []byte, o sourceOptions, logger *slog.Logger) (sources.Source, error) {
	if o.Diff != nil {
		if len(input) > s.maxInputBytes {
			return nil, failure(statusLimit, "diff exceeds max_input_bytes")
		}
		if !utf8.Valid(input) {
			return nil, failure(statusInvalid, "diff must be valid UTF-8")
		}
		return &gitpatch.GitDiff{Content: bytes.NewReader(input), Prefilter: s.prefilter}, nil
	}
	if len(input) == 0 || bytes.IndexByte(input, 0) >= 0 {
		return nil, failure(statusInvalid, "expected a nonempty path without NUL")
	}
	path := string(input)
	if o.Container != nil {
		return s.containerSource(path, o.Container, logger)
	}
	if g := o.Git; g != nil {
		src := &gogit.Source{RepoPath: path, Revision: g.Revision, Commits: g.Commits, MaxCount: g.MaxCommits,
			Include: g.Include, Exclude: g.Exclude, MaxBlobBytes: int64(s.maxInputBytes), Prefilter: s.prefilter, Logger: logger}
		if err := src.Validate(); err != nil {
			return nil, &apiError{statusInvalid, err}
		}
		return src, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, &apiError{statusScan, err}
	}
	if !info.IsDir() {
		return nil, failure(statusInvalid, "scan_directory requires a directory, not a symlink or file")
	}
	return &filesystem.Files{Path: path, MaxFileSize: s.maxInputBytes, Prefilter: s.prefilter, Logger: logger}, nil
}

// A pull cursor never calls across the ABI from a Go worker. A slow consumer
// stops the finding handler and thus the scanner's bounded source pipeline.
type cursor struct {
	ctx      context.Context
	cancel   context.CancelFunc
	findings chan []byte
	// These fields are read only after findings is closed.
	final   []byte
	err     error
	reading sync.Mutex
	done    bool
}

var cursors = make(registry[*cursor])

func (s *nativeScanner) start(input []byte, o sourceOptions) (*cursor, error) {
	w := new(warnings)
	src, err := s.source(input, o, slog.New(w))
	if err != nil {
		return nil, err
	}
	c := &cursor{findings: make(chan []byte, 1)}
	if o.TimeoutMS != 0 {
		c.ctx, c.cancel = context.WithTimeout(context.Background(), time.Duration(o.TimeoutMS)*time.Millisecond)
	} else {
		c.ctx, c.cancel = context.WithCancel(context.Background())
	}
	go c.run(s, src, o.Strict, w)
	return c, nil
}

func (c *cursor) run(s *nativeScanner, src sources.Source, strict bool, w *warnings) {
	defer close(c.findings)
	defer func() {
		if recover() != nil {
			c.err = failure(statusInternal, "internal panic in source scan")
		}
	}()
	total := 0
	summary, err := s.run(c.ctx, src, func(f report.Finding) error {
		encoded, err := json.Marshal(f)
		if err != nil {
			return &apiError{statusInternal, err}
		}
		total += len(encoded) + 1
		if total > maxResultBytes {
			return failure(statusLimit, "serialized results exceed 64 MiB")
		}
		select {
		case c.findings <- encoded:
			return nil
		case <-c.ctx.Done():
			return c.ctx.Err()
		}
	})
	if err != nil {
		c.err = err
		return
	}
	summary.Warnings = w.count.Load()
	if strict && summary.Warnings != 0 {
		c.err = failure(statusScan, fmt.Sprintf("incomplete scan: %d source warning(s) about skipped content", summary.Warnings))
		return
	}
	c.final, err = json.Marshal(scanResponse{SchemaVersion: abiVersion, EngineVersion: version.Version, ConfigHash: s.configHash,
		Findings: []report.Finding{}, Summary: summary})
	if err != nil {
		c.err = &apiError{statusInternal, err}
	} else if total+len(c.final) > maxResultBytes {
		c.err = failure(statusLimit, "serialized results exceed 64 MiB")
	}
}

// The terminal response contains the summary. Never return a successful
// terminal response when the source failed after sending some findings.
func (c *cursor) next() ([]byte, error) {
	if !c.reading.TryLock() {
		return nil, failure(statusInvalid, "concurrent reads on a scan")
	}
	defer c.reading.Unlock()
	if c.done {
		return nil, failure(statusInvalid, "scan already finished")
	}
	select {
	case <-c.ctx.Done():
		return nil, c.cancellation()
	case data, ok := <-c.findings:
		if c.ctx.Err() != nil {
			return nil, c.cancellation()
		}
		if !ok {
			c.done = true
			if c.err != nil {
				return nil, c.err
			}
			return c.final, nil
		}
		return append(append([]byte(`{"findings":[`), data...), ']', '}'), nil
	}
}

func (c *cursor) cancellation() error {
	if errors.Is(c.ctx.Err(), context.DeadlineExceeded) {
		return failure(statusCancelled, "scan timed out")
	}
	return failure(statusCancelled, "scan cancelled")
}
