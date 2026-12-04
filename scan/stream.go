package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/ahocorasick"
	"github.com/betterleaks/betterleaks/v2/internal/regexspan"
	"github.com/betterleaks/betterleaks/v2/sources"
)

type streamBoundary struct {
	plans   []regexspan.Boundary
	limit   int
	anchors *ahocorasick.Matcher
	owners  []int
}

// NewChunkReader returns a reusable chunk reader that preserves raw regex matches
// across physical reads. The limit bounds pending input per stream. Zero selects
// ordinary scanner fragments. Compile it from the same config as the scanner or
// redactor. Keywords, filters, components and decoding remain fragment-scoped.
func NewChunkReader(cfg *config.Config, maxPending int) (sources.ReadChunksFunc, error) {
	if maxPending == 0 {
		return nil, nil
	}
	if maxPending < 0 {
		return nil, errors.New("pending byte limit must be non-negative")
	}
	if cfg == nil {
		return nil, errors.New("config is required for stream boundaries")
	}
	b := &streamBoundary{limit: maxPending}
	var anchors []string
	for _, rule := range cfg.Rules {
		if rule.Regex == "" {
			continue
		}
		p, err := regexspan.CompileBoundary(rule.ID, rule.Regex)
		if err != nil {
			return nil, fmt.Errorf("compile stream boundary for %q: %w", rule.ID, err)
		}
		for _, word := range p.Anchors {
			anchors = append(anchors, word)
			b.owners = append(b.owners, len(b.plans))
		}
		b.plans = append(b.plans, p)
	}
	if len(anchors) > 0 {
		b.anchors = ahocorasick.Compile(anchors, true)
	}
	return b.read, nil
}

// read tries a newline near the end of each block, leaving enough lookahead
// for a regex to settle. Double the block size after an inconclusive cut.
// The extra byte distinguishes EOF exactly at the limit from an oversized input.
func (b *streamBoundary) read(ctx context.Context, src io.Reader, yield func(string, int, int, error) error) error {
	const block = 1 << 20
	target := min(block, b.limit)
	buf := make([]byte, 0, min(target, 4096))
	seen := make([]bool, len(b.plans))
	line, column := 1, 0
	var run struct {
		value     byte
		size, cut int
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		eof := false
		for len(buf) < target {
			if len(buf) == cap(buf) {
				next := make([]byte, len(buf), target)
				copy(next, buf)
				buf = next
			}
			n, err := src.Read(buf[len(buf):min(cap(buf), target)])
			buf = buf[:len(buf)+n]
			if err != nil {
				if !errors.Is(err, io.EOF) {
					return yield("", line, column, err)
				}
				eof = true
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if eof {
				break
			}
		}
		if eof {
			if len(buf) == 0 {
				return nil
			}
			return yield(string(buf), line, column, nil)
		}
		// Look behind the target for a newline, retaining some actual right
		// context to distinguish a completed match from an open candidate.
		var raw string
		cut := 0
		reason := "insufficient lookahead"
		// A proof depends only on the bytes. Consecutive identical padding
		// blocks can reuse a successful cut, including all assertion checks.
		uniform := bytes.Count(buf, buf[:1]) == len(buf)
		if uniform && len(buf) == run.size && buf[0] == run.value {
			cut = run.cut
		} else {
			// Every match must contain its derived anchor within AnchorWidth of
			// its start, even when the rest of the regex is unbounded.
			if b.anchors != nil {
				clear(seen)
				raw = string(buf)
				b.anchors.Visit(raw, func(id, _, _ int) bool {
					seen[b.owners[id]] = true
					return true
				})
			}
			end := len(buf) - max(1, min(8<<10, len(buf)/4))
			cut = candidate(buf, end)
			for cut > 0 {
				next := cut
				for i := range b.plans {
					p := &b.plans[i]
					if len(p.Anchors) > 0 && !seen[i] && p.AnchorWidth <= len(buf)-cut {
						continue
					}
					before, err := p.Before(ctx, buf, cut)
					if err != nil {
						return err
					}
					if before < cut {
						reason = "rule " + p.RuleID
						// Step back at least a quarter of the proposed fragment so
						// repeated uncertain positions cost at most logarithmic retries.
						next = candidate(buf, min(before, cut-1-cut/4))
						break
					}
				}
				if next == cut {
					break
				}
				cut = next
			}
			if uniform && cut > 0 {
				run.value, run.size, run.cut = buf[0], len(buf), cut
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if cut > 0 {
			if raw == "" {
				raw = string(buf[:cut])
			}
			if err := yield(raw[:cut], line, column, nil); err != nil {
				return err
			}
			if last := bytes.LastIndexByte(buf[:cut], '\n'); last >= 0 {
				line += bytes.Count(buf[:cut], []byte{'\n'})
				column = cut - last - 1
			} else {
				column += cut
			}
			buf = buf[:copy(buf, buf[cut:])]
			target = max(len(buf)+1, min(block, b.limit))
			continue
		}
		if target == b.limit {
			var extra [1]byte
			for {
				if err := ctx.Err(); err != nil {
					return err
				}
				n, err := src.Read(extra[:])
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if n == 0 && errors.Is(err, io.EOF) {
					return yield(string(buf), line, column, nil)
				}
				if err != nil && !errors.Is(err, io.EOF) {
					return yield("", line, column, err)
				}
				if n > 0 {
					return yield("", line, column, fmt.Errorf("%w within %d pending bytes (%s)", sources.ErrNoSafeBoundary, b.limit, reason))
				}
			}
		}
		target += min(target, b.limit-target)
	}
}

// Prefer whole lines. Long single-line inputs can cut between runes, where
// more rules and assertions need checking.
func candidate(buf []byte, end int) int {
	if i := bytes.LastIndexByte(buf[:end], '\n'); i >= 0 {
		return i + 1
	}
	for end > 0 && !utf8.RuneStart(buf[end]) {
		end--
	}
	return end
}
