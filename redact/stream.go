package redact

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/betterleaks/betterleaks/v2/sources"
	"golang.org/x/sync/errgroup"
)

// Redact reads chunked raw byte fragments from src and writes them in order
// without transcoding encodings such as UTF-16. A secret split across fragments
// can be missed. Use [Redactor.String] or [Redactor.Bytes] for a complete
// message, or [Redactor.RedactSource] for application-defined record boundaries.
func (r *Redactor) Redact(ctx context.Context, dst io.Writer, src io.Reader) error {
	return r.RedactSource(ctx, dst, &sources.Reader{Content: src})
}

// RedactSource writes the redacted fragments of a single ordered source in
// submission order. Detection and repeat masking run independently on each
// fragment. Numbered replacements share one sequence across all fragments in
// this call. Do not attach a dropping Prefilter to src if excluded inputs
// should pass through unchanged; Redactor applies cfg.PrefilterExpr as a
// pass-through.
//
// Concurrency is bounded by [WithWorkers]. A failure cancels in-flight work
// and can leave an already sanitized prefix in dst. The caller owns the
// endpoints and must interrupt blocked I/O.
func (r *Redactor) RedactSource(ctx context.Context, dst io.Writer, src sources.Source) error {
	if r == nil || r.scanner == nil {
		return errors.New("redactor must be constructed with New")
	}
	if dst == nil {
		return errors.New("redact: destination writer is nil")
	}
	if src == nil {
		return errors.New("redact: source is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	g, gctx := errgroup.WithContext(runCtx)
	g.SetLimit(r.workers)
	labels := r.newLabels()
	var submit sync.Mutex // Source may call yield concurrently.
	previous := make(chan struct{})
	close(previous)
	readErr := src.Fragments(gctx, func(f sources.Fragment, err error) error {
		if err != nil {
			return err
		}
		submit.Lock()
		defer submit.Unlock()
		if err := gctx.Err(); err != nil {
			return err
		}
		if r.workers == 1 {
			matches, err := r.detectSpans(gctx, f)
			if err != nil {
				return err
			}
			return writeText(dst, r.render(f.Raw, matches, labels))
		}
		wait := previous
		done := make(chan struct{})
		previous = done
		g.Go(func() error {
			matches, err := r.detectSpans(gctx, f)
			if err != nil {
				return err
			}
			var text string
			if labels == nil {
				text = r.render(f.Raw, matches, nil)
			}
			select {
			case <-gctx.Done():
			case <-wait:
			}
			if err := gctx.Err(); err != nil {
				return err
			}
			if labels != nil {
				// Only the worker whose turn it is to write may assign numbers.
				text = r.render(f.Raw, matches, labels)
			}
			if err := writeText(dst, text); err != nil {
				return err
			}
			close(done)
			return nil
		})
		return nil
	})
	if readErr != nil {
		cancel()
	}
	waitErr := g.Wait()
	if waitErr != nil && (!errors.Is(waitErr, context.Canceled) || readErr == nil) {
		return waitErr
	}
	if readErr != nil {
		return readErr
	}
	return ctx.Err()
}

func writeText(dst io.Writer, text string) error {
	n, err := io.WriteString(dst, text)
	if err == nil && n != len(text) {
		return io.ErrShortWrite
	}
	return err
}
