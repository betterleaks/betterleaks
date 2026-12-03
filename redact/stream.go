package redact

import (
	"context"
	"errors"
	"io"
	"runtime"
	"sync"

	"github.com/betterleaks/betterleaks/v2/sources"
	"golang.org/x/sync/errgroup"
)

// Redact reads the same fragments as betterleaks stdin and writes them in
// order. A secret split across fragments can be missed. Use String for a
// complete message or RedactSource for application-defined record boundaries.
func (r *Redactor) Redact(ctx context.Context, dst io.Writer, src io.Reader) error {
	return r.RedactSource(ctx, dst, &sources.Reader{Content: src}, 0)
}

// RedactSource writes the redacted fragments of src in submission order. Each
// fragment is an independent message. Use a source that yields complete
// records when a value can cross the boundaries chosen by sources.Reader.
//
// A zero worker count uses the scanner default of 4 * GOMAXPROCS. A failure can leave a sanitized
// prefix in dst. The caller owns the endpoints and must interrupt blocked I/O.
func (r *Redactor) RedactSource(ctx context.Context, dst io.Writer, src sources.Source, workers int) error {
	if workers < 0 {
		return errors.New("redact: workers must be non-negative")
	}
	if workers == 0 {
		// Allow detection to continue while earlier records wait for ordered output.
		workers = 4 * runtime.GOMAXPROCS(0)
	}
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(workers)
	var submit sync.Mutex // Source may call yield concurrently.
	previous := make(chan struct{})
	close(previous)
	readErr := src.Fragments(ctx, func(f sources.Fragment, err error) error {
		if err != nil {
			return err
		}
		submit.Lock()
		defer submit.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		wait := previous
		done := make(chan struct{})
		previous = done
		g.Go(func() error {
			text, err := r.Fragment(ctx, f)
			if err != nil {
				return err
			}
			select {
			case <-ctx.Done():
			case <-wait:
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			n, err := io.WriteString(dst, text)
			if err == nil && n != len(text) {
				err = io.ErrShortWrite
			}
			if err == nil {
				close(done)
			}
			return err
		})
		return nil
	})
	if err := g.Wait(); err != nil {
		return err
	}
	return readErr
}
