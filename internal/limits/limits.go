// Package limits defines bounds shared by credential discovery and resolution.
package limits

import (
	"context"
	"runtime"
)

// ComponentSets bounds the Cartesian product retained and analyzed per finding.
const ComponentSets = 100

// DefaultDecodeDepth is the number of decoding passes used by the CLI and redactor.
const DefaultDecodeDepth = 5

// DetectionWorkers resolves a zero worker count to the scanner default.
func DetectionWorkers(configured int) int {
	if configured == 0 {
		// Allow detection and result handoffs to overlap.
		return 4 * runtime.GOMAXPROCS(0)
	}
	return configured
}

type spanBudgetKey struct{}

// WithSpanBudget attaches remaining to ctx so scan span collection records the
// remaining match budget after detection completes.
func WithSpanBudget(ctx context.Context, remaining *int) context.Context {
	return context.WithValue(ctx, spanBudgetKey{}, remaining)
}

// SpanBudgetFrom returns the remaining-budget pointer attached to ctx, or nil.
func SpanBudgetFrom(ctx context.Context) *int {
	remaining, _ := ctx.Value(spanBudgetKey{}).(*int)
	return remaining
}
