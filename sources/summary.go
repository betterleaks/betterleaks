package sources

import (
	"context"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
)

// Common source summary counter keys. Provider-specific keys live in their
// source packages.
const (
	SummaryCommits = "commits"
	SummaryFiles   = "files"
)

// Summary describes source-specific work completed during one scan.
// Counts maps unit names (such as SummaryCommits or SummaryFiles) to the number
// of units scanned. A zero-value Summary has nil Counts; a present zero entry
// means the source tracked that unit and scanned zero of them.
type Summary struct {
	Counts map[string]uint64 `json:"counts,omitempty"`
}

// Count returns the recorded value for key, or zero if absent.
func (s Summary) Count(key string) uint64 {
	return s.Counts[key]
}

// Has reports whether key was recorded by the source, including a zero count.
func (s Summary) Has(key string) bool {
	if s.Counts == nil {
		return false
	}
	_, ok := s.Counts[key]
	return ok
}

// Empty reports whether no counters were recorded.
func (s Summary) Empty() bool {
	return len(s.Counts) == 0
}

// Keys returns the recorded counter names in sorted order.
func (s Summary) Keys() []string {
	if len(s.Counts) == 0 {
		return nil
	}
	keys := make([]string, 0, len(s.Counts))
	for k := range s.Counts {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// Clone returns a copy whose Counts map can be mutated independently.
func (s Summary) Clone() Summary {
	if len(s.Counts) == 0 {
		return Summary{}
	}
	return Summary{Counts: maps.Clone(s.Counts)}
}

// Merge adds every counter in other into s.
func (s *Summary) Merge(other Summary) {
	if len(other.Counts) == 0 {
		return
	}
	if s.Counts == nil {
		s.Counts = make(map[string]uint64, len(other.Counts))
	}
	for k, v := range other.Counts {
		s.Counts[k] += v
	}
}

// SummaryRecorder accumulates scan-scoped source counters safely from
// concurrent source workers without mutating the Source itself. The zero value
// is ready to use; a nil recorder is a no-op.
type SummaryRecorder struct {
	counters sync.Map // map[string]*atomic.Uint64
}

// Counter returns the lock-free atomic counter for key, registering key so it
// appears in Snapshot even if its final count stays zero. Returns nil when r
// is nil or key is empty.
func (r *SummaryRecorder) Counter(key string) *atomic.Uint64 {
	if r == nil || key == "" {
		return nil
	}
	if v, ok := r.counters.Load(key); ok {
		return v.(*atomic.Uint64)
	}
	counter := &atomic.Uint64{}
	actual, _ := r.counters.LoadOrStore(key, counter)
	return actual.(*atomic.Uint64)
}

// Add registers key and adds delta to its counter.
func (r *SummaryRecorder) Add(key string, delta uint64) {
	if counter := r.Counter(key); counter != nil && delta != 0 {
		counter.Add(delta)
	}
}

// Snapshot returns an immutable Summary of all registered counters.
func (r *SummaryRecorder) Snapshot() Summary {
	if r == nil {
		return Summary{}
	}
	var counts map[string]uint64
	r.counters.Range(func(k, v any) bool {
		if counts == nil {
			counts = make(map[string]uint64)
		}
		counts[k.(string)] = v.(*atomic.Uint64).Load()
		return true
	})
	return Summary{Counts: counts}
}

type summaryRecorderKey struct{}

// WithSummaryRecorder attaches a scan-scoped SummaryRecorder to ctx.
func WithSummaryRecorder(ctx context.Context, recorder *SummaryRecorder) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if recorder == nil {
		return ctx
	}
	return context.WithValue(ctx, summaryRecorderKey{}, recorder)
}

// SummaryRecorderFromContext returns the SummaryRecorder attached to ctx, or nil.
func SummaryRecorderFromContext(ctx context.Context) *SummaryRecorder {
	if ctx == nil {
		return nil
	}
	recorder, _ := ctx.Value(summaryRecorderKey{}).(*SummaryRecorder)
	return recorder
}
