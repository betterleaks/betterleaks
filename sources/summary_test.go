package sources

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSummaryZeroValueAndOperations(t *testing.T) {
	var empty Summary
	assert.True(t, empty.Empty())
	assert.False(t, empty.Has(SummaryCommits))
	assert.Zero(t, empty.Count(SummaryCommits))
	assert.Nil(t, empty.Keys())
	assert.Equal(t, Summary{}, empty.Clone())

	encoded, err := json.Marshal(empty)
	require.NoError(t, err)
	assert.Equal(t, `{}`, string(encoded))

	var dst Summary
	dst.Merge(Summary{})
	assert.True(t, dst.Empty())

	dst.Merge(Summary{Counts: map[string]uint64{SummaryFiles: 3, SummaryCommits: 0}})
	assert.False(t, dst.Empty())
	assert.True(t, dst.Has(SummaryCommits))
	assert.Zero(t, dst.Count(SummaryCommits))
	assert.Equal(t, uint64(3), dst.Count(SummaryFiles))
	assert.Equal(t, []string{SummaryCommits, SummaryFiles}, dst.Keys())

	dst.Merge(Summary{Counts: map[string]uint64{SummaryFiles: 2, "layers": 4}})
	assert.Equal(t, uint64(5), dst.Count(SummaryFiles))
	assert.Equal(t, uint64(4), dst.Count("layers"))
	assert.Equal(t, []string{SummaryCommits, SummaryFiles, "layers"}, dst.Keys())

	cloned := dst.Clone()
	cloned.Counts[SummaryFiles] = 99
	assert.Equal(t, uint64(5), dst.Count(SummaryFiles))
}

func TestSummaryRecorderNilAndConcurrent(t *testing.T) {
	var nilRec *SummaryRecorder
	assert.Nil(t, nilRec.Counter(SummaryCommits))
	nilRec.Add(SummaryCommits, 5)
	assert.Equal(t, Summary{}, nilRec.Snapshot())
	assert.Nil(t, SummaryRecorderFromContext(nil)) //nolint:staticcheck // Deliberately verifying nil-context handling.
	assert.Nil(t, SummaryRecorderFromContext(context.Background()))
	assert.Nil(t, SummaryRecorderFromContext(WithSummaryRecorder(context.Background(), nil)))

	var rec SummaryRecorder
	assert.Nil(t, rec.Counter(""))
	rec.Add("", 3)
	assert.Equal(t, Summary{}, rec.Snapshot())

	ctx := WithSummaryRecorder(t.Context(), &rec)
	require.Same(t, &rec, SummaryRecorderFromContext(ctx))

	// Register a zero counter alongside concurrent increments.
	rec.Counter("zero")
	const workers = 8
	const perWorker = 500
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			c := SummaryRecorderFromContext(ctx).Counter(SummaryCommits)
			for range perWorker {
				c.Add(1)
				SummaryRecorderFromContext(ctx).Add(SummaryFiles, 2)
			}
		})
	}
	wg.Wait()

	snap := rec.Snapshot()
	assert.True(t, snap.Has("zero"))
	assert.Zero(t, snap.Count("zero"))
	assert.Equal(t, uint64(workers*perWorker), snap.Count(SummaryCommits))
	assert.Equal(t, uint64(2*workers*perWorker), snap.Count(SummaryFiles))

	// Mutating the snapshot must not affect subsequent snapshots.
	snap.Counts[SummaryCommits] = 0
	assert.Equal(t, uint64(workers*perWorker), rec.Snapshot().Count(SummaryCommits))
}

func BenchmarkSummaryRecorder(b *testing.B) {
	b.Run("hoisted counter parallel", func(b *testing.B) {
		var rec SummaryRecorder
		counter := rec.Counter(SummaryCommits)
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				counter.Add(1)
			}
		})
	})
	b.Run("Add parallel", func(b *testing.B) {
		var rec SummaryRecorder
		rec.Counter(SummaryCommits)
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				rec.Add(SummaryCommits, 1)
			}
		})
	})
}
