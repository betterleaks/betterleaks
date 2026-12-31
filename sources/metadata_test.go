package sources

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMetadataCollector(t *testing.T) {
	// No-op when context has no collector.
	SetMetadataFlag(context.Background(), "git.ignored")
	AddMetadataCount(context.Background(), "git.ignored_count", 5)

	ctx, collect := WithMetadata(t.Context())
	require.Nil(t, collect(), "empty collector returns nil")

	SetMetadataFlag(ctx, "git.shallow")
	AddMetadataCount(ctx, "git.commits_scanned", 2)
	AddMetadataCount(ctx, "git.commits_scanned", 3)
	AddMetadataCount(ctx, "git.zero_ignored", 0)
	AddMetadataCount(ctx, "git.negative_ignored", -4)

	// Type-conflicting writes must not clobber existing keys.
	AddMetadataCount(ctx, "git.shallow", 1)
	SetMetadataFlag(ctx, "git.commits_scanned")

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			AddMetadataCount(ctx, "fs.files_scanned", 1)
		})
	}
	wg.Wait()

	got := collect()
	require.Equal(t, map[string]any{
		"git.shallow":         true,
		"git.commits_scanned": int64(5),
		"fs.files_scanned":    int64(8),
	}, got)

	// Mutating the snapshot must not mutate collector state.
	got["git.commits_scanned"] = int64(999)
	require.Equal(t, int64(5), collect()["git.commits_scanned"])
}

func TestMetadataKeyCap(t *testing.T) {
	ctx, collect := WithMetadata(t.Context())
	for i := range maxMetadataKeys + 10 {
		AddMetadataCount(ctx, fmt.Sprintf("test.key_%d", i), 1)
	}
	// Existing keys still update once the cap is reached.
	AddMetadataCount(ctx, "test.key_0", 4)
	SetMetadataFlag(ctx, "test.overflow_flag")

	got := collect()
	require.Len(t, got, maxMetadataKeys)
	require.Equal(t, int64(5), got["test.key_0"])
	require.NotContains(t, got, "test.overflow_flag")
}

func TestMergeMetadata(t *testing.T) {
	// Zero/false/unsupported values alone must leave dst nil.
	var empty map[string]any
	MergeMetadata(&empty, map[string]any{
		"zero":   int64(0),
		"neg":    int64(-1),
		"flag":   false,
		"string": "ignored",
	})
	require.Nil(t, empty)

	var total map[string]any
	MergeMetadata(&total, map[string]any{
		"fs.files_scanned": int64(3),
		"git.shallow":      true,
	})
	MergeMetadata(&total, map[string]any{
		"fs.files_scanned": int64(4),
		"fs.files_skipped": int64(1),
		"git.shallow":      false,
		"git.partial":      false,
		"zero_count":       int64(0),
		"ignored_string":   "not-monoidal",
	})
	// Type-conflicting merges must not clobber existing keys.
	MergeMetadata(&total, map[string]any{
		"fs.files_scanned": true,
		"git.shallow":      int64(99),
	})
	require.Equal(t, map[string]any{
		"fs.files_scanned": int64(7),
		"fs.files_skipped": int64(1),
		"git.shallow":      true,
	}, total)
}
