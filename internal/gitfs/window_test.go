//go:build unix

package gitfs

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPackWindowsReadEvictAndFallback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.pack")

	// Create a 6 MiB patterned file across 1536 blocks of 4 KiB.
	const totalSize = 6 << 20
	const blockSize = 4 << 10
	data := make([]byte, totalSize)
	for i := range data {
		data[i] = byte((i*31 + i/blockSize) & 0xff)
	}
	require.NoError(t, os.WriteFile(path, data, 0600))

	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()

	// 512 shards * 2 slots * 4 KiB = 4 MiB (< 6 MiB file), forcing CLOCK
	// evictions across every shard while keeping 2*stride in bounds.
	pw := NewPackWindows(f, totalSize, blockSize, packCacheShards*2)
	require.NotNil(t, pw)
	defer func() { require.NoError(t, pw.Close()) }()

	// Sequential & random reads match exact file contents.
	for off := int64(0); off < totalSize; off += blockSize {
		w, ok, err := pw.Acquire(off)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, off, w.Off)
		require.True(t, bytes.Equal(data[off:off+blockSize], w.Data))
		w.Release()
	}

	// Out-of-bounds returns io.EOF.
	_, ok, err := pw.Acquire(-1)
	require.ErrorIs(t, err, io.EOF)
	require.False(t, ok)
	_, ok, err = pw.Acquire(totalSize)
	require.ErrorIs(t, err, io.EOF)
	require.False(t, ok)

	// Pinning all slots in shard 0 causes a third distinct block in shard 0 to
	// report ok=false (caller falls back to ReadAt).
	stride := int64(packCacheShards) * blockSize
	w0, ok, err := pw.Acquire(0)
	require.NoError(t, err)
	require.True(t, ok)
	w1, ok, err := pw.Acquire(stride)
	require.NoError(t, err)
	require.True(t, ok)
	_, ok, err = pw.Acquire(2 * stride)
	require.NoError(t, err)
	require.False(t, ok, "expected fallback when all shard slots are pinned")
	w0.Release()
	w1.Release()

	// After releasing, the third block acquires cleanly.
	w2, ok, err := pw.Acquire(2 * stride)
	require.NoError(t, err)
	require.True(t, ok)
	require.True(t, bytes.Equal(data[2*stride:2*stride+blockSize], w2.Data))
	w2.Release()

	// Concurrent Acquire/Release stress under -race.
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for i := range 400 {
				blockIdx := (worker*97 + i*13) % (totalSize / blockSize)
				off := int64(blockIdx)*blockSize + int64(i%blockSize)
				w, ok, err := pw.Acquire(off)
				if err != nil {
					t.Errorf("Acquire(%d): %v", off, err)
					return
				}
				if !ok {
					continue
				}
				rel := int(off - w.Off)
				if w.Data[rel] != data[off] {
					t.Errorf("byte mismatch at %d", off)
				}
				w.Release()
			}
		})
	}
	wg.Wait()

	require.NoError(t, pw.Close())
	_, ok, err = pw.Acquire(0)
	require.ErrorIs(t, err, os.ErrClosed)
	require.False(t, ok)
}
