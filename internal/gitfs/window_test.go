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

	// Validation guards.
	require.Nil(t, NewPackWindows(nil, totalSize, blockSize, 4))
	require.Nil(t, NewPackWindows(f, 0, blockSize, 4))
	require.Nil(t, NewPackWindows(f, totalSize, 0, 4))
	require.Nil(t, NewPackWindows(f, totalSize, (1<<30)+1, 4))
	require.Nil(t, NewPackWindows(f, totalSize, blockSize, 1))

	// Small maxWindows and small file size are strictly honored.
	small := NewPackWindows(bytes.NewReader(data[:12<<10]), 12<<10, blockSize, 8)
	require.NotNil(t, small)
	require.LessOrEqual(t, len(small.slab), 12<<10)
	require.NoError(t, small.Close())

	// 512 shards * 2 slots * 4 KiB = 4 MiB (< 6 MiB file), forcing CLOCK
	// evictions across every shard while keeping 2*stride in bounds.
	pw := NewPackWindows(f, totalSize, blockSize, packMaxShards*2)
	require.NotNil(t, pw)
	require.Equal(t, packMaxShards, len(pw.shards))
	require.Equal(t, packMaxShards*2*blockSize, len(pw.slab))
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
	stride := int64(len(pw.shards)) * blockSize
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

type flakyReaderAt struct {
	data      []byte
	shortAt   int64
	shortLen  int
	shortErr  error
	overwrite byte
}

func (f *flakyReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if f.shortAt >= 0 && off == f.shortAt {
		for i := range min(f.shortLen, len(p)) {
			p[i] = f.overwrite
		}
		return min(f.shortLen, len(p)), f.shortErr
	}
	if off < 0 || off >= int64(len(f.data)) {
		return 0, io.EOF
	}
	n := copy(p, f.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func TestPackWindowsShortReadNoCorruption(t *testing.T) {
	const blockSize = 4 << 10
	data := make([]byte, 3*blockSize)
	for i := range blockSize {
		data[i] = 0x11
		data[blockSize+i] = 0x22
		data[2*blockSize+i] = 0x33
	}
	src := &flakyReaderAt{data: data, shortAt: -1, shortLen: 0, shortErr: nil, overwrite: 0}
	// 1 shard * 2 slots so block 2 must evict either block 0 or block 1.
	pw := NewPackWindows(src, int64(len(data)), blockSize, 2)
	require.NotNil(t, pw)
	defer func() { require.NoError(t, pw.Close()) }()

	// Populate both slots cleanly.
	for _, off := range []int64{0, blockSize} {
		w, ok, err := pw.Acquire(off)
		require.NoError(t, err)
		require.True(t, ok)
		require.True(t, bytes.Equal(data[off:off+blockSize], w.Data))
		w.Release()
	}

	// Short read with nil error returns io.ErrUnexpectedEOF without corrupting evicted slot.
	src.shortAt = 2 * blockSize
	src.shortLen = 128
	src.shortErr = nil
	src.overwrite = 0xee
	_, ok, err := pw.Acquire(2 * blockSize)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.False(t, ok)

	// Short read with io.EOF also fails cleanly.
	src.shortErr = io.EOF
	_, ok, err = pw.Acquire(2 * blockSize)
	require.ErrorIs(t, err, io.EOF)
	require.False(t, ok)

	// Restore healthy reads: re-acquiring blocks 0 and 1 must return exact bytes,
	// proving the partially overwritten victim slot was invalidated before ReadAt.
	src.shortAt = -1
	for _, off := range []int64{0, blockSize, 2 * blockSize} {
		w, ok, err := pw.Acquire(off)
		require.NoError(t, err)
		require.True(t, ok)
		require.True(t, bytes.Equal(data[off:off+blockSize], w.Data))
		w.Release()
	}
}

func TestPackWindowsCloseWhilePinned(t *testing.T) {
	const blockSize = 4 << 10
	data := bytes.Repeat([]byte("abcd"), blockSize/2) // 8 KiB
	pw := NewPackWindows(bytes.NewReader(data), int64(len(data)), blockSize, 2)
	require.NotNil(t, pw)

	w, ok, err := pw.Acquire(0)
	require.NoError(t, err)
	require.True(t, ok)

	// Close while pinned must fail without unmapping the backing slab.
	require.Error(t, pw.Close())

	// Pinned slice remains readable (no SIGSEGV) and new Acquire calls fail closed.
	require.True(t, bytes.Equal(data[:blockSize], w.Data))
	_, ok, err = pw.Acquire(blockSize)
	require.ErrorIs(t, err, os.ErrClosed)
	require.False(t, ok)

	// After Release, Close unmaps the slab cleanly and is idempotent.
	w.Release()
	require.NoError(t, pw.Close())
	require.NoError(t, pw.Close())
}
