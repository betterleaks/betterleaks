//go:build unix

package gitfs

import (
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
)

// PackWindow is a pinned read-only view of one cached block of a packfile.
// Callers must invoke Release exactly once when finished reading Data.
type PackWindow struct {
	Data []byte
	Off  int64
	slot *blockSlot
}

// Release unpins the block so it becomes eligible for LRU eviction.
func (w *PackWindow) Release() {
	if w.slot != nil {
		w.slot.refs.Add(-1)
		w.slot = nil
		w.Data = nil
	}
}

const (
	packCacheShards      = 512
	packMaxSlotsPerShard = 16
)

type blockSlot struct {
	idx      int64
	validLen int32
	buf      []byte
	refs     atomic.Int32
	accessed atomic.Bool
}

type blockShard struct {
	mu    sync.RWMutex
	hand  int
	slots [packMaxSlotsPerShard]blockSlot
}

// PackWindows is a sharded, off-heap-backed LRU block cache over an immutable
// packfile. Backing storage is allocated via a single anonymous mmap so it is
// invisible to Go's garbage collector (no GOGC 2x amplification), avoids per-
// miss mmap/munmap TLB shootdowns, and strictly caps packfile RSS regardless
// of total packfile size on disk.
type PackWindows struct {
	file          *os.File
	size          int64
	blockSize     int64
	blockShift    uint
	slotsPerShard int
	slab          []byte
	closed        atomic.Bool
	shards        [packCacheShards]blockShard
}

// NewPackWindows creates a sharded block cache over f (which it does not close).
// blockSize is rounded up to a power of two (typically 16 KiB to 64 KiB).
// Total off-heap memory is bounded by maxWindows * blockSize.
func NewPackWindows(f *os.File, size, blockSize int64, maxWindows int) *PackWindows {
	if f == nil || size <= 0 || blockSize <= 0 {
		return nil
	}
	var shift uint
	for (int64(1) << shift) < blockSize {
		shift++
	}
	blockSize = int64(1) << shift
	slotsPerShard := maxWindows / packCacheShards
	if slotsPerShard < 2 {
		slotsPerShard = 2
	}
	if slotsPerShard > packMaxSlotsPerShard {
		slotsPerShard = packMaxSlotsPerShard
	}
	totalBlocks := packCacheShards * slotsPerShard
	totalBytes := int64(totalBlocks) * blockSize
	slab, err := AllocAnon(int(totalBytes))
	if err != nil {
		return nil
	}
	pw := &PackWindows{ //nolint:exhaustruct // closed and shards start at zero value and are initialized below.
		file:          f,
		size:          size,
		blockSize:     blockSize,
		blockShift:    shift,
		slotsPerShard: slotsPerShard,
		slab:          slab,
	}
	off := int64(0)
	for s := range pw.shards {
		for k := range slotsPerShard {
			slot := &pw.shards[s].slots[k]
			slot.idx = -1
			slot.buf = slab[off : off+blockSize : off+blockSize]
			off += blockSize
		}
	}
	return pw
}

// Acquire pins and returns the cached block containing file offset off.
// Returns (PackWindow{}, false, nil) if all slots in the target shard are
// concurrently pinned, allowing the caller to fall back to ReadAt.
func (pw *PackWindows) Acquire(off int64) (PackWindow, bool, error) {
	if off < 0 || off >= pw.size {
		return PackWindow{}, false, io.EOF
	}
	if pw.closed.Load() {
		return PackWindow{}, false, os.ErrClosed
	}
	idx := off >> pw.blockShift
	sh := &pw.shards[uint64(idx)&(packCacheShards-1)]

	// Fast path: shard read lock across concurrent workers.
	sh.mu.RLock()
	if pw.closed.Load() {
		sh.mu.RUnlock()
		return PackWindow{}, false, os.ErrClosed
	}
	for i := range pw.slotsPerShard {
		s := &sh.slots[i]
		if s.idx == idx {
			s.refs.Add(1)
			if !s.accessed.Load() {
				s.accessed.Store(true)
			}
			w := PackWindow{Data: s.buf[:s.validLen], Off: idx << pw.blockShift, slot: s}
			sh.mu.RUnlock()
			return w, true, nil
		}
	}
	sh.mu.RUnlock()

	// Slow path: populate via pread into an empty or CLOCK-evicted unpinned slot.
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if pw.closed.Load() {
		return PackWindow{}, false, os.ErrClosed
	}
	var empty *blockSlot
	for i := range pw.slotsPerShard {
		s := &sh.slots[i]
		if s.idx == idx {
			s.refs.Add(1)
			s.accessed.Store(true)
			return PackWindow{Data: s.buf[:s.validLen], Off: idx << pw.blockShift, slot: s}, true, nil
		}
		if s.idx < 0 && empty == nil {
			empty = s
		}
	}
	victim := empty
	if victim == nil {
		// Two-pass CLOCK sweep over unpinned slots avoids shared atomic clock writes on hits.
		n := pw.slotsPerShard
		for range n * 2 {
			s := &sh.slots[sh.hand]
			sh.hand++
			if sh.hand >= n {
				sh.hand = 0
			}
			if s.refs.Load() != 0 {
				continue
			}
			if s.accessed.Swap(false) {
				continue
			}
			victim = s
			break
		}
		if victim == nil {
			for i := range n {
				s := &sh.slots[i]
				if s.refs.Load() == 0 {
					victim = s
					break
				}
			}
		}
	}
	if victim == nil {
		return PackWindow{}, false, nil //nolint:exhaustruct // Zero value indicates fallback to ReadAt.
	}
	blockOff := idx << pw.blockShift
	want := min(pw.blockSize, pw.size-blockOff)
	n, err := pw.file.ReadAt(victim.buf[:want], blockOff)
	if n == 0 && err != nil {
		return PackWindow{}, false, err
	}
	victim.idx = idx
	victim.validLen = int32(n)
	victim.refs.Store(1)
	victim.accessed.Store(true)
	return PackWindow{Data: victim.buf[:n], Off: blockOff, slot: victim}, true, nil
}

// Close releases the anonymous slab. Must be called after all readers have
// released their windows.
func (pw *PackWindows) Close() error {
	if pw == nil {
		return nil
	}
	if !pw.closed.CompareAndSwap(false, true) {
		return nil
	}
	// Acquire each shard lock briefly to synchronize with any in-flight Acquire
	// before unmapping the backing slab.
	for i := range pw.shards {
		pw.shards[i].mu.Lock()
		for k := range pw.slotsPerShard {
			pw.shards[i].slots[k].idx = -1
			pw.shards[i].slots[k].buf = nil
		}
		pw.shards[i].mu.Unlock()
	}
	var err error
	if pw.slab != nil {
		err = errors.Join(err, FreeAnon(pw.slab))
		pw.slab = nil
	}
	return err
}
