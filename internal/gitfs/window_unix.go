//go:build unix

package gitfs

import (
	"errors"
	"io"
	"math/bits"
	"os"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// PackWindow is a pinned read-only view of one cached block of a packfile.
// Callers must invoke Release exactly once when finished reading Data.
type PackWindow struct {
	Data []byte
	Off  int64
	slot *blockSlot
}

// Release unpins the block so it becomes eligible for CLOCK eviction.
func (w *PackWindow) Release() {
	if w.slot != nil {
		w.slot.refs.Add(-1)
		w.slot = nil
		w.Data = nil
	}
}

const packMaxShards = 512

type blockSlot struct {
	idx      int64
	validLen int32
	refs     atomic.Int32
	accessed atomic.Bool
}

type blockShard struct {
	mu   sync.RWMutex
	hand int
}

// PackWindows is a sharded, off-heap-backed CLOCK block cache over an immutable
// packfile. Backing storage is allocated via a single anonymous mmap so it is
// invisible to Go's garbage collector (no GOGC 2x amplification), avoids per-
// miss mmap/munmap TLB shootdowns, and strictly caps packfile RSS regardless
// of total packfile size on disk.
type PackWindows struct {
	src           io.ReaderAt
	size          int64
	blockSize     int64
	blockShift    uint
	shardMask     uint64
	slotsPerShard int
	slab          []byte
	closeMu       sync.Mutex
	closed        atomic.Bool
	shards        []blockShard
	slots         []blockSlot
}

// NewPackWindows creates a sharded block cache over r (which it does not close).
// blockSize is rounded up to a power of two (at most 1 GiB). Total off-heap
// memory is strictly bounded by min(maxWindows, fileBlocks) * blockSize.
func NewPackWindows(r io.ReaderAt, size, blockSize int64, maxWindows int) *PackWindows {
	if r == nil || size <= 0 || blockSize <= 0 || blockSize > 1<<30 || maxWindows < 2 {
		return nil
	}
	shift := uint(bits.Len64(uint64(blockSize - 1)))
	blockSize = int64(1) << shift

	fileBlocks := (size-1)>>shift + 1
	budget := maxWindows
	if fileBlocks < int64(budget) {
		budget = int(fileBlocks)
	}
	numShards := 1
	for numShards*2 <= packMaxShards && numShards*2*2 <= budget {
		numShards *= 2
	}
	slotsPerShard := max(budget/numShards, 1)
	totalBlocks := numShards * slotsPerShard
	if int64(totalBlocks) > int64(int(^uint(0)>>1))/blockSize {
		return nil
	}
	totalBytes := int(int64(totalBlocks) * blockSize)
	slab, err := unix.Mmap(-1, 0, totalBytes, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		return nil
	}
	slots := make([]blockSlot, totalBlocks)
	for i := range slots {
		slots[i].idx = -1
	}
	return &PackWindows{ //nolint:exhaustruct // closeMu and closed start at their zero values.
		src:           r,
		size:          size,
		blockSize:     blockSize,
		blockShift:    shift,
		shardMask:     uint64(numShards - 1),
		slotsPerShard: slotsPerShard,
		slab:          slab,
		shards:        make([]blockShard, numShards),
		slots:         slots,
	}
}

func (pw *PackWindows) slotBuf(slotIdx int) []byte {
	off := int64(slotIdx) << pw.blockShift
	return pw.slab[off : off+pw.blockSize : off+pw.blockSize]
}

// Acquire pins and returns the cached block containing file offset off.
// Returns (PackWindow{}, false, nil) if all slots in the target shard are
// concurrently pinned, allowing the caller to fall back to ReadAt.
func (pw *PackWindows) Acquire(off int64) (PackWindow, bool, error) {
	if off < 0 || off >= pw.size {
		return PackWindow{}, false, io.EOF
	}
	idx := off >> pw.blockShift
	shardIdx := int(uint64(idx) & pw.shardMask)
	sh := &pw.shards[shardIdx]
	base := shardIdx * pw.slotsPerShard

	// Fast path: shard read lock across concurrent workers.
	sh.mu.RLock()
	if pw.closed.Load() {
		sh.mu.RUnlock()
		return PackWindow{}, false, os.ErrClosed
	}
	for i := range pw.slotsPerShard {
		slotIdx := base + i
		s := &pw.slots[slotIdx]
		if s.idx == idx {
			s.refs.Add(1)
			if !s.accessed.Load() {
				s.accessed.Store(true)
			}
			w := PackWindow{Data: pw.slotBuf(slotIdx)[:s.validLen], Off: idx << pw.blockShift, slot: s}
			sh.mu.RUnlock()
			return w, true, nil
		}
	}
	sh.mu.RUnlock()

	// Slow path: populate via ReadAt into an empty or CLOCK-evicted unpinned slot.
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if pw.closed.Load() {
		return PackWindow{}, false, os.ErrClosed
	}
	empty := -1
	for i := range pw.slotsPerShard {
		slotIdx := base + i
		s := &pw.slots[slotIdx]
		if s.idx == idx {
			s.refs.Add(1)
			s.accessed.Store(true)
			return PackWindow{Data: pw.slotBuf(slotIdx)[:s.validLen], Off: idx << pw.blockShift, slot: s}, true, nil
		}
		if s.idx < 0 && empty < 0 {
			empty = slotIdx
		}
	}
	victim := empty
	if victim < 0 {
		// Two-pass CLOCK sweep over unpinned slots avoids shared atomic clock writes on hits.
		n := pw.slotsPerShard
		unpinned := -1
		for range n * 2 {
			k := sh.hand
			sh.hand++
			if sh.hand >= n {
				sh.hand = 0
			}
			slotIdx := base + k
			s := &pw.slots[slotIdx]
			if s.refs.Load() != 0 {
				continue
			}
			if unpinned < 0 {
				unpinned = slotIdx
			}
			if s.accessed.Swap(false) {
				continue
			}
			victim = slotIdx
			break
		}
		if victim < 0 {
			victim = unpinned
		}
	}
	if victim < 0 {
		return PackWindow{Data: nil, Off: 0, slot: nil}, false, nil
	}
	s := &pw.slots[victim]
	s.idx = -1
	blockOff := idx << pw.blockShift
	want := min(pw.blockSize, pw.size-blockOff)
	buf := pw.slotBuf(victim)
	n, err := pw.src.ReadAt(buf[:want], blockOff)
	if int64(n) < want || (err != nil && !errors.Is(err, io.EOF)) {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return PackWindow{}, false, err
	}
	s.idx = idx
	s.validLen = int32(n)
	s.refs.Store(1)
	s.accessed.Store(true)
	return PackWindow{Data: buf[:n], Off: blockOff, slot: s}, true, nil
}

// Close marks the cache closed and releases the anonymous slab once no windows
// remain pinned. If any window is still pinned, Close returns an error without
// unmapping the slab so callers holding a PackWindow do not fault; calling
// Close again after releasing remaining windows unmaps the slab cleanly.
func (pw *PackWindows) Close() error {
	if pw == nil {
		return nil
	}
	pw.closeMu.Lock()
	defer pw.closeMu.Unlock()
	if pw.slab == nil {
		return nil
	}
	pw.closed.Store(true)
	pinned := false
	for i := range pw.shards {
		sh := &pw.shards[i]
		sh.mu.Lock()
		base := i * pw.slotsPerShard
		for k := range pw.slotsPerShard {
			s := &pw.slots[base+k]
			s.idx = -1
			if s.refs.Load() != 0 {
				pinned = true
			}
		}
		sh.mu.Unlock()
	}
	if pinned {
		return errors.New("gitfs: pack windows still pinned on close")
	}
	err := unix.Munmap(pw.slab)
	pw.slab = nil
	return err
}
