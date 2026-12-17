package gogit

import (
	"container/list"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
)

// Keep small objects (trees, small blobs) in 16 dedicated shards so large blobs
// cannot flush directory trees, and spread larger blobs across 4 GDS shards to
// reduce lock contention while strictly capping single-object size so multi-MB
// files cannot evict active delta bases.
type objectCache struct {
	large        [4]*gitobj.ObjectCache
	single       *gitobj.ObjectCache // fallback for tiny (<16 MiB) explicit budgets
	small        [16]*gitobj.ObjectCache
	maxLargeItem int64
}

const (
	smallObjectMaxBytes = 8 << 10
	// maxSmallTreeBytes routes directory trees up to 512 KiB into the dedicated
	// 16-shard small/tree tier so multi-MB blobs cannot evict large monorepo
	// directory trees (e.g., db/migrate/).
	maxSmallTreeBytes = 512 << 10
	// cacheEntryOverhead accounts for cacheEntry, map slot, and heap queue
	// metadata so live Go heap stays proportional to the configured budget.
	cacheEntryOverhead = 160
	maxCachedObject    = 8 << 20
)

func newObjectCache(budget gitobj.FileSize) *objectCache {
	c := new(objectCache)
	if budget >= 16<<20 {
		smallBudget := min(budget*3/8, 64<<20)
		smallShard := smallBudget / gitobj.FileSize(len(c.small))
		for i := range c.small {
			sh := gitobj.NewObjectCache(smallShard)
			sh.EntryOverhead = cacheEntryOverhead
			c.small[i] = sh
		}
		budget -= smallShard * gitobj.FileSize(len(c.small))

		largeShard := budget / gitobj.FileSize(len(c.large))
		for i := range c.large {
			sh := gitobj.NewObjectCache(largeShard)
			sh.EntryOverhead = cacheEntryOverhead
			c.large[i] = sh
		}
		c.maxLargeItem = min(int64(largeShard)/2, maxCachedObject)
		return c
	}
	c.single = gitobj.NewObjectCache(budget)
	return c
}

func (c *objectCache) Get(id gitobj.Hash) (gitobj.EncodedObject, bool) {
	if shard := c.small[int(id.Bytes()[0])%len(c.small)]; shard != nil {
		if o, ok := shard.Get(id); ok {
			return o, true
		}
	}
	if shard := c.large[int(id.Bytes()[1])%len(c.large)]; shard != nil {
		if o, ok := shard.Get(id); ok {
			return o, true
		}
		return nil, false
	}
	if c.single != nil {
		return c.single.Get(id)
	}
	return nil, false
}

func (c *objectCache) Put(o gitobj.EncodedObject) {
	id := o.Hash()
	size := o.Size()
	work := inflateWork * float64(size)
	if stored, ok := o.(*storedObject); ok && stored.work > 0 {
		work = stored.work
	}
	isSmallOrTree := size < smallObjectMaxBytes || (o.Type() == gitobj.TreeObject && size <= maxSmallTreeBytes)
	if isSmallOrTree && c.small[0] != nil {
		c.small[int(id.Bytes()[0])%len(c.small)].Put(o, work)
		return
	}
	if c.large[0] != nil {
		if size <= c.maxLargeItem {
			c.large[int(id.Bytes()[1])%len(c.large)].Put(o, work)
		}
		return
	}
	if c.single != nil {
		c.single.Put(o, work)
	}
}

// Reconstruction work is counted in bytes copied. Inflating costs about
// sixteen times as much per output byte as applying a delta.
const inflateWork = 16

func (c *objectCache) Clear() {
	for _, s := range c.small {
		if s != nil {
			s.Clear()
		}
	}
	for _, l := range c.large {
		if l != nil {
			l.Clear()
		}
	}
	if c.single != nil {
		c.single.Clear()
	}
}

func (c *objectCache) Close() {
	if c == nil {
		return
	}
	c.Clear()
}

// Merge commits and branch histories often compare the same pair of blobs.
// Cache only the immutable text additions, never commit/path attributes or
// findings. Each use still passes through the current commit's filtering and
// scanner callback. Archives retain their ordinary streaming path.
type patchCache struct {
	mu      sync.Mutex
	entries map[patchKey]*list.Element
	lru     list.List
	bytes   int
	hits    uint64
	misses  uint64
}

type patchKey struct{ from, to gitobj.Hash }
type textAddition struct {
	raw  string
	line int
}
type cachedPatch struct {
	key       patchKey
	additions []textAddition
	bytes     int
}

const (
	patchCacheBudget = 4 << 20
	maxCachedPatch   = 256 << 10
	patchOverhead    = 384 // Key copies, map slots, list node and cachedPatch.
)

func (c *patchCache) get(key patchKey) ([]textAddition, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[key]; e != nil {
		c.hits++
		c.lru.MoveToFront(e)
		return e.Value.(*cachedPatch).additions, true
	}
	c.misses++
	return nil, false
}

// put takes ownership of additions. Its slice and strings must remain immutable.
func (c *patchCache) put(key patchKey, additions []textAddition) {
	size := patchOverhead + cap(additions)*24
	for _, a := range additions {
		size += (len(a.raw) + 15) &^ 15
	}
	if size > maxCachedPatch {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[patchKey]*list.Element)
	}
	if c.entries[key] != nil {
		return
	}
	c.entries[key] = c.lru.PushFront(&cachedPatch{key, additions, size})
	c.bytes += size
	for c.bytes > patchCacheBudget {
		e := c.lru.Back()
		value := e.Value.(*cachedPatch)
		delete(c.entries, value.key)
		c.bytes -= value.bytes
		c.lru.Remove(e)
	}
}

// diskObjectCache is a bounded, scan-local ring of materialized large objects.
// Deep delta chains can evict their own bases from the RAM cache before the
// next file uses them. Keeping those bases on disk avoids reconstructing the
// same multi-megabyte content dozens of times. Readers own their returned bytes;
// reusing a segment can never change a fragment or an object still in use.
type diskObjectCache struct {
	mu          sync.RWMutex
	file        *os.File
	failed      bool
	segmentSize int64
	segment     int
	used        int64
	entries     map[gitobj.Hash]diskObject
	keys        [8][]gitobj.Hash
}

type diskObject struct {
	offset int64
	size   int64
	kind   gitobj.ObjectType
}

func (c *diskObjectCache) get(id gitobj.Hash) (*storedObject, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.entries[id]
	if !ok {
		return nil, false
	}
	var out strings.Builder
	out.Grow(int(e.size))
	buf := diskReadBuffers.Get().(*[256 << 10]byte)
	defer diskReadBuffers.Put(buf)
	n, err := io.CopyBuffer(&out, io.NewSectionReader(c.file, e.offset, e.size), buf[:])
	if err != nil || n != e.size {
		return nil, false
	}
	// The ring may overwrite this copy, so it costs what inflating it would.
	return &storedObject{id: id, kind: e.kind, raw: out.String(), work: 0}, true
}

func (c *diskObjectCache) put(o *storedObject) {
	if c == nil || o.Size() < 1<<20 || o.Size() > c.segmentSize {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed {
		return
	}
	if _, ok := c.entries[o.id]; ok {
		return
	}
	if c.file == nil {
		f, err := os.CreateTemp("", "betterleaks-git-objects-*")
		if err != nil {
			c.failed = true
			return
		}
		c.file = f
		// On Unix, unlink immediately so even an interrupted process releases
		// the cache. Platforms that forbid unlinking an open file use close's
		// removal instead. All cache access uses the existing descriptor.
		_ = os.Remove(f.Name())
		c.entries = make(map[gitobj.Hash]diskObject)
	}
	if c.used+o.Size() > c.segmentSize {
		c.segment = (c.segment + 1) % len(c.keys)
		c.used = 0
		for _, id := range c.keys[c.segment] {
			delete(c.entries, id)
		}
		c.keys[c.segment] = c.keys[c.segment][:0]
	}
	offset := int64(c.segment)*c.segmentSize + c.used
	if _, err := c.file.Seek(offset, io.SeekStart); err != nil {
		c.failed = true
		return
	}
	n, err := c.file.WriteString(o.raw)
	if err != nil || n != len(o.raw) {
		c.failed = true
		return
	}

	c.entries[o.id] = diskObject{offset: offset, size: o.Size(), kind: o.kind}
	c.keys[c.segment] = append(c.keys[c.segment], o.id)
	c.used += o.Size()
}

func (c *diskObjectCache) close() {
	if c == nil || c.file == nil {
		return
	}
	c.file.Close()
	os.Remove(c.file.Name())
}

var diskReadBuffers = sync.Pool{New: func() any { return new([256 << 10]byte) }}
