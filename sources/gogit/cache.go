package gogit

import (
	"sync"
	"sync/atomic"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
)

// shardedCache splits objects into 16 small/tree shards and 4 large shards so
// multi-MB blobs cannot evict directory trees or active delta bases.
type shardedCache[K comparable, V any] struct {
	small, large               []*gitobj.Cache[K, V]
	maxSmallTree, maxLargeItem int64
}

func newShardedCache[K comparable, V any](budget gitobj.FileSize) shardedCache[K, V] {
	if budget < 16<<20 {
		return shardedCache[K, V]{
			small:        nil,
			large:        []*gitobj.Cache[K, V]{gitobj.NewCache[K, V](budget)},
			maxSmallTree: 0,
			maxLargeItem: int64(budget),
		}
	}
	const smallShards, largeShards = 16, 4
	smallShard := min(budget*3/8, 64<<20) / smallShards
	largeShard := (budget - smallShard*smallShards) / largeShards
	makeShards := func(n int, size gitobj.FileSize) []*gitobj.Cache[K, V] {
		out := make([]*gitobj.Cache[K, V], n)
		for i := range out {
			out[i] = gitobj.NewCache[K, V](size)
			out[i].EntryOverhead = cacheEntryOverhead
		}
		return out
	}
	small, large := makeShards(smallShards, smallShard), makeShards(largeShards, largeShard)
	return shardedCache[K, V]{
		small:        small,
		large:        large,
		maxSmallTree: min(int64(smallShard)-cacheEntryOverhead, maxSmallTreeBytes),
		maxLargeItem: min(int64(largeShard)/2, maxCachedObject),
	}
}

func (c *shardedCache[K, V]) get(key K, sIdx, lIdx int) (V, bool) {
	if len(c.small) > 0 {
		if v, ok := c.small[sIdx%len(c.small)].Get(key); ok {
			return v, true
		}
	}
	if len(c.large) > 0 {
		return c.large[lIdx%len(c.large)].Get(key)
	}
	var zero V
	return zero, false
}

func (c *shardedCache[K, V]) put(key K, val V, kind gitobj.ObjectType, size int64, work float64, sIdx, lIdx int) {
	if len(c.small) > 0 && (size < smallObjectMaxBytes || (kind == gitobj.TreeObject && size <= c.maxSmallTree)) {
		c.small[sIdx%len(c.small)].Put(key, val, gitobj.FileSize(size), work)
		return
	}
	if len(c.large) > 0 && size <= c.maxLargeItem {
		c.large[lIdx%len(c.large)].Put(key, val, gitobj.FileSize(size), work)
	}
}

func (c *shardedCache[K, V]) clear() {
	for _, s := range c.small {
		s.Clear()
	}
	for _, l := range c.large {
		l.Clear()
	}
}

// objectCache keeps packed objects keyed by compact uint64(packIdx<<48|offset)
// plus a lazily initialized hash-keyed cache for loose objects.
type objectCache struct {
	packed      shardedCache[uint64, *storedObject]
	looseBudget gitobj.FileSize
	looseOnce   sync.Once
	hasLoose    atomic.Bool
	loose       shardedCache[gitobj.Hash, gitobj.EncodedObject]
}

const (
	smallObjectMaxBytes = 8 << 10
	// maxSmallTreeBytes routes directory trees up to 512 KiB into the dedicated
	// 16-shard small/tree tier so multi-MB blobs cannot evict large monorepo
	// directory trees (e.g., db/migrate/).
	maxSmallTreeBytes  = 512 << 10
	cacheEntryOverhead = 160 // Entry, map slot, and heap queue metadata.
	maxCachedObject    = 8 << 20
	packKeyMix         = 0x9e3779b97f4a7c15
	// Reconstruction work is counted in bytes copied; inflating costs ~16x delta apply.
	inflateWork = 16
)

func newObjectCacheWithPacks(budget gitobj.FileSize, hasPacks bool) *objectCache {
	looseBudget := budget
	if hasPacks {
		looseBudget = min(budget/4, 16<<20)
	}
	return &objectCache{
		packed:      newShardedCache[uint64, *storedObject](budget),
		looseBudget: looseBudget,
		looseOnce:   sync.Once{},
		hasLoose:    atomic.Bool{},
		loose:       shardedCache[gitobj.Hash, gitobj.EncodedObject]{small: nil, large: nil, maxSmallTree: 0, maxLargeItem: 0},
	}
}

func (c *objectCache) GetPacked(packIdx int, offset int64) (*storedObject, bool) {
	key, ok := packCacheKey(packIdx, offset)
	if c == nil || !ok {
		return nil, false
	}
	mix := key * packKeyMix
	return c.packed.get(key, int(mix>>60), int((mix>>58)&3))
}

func (c *objectCache) PutPacked(packIdx int, offset int64, o *storedObject) {
	key, ok := packCacheKey(packIdx, offset)
	if c == nil || !ok {
		return
	}
	size, work := o.Size(), o.work
	if work <= 0 {
		work = inflateWork * float64(size)
	}
	mix := key * packKeyMix
	c.packed.put(key, o, o.kind, size, work, int(mix>>60), int((mix>>58)&3))
}

func (c *objectCache) Get(id gitobj.Hash) (gitobj.EncodedObject, bool) {
	if c == nil || !c.hasLoose.Load() {
		return nil, false
	}
	b := id.Bytes()
	return c.loose.get(id, int(b[0]), int(b[1]))
}

func (c *objectCache) Put(o gitobj.EncodedObject) {
	if c == nil {
		return
	}
	c.looseOnce.Do(func() {
		c.loose = newShardedCache[gitobj.Hash, gitobj.EncodedObject](c.looseBudget)
	})
	id, size := o.Hash(), o.Size()
	work := inflateWork * float64(size)
	if stored, ok := o.(*storedObject); ok && stored.work > 0 {
		work = stored.work
	}
	b := id.Bytes()
	c.loose.put(id, o, o.Type(), size, work, int(b[0]), int(b[1]))
	c.hasLoose.Store(true)
}

func (c *objectCache) Clear() {
	if c == nil {
		return
	}
	c.packed.clear()
	if c.hasLoose.Load() {
		c.loose.clear()
	}
}
