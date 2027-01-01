package gitobj

import "sync"

type FileSize int64

// Cache is a byte-bounded GreedyDual-Size cache keyed by K. An entry's priority
// is the cache clock at its last use plus the work rebuilding it would take per
// byte it occupies. Eviction removes the lowest priority and advances the clock
// to it, so stale entries age out while, among entries used about as recently,
// those that are cheap to rebuild for their size go first.
type Cache[K comparable, V any] struct {
	MaxSize FileSize
	// EntryOverhead is added to each entry's object size to account for map,
	// heap, and struct metadata without allocating wrapper objects.
	EntryOverhead FileSize
	mu            sync.Mutex
	bytes         FileSize
	clock         float64
	// queue is a binary min-heap on each entry's priority when it was last
	// placed there. Uses raise priorities without reordering; eviction
	// requeues an entry whose key has gone stale.
	queue   []queuedEntry[K, V]
	entries map[K]*gdsEntry[K, V]
}

type queuedEntry[K comparable, V any] struct {
	key   float64
	entry *gdsEntry[K, V]
}

type gdsEntry[K comparable, V any] struct {
	id       K
	valueObj V
	size     FileSize
	value    float64 // rebuild work per byte
	priority float64
}

func NewCache[K comparable, V any](n FileSize) *Cache[K, V] {
	return &Cache[K, V]{MaxSize: n, entries: make(map[K]*gdsEntry[K, V])} //nolint:exhaustruct // Cache and mutex start empty.
}

func (c *Cache[K, V]) Get(id K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[id]; e != nil {
		e.priority = c.clock + e.value
		return e.valueObj, true
	}
	var zero V
	return zero, false
}

// Put caches val under id, recording its byte size and rebuild work.
func (c *Cache[K, V]) Put(id K, val V, rawSize FileSize, work float64) {
	if rawSize < 0 {
		return
	}
	size := rawSize + c.EntryOverhead
	if size > c.MaxSize {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[id]; e != nil {
		e.priority = c.clock + e.value
		return
	}
	value := work / float64(max(size, 1))
	e := &gdsEntry[K, V]{id: id, valueObj: val, size: size, value: value, priority: c.clock + value}
	c.entries[id] = e
	c.queue = append(c.queue, queuedEntry[K, V]{key: e.priority, entry: e})
	c.up(len(c.queue) - 1)
	c.bytes += size
	for c.bytes > c.MaxSize {
		top := &c.queue[0]
		e := top.entry
		if top.key < e.priority {
			top.key = e.priority
			c.down(0)
			continue
		}
		last := len(c.queue) - 1
		c.queue[0], c.queue[last] = c.queue[last], queuedEntry[K, V]{key: 0, entry: nil}
		c.queue = c.queue[:last]
		c.down(0)
		c.clock = e.priority
		c.bytes -= e.size
		delete(c.entries, e.id)
	}
}

func (c *Cache[K, V]) up(i int) {
	q := c.queue
	x := q[i]
	for i > 0 {
		parent := (i - 1) / 2
		if q[parent].key <= x.key {
			break
		}
		q[i] = q[parent]
		i = parent
	}
	q[i] = x
}

func (c *Cache[K, V]) down(i int) {
	q := c.queue
	if i >= len(q) {
		return
	}
	x := q[i]
	for {
		child := 2*i + 1
		if child >= len(q) {
			break
		}
		if right := child + 1; right < len(q) && q[right].key < q[child].key {
			child = right
		}
		if x.key <= q[child].key {
			break
		}
		q[i] = q[child]
		i = child
	}
	q[i] = x
}

func (c *Cache[K, V]) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = make(map[K]*gdsEntry[K, V])
	c.queue = nil
	c.bytes = 0
	c.clock = 0
}

// ObjectCache is a hash-keyed GreedyDual-Size cache of EncodedObjects.
type ObjectCache struct {
	Cache[Hash, EncodedObject]
}

func NewObjectCache(n FileSize) *ObjectCache {
	return &ObjectCache{Cache: Cache[Hash, EncodedObject]{MaxSize: n, entries: make(map[Hash]*gdsEntry[Hash, EncodedObject])}} //nolint:exhaustruct // Cache and mutex start empty.
}

// Put caches o, whose contents would take work to rebuild. Computing o.Hash()
// and o.Size() happens before acquiring the cache lock.
func (c *ObjectCache) Put(o EncodedObject, work float64) {
	c.Cache.Put(o.Hash(), o, FileSize(o.Size()), work)
}
