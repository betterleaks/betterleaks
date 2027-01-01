//nolint:exhaustruct // Test fixtures specify only the fields relevant to each scenario.
package gogit

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	format "github.com/go-git/go-git/v5/plumbing/format/config"
	"github.com/stretchr/testify/require"
)

func newObjectCache(budget gitobj.FileSize) *objectCache {
	return newObjectCacheWithPacks(budget, false)
}

func TestSmallGitObjectsSurviveLargeBlobEvictions(t *testing.T) {
	cache := newObjectCache(16 << 20)
	seed := &storedObject{id: gitobj.NewHash(strings.Repeat("1", 40)), kind: gitobj.TreeObject, raw: "tree"}
	cache.Put(seed)
	raw := strings.Repeat("x", 1<<20)
	var first, last *storedObject
	for i := range 20 {
		last = &storedObject{id: gitobj.NewHash(fmt.Sprintf("%040x", i+1)), kind: gitobj.BlobObject, raw: raw}
		cache.Put(last)
		if i == 0 {
			first = last
		}
	}
	_, ok := cache.Get(first.id)
	require.False(t, ok)
	for _, want := range []*storedObject{seed, last} {
		got, ok := cache.Get(want.id)
		require.True(t, ok)
		require.Same(t, want, got)
	}
	cache.Clear()
	for _, id := range []gitobj.Hash{seed.id, last.id} {
		_, ok := cache.Get(id)
		require.False(t, ok)
	}
}

func TestObjectCacheMaterializedObjects(t *testing.T) {
	c := newObjectCache(1024)
	memory := gitobj.NewMemoryObject(gitobj.FromObjectFormat(format.SHA1))
	memory.SetType(gitobj.BlobObject)
	writer, err := memory.Writer()
	require.NoError(t, err)
	_, err = writer.Write([]byte("data"))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	c.Put(memory)
	actual, found := c.Get(memory.Hash())
	require.True(t, found)
	require.Same(t, memory, actual)
	c.Clear()
	_, found = c.Get(memory.Hash())
	require.False(t, found)
}

func TestStoredObjectReaderAndMetadata(t *testing.T) {
	base := &storedObject{kind: gitobj.BlobObject, raw: "abc"}
	reader, err := base.Reader()
	require.NoError(t, err)
	raw, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.Equal(t, "abc", string(raw))
	require.NoError(t, reader.Close())
	require.Equal(t, "abc", base.Text())
	require.Equal(t, gitobj.BlobObject, base.Type())
	require.Equal(t, int64(3), base.Size())
}

type slowHashObject struct {
	gitobj.EncodedObject
	entered, release chan struct{}
	once             sync.Once
}

func (o *slowHashObject) Hash() gitobj.Hash {
	o.once.Do(func() { close(o.entered); <-o.release })
	return o.EncodedObject.Hash()
}

func TestObjectHashDoesNotBlockCache(t *testing.T) {
	c := newObjectCache(1024)
	seed := &storedObject{kind: gitobj.BlobObject, id: gitobj.NewHash(strings.Repeat("1", 40)), raw: "seed"}
	c.Put(seed)
	obj := &slowHashObject{EncodedObject: &storedObject{kind: gitobj.BlobObject, id: gitobj.NewHash(strings.Repeat("2", 40)), raw: "slow"}, entered: make(chan struct{}), release: make(chan struct{})}
	put := make(chan struct{})
	defer func() { close(obj.release); <-put }()
	go func() { c.Put(obj); close(put) }()
	<-obj.entered
	lookup := make(chan bool, 1)
	go func() { _, ok := c.Get(seed.id); lookup <- ok }()
	select {
	case ok := <-lookup:
		require.True(t, ok)
	case <-time.After(2 * time.Second):
		t.Fatal("hashing an unpublished object blocked unrelated cache lookup")
	}
}

func TestPackedOffsetCacheAndIdentity(t *testing.T) {
	cache := newObjectCacheWithPacks(16<<20, true)
	_, ok := packCacheKey(0, 128)
	require.True(t, ok)
	_, ok = packCacheKey(1<<16, 128)
	require.False(t, ok)
	_, ok = packCacheKey(0, 1<<48)
	require.False(t, ok)

	// Cached OFS_DELTA base has ZeroHash; withID stamps caller ID without mutating shared entry.
	base := &storedObject{kind: gitobj.TreeObject, raw: "tree-payload"}
	cache.PutPacked(0, 128, base)

	raw := strings.Repeat("x", 1<<20)
	for i := range 20 {
		cache.PutPacked(0, int64(1024*(i+1)), &storedObject{kind: gitobj.BlobObject, raw: raw})
	}
	_, ok = cache.GetPacked(0, 1024)
	require.False(t, ok, "evicted large packed blob must drop out")

	gotTree, ok := cache.GetPacked(0, 128)
	require.True(t, ok, "small packed tree must survive large blob evictions")
	require.Same(t, base, gotTree)

	gotLast, ok := cache.GetPacked(0, 1024*20)
	require.True(t, ok)
	require.Equal(t, raw, gotLast.raw)

	// Verify concurrent withID stamping does not race or mutate the cached object.
	sha256ID := gitobj.NewHash(strings.Repeat("b", 64))
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			stamped := gotTree.withID(sha256ID)
			if stamped.Hash() != sha256ID || stamped.Hash().Size() != gitobj.SHA256Size {
				t.Errorf("unexpected stamped hash: %v", stamped.Hash())
			}
			if !gotTree.Hash().IsZero() {
				t.Errorf("cached base hash was mutated: %v", gotTree.Hash())
			}
		})
	}
	wg.Wait()

	cache.Clear()
	_, ok = cache.GetPacked(0, 128)
	require.False(t, ok)
}
