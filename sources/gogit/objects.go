package gogit

import (
	"bufio"
	"compress/zlib"
	"context"
	"errors"
	"io"
	"math"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
)

// objectStorage reads immutable repository objects through the scanner's
// bounded caches and lazy indexes. It owns no writable Git storage and checks
// the scan context before reads and during decompression.
type objectStorage struct {
	fs         readOnlyFS
	cfg        *config.Config
	alternates []readOnlyFS
	refsOnce   sync.Once
	refs       map[gitobj.ReferenceName]*gitobj.Reference
	refsErr    error
	packedOnce sync.Once
	packedRefs map[gitobj.ReferenceName]*gitobj.Reference
	packedErr  error
	objects    *objectCache
	loads      [256]loadShard
	// Cache decoded parents shared by the walk and its workers. Only commit
	// bodies up to 4 KiB qualify, bounding their retained input cleanly even on
	// 600k-commit monorepos.
	commits  [4096]atomic.Pointer[gitobj.Commit]
	ctx      context.Context
	limit    int64
	packs    []*objectPack
	disk     *diskObjectCache
	shallow  map[gitobj.Hash]struct{}
	largeSem chan struct{}
	hugeSem  chan struct{}
}

const (
	deltaSniffMinBytes   = 1 << 20
	largeObjectGateBytes = 4 << 20
	hugeObjectGateBytes  = 16 << 20
)

var errSkippedBinary = errors.New("skipped non-archive binary blob")

type binarySkipPolicy struct {
	path         string
	maxBlobBytes int64
	checkArchive bool
	enabled      bool
}

func (s *objectStorage) acquireLarge() (func(), error) {
	if s.largeSem == nil {
		return func() {}, nil
	}
	select {
	case s.largeSem <- struct{}{}:
		return func() { <-s.largeSem }, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

func (s *objectStorage) acquireHuge() (func(), error) {
	if s.hugeSem == nil {
		return func() {}, nil
	}
	select {
	case s.hugeSem <- struct{}{}:
		return func() { <-s.hugeSem }, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

func (s *objectStorage) EncodedObject(kind gitobj.ObjectType, id gitobj.Hash) (gitobj.EncodedObject, error) {
	o, err := s.read(id)
	if err != nil {
		return nil, err
	}
	if kind != gitobj.AnyObject && o.Type() != kind {
		return nil, gitobj.ErrObjectNotFound
	}
	return o, nil
}

// EncodedObjectUncached reads an object without inserting the leaf object into
// objectCache (proven delta bases along a pack chain are still cached). Used by
// rename similarity scoring on deleted blobs so they do not evict active history.
func (s *objectStorage) EncodedObjectUncached(kind gitobj.ObjectType, id gitobj.Hash) (gitobj.EncodedObject, error) {
	var noSkip binarySkipPolicy
	o, err := s.readWithOptions(id, false, noSkip)
	if err != nil {
		return nil, err
	}
	if kind != gitobj.AnyObject && o.Type() != kind {
		return nil, gitobj.ErrObjectNotFound
	}
	return o, nil
}

func isBinaryText(raw string) bool {
	return strings.IndexByte(raw[:min(len(raw), binarySniffBytes)], 0) >= 0
}

func (s *objectStorage) readBlobForScan(id gitobj.Hash, path string, maxBlobBytes int64, checkArchive, allowEarlySkip bool) (string, bool, error) {
	if err := s.ctx.Err(); err != nil {
		return "", false, err
	}
	if o := s.cached(id); o != nil {
		if o.kind != gitobj.BlobObject {
			return "", false, gitobj.ErrObjectNotFound
		}
		if o.Size() > maxBlobBytes {
			return "", false, limitf("blob %s size %d exceeds limit %d", id, o.Size(), maxBlobBytes)
		}
		return o.raw, isBinaryText(o.raw), nil
	}
	if allowEarlySkip && len(s.packs) > 0 {
		p, offset, err := s.locate(id)
		if err != nil {
			return "", false, err
		}
		if p != nil {
			raw, binary, handled, err := s.tryReadPackedBlobForScan(p, offset, id, path, maxBlobBytes, checkArchive)
			if err != nil || handled {
				return raw, binary, err
			}
		}
	}
	skip := binarySkipPolicy{
		path:         path,
		maxBlobBytes: maxBlobBytes,
		checkArchive: checkArchive,
		enabled:      allowEarlySkip,
	}
	obj, err := s.readWithOptions(id, true, skip)
	if errors.Is(err, errSkippedBinary) {
		return "", true, nil
	}
	if err != nil {
		return "", false, err
	}
	if obj.kind != gitobj.BlobObject {
		return "", false, gitobj.ErrObjectNotFound
	}
	if obj.Size() > maxBlobBytes {
		return "", false, limitf("blob %s size %d exceeds limit %d", id, obj.Size(), maxBlobBytes)
	}
	return obj.raw, isBinaryText(obj.raw), nil
}

// ObjectType follows pack delta bases using only record headers. Revision
// disambiguation must not decompress unrelated blobs or apply their size limit
// just to decide whether they can name a commit.
func (s *objectStorage) ObjectType(id gitobj.Hash) (gitobj.ObjectType, error) {
	if err := s.ctx.Err(); err != nil {
		return gitobj.AnyObject, err
	}
	if cached := s.cached(id); cached != nil {
		return cached.Type(), nil
	}
	pack, offset, err := s.locate(id)
	if err != nil {
		return gitobj.AnyObject, err
	}
	input := packInflaters.Get().(*packInflater)
	defer func() { input.reset(); packInflaters.Put(input) }()
	for range maxDeltaChain + 1 {
		if err := s.ctx.Err(); err != nil {
			return gitobj.AnyObject, err
		}
		if pack == nil {
			return s.looseObjectType(id)
		}
		if offset < 12 || offset >= pack.end {
			return gitobj.AnyObject, errors.New("git pack offset out of bounds")
		}
		header, _, err := input.readHeader(pack, offset, math.MaxInt64)
		if err != nil {
			return gitobj.AnyObject, err
		}
		switch header.Type {
		case gitobj.OFSDeltaObject:
			offset = header.BaseOffset
		case gitobj.REFDeltaObject:
			id = header.BaseID
			pack, offset, err = s.locate(id)
			if err != nil {
				return gitobj.AnyObject, err
			}
		default:
			return header.Type, nil
		}
	}
	return gitobj.AnyObject, limitf("git object type delta chain exceeds %d", maxDeltaChain)
}

func (s *objectStorage) looseObjectType(id gitobj.Hash) (gitobj.ObjectType, error) {
	hex := id.String()
	for _, fs := range append([]readOnlyFS{s.fs}, s.alternates...) {
		f, err := fs.Open("objects/" + hex[:2] + "/" + hex[2:])
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return gitobj.AnyObject, err
		}
		kind, err := looseObjectType(contextReader{s.ctx, f})
		return kind, errors.Join(err, f.Close())
	}
	return gitobj.AnyObject, gitobj.ErrObjectNotFound
}

func looseObjectType(r io.Reader) (gitobj.ObjectType, error) {
	z, err := zlib.NewReader(r)
	if err != nil {
		return gitobj.AnyObject, err
	}
	defer z.Close()
	// The longest valid type, "commit", is followed by a space. Do not read
	// the object's body or allocate according to its declared size.
	name, err := bufio.NewReader(io.LimitReader(z, 8)).ReadString(' ')
	if err != nil {
		return gitobj.AnyObject, err
	}
	kind, err := plumbing.ParseObjectType(strings.TrimSuffix(name, " "))
	if err != nil || kind.IsDelta() || kind == gitobj.AnyObject {
		return gitobj.AnyObject, errors.Join(err, errors.New("invalid loose Git object type"))
	}
	return kind, nil
}

// parents returns a commit's parents. Like Git, shallow boundary commits are
// treated as root commits because their parents were never fetched.
func (s *objectStorage) parents(c *gitobj.Commit) []gitobj.Hash {
	if _, ok := s.shallow[c.Hash]; ok {
		return nil
	}
	return c.ParentHashes
}

func (s *objectStorage) read(id gitobj.Hash) (*storedObject, error) {
	var noSkip binarySkipPolicy
	return s.readWithOptions(id, true, noSkip)
}

func (s *objectStorage) readWithOptions(id gitobj.Hash, cacheLeaf bool, skip binarySkipPolicy) (*storedObject, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	if o := s.cached(id); o != nil {
		return o, nil
	}
	// Neighboring commits often request the same tree or blob concurrently.
	// Later requests wait for the first one; other objects load in parallel.
	// Only top-level reads join a load; delta-base walks never nest one.
	shard := &s.loads[id.Bytes()[0]]
	shard.mu.Lock()
	if load := shard.pending[id]; load != nil {
		if load.done == nil {
			load.done = make(chan struct{})
		}
		done := load.done
		shard.mu.Unlock()
		select {
		case <-done:
			if errors.Is(load.err, errSkippedBinary) && (!skip.enabled || skip.checkArchive) {
				// Another caller skipped a binary blob under a different policy; load directly.
				return s.load(id, cacheLeaf, skip)
			}
			return load.obj, load.err
		case <-s.ctx.Done():
			return nil, s.ctx.Err()
		}
	}
	if o := s.cached(id); o != nil {
		shard.mu.Unlock()
		return o, nil
	}
	load := new(objectLoad)
	if shard.pending == nil {
		shard.pending = make(map[gitobj.Hash]*objectLoad)
	}
	shard.pending[id] = load
	shard.mu.Unlock()
	defer func() {
		shard.mu.Lock()
		delete(shard.pending, id)
		if load.done != nil {
			close(load.done)
		}
		shard.mu.Unlock()
	}()
	load.obj, load.err = s.load(id, cacheLeaf, skip)
	return load.obj, load.err
}

// loadShard tracks objects being reconstructed, keyed by ID.
type loadShard struct {
	mu      sync.Mutex
	pending map[gitobj.Hash]*objectLoad
}

// objectLoad publishes one reconstruction's result to concurrent readers.
type objectLoad struct {
	done chan struct{}
	obj  *storedObject
	err  error
}

func (s *objectStorage) load(id gitobj.Hash, cacheLeaf bool, skip binarySkipPolicy) (*storedObject, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	p, offset, err := s.locate(id)
	if err != nil {
		return nil, err
	}
	if p != nil {
		return s.readPacked(p, offset, id, cacheLeaf, skip)
	}
	return s.readFallback(id, cacheLeaf)
}

func (s *objectStorage) cached(id gitobj.Hash) *storedObject {
	if o, ok := s.objects.Get(id); ok {
		if o, ok := o.(*storedObject); ok {
			return o
		}
	}
	return nil
}

func (s *objectStorage) keep(o *storedObject) {
	s.disk.put(o)
	s.objects.Put(o)
}

// locate finds id in the mapped packs. A nil pack means the object is loose,
// in an alternate, or absent.
func (s *objectStorage) locate(id gitobj.Hash) (*objectPack, int64, error) {
	for _, p := range s.packs {
		offset, err := p.index.FindOffset(id)
		if errors.Is(err, gitobj.ErrObjectNotFound) {
			continue
		}
		return p, offset, err
	}
	return nil, 0, nil
}

// readFallback reads loose objects after the pack indexes have been searched.
func (s *objectStorage) readFallback(id gitobj.Hash, cacheLeaf bool) (*storedObject, error) {
	if o := s.cached(id); o != nil {
		return o, nil
	}
	return s.readLoose(id, cacheLeaf)
}

type storedObject struct {
	id   gitobj.Hash
	kind gitobj.ObjectType
	raw  string
	// work is what reconstructing raw cost, in the units of inflateWork. The
	// cache charges inflating an object without a recorded cost.
	work float64
}

func (o *storedObject) Hash() gitobj.Hash       { return o.id }
func (o *storedObject) Type() gitobj.ObjectType { return o.kind }
func (o *storedObject) Size() int64             { return int64(len(o.raw)) }
func (*storedObject) SetType(gitobj.ObjectType) {}
func (*storedObject) SetSize(int64)             {}
func (o *storedObject) Reader() (io.ReadCloser, error) {
	return objectStringReader{strings.NewReader(o.raw)}, nil
}
func (*storedObject) Writer() (io.WriteCloser, error) {
	return nil, errors.New("cached git object is read-only")
}

// Preserve io.Seeker for go-git delta decoding; io.NopCloser would hide it.
type objectStringReader struct{ *strings.Reader }

func (objectStringReader) Close() error { return nil }

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(b)
}

func (o *storedObject) Text() string { return o.raw }
