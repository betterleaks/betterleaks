package gogit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/betterleaks/betterleaks/v2/internal/gitfs"
	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/go-git/go-git/v5/config"
	"golang.org/x/sync/semaphore"
)

// ErrPartialClone reports a missing Git object in a repository configured with
// a promisor remote or partial clone filter. Local Git scans read only on-disk
// objects and never fetch omitted objects from a remote.
var ErrPartialClone = errors.New("partial clone is missing required Git objects")

type missingObjectError struct{}

func (missingObjectError) Error() string { return gitobj.ErrObjectNotFound.Error() }
func (missingObjectError) Unwrap() error { return gitobj.ErrObjectNotFound }

// objectStorage reads immutable repository metadata and objects through
// persistent os.Root handles, bounded caches, and lazy pack indexes.
type objectStorage struct {
	gitRoot, commonRoot *os.Root
	gitDir, commonDir   string
	objectStores        []objectStore // [0] is primary objects dir; [1:] are alternates.
	cfg                 *config.Config
	hashSize            int
	partialClone        bool
	reftable            bool
	refsOnce            sync.Once
	refs                map[gitobj.ReferenceName]*gitobj.Reference
	refsErr             error
	packedOnce          sync.Once
	packedRefs          map[gitobj.ReferenceName]*gitobj.Reference
	packedErr           error
	objects             *objectCache
	loads               [256]loadShard
	commits             [4096]atomic.Pointer[gitobj.Commit] // Decoded <=4 KiB commits.
	inflaters           sync.Pool
	ctx                 context.Context
	limit               int64
	packs               []*objectPack
	shallow             map[gitobj.Hash]struct{}
	largeSem            *semaphore.Weighted
	logger              *slog.Logger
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

//nolint:exhaustruct // Unspecified storage fields and sync primitives start at their zero values.
func (s *Source) open(ctx context.Context) (*objectStorage, func(), error) {
	l, err := discover(s.RepoPath)
	if err != nil {
		return nil, nil, err
	}
	var root string
	if !s.AllowExternalObjects {
		if root, err = l.storeRoot(); err != nil {
			return nil, nil, err
		}
	}
	store := &objectStorage{
		gitDir: l.gitDir, commonDir: l.common, hashSize: 20,
		ctx: ctx, limit: max(s.MaxBlobBytes, defaultMaxBlobBytes),
		largeSem: semaphore.NewWeighted(2), logger: s.Logger,
	}
	ok := false
	defer func() {
		if !ok {
			store.close()
		}
	}()
	if store.gitRoot, err = os.OpenRoot(l.gitDir); err != nil {
		return nil, nil, err
	}
	if l.common == l.gitDir {
		store.commonRoot = store.gitRoot
	} else if store.commonRoot, err = os.OpenRoot(l.common); err != nil {
		return nil, nil, err
	}
	if err = store.openObjectStores(l.common, root, s.AllowExternalObjects, gitfs.NewFilePool(ctx, 64)); err != nil {
		return nil, nil, err
	}
	if store.shallow, err = readShallow(store.commonRoot); err != nil {
		return nil, nil, err
	}
	if err = store.loadConfig(); err != nil {
		return nil, nil, err
	}
	if err = store.openPacks(); err != nil {
		return nil, nil, err
	}
	budget := s.CacheMiB
	if budget == 0 {
		var total int64
		for _, p := range store.packs {
			total += p.end
		}
		budget = 64
		if total > 0 && total <= 24<<20 {
			budget = 24
		} else if total > 512<<20 {
			budget = min(64+int((total-(512<<20))>>24), 224)
		}
	}
	store.objects = newObjectCacheWithPacks(gitobj.FileSize(budget)<<20, len(store.packs) > 0)
	ok = true
	return store, store.close, nil
}

func (s *objectStorage) openObjectStores(common, storeRoot string, allowExternal bool, pool *gitfs.FilePool) error {
	seen := make(map[string]bool)
	addStore := func(displayPath, resolved string) ([]string, error) {
		if info, err := os.Stat(resolved); err != nil {
			return nil, err
		} else if !info.IsDir() {
			return nil, fmt.Errorf("git storage %q is not a directory", displayPath)
		}
		root, err := os.OpenRoot(resolved)
		if err != nil {
			return nil, err
		}
		s.objectStores = append(s.objectStores, objectStore{root: root, pool: pool})
		seen[resolved] = true
		return readAlternates(root)
	}

	var alternates []string
	objectsPath := filepath.Join(common, "objects")
	if info, err := os.Lstat(objectsPath); err == nil {
		isSymlink := info.Mode()&os.ModeSymlink != 0
		if !isSymlink && !info.IsDir() {
			return fmt.Errorf("git storage %q is not a directory", objectsPath)
		}
		resolved, err := filepath.EvalSymlinks(objectsPath)
		if err != nil {
			return err
		}
		if isSymlink && !allowExternal && !withinResolved(storeRoot, resolved) {
			return fmt.Errorf("%w: %s", ErrExternalStore, objectsPath)
		}
		if alternates, err = addStore(objectsPath, resolved); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	envDirs, err := objectDirsFromEnv()
	if err != nil {
		return err
	}
	for alternates = append(envDirs, alternates...); len(alternates) > 0; {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		path := alternates[0]
		alternates = alternates[1:]
		resolved, err := filepath.EvalSymlinks(path)
		if !allowExternal && (err != nil || !withinResolved(storeRoot, resolved)) {
			return errors.Join(err, fmt.Errorf("%w: %s", ErrExternalStore, path))
		}
		if err != nil {
			return err
		}
		if seen[resolved] {
			continue
		}
		if len(seen) >= 4096 {
			return errors.New("git alternate directories exceed 4096")
		}
		nested, err := addStore(path, resolved)
		if err != nil {
			return err
		}
		alternates = append(alternates, nested...)
	}
	return nil
}

func (s *objectStorage) close() {
	for _, p := range s.packs {
		p.index.Close()
		p.file.Close()
	}
	s.packs = nil
	s.drainInflaters()
	for _, store := range s.objectStores {
		store.root.Close()
	}
	s.objectStores = nil
	if s.commonRoot != nil && s.commonRoot != s.gitRoot {
		s.commonRoot.Close()
	}
	if s.gitRoot != nil {
		s.gitRoot.Close()
	}
	s.commonRoot, s.gitRoot = nil, nil
}

func (s *objectStorage) isWorktree() bool {
	return s.gitRoot != nil && s.commonRoot != nil && s.gitRoot != s.commonRoot
}
func (s *objectStorage) objectHashSize() int    { return max(s.hashSize, 20) }
func (s *objectStorage) Config() *config.Config { return s.cfg }

func readShallow(root *os.Root) (map[gitobj.Hash]struct{}, error) {
	data, err := readLimitedRoot(root, "shallow", maxShallowBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ids := make(map[gitobj.Hash]struct{})
	for line := range strings.SplitSeq(data, "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if !gitobj.IsHash(line) {
			return nil, errors.New("malformed Git shallow file")
		}
		ids[gitobj.NewHash(line)] = struct{}{}
	}
	return ids, nil
}

func (s *objectStorage) loadConfig() error {
	raw, err := readLimitedRoot(s.commonRoot, "config", 16<<20)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	decoded, err := decodeRepositoryConfig(raw)
	if err != nil {
		return err
	}
	if err := checkRawExtensions(decoded); err != nil {
		return err
	}
	if ok, _ := parseConfigBool(decoded.Section("extensions").Option("worktreeconfig")); ok {
		worktree, err := readLimitedRoot(s.gitRoot, "config.worktree", 16<<20)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if worktree != "" {
			overlay, err := decodeRepositoryConfig(worktree)
			if err != nil {
				return err
			}
			mergeWorktreeConfig(decoded, overlay)
		}
	}
	c, err := projectRepositoryConfig(decoded)
	if err != nil {
		return err
	}
	switch format := strings.ToLower(decoded.Section("extensions").Option("objectformat")); format {
	case "", "sha1":
		c.Extensions.ObjectFormat = gitobj.SHA1
	case "sha256":
		c.Extensions.ObjectFormat = gitobj.SHA256
	default:
		return fmt.Errorf("unsupported Git object format %q", format)
	}
	s.cfg = c
	s.hashSize = gitobj.FromObjectFormat(c.Extensions.ObjectFormat).Size()
	s.partialClone = hasPartialCloneConfig(c)
	s.reftable = strings.EqualFold(decoded.Section("extensions").Option("refstorage"), "reftable")
	return nil
}

func (s *objectStorage) EncodedObject(kind gitobj.ObjectType, id gitobj.Hash) (gitobj.EncodedObject, error) {
	return s.encodedObject(kind, id, true)
}

func (s *objectStorage) EncodedObjectUncached(kind gitobj.ObjectType, id gitobj.Hash) (gitobj.EncodedObject, error) {
	return s.encodedObject(kind, id, false)
}

func (s *objectStorage) encodedObject(kind gitobj.ObjectType, id gitobj.Hash, cacheLeaf bool) (gitobj.EncodedObject, error) {
	o, err := s.readWithOptions(id, cacheLeaf, binarySkipPolicy{path: "", maxBlobBytes: 0, checkArchive: false, enabled: false})
	if err != nil {
		return nil, err
	}
	if kind != gitobj.AnyObject && o.kind != kind {
		return nil, gitobj.ErrObjectNotFound
	}
	return o, nil
}

// ObjectType follows pack delta bases using only record headers.
func (s *objectStorage) ObjectType(id gitobj.Hash) (gitobj.ObjectType, error) {
	if err := s.ctx.Err(); err != nil {
		return gitobj.AnyObject, err
	}
	pack, offset, err := s.locate(id)
	if err != nil {
		return gitobj.AnyObject, err
	}
	var input *packInflater
	defer func() {
		if input != nil {
			s.putInflater(input)
		}
	}()
	for range maxDeltaChain + 1 {
		if err := s.ctx.Err(); err != nil {
			return gitobj.AnyObject, err
		}
		if pack == nil {
			if cached, ok := s.objects.Get(id); ok {
				return cached.Type(), nil
			}
			return s.looseObjectType(id)
		}
		if cached, ok := s.objects.GetPacked(pack.idx, offset); ok {
			return cached.kind, nil
		}
		if offset < 12 || offset >= pack.end {
			return gitobj.AnyObject, errors.New("git pack offset out of bounds")
		}
		if input == nil {
			input = s.getInflater()
		}
		header, err := input.readHeader(pack, offset, math.MaxInt64)
		if err != nil {
			return gitobj.AnyObject, err
		}
		switch header.Type {
		case gitobj.OFSDeltaObject:
			offset = header.BaseOffset
		case gitobj.REFDeltaObject:
			id = header.BaseID
			if pack, offset, err = s.locate(id); err != nil {
				return gitobj.AnyObject, err
			}
		default:
			return header.Type, nil
		}
	}
	return gitobj.AnyObject, limitf("git object type delta chain exceeds %d", maxDeltaChain)
}

func (s *objectStorage) openLoose(id gitobj.Hash) (*os.File, error) {
	hexID := id.String()
	rel := hexID[:2] + "/" + hexID[2:]
	for _, store := range s.objectStores {
		if f, _, err := gitfs.OpenRegular(store.root, rel); !errors.Is(err, os.ErrNotExist) {
			return f, err
		}
	}
	return nil, missingObjectError{}
}

// withZlib runs fn with a pooled packInflater positioned at r's zlib stream.
func (s *objectStorage) withZlib(r io.Reader, fn func(*packInflater) error) error {
	inf := s.getInflater()
	defer s.putInflater(inf)
	cr := contextReader{ctx: s.ctx, r: r}
	if inf.br == nil {
		inf.br = bufio.NewReaderSize(cr, 64<<10)
	} else {
		inf.br.Reset(cr)
	}
	if err := inf.resetZlib(inf.br); err != nil {
		return err
	}
	return errors.Join(fn(inf), inf.reader.Close())
}

func (s *objectStorage) looseObjectType(id gitobj.Hash) (gitobj.ObjectType, error) {
	f, err := s.openLoose(id)
	if err != nil {
		return gitobj.AnyObject, err
	}
	var kind gitobj.ObjectType
	err = s.withZlib(f, func(inf *packInflater) error {
		var hdr [8]byte
		for have := 0; have < len(hdr); {
			n, rerr := inf.reader.Read(hdr[have:])
			have += n
			if sp := bytes.IndexByte(hdr[:have], ' '); sp >= 0 {
				var perr error
				kind, perr = gitobj.ParseObjectType(string(hdr[:sp]))
				return perr
			}
			if rerr != nil {
				return rerr
			}
		}
		return errors.New("invalid loose Git object type")
	})
	return kind, errors.Join(err, f.Close())
}

func (s *objectStorage) readLoose(id gitobj.Hash, cacheLeaf bool) (*storedObject, error) {
	f, err := s.openLoose(id)
	if err != nil {
		return nil, err
	}
	obj, err := s.decodeLoose(f, id)
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	if cacheLeaf && obj.kind != gitobj.CommitObject {
		s.objects.Put(obj)
	}
	return obj, nil
}

func (s *objectStorage) decodeLoose(r io.Reader, id gitobj.Hash) (*storedObject, error) {
	var obj *storedObject
	err := s.withZlib(r, func(inf *packInflater) error {
		have, nul, eof := 0, -1, false
		for nul < 0 && have < 64 && !eof {
			n, rerr := inf.reader.Read(inf.buffer[have:])
			have += n
			nul = bytes.IndexByte(inf.buffer[:min(have, 64)], 0)
			if rerr == io.EOF {
				eof = true
			} else if rerr != nil {
				return rerr
			}
		}
		kindStr, sizeStr, ok := "", "", false
		if nul >= 0 {
			kindStr, sizeStr, ok = strings.Cut(string(inf.buffer[:nul]), " ")
		}
		if !ok {
			return errors.New("invalid loose Git object header")
		}
		typ, err := gitobj.ParseObjectType(kindStr)
		if err != nil {
			return err
		}
		size, err := strconv.ParseInt(sizeStr, 10, 64)
		if err != nil || size < 0 {
			return errors.New("invalid loose Git object size")
		}
		if size > s.limit {
			return limitf("object size %d exceeds reconstruction limit %d", size, s.limit)
		}
		prefix := inf.buffer[nul+1 : have]
		if int64(len(prefix)) > size || (eof && int64(len(prefix)) != size) {
			return errors.New("loose Git object size mismatch")
		}
		raw := string(prefix)
		if !eof {
			if raw, err = inf.readBody(s.ctx, int(size), prefix); err != nil {
				return err
			}
		}
		obj = &storedObject{id: id, kind: typ, raw: raw, work: inflateWork * float64(len(raw))}
		return nil
	})
	return obj, err
}

func (s *objectStorage) parents(c *gitobj.Commit) []gitobj.Hash {
	if _, ok := s.shallow[c.Hash]; ok {
		return nil
	}
	return c.ParentHashes
}

func (s *objectStorage) read(id gitobj.Hash) (*storedObject, error) {
	return s.readWithOptions(id, true, binarySkipPolicy{path: "", maxBlobBytes: 0, checkArchive: false, enabled: false})
}

func (s *objectStorage) canReuseLoad(load *objectLoad, skip binarySkipPolicy) bool {
	if errors.Is(load.err, errSkippedBinary) {
		return skip.enabled && (!skip.checkArchive || (load.skip.checkArchive && load.skip.path == skip.path))
	}
	if isLimit(load.err) && load.skip.enabled && load.skip.maxBlobBytes > 0 && load.skip.maxBlobBytes < s.limit {
		return skip.enabled && skip.maxBlobBytes > 0 && skip.maxBlobBytes <= load.skip.maxBlobBytes
	}
	return true
}

func (s *objectStorage) readWithOptions(id gitobj.Hash, cacheLeaf bool, skip binarySkipPolicy) (*storedObject, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	pack, offset, err := s.locate(id)
	if err != nil {
		return nil, err
	}
	lookup := func() *storedObject {
		if pack == nil {
			if o, ok := s.objects.Get(id); ok {
				stored, _ := o.(*storedObject)
				return stored
			}
			return nil
		}
		if o, ok := s.objects.GetPacked(pack.idx, offset); ok {
			return o.withID(id)
		}
		return nil
	}

	shard := &s.loads[id.Bytes()[0]]
	for {
		if err := s.ctx.Err(); err != nil {
			return nil, err
		}
		if o := lookup(); o != nil {
			return o, nil
		}
		shard.mu.Lock()
		if load := shard.pending[id]; load != nil {
			if load.done == nil {
				load.done = make(chan struct{})
			}
			done := load.done
			shard.mu.Unlock()
			select {
			case <-done:
				if s.canReuseLoad(load, skip) {
					return load.obj, load.err
				}
				continue
			case <-s.ctx.Done():
				return nil, s.ctx.Err()
			}
		}
		if o := lookup(); o != nil {
			shard.mu.Unlock()
			return o, nil
		}
		load := &objectLoad{skip: skip} //nolint:exhaustruct // done, obj, and err are populated on demand.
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
		if pack != nil {
			load.obj, load.err = s.readPacked(pack, offset, id, cacheLeaf, skip)
		} else {
			load.obj, load.err = s.readLoose(id, cacheLeaf)
		}
		return load.obj, load.err
	}
}

type loadShard struct {
	mu      sync.Mutex
	pending map[gitobj.Hash]*objectLoad
}

type objectLoad struct {
	done chan struct{}
	skip binarySkipPolicy
	obj  *storedObject
	err  error
}

func (s *objectStorage) locate(id gitobj.Hash) (*objectPack, int64, error) {
	for _, p := range s.packs {
		if offset, err := p.index.FindOffset(id); !errors.Is(err, gitobj.ErrObjectNotFound) {
			return p, offset, err
		}
	}
	return nil, 0, nil
}

func (s *objectStorage) bucketHashes(prefix byte) ([]gitobj.Hash, error) {
	var ids []gitobj.Hash
	if err := s.ForEachHashWithPrefix(hex.EncodeToString([]byte{prefix}), func(id gitobj.Hash) bool {
		ids = append(ids, id)
		return true
	}); err != nil {
		return nil, err
	}
	if len(ids) > 1 {
		gitobj.HashesSort(ids)
		ids = slices.Compact(ids)
	}
	return ids, nil
}

func (s *objectStorage) ForEachHashWithPrefix(prefix string, yield func(gitobj.Hash) bool) error {
	for _, pack := range s.packs {
		stopped := false
		if err := pack.index.ForEachHashWithPrefix(prefix, func(id gitobj.Hash) bool {
			stopped = !yield(id)
			return !stopped
		}); err != nil || stopped {
			return err
		}
	}
	size := s.objectHashSize() * 2
	for _, store := range s.objectStores {
		for _, digit := range "0123456789abcdef" {
			dir := prefix[:min(len(prefix), 2)]
			if len(prefix) == 1 {
				dir = prefix + string(digit)
			}
			if err := s.ctx.Err(); err != nil {
				return err
			}
			entries, err := store.readFanoutDir(dir)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			for _, entry := range entries {
				if err := s.ctx.Err(); err != nil {
					return err
				}
				if id := dir + entry.Name(); len(id) == size && strings.HasPrefix(id, prefix) && gitobj.IsHash(id) && !yield(gitobj.NewHash(id)) {
					return nil
				}
			}
			if len(prefix) != 1 {
				break
			}
		}
	}
	return nil
}

type storedObject struct {
	id   gitobj.Hash
	kind gitobj.ObjectType
	raw  string
	work float64
}

func (o *storedObject) withID(id gitobj.Hash) *storedObject {
	if o.id == id {
		return o
	}
	return &storedObject{id: id, kind: o.kind, raw: o.raw, work: o.work}
}

func (o *storedObject) Hash() gitobj.Hash       { return o.id }
func (o *storedObject) Type() gitobj.ObjectType { return o.kind }
func (o *storedObject) Size() int64             { return int64(len(o.raw)) }
func (o *storedObject) Text() string            { return o.raw }
func (o *storedObject) Reader() (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(o.raw)), nil
}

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
