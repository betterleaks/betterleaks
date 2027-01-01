package gogit

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/filesystem"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"golang.org/x/sync/errgroup"
)

func (s *Source) blobs(ctx context.Context, store *objectStorage, unreachable bool, yield sources.FragmentsFunc) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var unreachableIDs []gitobj.Hash
	if unreachable {
		var ids []gitobj.Hash
		for prefix := range 256 {
			if err := ctx.Err(); err != nil {
				return err
			}
			bucket, err := store.bucketHashes(byte(prefix))
			if err != nil {
				return err
			}
			if len(ids)+len(bucket) > maxUnreachableObjects {
				return fmt.Errorf("unreachable-object inventory exceeds %d objects; use objects to scan all blobs without reachability classification", maxUnreachableObjects)
			}
			ids = append(ids, bucket...)
		}
		reached, err := reachableObjects(ctx, store, ids)
		if err != nil {
			return fmt.Errorf("classify unreachable objects: %w", err)
		}
		unreachableIDs = ids[:0]
		for i, id := range ids {
			if reached[i] == 0 {
				unreachableIDs = append(unreachableIDs, id)
			}
		}
		if len(unreachableIDs) == 0 {
			return ctx.Err()
		}
	}

	emit := func(workCtx context.Context, id gitobj.Hash) error {
		if err := workCtx.Err(); err != nil {
			return err
		}
		attrs := map[string]string{sources.AttrResource: sources.ResourceGitBlob, sources.AttrGitBlobSHA: id.String()}
		if s.Prefilter != nil && s.Prefilter(attrs) {
			return nil
		}
		kind, err := store.ObjectType(id)
		if err != nil {
			if isLimit(err) {
				s.skip(workCtx, err, "object %s", id)
				return nil
			}
			return fmt.Errorf("object %s: %w", id, err)
		}
		if kind != gitobj.BlobObject {
			return nil
		}
		obj, err := store.EncodedObjectUncached(gitobj.BlobObject, id)
		if err != nil {
			if isLimit(err) {
				s.skip(workCtx, err, "object %s", id)
				return nil
			}
			return fmt.Errorf("object %s: %w", id, err)
		}
		if err := s.checkBlobSize(id, obj.Size()); err != nil {
			s.skip(workCtx, err, "object %s", id)
			return nil
		}
		reader, err := obj.Reader()
		if err != nil {
			return err
		}
		file := &filesystem.File{
			Path: "", Symlink: "", DetectArchive: true, StrictArchives: false,
			BuiltinArchiveFormats: s.BuiltinArchiveFormats, Content: reader, Attributes: attrs,
			MaxArchiveDepth: s.MaxArchiveDepth, Prefilter: s.Prefilter, Logger: s.Logger,
		}
		return errors.Join(file.Fragments(workCtx, yield), reader.Close())
	}

	var next atomic.Int64
	runWorkers := func(nextBatch func(context.Context) ([]gitobj.Hash, error)) error {
		group, workCtx := errgroup.WithContext(ctx)
		for range s.workerCount() {
			group.Go(func() error {
				for {
					ids, err := nextBatch(workCtx)
					if err != nil || ids == nil {
						return err
					}
					for _, id := range ids {
						if err := emit(workCtx, id); err != nil {
							return err
						}
					}
				}
			})
		}
		return group.Wait()
	}
	if !unreachable {
		return runWorkers(func(workCtx context.Context) ([]gitobj.Hash, error) {
			prefix := int(next.Add(1) - 1)
			if prefix >= 256 || workCtx.Err() != nil {
				return nil, workCtx.Err()
			}
			ids, err := store.bucketHashes(byte(prefix))
			if err == nil && ids == nil {
				return []gitobj.Hash{}, nil
			}
			return ids, err
		})
	}
	const chunkSize = 64
	return runWorkers(func(_ context.Context) ([]gitobj.Hash, error) {
		start := int(next.Add(chunkSize) - chunkSize)
		if start >= len(unreachableIDs) {
			return nil, nil
		}
		return unreachableIDs[start:min(start+chunkSize, len(unreachableIDs))], nil
	})
}

// reachableObjects marks every object reachable from HEAD, linked worktree
// HEADs, and every ref (including notes and tags pointing to trees or blobs).
func reachableObjects(ctx context.Context, store *objectStorage, ids []gitobj.Hash) ([]byte, error) {
	reached := make([]byte, len(ids))
	type edge struct {
		id   gitobj.Hash
		kind gitobj.ObjectType
	}
	var pending []edge
	add := func(id gitobj.Hash, kind gitobj.ObjectType) error {
		i, found := slices.BinarySearchFunc(ids, id, func(a, b gitobj.Hash) int { return a.Compare(b.Bytes()) })
		if !found {
			return fmt.Errorf("reachable object %s is missing from object inventory: %w", id, missingObjectError{})
		}
		if reached[i] == 0 {
			reached[i] = 1
			if kind != gitobj.BlobObject {
				pending = append(pending, edge{id: id, kind: kind})
			}
		}
		return nil
	}
	if err := forEachRef(ctx, store, false, func(ref *gitobj.Reference, _ bool) error {
		return add(ref.Hash(), gitobj.AnyObject)
	}); err != nil {
		return nil, err
	}
	heads, err := store.worktreeHeads(ctx)
	if err != nil {
		return nil, err
	}
	for _, id := range heads {
		if err := add(id, gitobj.AnyObject); err != nil {
			return nil, err
		}
	}
	for len(pending) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		e := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		kind := e.kind
		if kind == gitobj.AnyObject {
			if kind, err = store.ObjectType(e.id); err != nil || kind == gitobj.BlobObject {
				if err != nil {
					return nil, err
				}
				continue
			}
		}
		switch kind {
		case gitobj.CommitObject:
			c, err := store.CommitObject(e.id)
			if err != nil {
				return nil, err
			}
			for _, parent := range store.parents(c) {
				if err := add(parent, gitobj.CommitObject); err != nil {
					return nil, err
				}
			}
			if err := add(c.TreeHash, gitobj.TreeObject); err != nil {
				return nil, err
			}
		case gitobj.TreeObject:
			o, err := store.EncodedObject(gitobj.TreeObject, e.id)
			if err != nil {
				return nil, err
			}
			tree, raw, err := gitobj.OpenTree(store, o)
			if err != nil {
				return nil, err
			}
			for len(raw) > 0 {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				var entry gitobj.TreeEntry
				if entry, raw, err = tree.ParseEntry(raw); err != nil {
					return nil, err
				}
				if entry.Mode == filemode.Submodule {
					continue
				}
				entryKind := gitobj.BlobObject
				if entry.Mode == filemode.Dir {
					entryKind = gitobj.TreeObject
				}
				if err := add(entry.Hash, entryKind); err != nil {
					return nil, err
				}
			}
		case gitobj.TagObject:
			o, err := store.EncodedObject(gitobj.TagObject, e.id)
			if err != nil {
				return nil, err
			}
			tag, err := gitobj.DecodeTag(store, o)
			if err != nil {
				return nil, err
			}
			if err := add(tag.Target, tag.TargetType); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unsupported reachable object %s", e.id)
		}
	}
	return reached, nil
}
