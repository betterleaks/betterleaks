package gogit

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"strings"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
)

// history walks commits newest first by committer time from a set of roots,
// visiting each commit once. go-git's All iterator materializes every commit in
// a linked list, and stops a ref walk at the first shared commit even when
// other merge ancestry is pending. This keeps one visited set and a frontier of
// IDs and timestamps instead. Decoded commits (and their retained pack readers)
// live only while a worker needs them.
type history struct {
	r           *repository
	store       *objectStorage
	seen        map[gitobj.Hash]struct{}
	frontier    commitHeap
	sequence    uint64
	excluded    *gitobj.Commit
	skipParents bool
	// stashes holds the commits git stash created. They have several parents but
	// hold uncommitted changes that no other commit has.
	stashes map[gitobj.Hash]struct{}
}

// stashRef names the latest stash. Its reflog records the older ones.
const stashRef = "refs/stash"

type commitPosition struct {
	id       gitobj.Hash
	when     int64
	sequence uint64
}
type commitHeap []commitPosition

func (h commitHeap) Len() int { return len(h) }
func (h commitHeap) Less(i, j int) bool {
	if h[i].when == h[j].when {
		return h[i].sequence < h[j].sequence
	}
	return h[i].when > h[j].when
}
func (h commitHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *commitHeap) Push(v any)   { *h = append(*h, v.(commitPosition)) }
func (h *commitHeap) Pop() any {
	last := len(*h) - 1
	v := (*h)[last]
	*h = (*h)[:last]
	return v
}

//nolint:exhaustruct // An empty frontier and sequence start at zero.
func newWalk(r *repository) *history {
	return &history{r: r, store: r.Storer.(*objectStorage), seen: make(map[gitobj.Hash]struct{}), stashes: make(map[gitobj.Hash]struct{})}
}

// history starts at Revision when set, otherwise at HEAD and every ref except
// notes. A range A..B starts at B and excludes everything reachable from A.
// Commits, when set, are the only commits visited.
func (s *Source) history(ctx context.Context, r *repository) (*history, error) {
	h := newWalk(r)
	// A damaged stash ref must not fail a selection that never reads it. Scans
	// that do read it report the error when they resolve it below.
	if stash, err := gitobj.ResolveReference(r.Storer, stashRef); err == nil {
		h.stashes[stash.Hash()] = struct{}{}
	}
	if s.Commits != nil {
		h.skipParents = true
		for _, id := range s.Commits {
			c, err := h.peel(ctx, gitobj.NewHash(id))
			if errors.Is(err, gitobj.ErrObjectNotFound) {
				// A missing user-selected ID is not a partial-clone gap.
				return nil, fmt.Errorf("read history tip %s: %w", id, gitobj.ErrObjectNotFound)
			}
			if err != nil {
				return nil, err
			}
			if c == nil {
				return nil, fmt.Errorf("%s is not a commit", id)
			}
			if _, ok := h.seen[c.Hash]; !ok {
				h.enqueue(c)
			}
		}
		return h, nil
	}
	if s.Revision == "" {
		return h, h.refs(ctx)
	}
	revision := s.Revision
	if from, to, isRange := strings.Cut(revision, ".."); isRange {
		if from == "" {
			from = "HEAD"
		}
		if to == "" {
			to = "HEAD"
		}
		fromID, err := r.ResolveRevision(gitobj.Revision(from))
		if err != nil {
			return nil, fmt.Errorf("resolve revision %q: %w", from, err)
		}
		fromCommit, err := h.peel(ctx, *fromID)
		if err != nil {
			return nil, err
		}
		toID, err := r.ResolveRevision(gitobj.Revision(to))
		if err != nil {
			return nil, fmt.Errorf("resolve revision %q: %w", to, err)
		}
		h.excluded = fromCommit
		return h, h.tip(ctx, *toID)
	}
	id, err := r.ResolveRevision(gitobj.Revision(revision))
	if err != nil {
		return nil, fmt.Errorf("resolve revision %q: %w", revision, err)
	}
	return h, h.tip(ctx, *id)
}

func (h *history) refs(ctx context.Context) error {
	head, err := h.r.Head()
	if err == nil {
		if err = h.tip(ctx, head.Hash()); err != nil {
			return err
		}
	} else if !errors.Is(err, gitobj.ErrReferenceNotFound) {
		return err
	}
	refs, err := h.r.Storer.IterReferences()
	if err != nil {
		return err
	}
	defer refs.Close()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		ref, err := refs.Next()
		if errors.Is(err, io.EOF) {
			return h.worktreeHeads(ctx)
		}
		if err != nil {
			return err
		}
		if strings.HasPrefix(ref.Name().String(), "refs/notes/") {
			continue
		}
		// IterReferences can include symbolic remote HEADs. Resolve them rather than
		// interpreting their zero hash as an object ID.
		if ref.Type() == gitobj.SymbolicReference {
			name := ref.Name()
			ref, err = gitobj.ResolveReference(h.r.Storer, name)
			if err != nil {
				if name == gitobj.HEAD && errors.Is(err, gitobj.ErrReferenceNotFound) {
					continue // Unborn HEAD; there may still be notes or loose blobs.
				}
				return fmt.Errorf("resolve ref %s: %w", name, err)
			}
		}
		if err = h.tip(ctx, ref.Hash()); err != nil {
			return fmt.Errorf("ref %s: %w", ref.Name(), err)
		}
	}
}

// worktreeHeads adds each registered linked worktree's HEAD as a root, since
// Git treats a detached HEAD there as reachable. Branch checkouts are already
// covered by the shared refs.
func (h *history) worktreeHeads(ctx context.Context) error {
	// readOnlyFS opens without blocking and rejects FIFOs and other non-regular
	// files; check the directory first, since listing a FIFO would also block.
	fs := h.store.Filesystem()
	info, err := fs.Lstat("worktrees")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("git storage %q is not a directory", "worktrees")
	}
	entries, err := fs.ReadDir("worktrees")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		f, err := fs.Open(path.Join("worktrees", name, "HEAD"))
		if errors.Is(err, os.ErrNotExist) {
			continue // Not a worktree directory, or one being pruned.
		}
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(f, 1<<20))
		f.Close()
		if err != nil {
			return err
		}
		value := strings.TrimSpace(string(raw))
		if strings.HasPrefix(value, "ref: ") {
			continue
		}
		ref, err := h.store.parseRef("HEAD", value)
		if err != nil {
			return fmt.Errorf("worktree %s HEAD: %w", name, err)
		}
		if err := h.tip(ctx, ref.Hash()); err != nil {
			return fmt.Errorf("worktree %s HEAD: %w", name, err)
		}
	}
	return nil
}

// tip adds a root. Annotated tags are peeled; tags naming trees or blobs have no
// commit ancestry and add nothing.
func (h *history) tip(ctx context.Context, id gitobj.Hash) error {
	c, err := h.peel(ctx, id)
	if err != nil || c == nil {
		return err
	}
	if _, ok := h.seen[c.Hash]; !ok {
		h.enqueue(c)
	}
	return nil
}

// rangeClockSlop matches Git's revision.c SLOP heuristic: after all queued
// interesting commits have been popped or painted uninteresting, keep advancing
// uninteresting commits for a few extra pops so minor committer-date clock skew
// still paints shared ancestors before emitting results.
const rangeClockSlop = 5

// limitRange computes the commits reachable from the queued roots and not
// reachable from excluded using Git's painted committer-time priority queue,
// avoiding an eager walk of all ancestors of excluded to the repository root.
func (h *history) limitRange(ctx context.Context, excluded *gitobj.Commit) error {
	roots := h.frontier
	h.frontier = nil
	h.seen = nil
	h.skipParents = true
	if len(roots) == 0 {
		return nil
	}

	const (
		seenBit          uint8 = 1 << iota
		uninterestingBit       // reachable from excluded
		inQueueBit             // currently present in queue
	)
	flags := make(map[gitobj.Hash]uint8, len(roots)+16)
	keptParents := make(map[gitobj.Hash][]gitobj.Hash, 16)
	queue := make(commitHeap, 0, len(roots)+1)
	var kept []commitPosition

	flags[excluded.Hash] = seenBit | uninterestingBit | inQueueBit
	queue = append(queue, commitPosition{excluded.Hash, excluded.Committer.When.Unix(), h.sequence})
	h.sequence++

	interestingInQueue := 0
	for _, r := range roots {
		if r.id == excluded.Hash {
			continue
		}
		flags[r.id] = seenBit | inQueueBit
		queue = append(queue, r)
		interestingInQueue++
	}
	if interestingInQueue == 0 {
		return nil
	}
	heap.Init(&queue)

	keptInteresting := 0
	markUninteresting := func(root gitobj.Hash) {
		if flags[root]&seenBit == 0 || flags[root]&uninterestingBit != 0 {
			return
		}
		stack := []gitobj.Hash{root}
		for len(stack) > 0 {
			id := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			f := flags[id]
			if f&seenBit == 0 || f&uninterestingBit != 0 {
				continue
			}
			flags[id] = f | uninterestingBit
			if f&inQueueBit != 0 {
				interestingInQueue--
			} else {
				keptInteresting--
				parents := keptParents[id]
				delete(keptParents, id)
				stack = append(stack, parents...)
			}
		}
	}

	slop := rangeClockSlop
	minInterestingWhen := int64(math.MaxInt64)
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if interestingInQueue == 0 {
			if keptInteresting == 0 {
				break
			}
			if queue[0].when >= minInterestingWhen {
				slop = rangeClockSlop
			} else {
				if slop == 0 {
					break
				}
				slop--
			}
		} else {
			slop = rangeClockSlop
		}
		p := heap.Pop(&queue).(commitPosition)
		flags[p.id] &^= inQueueBit
		uninteresting := flags[p.id]&uninterestingBit != 0
		if !uninteresting {
			interestingInQueue--
			keptInteresting++
			kept = append(kept, p)
			if p.when < minInterestingWhen {
				minInterestingWhen = p.when
			}
		}
		c, err := h.r.CommitObject(p.id)
		if err != nil {
			if uninteresting {
				return fmt.Errorf("excluded commit %s: %w", p.id, err)
			}
			return err
		}
		parents := h.store.parents(c)
		if !uninteresting {
			keptParents[p.id] = parents
		}
		for _, pid := range parents {
			if uninteresting {
				markUninteresting(pid)
			}
			if flags[pid]&seenBit != 0 {
				continue
			}
			parent, err := h.r.CommitObject(pid)
			if err != nil {
				if uninteresting {
					return fmt.Errorf("excluded commit %s: %w", pid, err)
				}
				return fmt.Errorf("parent %s of %s: %w", pid, p.id, err)
			}
			if uninteresting {
				flags[pid] = seenBit | uninterestingBit | inQueueBit
			} else {
				flags[pid] = seenBit | inQueueBit
				interestingInQueue++
			}
			heap.Push(&queue, commitPosition{pid, parent.Committer.When.Unix(), h.sequence})
			h.sequence++
		}
	}

	for _, p := range kept {
		if flags[p.id]&uninterestingBit == 0 {
			h.frontier = append(h.frontier, p)
		}
	}
	heap.Init(&h.frontier)
	return nil
}

func (h *history) peel(ctx context.Context, id gitobj.Hash) (*gitobj.Commit, error) {
	for range maxTagNesting {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		obj, err := h.r.Storer.EncodedObject(gitobj.AnyObject, id)
		if err != nil {
			return nil, fmt.Errorf("read history tip %s: %w", id, err)
		}
		switch obj.Type() {
		case gitobj.CommitObject:
			return gitobj.DecodeCommit(h.r.Storer, obj)
		case gitobj.TagObject:
			tag, err := gitobj.DecodeTag(h.r.Storer, obj)
			if err != nil {
				return nil, err
			}
			id = tag.Target
		case gitobj.BlobObject, gitobj.TreeObject:
			return nil, nil
		default:
			return nil, fmt.Errorf("invalid history tip type %s", obj.Type())
		}
	}
	return nil, fmt.Errorf("annotated tag nesting exceeds %d levels", maxTagNesting)
}

func (h *history) enqueue(c *gitobj.Commit) {
	h.seen[c.Hash] = struct{}{}
	heap.Push(&h.frontier, commitPosition{c.Hash, c.Committer.When.Unix(), h.sequence})
	h.sequence++
}

func (h *history) next(ctx context.Context) (*gitobj.Commit, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if h.excluded != nil {
		excluded := h.excluded
		h.excluded = nil
		if err := h.limitRange(ctx, excluded); err != nil {
			return nil, err
		}
	}
	if len(h.frontier) == 0 {
		return nil, io.EOF
	}
	p := heap.Pop(&h.frontier).(commitPosition)
	c, err := h.r.CommitObject(p.id)
	if err != nil {
		return nil, err
	}
	if h.skipParents {
		return c, nil
	}
	for _, id := range h.store.parents(c) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, ok := h.seen[id]; ok {
			continue
		}
		parent, err := h.r.CommitObject(id)
		if err != nil {
			return nil, fmt.Errorf("parent %s of %s: %w", id, c.Hash, err)
		}
		h.enqueue(parent)
	}
	return c, nil
}
