package gogit

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
)

// commitSet uses compact 20-byte map keys for SHA-1 and full gitobj.Hash for SHA-256.
type commitSet struct {
	sha256 bool
	s1     map[[20]byte]struct{}
	s256   map[gitobj.Hash]struct{}
}

func newCommitSet(sha256 bool) commitSet {
	if sha256 {
		return commitSet{sha256: true, s1: nil, s256: make(map[gitobj.Hash]struct{})}
	}
	return commitSet{sha256: false, s1: make(map[[20]byte]struct{}), s256: nil}
}

func sha1Key(id gitobj.Hash) [20]byte {
	var k [20]byte
	copy(k[:], id.Bytes())
	return k
}

func (s *commitSet) has(id gitobj.Hash) bool {
	if s.sha256 {
		_, ok := s.s256[id]
		return ok
	}
	_, ok := s.s1[sha1Key(id)]
	return ok
}

func (s *commitSet) add(id gitobj.Hash) bool {
	if s.sha256 {
		if _, ok := s.s256[id]; ok {
			return false
		}
		s.s256[id] = struct{}{}
		return true
	}
	k := sha1Key(id)
	if _, ok := s.s1[k]; ok {
		return false
	}
	s.s1[k] = struct{}{}
	return true
}

type history struct {
	store       *objectStorage
	seen        commitSet
	frontier    commitHeap
	sequence    uint64
	excluded    *gitobj.Commit
	skipParents bool
	stashes     map[gitobj.Hash]struct{}
}

const (
	stashRef       = "refs/stash"
	rangeClockSlop = 5
)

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
func newWalk(store *objectStorage) *history {
	cfg := store.Config()
	return &history{
		store:   store,
		seen:    newCommitSet(cfg != nil && cfg.Extensions.ObjectFormat == gitobj.SHA256),
		stashes: make(map[gitobj.Hash]struct{}),
	}
}

// forEachRef invokes fn for HEAD and every resolved ref in store, skipping
// refs/notes/* when skipNotes is true.
func forEachRef(ctx context.Context, store *objectStorage, skipNotes bool, fn func(ref *gitobj.Reference, fromHEAD bool) error) error {
	if head, err := gitobj.ResolveReference(store, gitobj.HEAD); err == nil {
		if err := fn(head, true); err != nil {
			return err
		}
	} else if !errors.Is(err, gitobj.ErrReferenceNotFound) {
		return err
	}
	refs, err := store.references()
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if skipNotes && strings.HasPrefix(ref.Name().String(), "refs/notes/") {
			continue
		}
		if ref.Type() == gitobj.SymbolicReference {
			name := ref.Name()
			if ref, err = gitobj.ResolveReference(store, name); err != nil {
				if name == gitobj.HEAD && errors.Is(err, gitobj.ErrReferenceNotFound) {
					continue
				}
				return fmt.Errorf("resolve ref %s: %w", name, err)
			}
		}
		if err := fn(ref, false); err != nil {
			return err
		}
	}
	return nil
}

func (s *Source) history(ctx context.Context, store *objectStorage) (*history, error) {
	h := newWalk(store)
	if stash, err := gitobj.ResolveReference(store, stashRef); err == nil {
		h.stashes[stash.Hash()] = struct{}{}
	}
	if s.Commits != nil {
		h.skipParents = true
		for _, id := range s.Commits {
			c, err := h.peel(ctx, gitobj.NewHash(id))
			if errors.Is(err, gitobj.ErrObjectNotFound) {
				return nil, fmt.Errorf("read history tip %s: %w", id, gitobj.ErrObjectNotFound)
			}
			if err != nil {
				return nil, err
			}
			if c == nil {
				return nil, fmt.Errorf("%s is not a commit", id)
			}
			if h.seen.add(c.Hash) {
				h.push(c)
			}
		}
		return h, nil
	}
	if s.Revision == "" {
		return h, h.refs(ctx)
	}
	resolve := func(rev string) (*gitobj.Commit, error) {
		if rev == "" {
			rev = "HEAD"
		}
		c, err := store.resolveCommit(ctx, gitobj.Revision(rev))
		if err != nil {
			return nil, fmt.Errorf("resolve revision %q: %w", rev, err)
		}
		return c, nil
	}
	target := s.Revision
	if from, to, isRange := strings.Cut(s.Revision, ".."); isRange {
		var err error
		if h.excluded, err = resolve(from); err != nil {
			return nil, err
		}
		target = to
	}
	c, err := resolve(target)
	if err != nil {
		return nil, err
	}
	if h.seen.add(c.Hash) {
		h.push(c)
	}
	return h, nil
}

func (h *history) refs(ctx context.Context) error {
	if err := forEachRef(ctx, h.store, true, func(ref *gitobj.Reference, fromHEAD bool) error {
		if err := h.tip(ctx, ref.Hash()); err != nil {
			if fromHEAD {
				return err
			}
			return fmt.Errorf("ref %s: %w", ref.Name(), err)
		}
		return nil
	}); err != nil {
		return err
	}
	heads, err := h.store.worktreeHeads(ctx)
	if err != nil {
		return err
	}
	for _, id := range heads {
		if err := h.tip(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

func (h *history) tip(ctx context.Context, id gitobj.Hash) error {
	c, err := h.peel(ctx, id)
	if err == nil && c != nil && h.seen.add(c.Hash) {
		h.push(c)
	}
	return err
}

// limitRange computes commits reachable from the queued roots and not from
// excluded using Git's painted committer-time priority queue.
func (h *history) limitRange(ctx context.Context, excluded *gitobj.Commit) error {
	roots := h.frontier
	h.frontier, h.seen, h.skipParents = nil, commitSet{}, true //nolint:exhaustruct // Release seen map before range painting.
	if len(roots) == 0 {
		return nil
	}
	const (
		seenBit uint8 = 1 << iota
		uninterestingBit
		inQueueBit
	)
	flags := make(map[gitobj.Hash]uint8, len(roots)+16)
	keptParents := make(map[gitobj.Hash][]gitobj.Hash, 16)
	queue := make(commitHeap, 0, len(roots)+1)
	var kept []commitPosition
	enqueue := func(id gitobj.Hash, when int64, f uint8) {
		flags[id] = f
		heap.Push(&queue, commitPosition{id: id, when: when, sequence: h.sequence})
		h.sequence++
	}
	enqueue(excluded.Hash, excluded.Committer.When.Unix(), seenBit|uninterestingBit|inQueueBit)
	interestingInQueue, keptInteresting := 0, 0
	for _, r := range roots {
		if r.id != excluded.Hash {
			flags[r.id] = seenBit | inQueueBit
			queue = append(queue, r)
			interestingInQueue++
		}
	}
	if interestingInQueue == 0 {
		return nil
	}
	heap.Init(&queue)

	markUninteresting := func(root gitobj.Hash) {
		for stack := []gitobj.Hash{root}; len(stack) > 0; {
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
				stack = append(stack, keptParents[id]...)
				delete(keptParents, id)
			}
		}
	}

	slop, minInterestingWhen := rangeClockSlop, int64(math.MaxInt64)
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if interestingInQueue == 0 {
			if keptInteresting == 0 || (queue[0].when < minInterestingWhen && slop == 0) {
				break
			}
			if queue[0].when >= minInterestingWhen {
				slop = rangeClockSlop
			} else {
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
			minInterestingWhen = min(minInterestingWhen, p.when)
		}
		c, err := h.store.CommitObject(p.id)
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
			parent, err := h.store.CommitObject(pid)
			if err != nil {
				if uninteresting {
					return fmt.Errorf("excluded commit %s: %w", pid, err)
				}
				return fmt.Errorf("parent %s of %s: %w", pid, p.id, err)
			}
			f := seenBit | inQueueBit
			if uninteresting {
				f |= uninterestingBit
			} else {
				interestingInQueue++
			}
			enqueue(pid, parent.Committer.When.Unix(), f)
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
	c, err := h.store.peelCommit(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("read history tip %s: %w", id, err)
	}
	return c, nil
}

func (h *history) push(c *gitobj.Commit) {
	heap.Push(&h.frontier, commitPosition{id: c.Hash, when: c.Committer.When.Unix(), sequence: h.sequence})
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
	c, err := h.store.CommitObject(p.id)
	if err != nil || h.skipParents {
		return c, err
	}
	for _, id := range h.store.parents(c) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if h.seen.has(id) {
			continue
		}
		parent, err := h.store.CommitObject(id)
		if err != nil {
			return nil, fmt.Errorf("parent %s of %s: %w", id, c.Hash, err)
		}
		if h.seen.add(parent.Hash) {
			h.push(parent)
		}
	}
	return c, nil
}
