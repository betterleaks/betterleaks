package gogit

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/go-git/go-git/v5/plumbing/filemode"
)

type mergeChange struct {
	to   gitobj.ChangeEntry
	from []gitobj.ChangeEntry
}

func (e *mergeChange) addParent(tree *gitobj.Tree, entry gitobj.TreeEntry) {
	var from gitobj.ChangeEntry
	if entry.Name != "" {
		entry.Name = e.to.TreeEntry.Name // Avoid retaining parent's encoded tree.
		from = gitobj.ChangeEntry{Name: e.to.Name, Tree: tree, TreeEntry: entry}
	}
	e.from = append(e.from, from)
}

func treeChanges(ctx context.Context, store *objectStorage, c *gitobj.Commit, parent gitobj.Hash) (gitobj.Changes, error) {
	changes, err := rawTreeChanges(ctx, store, c, parent)
	if err != nil {
		return nil, err
	}
	paired, err := detectRenames(changes)
	if isLimit(err) {
		return changes, nil // Oversized rename candidate: scan unpaired instead of skipping commit.
	}
	return paired, err
}

func mergeChanges(ctx context.Context, store *objectStorage, c *gitobj.Commit, parents []gitobj.Hash) ([]mergeChange, error) {
	trees := make([]gitobj.Hash, len(parents))
	for i, id := range parents {
		p, err := store.CommitObject(id)
		if err != nil {
			return nil, err
		}
		trees[i] = p.TreeHash
	}
	d := newTreeDiff(store)
	if err := d.walkMerge(ctx, trees, c.TreeHash, "", 0); err != nil {
		return nil, err
	}
	for i, parent := range parents {
		missing := make(map[string]*gitobj.ChangeEntry)
		for j := range d.merges {
			if from := &d.merges[j].from[i]; from.Name == "" {
				missing[d.merges[j].to.Name] = from
			}
		}
		if len(missing) > 0 {
			if err := findMoved(ctx, store, c, parent, missing); err != nil && !isLimit(err) {
				return nil, err
			}
		}
	}
	return d.merges, nil
}

func findMoved(ctx context.Context, store *objectStorage, c *gitobj.Commit, parent gitobj.Hash, missing map[string]*gitobj.ChangeEntry) error {
	changes, err := rawTreeChanges(ctx, store, c, parent)
	if err != nil {
		return err
	}
	old := make(map[gitobj.Hash]gitobj.ChangeEntry)
	for _, change := range changes {
		if change.From.Name != "" {
			old[change.From.TreeEntry.Hash] = change.From
		}
	}
	candidates := changes[:0]
	for _, change := range changes {
		entry := missing[change.To.Name]
		switch from, ok := old[change.To.TreeEntry.Hash]; {
		case change.To.Name == "":
			candidates = append(candidates, change)
		case entry == nil:
		case ok && sameContent(from.TreeEntry, change.To.TreeEntry):
			*entry = from
		default:
			candidates = append(candidates, change)
		}
	}
	paired, err := detectRenames(candidates)
	if err != nil {
		return err
	}
	for _, change := range paired {
		if change.From.Name != "" && change.To.Name != "" {
			*missing[change.To.Name] = change.From
		}
	}
	return nil
}

func detectRenames(changes gitobj.Changes) (gitobj.Changes, error) {
	var added, deleted bool
	for _, c := range changes {
		added = added || c.From.Name == ""
		deleted = deleted || c.To.Name == ""
	}
	if !added || !deleted {
		return changes, nil
	}
	return gitobj.DetectRenames(changes, &gitobj.DiffTreeOptions{DetectRenames: true, RenameScore: 50, RenameLimit: 1000, OnlyExactRenames: false})
}

func changedPath(prefix, name string) string {
	if prefix == "" {
		return strings.Clone(name)
	}
	return prefix + name
}

func rawTreeChanges(ctx context.Context, store *objectStorage, c *gitobj.Commit, parent gitobj.Hash) (gitobj.Changes, error) {
	var from gitobj.Hash
	if !parent.IsZero() {
		p, err := store.CommitObject(parent)
		if err != nil {
			return nil, err
		}
		from = p.TreeHash
	}
	d := newTreeDiff(store)
	if err := d.walk(ctx, from, c.TreeHash, "", 0); err != nil {
		return nil, err
	}
	return d.changes, nil
}

func newTreeDiff(store gitobj.ObjectReader) treeDiff {
	return treeDiff{store: store, changes: nil, merges: nil, entries: 0, pathBytes: 0}
}

type treeDiff struct {
	store              gitobj.ObjectReader
	changes            gitobj.Changes
	merges             []mergeChange
	entries, pathBytes int
}

func (d *treeDiff) charge(nameBytes int) error {
	d.entries++
	d.pathBytes += nameBytes
	return d.checkBudget()
}

func (d *treeDiff) checkBudget() error {
	if d.entries > maxTreeEntries || len(d.changes) >= maxTreeChanges || len(d.merges) >= maxTreeChanges || d.pathBytes > maxTreePathBytes {
		return limitf("tree comparison exceeds %d entries, %d changes, or %d path bytes", maxTreeEntries, maxTreeChanges, maxTreePathBytes)
	}
	return nil
}

type treeCursor struct {
	tree  *gitobj.Tree
	raw   string
	entry gitobj.TreeEntry
}

func (t *treeCursor) next() error {
	if t.raw == "" {
		t.entry.Name = ""
		return nil
	}
	var err error
	t.entry, t.raw, err = t.tree.ParseEntry(t.raw)
	return err
}

func (d *treeDiff) open(id gitobj.Hash) (treeCursor, error) {
	var t treeCursor
	if id.IsZero() {
		return t, nil
	}
	o, err := d.store.EncodedObject(gitobj.TreeObject, id)
	if err != nil {
		return t, err
	}
	if t.tree, t.raw, err = gitobj.OpenTree(d.store, o); err != nil {
		return t, err
	}
	return t, t.next()
}

func (d *treeDiff) walk(ctx context.Context, fromID, toID gitobj.Hash, prefix string, depth int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxTreeDepth {
		return limitf("tree nesting exceeds %d levels", maxTreeDepth)
	}
	if fromID == toID {
		return nil
	}
	from, err := d.open(fromID)
	if err != nil {
		return err
	}
	to, err := d.open(toID)
	if err != nil {
		return err
	}
	for from.entry.Name != "" || to.entry.Name != "" {
		if err := ctx.Err(); err != nil {
			return err
		}
		order := compareTreeEntries(from.entry, to.entry)
		switch {
		case order < 0:
			err = d.expand(ctx, from.tree, from.entry, prefix, depth, false)
		case order > 0:
			err = d.expand(ctx, to.tree, to.entry, prefix, depth, true)
		default:
			err = d.compare(ctx, &from, &to, prefix, depth)
		}
		if err != nil {
			return err
		}
		if order <= 0 {
			if err := from.next(); err != nil {
				return err
			}
		}
		if order >= 0 {
			if err := to.next(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *treeDiff) walkMerge(ctx context.Context, parents []gitobj.Hash, toID gitobj.Hash, prefix string, depth int) error {
	if depth > maxTreeDepth {
		return limitf("tree nesting exceeds %d levels", maxTreeDepth)
	}
	if slices.Contains(parents, toID) {
		return nil
	}
	entries, err := d.mergeEntries(ctx, parents, toID, prefix)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.to.TreeEntry.Mode != filemode.Dir {
			if err := d.checkBudget(); err != nil {
				return err
			}
			d.merges = append(d.merges, e)
			continue
		}
		trees := make([]gitobj.Hash, len(e.from))
		for i, from := range e.from {
			trees[i] = from.TreeEntry.Hash
		}
		if err := d.walkMerge(ctx, trees, e.to.TreeEntry.Hash, e.to.Name+"/", depth+1); err != nil {
			return err
		}
	}
	return nil
}

func (d *treeDiff) mergeEntries(ctx context.Context, parents []gitobj.Hash, toID gitobj.Hash, prefix string) ([]mergeChange, error) {
	to, err := d.open(toID)
	if err != nil {
		return nil, err
	}
	first, err := d.open(parents[0])
	if err != nil {
		return nil, err
	}
	var entries []mergeChange
	for to.entry.Name != "" {
		from, err := d.counterpart(ctx, &first, to.entry, prefix)
		if err != nil {
			return nil, err
		}
		if !sameContent(from, to.entry) {
			name := changedPath(prefix, to.entry.Name)
			e := mergeChange{to: gitobj.ChangeEntry{Name: name, Tree: to.tree, TreeEntry: to.entry}, from: nil}
			e.to.TreeEntry.Name = name[len(prefix):]
			e.addParent(first.tree, from)
			entries = append(entries, e)
		}
		if err := to.next(); err != nil {
			return nil, err
		}
	}
	for _, id := range parents[1:] {
		if len(entries) == 0 {
			break
		}
		parent, err := d.open(id)
		if err != nil {
			return nil, err
		}
		kept := entries[:0]
		for _, e := range entries {
			from, err := d.counterpart(ctx, &parent, e.to.TreeEntry, prefix)
			if err != nil {
				return nil, err
			}
			if !sameContent(from, e.to.TreeEntry) {
				e.addParent(parent.tree, from)
				kept = append(kept, e)
			}
		}
		entries = kept
	}
	return entries, nil
}

func (d *treeDiff) counterpart(ctx context.Context, parent *treeCursor, entry gitobj.TreeEntry, prefix string) (gitobj.TreeEntry, error) {
	var none gitobj.TreeEntry
	if err := ctx.Err(); err != nil {
		return none, err
	}
	if err := d.charge(len(prefix) + len(entry.Name)); err != nil {
		return none, err
	}
	for compareTreeEntries(parent.entry, entry) < 0 {
		if err := d.charge(len(prefix) + len(parent.entry.Name)); err != nil {
			return none, err
		}
		if err := parent.next(); err != nil {
			return none, err
		}
	}
	if parent.entry.Name != entry.Name || (parent.entry.Mode == filemode.Dir) != (entry.Mode == filemode.Dir) {
		return none, nil
	}
	return parent.entry, nil
}

// Match identical basenames (including file-to-dir changes); among different
// names Git sorts a directory as if its name ended in '/'.
func compareTreeEntries(a, b gitobj.TreeEntry) int {
	switch {
	case a.Name == b.Name:
		return 0
	case a.Name == "":
		return 1
	case b.Name == "":
		return -1
	}
	n := min(len(a.Name), len(b.Name))
	if c := strings.Compare(a.Name[:n], b.Name[:n]); c != 0 {
		return c
	}
	nextByte := func(e gitobj.TreeEntry) byte {
		if len(e.Name) > n {
			return e.Name[n]
		}
		if e.Mode == filemode.Dir {
			return '/'
		}
		return 0
	}
	if c := cmp.Compare(nextByte(a), nextByte(b)); c != 0 {
		return c
	}
	return cmp.Compare(len(a.Name), len(b.Name))
}

func (d *treeDiff) compare(ctx context.Context, from, to *treeCursor, prefix string, depth int) error {
	left, right := from.entry, to.entry
	if err := d.charge(2 * (len(prefix) + len(left.Name))); err != nil {
		return err
	}
	switch {
	case left.Mode == right.Mode && left.Hash == right.Hash:
		return nil
	case left.Mode == filemode.Dir && right.Mode == filemode.Dir:
		return d.walk(ctx, left.Hash, right.Hash, prefix+left.Name+"/", depth+1)
	case left.Mode == filemode.Dir || right.Mode == filemode.Dir:
		if err := d.expand(ctx, from.tree, left, prefix, depth, false); err != nil {
			return err
		}
		return d.expand(ctx, to.tree, right, prefix, depth, true)
	}
	name := changedPath(prefix, left.Name)
	left.Name, right.Name = name[len(prefix):], name[len(prefix):]
	d.changes = append(d.changes, &gitobj.Change{
		From: gitobj.ChangeEntry{Name: name, Tree: from.tree, TreeEntry: left},
		To:   gitobj.ChangeEntry{Name: name, Tree: to.tree, TreeEntry: right},
	})
	return nil
}

func (d *treeDiff) expand(ctx context.Context, tree *gitobj.Tree, entry gitobj.TreeEntry, prefix string, depth int, added bool) error {
	if err := d.charge(len(prefix) + len(entry.Name)); err != nil {
		return err
	}
	if entry.Mode == filemode.Dir {
		child := prefix + entry.Name + "/"
		if added {
			return d.walk(ctx, gitobj.ZeroHash, entry.Hash, child, depth+1)
		}
		return d.walk(ctx, entry.Hash, gitobj.ZeroHash, child, depth+1)
	}
	name := changedPath(prefix, entry.Name)
	entry.Name = name[len(prefix):]
	value := gitobj.ChangeEntry{Name: name, Tree: tree, TreeEntry: entry}
	change := new(gitobj.Change)
	if added {
		change.To = value
	} else {
		change.From = value
	}
	d.changes = append(d.changes, change)
	return nil
}
