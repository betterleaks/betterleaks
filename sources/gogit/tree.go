package gogit

import (
	"context"
	"slices"
	"strings"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/go-git/go-git/v5/plumbing/filemode"
)

// treeChanges compares a commit's tree with its first parent's, or with the
// empty tree when parent is zero, and pairs renamed files.
func treeChanges(ctx context.Context, r *repository, c *gitobj.Commit, parent gitobj.Hash) (gitobj.Changes, error) {
	changes, err := rawTreeChanges(ctx, r, c, parent)
	if err != nil {
		return nil, err
	}
	paired, err := detectRenames(changes)
	if isLimit(err) {
		// Rename scoring reads whole blobs. When one is over a limit, keep the
		// unpaired changes: a rename then scans as an addition, which can repeat
		// findings, and only the oversized blob itself is skipped.
		return changes, nil
	}
	return paired, err
}

// mergeChanges returns the paths whose content in a merge differs from every
// parent's, along with each path's entry in each parent. An entry without a name
// means that parent has no such file, under this name or a detected old one.
func mergeChanges(ctx context.Context, r *repository, c *gitobj.Commit, parents []gitobj.Hash) (gitobj.Changes, [][]gitobj.ChangeEntry, error) {
	trees := make([]gitobj.Hash, len(parents))
	for i, id := range parents {
		p, err := r.CommitObject(id)
		if err != nil {
			return nil, nil, err
		}
		trees[i] = p.TreeHash
	}
	d := treeDiff{store: r.Storer, changes: nil, from: nil, entries: 0, pathBytes: 0}
	if err := d.walkMerge(ctx, trees, c.TreeHash, ""); err != nil {
		return nil, nil, err
	}
	for i, parent := range parents {
		// Clean merges and edits to files this parent has need no second comparison.
		missing := make(map[string]*gitobj.ChangeEntry)
		for j, change := range d.changes {
			if from := &d.from[j][i]; from.Name == "" {
				missing[change.To.Name] = from
			}
		}
		if len(missing) == 0 {
			continue
		}
		// As in treeChanges, files left unpaired by a limit can only add findings.
		if err := findMoved(ctx, r, c, parent, missing); err != nil && !isLimit(err) {
			return nil, nil, err
		}
	}
	return d.changes, d.from, nil
}

// findMoved fills in the entries of a merge's files that parent has under
// another name. missing is keyed by the files' names in the merge.
func findMoved(ctx context.Context, r *repository, c *gitobj.Commit, parent gitobj.Hash, missing map[string]*gitobj.ChangeEntry) error {
	changes, err := rawTreeChanges(ctx, r, c, parent)
	if err != nil {
		return err
	}
	old := make(map[gitobj.Hash]gitobj.ChangeEntry)
	for _, change := range changes {
		if change.From.Name != "" {
			old[change.From.TreeEntry.Hash] = change.From
		}
	}
	// Keep the files the merge removed and the missing ones as rename candidates.
	// A subtree merge adds its whole host repository to this parent, which would
	// exceed the rename limit.
	candidates := changes[:0]
	for _, change := range changes {
		entry := missing[change.To.Name]
		switch from, ok := old[change.To.TreeEntry.Hash]; {
		case change.To.Name == "":
			candidates = append(candidates, change)
		case entry == nil:
		case ok && sameContent(from.TreeEntry, change.To.TreeEntry):
			*entry = from // Rename detection requires equal modes; the content isn't new either way.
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

// detectRenames keeps v5's similarity scoring. gitobj adapts its hash model
// without truncating SHA-256 IDs and uses safe placeholder names for blob reads.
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

// Changed paths can escape through findings. At the root, concatenating an
// empty prefix would keep the entire encoded tree backing a single filename.
func changedPath(prefix, name string) string {
	if prefix == "" {
		return strings.Clone(name)
	}
	return prefix + name
}

// rawTreeChanges merges the two ordered entry streams one directory at a time.
func rawTreeChanges(ctx context.Context, r *repository, c *gitobj.Commit, parent gitobj.Hash) (gitobj.Changes, error) {
	var from *gitobj.Hash
	if !parent.IsZero() {
		p, err := r.CommitObject(parent)
		if err != nil {
			return nil, err
		}
		from = &p.TreeHash
	}
	d := treeDiff{store: r.Storer, changes: nil, from: nil, entries: 0, pathBytes: 0}
	if err := d.walk(ctx, from, &c.TreeHash, ""); err != nil {
		return nil, err
	}
	return d.changes, nil
}

type treeDiff struct {
	store              gitobj.ObjectReader
	changes            gitobj.Changes
	from               [][]gitobj.ChangeEntry // walkMerge: each change's entry in each parent.
	entries, pathBytes int
}

// A tree DAG can expand into many more paths than it has stored objects.
// Count actual entries and full path lengths across the whole commit.
func (d *treeDiff) charge(nameBytes int) error {
	d.entries++
	d.pathBytes += nameBytes
	return d.checkBudget()
}

func (d *treeDiff) checkBudget() error {
	if d.entries > maxTreeEntries || len(d.changes) >= maxTreeChanges || d.pathBytes > maxTreePathBytes {
		return limitf("tree comparison exceeds %d entries, %d changes, or %d path bytes", maxTreeEntries, maxTreeChanges, maxTreePathBytes)
	}
	return nil
}

type treeCursor struct {
	tree  *gitobj.Tree
	raw   string
	entry gitobj.TreeEntry
}

// An empty name marks an exhausted cursor. ParseEntry rejects empty names.
func (t *treeCursor) next() error {
	if t.raw == "" {
		t.entry.Name = ""
		return nil
	}
	var err error
	t.entry, t.raw, err = t.tree.ParseEntry(t.raw)
	return err
}

func (d *treeDiff) open(id *gitobj.Hash) (treeCursor, error) {
	var t treeCursor
	if id == nil {
		return t, nil
	}
	o, err := d.store.EncodedObject(gitobj.TreeObject, *id)
	if err != nil {
		return t, err
	}
	t.tree, t.raw, err = gitobj.OpenTree(d.store, o)
	if err != nil {
		return t, err
	}
	err = t.next()
	return t, err
}

func (d *treeDiff) walk(ctx context.Context, fromID, toID *gitobj.Hash, prefix string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.Count(prefix, "/") > maxTreeDepth {
		return limitf("tree nesting exceeds %d levels", maxTreeDepth)
	}
	if fromID != nil && toID != nil && *fromID == *toID {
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
			err = d.expand(ctx, from.tree, from.entry, prefix, false)
		case order > 0:
			err = d.expand(ctx, to.tree, to.entry, prefix, true)
		default:
			err = d.compare(ctx, &from, &to, prefix)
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

// walkMerge collects the files of a merge that differ from every parent's file
// at the same path. A zero hash stands for a parent without this directory. A
// tree that any parent has unchanged holds no such file, so a clean merge reads
// only the directories that several parents changed.
func (d *treeDiff) walkMerge(ctx context.Context, parents []gitobj.Hash, toID gitobj.Hash, prefix string) error {
	if strings.Count(prefix, "/") > maxTreeDepth {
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
			// The entries were charged before any of them became a change.
			if err := d.checkBudget(); err != nil {
				return err
			}
			d.changes = append(d.changes, &gitobj.Change{From: gitobj.ChangeEntry{}, To: e.to}) //nolint:exhaustruct // from holds the parents' entries.
			d.from = append(d.from, e.from)
			continue
		}
		trees := make([]gitobj.Hash, len(e.from))
		for i, from := range e.from {
			trees[i] = from.TreeEntry.Hash
		}
		if err := d.walkMerge(ctx, trees, e.to.TreeEntry.Hash, e.to.Name+"/"); err != nil {
			return err
		}
	}
	return nil
}

// mergeEntry is an entry of a merge's tree and its counterpart in each parent,
// which is zero if the parent has no such file or directory.
type mergeEntry struct {
	to   gitobj.ChangeEntry
	from []gitobj.ChangeEntry
}

func (e *mergeEntry) addParent(tree *gitobj.Tree, entry gitobj.TreeEntry) {
	var from gitobj.ChangeEntry
	if entry.Name != "" {
		entry.Name = e.to.TreeEntry.Name // The parent's name would keep its encoded tree alive.
		from = gitobj.ChangeEntry{Name: e.to.Name, Tree: tree, TreeEntry: entry}
	}
	e.from = append(e.from, from)
}

// mergeEntries returns the entries of one directory that no parent has
// unchanged. A commit can name any number of parents with large trees, so it
// reads them one at a time, and the entries it returns don't keep them alive.
func (d *treeDiff) mergeEntries(ctx context.Context, parents []gitobj.Hash, toID gitobj.Hash, prefix string) ([]mergeEntry, error) {
	open := func(id gitobj.Hash) (treeCursor, error) {
		if id.IsZero() {
			return d.open(nil)
		}
		return d.open(&id)
	}
	to, err := d.open(&toID)
	if err != nil {
		return nil, err
	}
	first, err := open(parents[0])
	if err != nil {
		return nil, err
	}
	var entries []mergeEntry
	for to.entry.Name != "" {
		from, err := d.counterpart(ctx, &first, to.entry, prefix)
		if err != nil {
			return nil, err
		}
		if !sameContent(from, to.entry) {
			name := changedPath(prefix, to.entry.Name)
			e := mergeEntry{to: gitobj.ChangeEntry{Name: name, Tree: to.tree, TreeEntry: to.entry}, from: nil}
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
		parent, err := open(id)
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

// counterpart advances a parent's cursor to entry and returns the parent's file
// or directory of that name. It is zero if there is none of the same sort.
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

// Match identical basenames, including file-to-directory changes. Among
// different names Git sorts a directory as if its name ended in '/'.
func compareTreeEntries(a, b gitobj.TreeEntry) int {
	switch {
	case a.Name == b.Name:
		return 0
	case a.Name == "":
		return 1
	case b.Name == "":
		return -1
	}
	x, y := a.Name, b.Name
	if a.Mode == filemode.Dir {
		x += "/"
	}
	if b.Mode == filemode.Dir {
		y += "/"
	}
	if x < y {
		return -1
	}
	return 1
}

func (d *treeDiff) compare(ctx context.Context, from, to *treeCursor, prefix string) error {
	left, right := from.entry, to.entry
	if err := d.charge(2 * (len(prefix) + len(left.Name))); err != nil {
		return err
	}
	switch {
	case left.Mode == right.Mode && left.Hash == right.Hash:
		return nil
	case left.Mode == filemode.Dir && right.Mode == filemode.Dir:
		return d.walk(ctx, &left.Hash, &right.Hash, prefix+left.Name+"/")
	case left.Mode == filemode.Dir || right.Mode == filemode.Dir:
		if err := d.expand(ctx, from.tree, left, prefix, false); err != nil {
			return err
		}
		return d.expand(ctx, to.tree, right, prefix, true)
	}
	name := changedPath(prefix, left.Name)
	left.Name = name[len(prefix):]
	right.Name = left.Name
	d.changes = append(d.changes, &gitobj.Change{
		From: gitobj.ChangeEntry{Name: name, Tree: from.tree, TreeEntry: left},
		To:   gitobj.ChangeEntry{Name: name, Tree: to.tree, TreeEntry: right},
	})
	return nil
}

func (d *treeDiff) expand(ctx context.Context, tree *gitobj.Tree, entry gitobj.TreeEntry, prefix string, added bool) error {
	if err := d.charge(len(prefix) + len(entry.Name)); err != nil {
		return err
	}
	if entry.Mode == filemode.Dir {
		child := prefix + entry.Name + "/"
		if added {
			return d.walk(ctx, nil, &entry.Hash, child)
		}
		return d.walk(ctx, &entry.Hash, nil, child)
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
