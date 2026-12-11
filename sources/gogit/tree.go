package gogit

import (
	"context"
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
	d := treeDiff{store: r.Storer, changes: nil, entries: 0, pathBytes: 0}
	if err := d.walk(ctx, from, &c.TreeHash, ""); err != nil {
		return nil, err
	}
	return d.changes, nil
}

type treeDiff struct {
	store              gitobj.ObjectReader
	changes            gitobj.Changes
	entries, pathBytes int
}

// A tree DAG can expand into many more paths than it has stored objects.
// Count actual entries and full path lengths across the whole commit.
func (d *treeDiff) charge(nameBytes int) error {
	d.entries++
	d.pathBytes += nameBytes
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
