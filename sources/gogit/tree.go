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

func commonBytePrefix(a, b string) int {
	n := min(len(a), len(b))
	i := 0
	for i+4096 <= n && a[i:i+4096] == b[i:i+4096] {
		i += 4096
	}
	for i+64 <= n && a[i:i+64] == b[i:i+64] {
		i += 64
	}
	for i < n && a[i] == b[i] {
		i++
	}
	return i
}

// rawTreeChanges streams raw encoded Git tree objects directly from storage,
// skipping identical prefixes, entries, and tails without materializing
// decoded []TreeEntry slices.
func rawTreeChanges(ctx context.Context, r *repository, c *gitobj.Commit, parent gitobj.Hash) (gitobj.Changes, error) {
	var fromTreeID gitobj.Hash
	if !parent.IsZero() {
		p, err := r.CommitObject(parent)
		if err != nil {
			return nil, err
		}
		if p.TreeHash == c.TreeHash {
			return nil, nil
		}
		fromTreeID = p.TreeHash
	}
	store := r.Storer.(*objectStorage)
	readTree := func(id gitobj.Hash) (string, error) {
		obj, err := store.read(id)
		if err != nil {
			return "", err
		}
		if obj.kind != gitobj.TreeObject {
			return "", gitobj.ErrObjectNotFound
		}
		return obj.raw, nil
	}

	hashSize := c.TreeHash.Size()
	isSHA256 := hashSize == 32
	minEntryLen := hashSize + 4 // shortest possible valid entry: "0 a\x00" + hash

	var changes gitobj.Changes
	// A small tree DAG can expand into exponentially many paths. Bound each
	// comparison (workers release it before taking another commit), including
	// empty directories and path bytes, not just the number of unique objects.
	entries, pathBytes := 0, 0
	charge := func(nameBytes int) error {
		entries++
		pathBytes += nameBytes
		if entries > maxTreeEntries || len(changes) >= maxTreeChanges || pathBytes > maxTreePathBytes {
			return limitf("tree comparison exceeds %d entries, %d changes, or %d path bytes", maxTreeEntries, maxTreeChanges, maxTreePathBytes)
		}
		return ctx.Err()
	}

	var walk func(fromID, toID gitobj.Hash, prefix string) error
	expand := func(treeRef *gitobj.Tree, entry gitobj.TreeEntry, prefix string, added bool) error {
		if err := charge(len(prefix) + len(entry.Name)); err != nil {
			return err
		}
		name := changedPath(prefix, entry.Name)
		if entry.Mode == filemode.Dir {
			if added {
				return walk(gitobj.ZeroHash, entry.Hash, name+"/")
			}
			return walk(entry.Hash, gitobj.ZeroHash, name+"/")
		}
		// Clone Name on TreeEntry as well so no changed entry retains a raw tree buffer.
		entry.Name = strings.Clone(entry.Name)
		change := new(gitobj.Change)
		value := gitobj.ChangeEntry{Name: name, Tree: treeRef, TreeEntry: entry}
		if added {
			change.To = value
		} else {
			change.From = value
		}
		changes = append(changes, change)
		return nil
	}

	walk = func(fromID, toID gitobj.Hash, prefix string) error {
		if strings.Count(prefix, "/") > maxTreeDepth {
			return limitf("tree nesting exceeds %d levels", maxTreeDepth)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !fromID.IsZero() && !toID.IsZero() && fromID == toID {
			return nil
		}
		var fromRaw, toRaw string
		var err error
		if !fromID.IsZero() {
			fromRaw, err = readTree(fromID)
			if err != nil {
				return err
			}
		}
		if !toID.IsZero() {
			toRaw, err = readTree(toID)
			if err != nil {
				return err
			}
		}

		var fromRef, toRef *gitobj.Tree
		getFromRef := func() *gitobj.Tree {
			if fromRef == nil {
				fromRef = gitobj.NewTreeRef(r.Storer, fromID)
			}
			return fromRef
		}
		getToRef := func() *gitobj.Tree {
			if toRef == nil {
				toRef = gitobj.NewTreeRef(r.Storer, toID)
			}
			return toRef
		}

		fi, ti := 0, 0
		if len(fromRaw) > 0 && len(toRaw) > 0 {
			// Skip identical prefix entries without parsing modes or copying hashes
			// when the conservative budget upper bound stays well within limits.
			diffAt := commonBytePrefix(fromRaw, toRaw)
			if diffAt > 0 {
				maxEnt := diffAt / minEntryLen
				if entries+maxEnt <= maxTreeEntries && pathBytes+2*(maxEnt*len(prefix)+diffAt) <= maxTreePathBytes {
					skipped := 0
					for fi < diffAt {
						nul := strings.IndexByte(fromRaw[fi:], 0)
						if nul <= 0 || fi+nul+1+hashSize > len(fromRaw) {
							break
						}
						next := fi + nul + 1 + hashSize
						if next > diffAt {
							break
						}
						fi = next
						skipped++
					}
					ti = fi
					entries += skipped
					pathBytes += 2 * (skipped*len(prefix) + fi)
				}
			}
		}

		var left, right gitobj.TreeEntry
		var haveLeft, haveRight bool
		for fi < len(fromRaw) || haveLeft || ti < len(toRaw) || haveRight {
			if err := ctx.Err(); err != nil {
				return err
			}
			// Fast exit when both cursors are aligned on an identical tail.
			if !haveLeft && !haveRight && fi < len(fromRaw) && ti < len(toRaw) {
				rem := len(fromRaw) - fi
				if rem == len(toRaw)-ti && fromRaw[fi:] == toRaw[ti:] {
					maxEnt := rem / minEntryLen
					if entries+maxEnt <= maxTreeEntries && pathBytes+2*(maxEnt*len(prefix)+rem) <= maxTreePathBytes {
						entries += maxEnt
						pathBytes += 2 * (maxEnt*len(prefix) + rem)
						break
					}
				}
				// Fast skip for a single identical raw entry without parsing mode/hash.
				fnul := strings.IndexByte(fromRaw[fi:], 0)
				if fnul > 0 && fi+fnul+1+hashSize <= len(fromRaw) && ti+fnul+1+hashSize <= len(toRaw) &&
					fromRaw[fi:fi+fnul+1+hashSize] == toRaw[ti:ti+fnul+1+hashSize] {
					if entries+1 <= maxTreeEntries && pathBytes+2*(len(prefix)+fnul) <= maxTreePathBytes {
						entries++
						pathBytes += 2 * (len(prefix) + fnul)
						fi += fnul + 1 + hashSize
						ti += fnul + 1 + hashSize
						continue
					}
				}
			}

			if !haveLeft && fi < len(fromRaw) {
				var rest string
				left, rest, err = gitobj.ParseTreeEntry(fromRaw[fi:], hashSize, isSHA256)
				if err != nil {
					return err
				}
				fi = len(fromRaw) - len(rest)
				haveLeft = true
			}
			if !haveRight && ti < len(toRaw) {
				var rest string
				right, rest, err = gitobj.ParseTreeEntry(toRaw[ti:], hashSize, isSHA256)
				if err != nil {
					return err
				}
				ti = len(toRaw) - len(rest)
				haveRight = true
			}

			if !haveLeft {
				if err := expand(getToRef(), right, prefix, true); err != nil {
					return err
				}
				haveRight = false
				continue
			}
			if !haveRight {
				if err := expand(getFromRef(), left, prefix, false); err != nil {
					return err
				}
				haveLeft = false
				continue
			}

			if left.Name == right.Name {
				if err := charge(2 * (len(prefix) + len(left.Name))); err != nil {
					return err
				}
				haveLeft, haveRight = false, false
				if left.Mode == right.Mode && left.Hash == right.Hash {
					continue
				}
				if left.Mode == filemode.Dir && right.Mode == filemode.Dir {
					if err := walk(left.Hash, right.Hash, prefix+left.Name+"/"); err != nil {
						return err
					}
				} else if left.Mode == filemode.Dir || right.Mode == filemode.Dir {
					if err := expand(getFromRef(), left, prefix, false); err != nil {
						return err
					}
					if err := expand(getToRef(), right, prefix, true); err != nil {
						return err
					}
				} else {
					name := changedPath(prefix, left.Name)
					left.Name = strings.Clone(left.Name)
					right.Name = left.Name
					changes = append(changes, &gitobj.Change{
						From: gitobj.ChangeEntry{Name: name, Tree: getFromRef(), TreeEntry: left},
						To:   gitobj.ChangeEntry{Name: name, Tree: getToRef(), TreeEntry: right},
					})
				}
				continue
			}

			// Git sorts directories as if their names ended in '/', rather than by
			// plain basename. Both input entry streams already have that ordering.
			if compareTreeEntryNames(left.Name, left.Mode == filemode.Dir, right.Name, right.Mode == filemode.Dir) < 0 {
				if err := expand(getFromRef(), left, prefix, false); err != nil {
					return err
				}
				haveLeft = false
			} else {
				if err := expand(getToRef(), right, prefix, true); err != nil {
					return err
				}
				haveRight = false
			}
		}
		return nil
	}

	if err := walk(fromTreeID, c.TreeHash, ""); err != nil {
		return nil, err
	}
	return changes, nil
}

// compareTreeEntryNames compares two Git tree entry names using Git's rule
// that directories sort as if suffixed with '/', without allocating strings.
func compareTreeEntryNames(a string, aDir bool, b string, bDir bool) int {
	n := min(len(a), len(b))
	if c := strings.Compare(a[:n], b[:n]); c != 0 {
		return c
	}
	if len(a) == len(b) {
		return 0
	}
	if len(a) < len(b) {
		if aDir {
			if '/' < b[n] {
				return -1
			}
			if '/' > b[n] {
				return 1
			}
			return -1 // a+"/" is shorter than b
		}
		return -1
	}
	if bDir {
		if a[n] < '/' {
			return -1
		}
		if a[n] > '/' {
			return 1
		}
		return 1 // a is longer than b+"/"
	}
	return 1
}
