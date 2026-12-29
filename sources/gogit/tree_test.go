//nolint:exhaustruct // Test fixtures specify only the fields relevant to each scenario.
package gogit

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"unsafe"
	"weak"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/stretchr/testify/require"
)

// A commit beyond the tree comparison budget is skipped with a warning, and
// the rest of history is still scanned.
func TestOversizedCommitIsSkipped(t *testing.T) {
	repo := initRepo(t)
	commitFile(t, repo, "early.txt", "TOKEN_EARLY\n", "early")
	blob := gitInput(t, repo, []byte("x\n"), "hash-object", "-w", "--stdin")
	var entries bytes.Buffer
	for i := range maxTreeChanges + 1 {
		fmt.Fprintf(&entries, "100644 blob %s\tf%06d\n", blob, i)
	}
	tree := gitInput(t, repo, entries.Bytes(), "mktree")
	wide := gitFixture(t, repo, "commit-tree", tree, "-p", "HEAD", "-m", "wide")
	gitFixture(t, repo, "update-ref", "refs/heads/main", wide)
	t.Setenv("PATH", t.TempDir())
	var mu sync.Mutex
	var fs []sources.Fragment
	var logs bytes.Buffer
	ctx, metadata := sources.WithMetadata(t.Context())
	err := (&Source{RepoPath: repo, Logger: slog.New(slog.NewTextHandler(&logs, nil))}).Fragments(ctx, func(f sources.Fragment, err error) error {
		mu.Lock()
		defer mu.Unlock()
		require.NoError(t, err)
		fs = append(fs, f)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(logs.String(), "skipped Git content over a limit"))
	require.Contains(t, logs.String(), wide)
	require.Equal(t, int64(1), metadata()["git.skipped_content"])
	require.Equal(t, map[string]string{"TOKEN_EARLY\n": "early.txt:1"}, textOccurrences(fs))
}

// Rename scoring reads whole blobs. A rename candidate over the read limit
// must not cost its commit's other files: the first public-repository battery
// missed a secret added beside a replaced 70 MB binary.
func TestOversizedRenameCandidateKeepsCommit(t *testing.T) {
	repo := initRepo(t)
	big := strings.Repeat("\x00", defaultMaxBlobBytes+1)
	commitFile(t, repo, "old.bin", big+"a", "binary")
	gitFixture(t, repo, "rm", "-q", "old.bin")
	require.NoError(t, os.WriteFile(filepath.Join(repo, "secret.txt"), []byte("TOKEN_BESIDE\n"), 0600))
	gitFixture(t, repo, "add", "secret.txt")
	commitFile(t, repo, "new.bin", big+"b", "replace")
	var mu sync.Mutex
	var fs []sources.Fragment
	var logs bytes.Buffer
	err := (&Source{RepoPath: repo, Logger: slog.New(slog.NewTextHandler(&logs, nil))}).Fragments(t.Context(), func(f sources.Fragment, err error) error {
		mu.Lock()
		defer mu.Unlock()
		require.NoError(t, err)
		fs = append(fs, f)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, map[string]string{"TOKEN_BESIDE\n": "secret.txt:1"}, textOccurrences(fs))
	require.Contains(t, logs.String(), `path \"new.bin\"`)
}

// merge-edits must report the lines of a merge that no parent has, and only
// those: anything a parent already has is scanned in that parent's history.
func TestMergeEdits(t *testing.T) {
	zipped := func(text string) string { return makeZip(t, map[string]string{"member.txt": text}) }
	type files map[string]string // A name ending in * is an executable file.
	const lines = "1\n2\n3\n4\n5\n6\n7\n8\n9\n"
	host, merged := files{}, files{"vendor/lib": lines + "new\n"}
	for i := range 1100 {
		name := fmt.Sprintf("host/%d", i)
		host[name], merged[name] = name, name
	}
	for _, tc := range []struct {
		name    string
		base    files
		parents []files
		merge   files
		want    []string
	}{
		{"clean", files{"f": "f\n"}, []files{{"f": "ours\n"}, {"f": "f\n", "sub/s": "side\n"}}, files{"f": "ours\n", "sub/s": "side\n"}, nil},
		{"added file", files{"f": "f\n"}, []files{{"f": "ours\n"}, {"f": "f\n", "sub/s": "side\n"}}, files{"f": "ours\n", "sub/s": "side\n", "sub/new": "new\n"}, []string{"sub/new:1:new\n"}},
		{"conflict resolution", files{"f": "a\nb\nc\n"}, []files{{"f": "a\nours\nc\n"}, {"f": "a\ntheirs\nc\n"}}, files{"f": "a\nours\ntheirs\nresolved\nc\nend\n"}, []string{"f:4:resolved\n", "f:6:end\n"}},
		{"both sides changed", files{"f": lines}, []files{{"f": "ours\n" + lines}, {"f": lines + "theirs\n"}}, files{"f": "ours\n" + lines + "theirs\n"}, nil},
		{"unterminated line", files{"f": "a\n"}, []files{{"f": "a"}, {"f": "a\nb"}}, files{"f": "a\nb\nc"}, []string{"f:2:b\nc"}},
		{"renamed and edited apart", files{"f": lines}, []files{{"f": lines + "ours\n"}, {"g": lines}}, files{"g": lines + "ours\n"}, nil},
		{"renamed by the merge", files{"f": lines}, []files{{"f": lines, "o": "ours\n"}, {"f": lines, "s": "side\n"}}, files{"g": lines + "new\n", "o": "ours\n", "s": "side\n"}, []string{"g:10:new\n"}},
		{"subtree", nil, []files{{"f": "f\n"}, {"lib": lines}}, files{"f": "f\n", "vendor/lib": lines}, nil},
		{"edited subtree in a large repository", nil, []files{host, {"lib": lines}}, merged, []string{"vendor/lib:10:new\n"}},
		{"moved with a new mode", nil, []files{{"sub/run": "old\n"}, {"run*": lines}}, files{"sub/run": lines}, nil},
		{"octopus", files{"f": lines}, []files{{"f": "ours\n" + lines}, {"f": lines + "second\n"}, {"f": lines, "third": "third\n"}}, files{"f": "ours\n" + lines + "new\nsecond\n", "third": "third\n"}, []string{"f:11:new\n"}},
		// Git sorts the directory foo after foo.a, and the file foo before it.
		{"file and directory", nil, []files{{"foo": "file\n", "foo.a": "a\n"}, {"foo/x": "x\n", "foo.a": "b\n"}}, files{"foo/x": "x\n", "foo/y": "y\n", "foo.a": "a\n"}, []string{"foo/y:1:y\n"}},
		{"archive", nil, []files{{"a.zip": zipped("ours\n")}, {"a.zip": zipped("theirs\n")}}, files{"a.zip": zipped("new\n")}, []string{"a.zip!member.txt:1:new\n"}},
		{"moved archive", files{"f": "f\n"}, []files{{"f": "ours\n"}, {"f": "f\n", "a.zip": zipped("side\n")}}, files{"f": "ours\n", "b.zip": zipped("side\n")}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := initRepo(t)
			var stream strings.Builder
			commit := func(ref string, content files, parents ...string) {
				fmt.Fprintf(&stream, "commit refs/heads/%s\ncommitter C <c@example.test> 1000000000 +0000\ndata 0\n", ref)
				for i, parent := range parents {
					fmt.Fprintf(&stream, "%s refs/heads/%s\n", []string{"from", "merge"}[min(i, 1)], parent)
				}
				stream.WriteString("deleteall\n")
				for name, text := range content {
					mode := "100644"
					if path, executable := strings.CutSuffix(name, "*"); executable {
						name, mode = path, "100755"
					}
					fmt.Fprintf(&stream, "M %s inline %s\ndata %d\n%s\n", mode, name, len(text), text)
				}
			}
			var root, parents []string
			if tc.base != nil {
				commit("base", tc.base)
				root = []string{"base"}
			}
			for i, content := range tc.parents {
				parents = append(parents, fmt.Sprintf("parent%d", i))
				commit(parents[i], content, root...)
			}
			commit("merge", tc.merge, parents...)
			gitInput(t, repo, []byte(stream.String()), "fast-import", "--quiet")
			var got []string
			merge := gitFixture(t, repo, "rev-parse", "merge")
			for _, f := range collect(t, &Source{RepoPath: repo, Commits: []string{merge}, Include: []string{"merge-edits"}, MaxArchiveDepth: 1}) {
				require.Equal(t, merge, f.Attr(sources.AttrGitSHA))
				got = append(got, fmt.Sprintf("%s:%d:%s", f.Attr(sources.AttrPath), f.StartLine, f.Raw))
			}
			require.Equal(t, tc.want, got)
		})
	}
}

func TestMergeEditWithBinaryAndAbsentParents(t *testing.T) {
	repo := initRepo(t)
	var stream strings.Builder
	emitCommit := func(ref, body string, parents ...string) {
		fmt.Fprintf(&stream, "commit refs/heads/%s\ncommitter C <c@example.test> 1000000000 +0000\ndata 0\n", ref)
		for i, p := range parents {
			fmt.Fprintf(&stream, "%s refs/heads/%s\n", []string{"from", "merge"}[min(i, 1)], p)
		}
		stream.WriteString("deleteall\n")
		if body != "" {
			fmt.Fprintf(&stream, "M 100644 inline f.txt\ndata %d\n%s\n", len(body), body)
		}
	}
	emitCommit("p_bin", "abc\x00def\n")
	emitCommit("p_text", "line1\nline2\n")
	emitCommit("p_absent", "")
	emitCommit("m_mixed", "line1\nline2\nTOKEN_ADDED\n", "p_bin", "p_text", "p_absent")
	emitCommit("m_all_non_text", "TOKEN_WHOLE\n", "p_bin", "p_absent")
	gitInput(t, repo, []byte(stream.String()), "fast-import", "--quiet")

	mMixed := gitFixture(t, repo, "rev-parse", "m_mixed")
	fs := collect(t, &Source{RepoPath: repo, Commits: []string{mMixed}, Include: []string{"merge-edits"}})
	require.Len(t, fs, 1)
	require.Equal(t, "TOKEN_ADDED\n", fs[0].Raw)
	require.Equal(t, 3, fs[0].StartLine)

	mAll := gitFixture(t, repo, "rev-parse", "m_all_non_text")
	fs = collect(t, &Source{RepoPath: repo, Commits: []string{mAll}, Include: []string{"merge-edits"}})
	require.Len(t, fs, 1)
	require.Equal(t, "TOKEN_WHOLE\n", fs[0].Raw)
	require.Equal(t, 1, fs[0].StartLine)
}

func TestTreeDiffChargesExpandedPaths(t *testing.T) {
	path := initRepo(t)
	require.NoError(t, os.Mkdir(filepath.Join(path, "sub"), 0700))
	paths := []string{"a", "b", "c", "d", "e", "sub/a", "sub/m", "sub/z"}
	changed := []string{"b", "d", "sub/m"}
	writeTree := func(names []string, contents string) gitobj.Hash {
		t.Helper()
		for _, name := range names {
			require.NoError(t, os.WriteFile(filepath.Join(path, name), []byte(contents), 0600))
		}
		gitFixture(t, path, "add", ".")
		return gitobj.NewHash(gitFixture(t, path, "write-tree"))
	}
	old := writeTree(paths, "old")
	current := writeTree(changed, "new")
	store, closeRepo, err := (&Source{RepoPath: path}).open(t.Context())
	require.NoError(t, err)
	defer closeRepo()

	wantBytes := 2 * len("sub")
	for _, name := range paths {
		wantBytes += 2 * len(name)
	}
	d := treeDiff{
		store:     store,
		entries:   maxTreeEntries - (len(paths) + 1),
		pathBytes: maxTreePathBytes - wantBytes,
	}
	require.NoError(t, d.walk(t.Context(), old, current, "", 0))
	require.Equal(t, maxTreeEntries, d.entries)
	require.Equal(t, maxTreePathBytes, d.pathBytes)
	var got []string
	for _, change := range d.changes {
		got = append(got, change.To.Name)
	}
	require.Equal(t, changed, got)

	d = treeDiff{store: store, pathBytes: maxTreePathBytes - wantBytes + 1}
	require.True(t, isLimit(d.walk(t.Context(), old, current, "", 0)))

	neither := make([]gitobj.Hash, 2)
	d = treeDiff{store: store, merges: make([]mergeChange, maxTreeChanges-len(paths))}
	require.NoError(t, d.walkMerge(t.Context(), neither, current, "", 0))
	require.Len(t, d.merges, maxTreeChanges)
	d = treeDiff{store: store, merges: make([]mergeChange, maxTreeChanges-len(paths)+1)}
	require.True(t, isLimit(d.walkMerge(t.Context(), neither, current, "", 0)))
}

// trackedTrees serves a different one-file tree for every ID and counts how many
// of the trees it has served are still in use.
type trackedTrees struct {
	served []weak.Pointer[byte]
	peak   int
}

func (s *trackedTrees) EncodedObject(kind gitobj.ObjectType, id gitobj.Hash) (gitobj.EncodedObject, error) {
	raw := "100644 secret.txt\x00" + string(id.Bytes())
	s.served = append(s.served, weak.Make(unsafe.StringData(raw)))
	runtime.GC()
	live := 0
	for _, tree := range s.served {
		if tree.Value() != nil {
			live++
		}
	}
	s.peak = max(s.peak, live)
	return &storedObject{id: id, kind: kind, raw: raw}, nil
}

// A small repository can hold a merge of many parents with large trees, which
// must not all be in memory at once.
func TestMergeReleasesParentTrees(t *testing.T) {
	parents := make([]gitobj.Hash, 50)
	for i := range parents {
		parents[i] = gitobj.NewHash(fmt.Sprintf("%040x", i+2))
	}
	store := &trackedTrees{}
	d := treeDiff{store: store}
	require.NoError(t, d.walkMerge(t.Context(), parents, gitobj.NewHash(fmt.Sprintf("%040x", 1)), "", 0))
	require.Len(t, d.merges, 1)
	require.Equal(t, "secret.txt", d.merges[0].to.Name)
	require.Len(t, d.merges[0].from, len(parents))
	require.LessOrEqual(t, store.peak, 4, "trees held at once")
}

// A tiny DAG represents more than 100,000 file paths, or over a million empty
// directories. Neither may be expanded without a bound merely because its
// unique objects fit in the cache.
func TestTreeExpansionBudget(t *testing.T) {
	for _, empty := range []bool{false, true} {
		t.Run(fmt.Sprintf("empty=%v", empty), func(t *testing.T) {
			path := initRepo(t)
			var tree gitobj.Tree
			if !empty {
				id := gitobj.NewHash(gitInput(t, path, nil, "hash-object", "-w", "--stdin"))
				tree.Entries = []gitobj.TreeEntry{{Name: "secret", Mode: filemode.Regular, Hash: id}}
			}
			var id gitobj.Hash
			for range 21 {
				encoded := gitobj.NewMemoryObject(gitobj.ZeroHash)
				require.NoError(t, tree.Encode(encoded))
				reader, err := encoded.Reader()
				require.NoError(t, err)
				raw, err := io.ReadAll(reader)
				require.NoError(t, err)
				reader.Close()
				id = gitobj.NewHash(gitInput(t, path, raw, "hash-object", "-w", "--stdin", "-t", "tree"))
				tree.Entries = []gitobj.TreeEntry{{Name: "a", Mode: filemode.Dir, Hash: id}, {Name: "b", Mode: filemode.Dir, Hash: id}}
			}
			store, cleanup, err := (&Source{RepoPath: path}).open(t.Context())
			require.NoError(t, err)
			defer cleanup()

			changes, err := rawTreeChanges(t.Context(), store, &gitobj.Commit{TreeHash: id}, gitobj.ZeroHash)
			require.True(t, isLimit(err), "%v", err)
			require.Empty(t, changes, "an incomplete comparison must not yield partial patches")
			d := treeDiff{store: store}
			require.True(t, isLimit(d.walkMerge(t.Context(), make([]gitobj.Hash, 2), id, "", 0)))
		})
	}
}

func TestCompareTreeEntries(t *testing.T) {
	oracle := func(a, b gitobj.TreeEntry) int {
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
		return strings.Compare(x, y)
	}
	entries := []gitobj.TreeEntry{
		{Name: "", Mode: filemode.Regular},
		{Name: "foo", Mode: filemode.Regular},
		{Name: "foo", Mode: filemode.Dir},
		{Name: "foo.a", Mode: filemode.Regular},
		{Name: "foo.a", Mode: filemode.Dir},
		{Name: "foo-a", Mode: filemode.Regular},
		{Name: "foo0", Mode: filemode.Regular},
		{Name: "foo_a", Mode: filemode.Regular},
		{Name: "bar", Mode: filemode.Dir},
	}
	for _, a := range entries {
		for _, b := range entries {
			require.Equal(t, oracle(a, b), compareTreeEntries(a, b), "a=%+v b=%+v", a, b)
		}
	}
}
