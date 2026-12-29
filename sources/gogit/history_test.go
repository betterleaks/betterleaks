//nolint:exhaustruct // Test fixtures specify only the fields relevant to each scenario.
package gogit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/gitpatch"
	"github.com/stretchr/testify/require"
)

func walkSHAs(t *testing.T, repo, revision string) []string {
	t.Helper()
	s := &Source{RepoPath: repo, Revision: revision}
	r, cleanup, err := s.open(t.Context())
	require.NoError(t, err)
	defer cleanup()
	h, err := s.history(t.Context(), r)
	require.NoError(t, err)
	var shas []string
	for {
		c, err := h.next(t.Context())
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		shas = append(shas, c.Hash.String())
	}
	return shas
}

func gitRevList(t *testing.T, repo string, args ...string) []string {
	t.Helper()
	out := gitFixture(t, repo, append([]string{"rev-list"}, args...)...)
	if out == "" {
		return nil
	}
	return strings.Split(out, "\n")
}

func TestRevisionRangeAgainstGitRevList(t *testing.T) {
	repo := initRepo(t)
	var stream bytes.Buffer
	mark := 0
	emit := func(ref string, ts int64, msg string, parents []int, file, body string) int {
		mark++
		fmt.Fprintf(&stream, "commit %s\nmark :%d\ncommitter History <history@example.test> %d +0000\ndata %d\n%s\n",
			ref, mark, ts, len(msg), msg)
		for i, p := range parents {
			if i == 0 {
				fmt.Fprintf(&stream, "from :%d\n", p)
			} else {
				fmt.Fprintf(&stream, "merge :%d\n", p)
			}
		}
		fmt.Fprintf(&stream, "M 100644 inline %s\ndata %d\n%s\n", file, len(body), body)
		return mark
	}

	// Linear base chain.
	c1 := emit("refs/heads/main", 1700000010, "c1", nil, "base.txt", "c1\n")
	c2 := emit("refs/heads/main", 1700000020, "c2", []int{c1}, "base.txt", "c2\n")
	c3 := emit("refs/heads/main", 1700000030, "c3", []int{c2}, "base.txt", "c3\n")

	// Diverging branches + criss-cross merge + top merge.
	featA := emit("refs/heads/featA", 1700000040, "featA", []int{c3}, "a.txt", "a1\n")
	featB := emit("refs/heads/featB", 1700000045, "featB", []int{c3}, "b.txt", "b1\n")
	side3 := emit("refs/heads/side3", 1700000048, "side3", []int{c2}, "s.txt", "s1\n")
	mA := emit("refs/heads/mA", 1700000050, "mA", []int{featA, featB}, "a.txt", "a2\n")
	mB := emit("refs/heads/mB", 1700000055, "mB", []int{featB, featA}, "b.txt", "b2\n")
	emit("refs/heads/main", 1700000060, "mTop", []int{mA, mB}, "top.txt", "top\n")

	// Octopus merge (3 parents).
	emit("refs/heads/octo", 1700000070, "octo", []int{featA, featB, side3}, "octo.txt", "octo\n")

	// Disjoint orphan branch (no common ancestor with main).
	o1 := emit("refs/heads/orphan", 1700000080, "o1", nil, "orphan.txt", "o1\n")
	emit("refs/heads/orphan", 1700000090, "o2", []int{o1}, "orphan.txt", "o2\n")

	// 12-commit chain sharing the exact same committer timestamp.
	samePrev := c1
	for i := 1; i <= 12; i++ {
		samePrev = emit("refs/heads/same-ts", 1700001000, fmt.Sprintf("same%d", i), []int{samePrev}, "same.txt", fmt.Sprintf("%d\n", i))
		if i == 1 {
			fmt.Fprintf(&stream, "reset refs/heads/same-first\nfrom :%d\n", samePrev)
		}
		if i == 6 {
			fmt.Fprintf(&stream, "reset refs/heads/same-mid\nfrom :%d\n", samePrev)
		}
	}

	// Clock skew: excluded branch has a timestamp older than its shared parent,
	// and a deep descendant chain is older than its own ancestor.
	skewParent := emit("refs/heads/skew-parent", 1700002500, "skew-parent", []int{c3}, "skew.txt", "p\n")
	emit("refs/heads/skew-a", 1700002100, "skew-a", []int{skewParent}, "skew.txt", "a\n")
	emit("refs/heads/skew-b", 1700002600, "skew-b", []int{skewParent}, "skew.txt", "b\n")

	skewMid := emit("refs/heads/skew-mid", 1700002900, "skew-mid", []int{c2}, "skew2.txt", "mid\n")
	prev := skewMid
	for i := range 8 {
		prev = emit("refs/heads/skew-deep", int64(1700002800-i*100), fmt.Sprintf("sd%d", i), []int{prev}, "skew2.txt", fmt.Sprintf("%d\n", i))
	}

	// Clock-skewed orphan root within rangeClockSlop (4 commits behind its root).
	skewRoot := emit("refs/heads/skew-root-base", 1700003500, "sr0", nil, "sr.txt", "0\n")
	prev = skewRoot
	for i := 1; i <= 4; i++ {
		prev = emit("refs/heads/skew-root-tip", int64(1700003500-i*100), fmt.Sprintf("sr%d", i), []int{prev}, "sr.txt", fmt.Sprintf("%d\n", i))
	}

	gitInput(t, repo, stream.Bytes(), "fast-import", "--quiet")
	gitFixture(t, repo, "tag", "-a", "-m", "annotated", "tag-featA", "featA")
	gitFixture(t, repo, "tag", "-a", "-m", "nested", "tag-nested", "tag-featA")
	gitFixture(t, repo, "tag", "-a", "-m", "blob tag", "tag-blob", "main:base.txt")
	gitFixture(t, repo, "tag", "-a", "-m", "tree tag", "tag-tree", "main^{tree}")

	cases := []string{
		"main..main",
		"main~1..main",
		"main..main~1",
		"featA..main",
		"main..featA",
		"mA..mB",
		"mB..mA",
		"mA..main",
		"mB..main",
		"featA..octo",
		"octo..featA",
		"side3..octo",
		"octo..main",
		"main..octo",
		"orphan..main",
		"main..orphan",
		"same-ts~1..same-ts",
		"same-ts..same-first",
		"same-first..same-ts",
		"same-mid..same-ts",
		"same-ts..same-mid",
		"skew-a..skew-b",
		"skew-b..skew-a",
		"skew-deep..skew-mid",
		"skew-mid..skew-deep",
		"skew-root-tip..skew-root-base",
		"skew-root-base..skew-root-tip",
		"tag-featA..main",
		"tag-nested..main",
		"main..tag-nested",
		"..main",
		"featA..",
	}

	for _, rev := range cases {
		t.Run(rev, func(t *testing.T) {
			want := gitRevList(t, repo, rev)
			got := walkSHAs(t, repo, rev)
			require.ElementsMatch(t, want, got)
		})
	}

	// Non-commit tag endpoints cannot resolve to commits and must error.
	t.Run("non-commit tags", func(t *testing.T) {
		for _, rev := range []string{"tag-blob..main", "tag-tree..main", "main..tag-blob", "main..tag-tree"} {
			s := &Source{RepoPath: repo, Revision: rev}
			r, cleanup, err := s.open(t.Context())
			require.NoError(t, err)
			_, err = s.history(t.Context(), r)
			cleanup()
			require.Error(t, err, rev)
		}
	})
}

// Deleting a deep excluded commit proves limitRange stops near the merge base
// rather than walking the excluded side to the repository root.
func TestRevisionRangeEarlyStop(t *testing.T) {
	repo := initRepo(t)
	var stream bytes.Buffer
	for i := 1; i <= 200; i++ {
		body := fmt.Sprintf("TOKEN_COMMIT_%03d\n", i)
		fmt.Fprintf(&stream, "commit refs/heads/main\nmark :%d\ncommitter Early <early@example.test> %d +0000\ndata 4\nc%03d\n",
			i, 1700000000+i*10, i)
		if i > 1 {
			fmt.Fprintf(&stream, "from :%d\n", i-1)
		}
		fmt.Fprintf(&stream, "M 100644 inline f.txt\ndata %d\n%s\n", len(body), body)
	}
	gitInput(t, repo, stream.Bytes(), "fast-import", "--quiet")

	// Unpack the fast-import packfile into loose objects so individual commits
	// can be removed to assert they are never read.
	packs, err := filepath.Glob(filepath.Join(repo, ".git", "objects", "pack", "*.pack"))
	require.NoError(t, err)
	require.Len(t, packs, 1)
	packBytes, err := os.ReadFile(packs[0])
	require.NoError(t, err)
	require.NoError(t, os.RemoveAll(filepath.Join(repo, ".git", "objects", "pack")))
	gitInput(t, repo, packBytes, "unpack-objects", "-q")

	head := gitFixture(t, repo, "rev-parse", "main")
	deep := gitFixture(t, repo, "rev-parse", "main~190")
	deepPath := filepath.Join(repo, ".git", "objects", deep[:2], deep[2:])
	require.NoError(t, os.Remove(deepPath))

	require.Equal(t, []string{head}, walkSHAs(t, repo, "main~1..main"))
	require.Equal(t, map[string]string{"TOKEN_COMMIT_200\n": "f.txt:1"},
		textOccurrences(collect(t, &Source{RepoPath: repo, Revision: "main~1..main"})))

	// When to is already an ancestor of from, keptInteresting stays 0 so the walk
	// stops as soon as from paints to, without even reading main~2.
	near := gitFixture(t, repo, "rev-parse", "main~2")
	nearPath := filepath.Join(repo, ".git", "objects", near[:2], near[2:])
	require.NoError(t, os.Remove(nearPath))

	require.Empty(t, walkSHAs(t, repo, "main..main~1"))
}

// Combining Revision A..B with Include: ["reflogs"] must still include
// reflog-only commits while excluding everything reachable from A.
func TestRevisionRangeWithReflogs(t *testing.T) {
	repo := initRepo(t)
	commitFile(t, repo, "f.txt", "TOKEN_C1\n", "c1")
	c2 := commitFile(t, repo, "f.txt", "TOKEN_C2\n", "c2")
	commitFile(t, repo, "dangling.txt", "TOKEN_REFLOG_ONLY\n", "reset-me")
	gitFixture(t, repo, "reset", "--hard", c2)
	commitFile(t, repo, "f.txt", "TOKEN_C3\n", "c3")

	got := textOccurrences(collect(t, &Source{
		RepoPath: repo,
		Revision: c2 + "..main",
		Include:  []string{"reflogs"},
	}))
	require.Equal(t, map[string]string{
		"TOKEN_C3\n":          "f.txt:1",
		"TOKEN_REFLOG_ONLY\n": "dangling.txt:1",
	}, got)

	// main..main excludes c1, c2, and c3, leaving only the dangling reflog commit.
	gotSame := textOccurrences(collect(t, &Source{
		RepoPath: repo,
		Revision: "main..main",
		Include:  []string{"reflogs"},
	}))
	require.Equal(t, map[string]string{
		"TOKEN_REFLOG_ONLY\n": "dangling.txt:1",
	}, gotSame)
}

func TestRevisionRange(t *testing.T) {
	repo := newHistory(t)
	t.Setenv("PATH", t.TempDir())
	onMain := map[string]string{"TOKEN_CHANGED\n": "file.txt:2"}
	require.Equal(t, onMain, textOccurrences(collect(t, &Source{RepoPath: repo, Revision: "side..main"})))
	require.Equal(t, map[string]string{"TOKEN_CHANGED\n": "file.txt:2", "TOKEN_SIDE\n": "side.txt:1"}, textOccurrences(collect(t, &Source{RepoPath: repo, Revision: "side..main", Include: []string{"merges"}})))
	require.Equal(t, onMain, textOccurrences(collect(t, &Source{RepoPath: repo, Revision: "side..main", Include: []string{"merge-edits"}})))
	require.Equal(t, onMain, textOccurrences(collect(t, &Source{RepoPath: repo, Revision: "side.."})))
	require.Empty(t, textOccurrences(collect(t, &Source{RepoPath: repo, Revision: "main..side"})))
	require.ErrorContains(t, (&Source{RepoPath: repo, Revision: "missing..main"}).Fragments(t.Context(), func(sources.Fragment, error) error { return nil }), "missing")
}

func TestCommitList(t *testing.T) {
	repo := newHistory(t)
	gitFixture(t, repo, "tag", "-a", "-m", "modify", "modify", "main~3")
	id := func(rev string) string { return gitFixture(t, repo, "rev-parse", rev) }
	root, modify, merge, side, tag := id("main~4"), id("main~3"), id("main~1"), id("side"), id("modify")
	tree, blob, missing := id("main^{tree}"), id("main:renamed.txt"), strings.Repeat("a", 40)
	t.Setenv("PATH", t.TempDir())
	changed := map[string]string{"TOKEN_CHANGED\n": "file.txt:2"}
	for _, tc := range []struct {
		name   string
		source Source
		want   map[string]string
	}{
		{"no ancestors", Source{Commits: []string{modify}}, changed},
		{"annotated tag", Source{Commits: []string{tag}}, changed},
		{"duplicates", Source{Commits: []string{modify, modify, tag}}, changed},
		{"separate branches", Source{Commits: []string{side, modify}}, map[string]string{"TOKEN_SIDE\n": "side.txt:1", "TOKEN_CHANGED\n": "file.txt:2"}},
		{"root commit", Source{Commits: []string{root}}, map[string]string{"first\nTOKEN_ROOT\nlast\n": "file.txt:1"}},
		{"empty list", Source{Commits: []string{}}, map[string]string{}},
		{"merge excluded", Source{Commits: []string{merge}}, map[string]string{}},
		{"merge included", Source{Commits: []string{merge}, Include: []string{"merges"}}, map[string]string{"TOKEN_SIDE\n": "side.txt:1"}},
		{"merge edits included", Source{Commits: []string{merge}, Include: []string{"merge-edits"}}, map[string]string{}},
		{"merges cover merge edits", Source{Commits: []string{merge}, Include: []string{"merge-edits", "merges"}}, map[string]string{"TOKEN_SIDE\n": "side.txt:1"}},
		{"filtered list", Source{Commits: []string{side, modify}, Author: "modify <", MaxCount: 1}, changed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.source.RepoPath = repo
			fragments := collect(t, &tc.source)
			require.Equal(t, tc.want, textOccurrences(fragments))
			require.Len(t, fragments, len(tc.want))
		})
	}
	t.Run("commit messages", func(t *testing.T) {
		fragments := collect(t, &Source{
			RepoPath: repo, Commits: []string{modify, side},
			Include: []string{"commit-messages"}, Exclude: []string{"history"},
		})
		var commits []string
		for _, fragment := range fragments {
			require.Equal(t, sources.ResourceGitCommitMessage, fragment.Attr(sources.AttrResource))
			commits = append(commits, fragment.Attr(sources.AttrGitSHA))
		}
		require.ElementsMatch(t, []string{modify, side}, commits)
	})
	for name, bad := range map[string]string{"tree": tree, "blob": blob, "missing": missing} {
		t.Run(name, func(t *testing.T) {
			source := &Source{RepoPath: repo, Commits: []string{modify, bad}}
			err := source.Fragments(t.Context(), func(sources.Fragment, error) error {
				t.Error("invalid commit list must fail before yielding fragments")
				return nil
			})
			require.ErrorContains(t, err, bad)
		})
	}
}

func TestMatchesGitLog(t *testing.T) {
	repo := initRepo(t)
	commitFile(t, repo, "a.txt", "a1\na2\na3\na4\na5\na6\na7\na8\n", "add a")
	commitFile(t, repo, "b.txt", "b1\nb2\n", "add b")
	root := gitFixture(t, repo, "rev-parse", "HEAD")
	commitFile(t, repo, "a.txt", "a1\na2\nA3\na4\na5\na6\na7\na8\na9\n", "modify a")
	gitFixture(t, repo, "rm", "-q", "b.txt")
	commitFile(t, repo, "c.txt", "c1\nc2", "delete b, add unterminated c")
	commitFile(t, repo, "c.txt", "c1\nc2c3", "extend unterminated line")
	require.NoError(t, os.Mkdir(filepath.Join(repo, "dir"), 0700))
	gitFixture(t, repo, "mv", "a.txt", "dir/d.txt")
	commitFile(t, repo, "dir/d.txt", "a1\na2\nA3\na4\na5\na6\na7\na8\na9\nd10\n", "rename a with an edit")
	require.NoError(t, os.Chmod(filepath.Join(repo, "c.txt"), 0700))
	gitFixture(t, repo, "update-index", "--chmod=+x", "c.txt")
	gitFixture(t, repo, "commit", "-qm", "mode only")
	gitFixture(t, repo, "checkout", "-qb", "side", root)
	commitFile(t, repo, "s.txt", "s1\ns2\n", "side")
	gitFixture(t, repo, "checkout", "-q", "main")
	gitFixture(t, repo, "merge", "-q", "--no-ff", "side", "-m", "merge side")
	commitFile(t, repo, "e.txt", "e1\n", "after merge")

	type line struct {
		sha, path, text string
		number          int
	}
	lines := func(fs []sources.Fragment) map[line]int {
		result := map[line]int{}
		for _, f := range fs {
			for i, text := range strings.SplitAfter(f.Raw, "\n") {
				if text != "" {
					result[line{f.Attr(sources.AttrGitSHA), f.Attr(sources.AttrPath), text, f.StartLine + i}]++
				}
			}
		}
		return result
	}
	fromGit := func(merges string) map[line]int {
		patch := gitFixture(t, repo, "log", "-p", "--all", "--diff-merges="+merges, "--no-ext-diff", "--no-textconv",
			"--no-color", "--format=medium", "--no-abbrev-commit", "--src-prefix=a/", "--dst-prefix=b/", "-U0")
		var mu sync.Mutex
		var fragments []sources.Fragment
		require.NoError(t, (&gitpatch.GitDiff{Content: strings.NewReader(patch + "\n")}).Fragments(t.Context(), func(f sources.Fragment, err error) error {
			require.NoError(t, err)
			mu.Lock()
			defer mu.Unlock()
			fragments = append(fragments, f)
			return nil
		}))
		return lines(fragments)
	}
	withoutMerges, withMerges := fromGit("off"), fromGit("first-parent")
	require.NotEqual(t, withoutMerges, withMerges, "the fixture's merge must add lines")
	t.Setenv("PATH", t.TempDir())
	require.Equal(t, withoutMerges, lines(collect(t, &Source{RepoPath: repo})))
	require.Equal(t, withMerges, lines(collect(t, &Source{RepoPath: repo, Include: []string{"merges"}})))
}

// A stash commit records HEAD and the index as parents, so it looks like a merge.
func TestStash(t *testing.T) {
	repo := initRepo(t)
	write := func(name, content string) {
		t.Helper()
		require.NoError(t, os.WriteFile(filepath.Join(repo, name), []byte(content), 0600))
	}
	commitFile(t, repo, "f", "base\n", "base")
	gitFixture(t, repo, "checkout", "-qb", "side")
	commitFile(t, repo, "side", "side\n", "side")
	gitFixture(t, repo, "checkout", "-q", "main")
	gitFixture(t, repo, "merge", "-q", "--no-ff", "--no-commit", "side")
	write("edit", "merge edit\n")
	gitFixture(t, repo, "add", "edit")
	gitFixture(t, repo, "commit", "-qm", "merge")

	write("f", "base\nolder\n")
	gitFixture(t, repo, "stash", "-q")
	write("f", "base\nstaged\n")
	gitFixture(t, repo, "add", "f")
	write("f", "base\nstaged\nunstaged\n")
	write("new", "untracked\n")
	gitFixture(t, repo, "stash", "-q", "--include-untracked")
	stash := gitFixture(t, repo, "rev-parse", "stash")

	history := []string{"base\n", "side\n"}
	latest := []string{"staged\n", "unstaged\n", "untracked\n"}
	for _, tc := range []struct {
		name   string
		source Source
		want   []string
	}{
		{"default", Source{}, slices.Concat(history, latest)},
		{"revision", Source{Revision: "stash"}, slices.Concat(history, latest)},
		{"commit list", Source{Commits: []string{stash}}, []string{"unstaged\n"}},
		{"reflogs", Source{Include: []string{"reflogs"}}, slices.Concat(history, latest, []string{"older\n"})},
		{"merge edits", Source{Include: []string{"merge-edits"}}, slices.Concat(history, latest, []string{"merge edit\n"})},
		{"messages only", Source{Include: []string{"commit-messages"}, Exclude: []string{"history"}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.source.RepoPath = repo
			var got []string
			for _, f := range collect(t, &tc.source) {
				if f.Attr(sources.AttrResource) == sources.ResourceGitPatchContent {
					got = append(got, f.Raw)
				}
			}
			require.ElementsMatch(t, tc.want, got)
		})
	}

	// Damaged loose refs/stash check applies to the files backend only.
	if _, err := os.Stat(filepath.Join(repo, ".git", "reftable")); os.IsNotExist(err) {
		write(filepath.Join(".git", "refs", "stash"), "damaged\n")
		ignore := func(sources.Fragment, error) error { return nil }
		require.Error(t, (&Source{RepoPath: repo}).Fragments(t.Context(), ignore))
		require.NoError(t, (&Source{RepoPath: repo, Revision: "HEAD"}).Fragments(t.Context(), ignore))
	}
}

// A timestamp walk can encounter a shared first parent while another merge
// parent remains queued. Stopping at the shared parent loses that entire branch.
func TestAllHistoryCoverage(t *testing.T) {
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			repo := initRepoFormat(t, format)
			require.NoError(t, os.WriteFile(filepath.Join(repo, "secret"), []byte("TOKEN_HISTORY\n"), 0644))
			gitFixture(t, repo, "add", ".")
			tree := gitFixture(t, repo, "write-tree")
			commit := func(message, date string, parents ...string) string {
				t.Helper()
				args := []string{"-C", repo, "commit-tree", tree, "-m", message}
				for _, parent := range parents {
					args = append(args, "-p", parent)
				}
				cmd := exec.Command("git", args...)
				cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date)
				raw, err := cmd.CombinedOutput()
				require.NoError(t, err, "%s", raw)
				return strings.TrimSpace(string(raw))
			}
			root := commit("root", "2000-01-01T00:00:00Z")
			shared := commit("shared", "2030-01-01T00:00:00Z", root)
			side := commit("side", "2010-01-01T00:00:00Z", root)
			merge := commit("merge", "2020-01-01T00:00:00Z", shared, side)
			orphan := commit("tag-only", "2005-01-01T00:00:00Z")
			gitFixture(t, repo, "update-ref", "refs/heads/main", shared)
			gitFixture(t, repo, "update-ref", "refs/heads/other", merge)
			gitFixture(t, repo, "update-ref", "refs/remotes/origin/main", shared)
			gitFixture(t, repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
			gitFixture(t, repo, "tag", "-a", "release", orphan, "-m", "tag")
			gitFixture(t, repo, "tag", "-a", "nested", "release", "-m", "nested tag")
			gitFixture(t, repo, "repack", "-ad")
			expected := strings.Fields(gitFixture(t, repo, "rev-list", "--all"))
			messages := func(s *Source) map[string]int {
				s.Include = []string{sources.GitResourceTypeCommitMessages}
				result := map[string]int{}
				for _, f := range collect(t, s) {
					if f.Attr(sources.AttrResource) == sources.ResourceGitCommitMessage {
						result[f.Attr(sources.AttrGitSHA)]++
					}
				}
				return result
			}
			actual := messages(&Source{RepoPath: repo})
			require.Len(t, actual, len(expected))
			for _, sha := range expected {
				require.Equal(t, 1, actual[sha], "missing or repeated commit %s", sha)
			}
			require.Contains(t, actual, side)
			require.Contains(t, actual, orphan)
			require.Equal(t, map[string]int{shared: 1}, messages(&Source{RepoPath: repo, MaxCount: 1}))
			since := time.Date(2009, 1, 1, 0, 0, 0, 0, time.UTC)
			require.Equal(t, map[string]int{side: 1, merge: 1, shared: 1}, messages(&Source{RepoPath: repo, Since: &since}))
			missing := strings.Repeat("1", len(root))
			gitFixture(t, repo, "update-ref", "refs/heads/broken", root)
			require.NoError(t, os.WriteFile(filepath.Join(repo, ".git", "refs", "heads", "broken"), []byte(missing+"\n"), 0644))
			err := (&Source{RepoPath: repo}).Fragments(t.Context(), func(sources.Fragment, error) error { return nil })
			require.ErrorContains(t, err, "broken")
			gitFixture(t, repo, "update-ref", "-d", "refs/heads/broken")
			raw := "tree " + tree + "\nparent " + missing + "\nauthor Test <test@example.test> 0 +0000\ncommitter Test <test@example.test> 0 +0000\n\nincomplete history\n"
			written := gitInput(t, repo, []byte(raw), "hash-object", "-t", "commit", "-w", "--stdin")
			gitFixture(t, repo, "update-ref", "refs/heads/incomplete", written)
			err = (&Source{RepoPath: repo}).Fragments(t.Context(), func(sources.Fragment, error) error { return nil })
			require.ErrorContains(t, err, "parent "+missing)
		})
	}
}

// TestLinkedWorktreeDetachedHeadEndToEnd verifies Issue #734 end-to-end across
// files and reftable backends (via TestReftableBackend): default scans from
// main, linked, and bare layouts include commits reachable from every linked
// worktree's detached HEAD, unreachable-objects treats those blobs as reachable,
// and Revision: "HEAD" remains strictly isolated to the selected worktree.
func TestLinkedWorktreeDetachedHeadEndToEnd(t *testing.T) {
	t.Run("main-and-linked-detached", func(t *testing.T) {
		repo := initRepo(t)
		base := commitFile(t, repo, "base.txt", "TOKEN_BASE\n", "base")
		linked := filepath.Join(t.TempDir(), "linked")
		gitFixture(t, repo, "worktree", "add", "-q", "--detach", linked, base)
		detached := commitFile(t, linked, "linked.txt", "TOKEN_LINKED_DETACHED\n", "linked detached")
		detachedBlob := gitFixture(t, linked, "rev-parse", detached+":linked.txt")

		// Detach main on its own commit too.
		gitFixture(t, repo, "checkout", "-q", "--detach", base)
		mainDetached := commitFile(t, repo, "main.txt", "TOKEN_MAIN_DETACHED\n", "main detached")
		mainDetachedBlob := gitFixture(t, repo, "rev-parse", mainDetached+":main.txt")

		// Add an genuinely unreachable blob to confirm unreachable-objects still works.
		lostPath := filepath.Join(repo, "lost.txt")
		require.NoError(t, os.WriteFile(lostPath, []byte("TOKEN_UNREACHABLE\n"), 0600))
		lostBlob := gitFixture(t, repo, "hash-object", "-w", lostPath)
		require.NoError(t, os.Remove(lostPath))

		// Pruned/empty worktree directory must be tolerated during scans.
		require.NoError(t, os.MkdirAll(filepath.Join(repo, ".git", "worktrees", "removed"), 0700))

		t.Setenv("PATH", t.TempDir())
		wantAll := map[string]string{
			"TOKEN_BASE\n":            "base.txt:1",
			"TOKEN_MAIN_DETACHED\n":   "main.txt:1",
			"TOKEN_LINKED_DETACHED\n": "linked.txt:1",
		}
		for _, path := range []string{repo, linked} {
			// Default scan covers both main's and linked's detached HEADs.
			require.Equal(t, wantAll, textOccurrences(collect(t, &Source{RepoPath: path})), "default scan path=%s", path)

			// unreachable-objects must NOT report blobs reachable from any worktree's detached HEAD.
			var unreachableBlobs []string
			for _, f := range collect(t, &Source{RepoPath: path, Include: []string{"unreachable-objects"}, Exclude: []string{"history"}}) {
				unreachableBlobs = append(unreachableBlobs, f.Attr(sources.AttrGitBlobSHA))
			}
			require.Equal(t, []string{lostBlob}, unreachableBlobs, "path=%s", path)
			require.NotContains(t, unreachableBlobs, detachedBlob)
			require.NotContains(t, unreachableBlobs, mainDetachedBlob)
		}

		// Revision: "HEAD" remains strictly isolated to the selected worktree.
		require.Equal(t, map[string]string{"TOKEN_BASE\n": "base.txt:1", "TOKEN_MAIN_DETACHED\n": "main.txt:1"},
			textOccurrences(collect(t, &Source{RepoPath: repo, Revision: "HEAD"})))
		require.Equal(t, map[string]string{"TOKEN_BASE\n": "base.txt:1", "TOKEN_LINKED_DETACHED\n": "linked.txt:1"},
			textOccurrences(collect(t, &Source{RepoPath: linked, Revision: "HEAD"})))
	})

	t.Run("bare-scans-linked-detached", func(t *testing.T) {
		src := initRepo(t)
		base := commitFile(t, src, "base.txt", "TOKEN_BASE\n", "base")
		bare := filepath.Join(t.TempDir(), "bare.git")
		gitFixture(t, src, "clone", "-q", "--bare", src, bare)
		linked := filepath.Join(t.TempDir(), "linked")
		gitFixture(t, bare, "worktree", "add", "-q", "--detach", linked, base)
		gitFixture(t, linked, "config", "user.name", "Coverage")
		gitFixture(t, linked, "config", "user.email", "coverage@example.test")
		commitFile(t, linked, "bare-linked.txt", "TOKEN_BARE_DETACHED\n", "detached from bare")

		t.Setenv("PATH", t.TempDir())
		require.Equal(t, map[string]string{
			"TOKEN_BASE\n":          "base.txt:1",
			"TOKEN_BARE_DETACHED\n": "bare-linked.txt:1",
		}, textOccurrences(collect(t, &Source{RepoPath: bare})))
	})

	t.Run("symlinked-worktrees-rejected-in-scan", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation can require privileges on Windows")
		}
		repo := initRepo(t)
		commitFile(t, repo, "base.txt", "TOKEN_BASE\n", "base")
		outside := filepath.Join(t.TempDir(), "outside-wt")
		require.NoError(t, os.MkdirAll(outside, 0700))
		if err := os.Symlink(outside, filepath.Join(repo, ".git", "worktrees")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		err := (&Source{RepoPath: repo}).Fragments(t.Context(), func(sources.Fragment, error) error { return nil })
		require.Error(t, err)
		require.ErrorContains(t, err, "escapes")
	})
}

// Set BETTERLEAKS_GIT_BENCH_REPO to an absolute fixture path. No detector or
// tree traversal runs here, making graph retention and startup costs visible.
func BenchmarkHistory(b *testing.B) {
	path := os.Getenv("BETTERLEAKS_GIT_BENCH_REPO")
	if path == "" {
		b.Skip("set BETTERLEAKS_GIT_BENCH_REPO")
	}
	b.ReportAllocs()
	for range b.N {
		s := &Source{RepoPath: path}
		store, cleanup, err := s.open(b.Context())
		if err != nil {
			b.Fatal(err)
		}
		h, err := s.history(b.Context(), store)
		if err != nil {
			cleanup()
			b.Fatal(err)
		}
		n, frontier := 0, 0
		for {
			_, err := h.next(b.Context())
			if err == io.EOF {
				break
			}
			if err != nil {
				cleanup()
				b.Fatal(err)
			}
			n++
			frontier = max(frontier, len(h.frontier))
		}
		cleanup()
		b.ReportMetric(float64(n), "commits/op")
		b.ReportMetric(float64(frontier), "frontier/op")
	}
}
