//nolint:exhaustruct // Test fixtures specify only the fields relevant to each scenario.
package gogit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
