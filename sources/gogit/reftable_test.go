//nolint:exhaustruct // Test fixtures specify only the fields relevant to each scenario.
package gogit

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/stretchr/testify/require"
)

var (
	reftableProbeOnce sync.Once
	reftableProbeOK   bool
)

// useReftables makes git init and git clone create reftable repositories.
func useReftables(t *testing.T) {
	t.Helper()
	t.Setenv("GIT_DEFAULT_REF_FORMAT", "reftable")
	reftableProbeOnce.Do(func() {
		binary, err := lookupGitBinary()
		if err != nil {
			return
		}
		probe, err := os.MkdirTemp("", "betterleaks-reftable-probe-*")
		if err != nil {
			return
		}
		defer os.RemoveAll(probe)
		env := append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
			"GIT_DEFAULT_REF_FORMAT=reftable", "GIT_AUTHOR_NAME=Probe", "GIT_AUTHOR_EMAIL=probe@example.test",
			"GIT_COMMITTER_NAME=Probe", "GIT_COMMITTER_EMAIL=probe@example.test")
		run := func(args ...string) error {
			cmd := exec.Command(binary, append([]string{"-c", "maintenance.auto=false", "-C", probe}, args...)...)
			cmd.Env = env
			return cmd.Run()
		}
		if run("init", "-q", "-b", "main") != nil {
			return
		}
		if os.WriteFile(filepath.Join(probe, "file"), []byte("probe\n"), 0600) != nil {
			return
		}
		if run("add", "--", "file") != nil || run("commit", "-qm", "probe") != nil {
			return
		}
		reftableProbeOK = run("refs", "migrate", "--ref-format=files") == nil
	})
	if !reftableProbeOK {
		t.Skip("migrating reftables with reflogs requires Git 2.48")
	}
}

// The rest of the suite describes what a ref backend must do. Repeat the tests
// that depend on refs or reflogs but not on how the files backend stores them.
// Split across four balanced TestReftableBackend* entry points so sharded CI
// runs distribute reftable coverage evenly while -run TestReftableBackend
// continues to execute all of them.
func runReftableBackendTests(t *testing.T, tests map[string]func(*testing.T)) {
	t.Helper()
	useReftables(t)
	for name, test := range tests {
		t.Run(name, test)
	}
}

func TestReftableBackendWorktrees(t *testing.T) {
	runReftableBackendTests(t, map[string]func(*testing.T){
		"BranchMergeConfig":          TestBranchMergeConfig,
		"LinkedWorktreeDetachedHead": TestLinkedWorktreeDetachedHeadEndToEnd,
		"ReflogsAndWorktrees":        TestReflogsAndWorktrees,
		"RemoteMetadata":             TestRemoteMetadataRepositoryLayouts,
		"Stash":                      TestStash,
		"WorktreePrivateRefs":        TestWorktreePrivateReferences,
	})
}

func TestReftableBackendRefs(t *testing.T) {
	runReftableBackendTests(t, map[string]func(*testing.T){
		"ExistingDashReference":    TestExistingDashReference,
		"PackedNotesInWorktree":    TestPackedNotesInWorktree,
		"PseudoRefsAndShortIDs":    TestPseudoRefsAndShortObjectIDs,
		"ReflogRootsAndCountLimit": TestReflogRootsAndCountLimit,
		"ResolveRevision":          TestResolveRevisionAgainstGit,
		"RevisionRangeWithReflogs": TestRevisionRangeWithReflogs,
	})
}

func TestReftableBackendStorage(t *testing.T) {
	runReftableBackendTests(t, map[string]func(*testing.T){
		"CommitParentsTagPeels":    TestCommitParentsTagPeels,
		"ExternalStores":           TestExternalStores,
		"ObjectResourceCoverage":   TestObjectResourceCoverage,
		"SHA256":                   TestSHA256,
		"UnbornLooseArchive":       TestUnbornLooseArchive,
		"UnreachableBlobsAndNotes": TestUnreachableBlobsAndNotesWithoutGit,
	})
}

func TestReftableBackendHistory(t *testing.T) {
	runReftableBackendTests(t, map[string]func(*testing.T){
		"CommitParents":     TestCommitParents,
		"MatchesGitLog":     TestMatchesGitLog,
		"Source":            TestSource,
		"TagMessageAliases": TestTagMessageAliasesPreserveRefFilters,
		"TagMessages":       TestTagMessages,
	})
}

// reftableFixture builds a stack of multi-block tables that shadow and delete
// each other's refs and log entries.
func reftableFixture(t *testing.T, objectFormat string) string {
	t.Helper()
	useReftables(t)
	t.Setenv("GIT_TEST_REFTABLE_AUTOCOMPACTION", "false")
	repo := t.TempDir()
	gitFixture(t, repo, "init", "-q", "-b", "main", "--object-format="+objectFormat)
	appendGitConfig(t, repo, "[user]\n\tname = Ref Table\n\temail = ref@example.test\n[reftable]\n\tblockSize = 512\n[maintenance]\n\tauto = false\n")
	id := commitFile(t, repo, "file", "TOKEN_KEPT\n", "kept")
	abandoned := commitFile(t, repo, "file", "TOKEN_ABANDONED\n", "abandoned")
	gitFixture(t, repo, "reset", "-q", "--hard", id)
	update := func(command, suffix string, step int) {
		var input strings.Builder
		for n := 0; n < 400; n += step {
			fmt.Fprintf(&input, "%s refs/heads/bulk/%03d%s\n", command, n, suffix)
		}
		gitInput(t, repo, []byte(input.String()), "update-ref", "-m", "bulk "+command, "--stdin")
	}
	update("create", " "+id, 1)
	// Compact the stack so that its two oldest tables overlap, as they do in use.
	gitFixture(t, repo, "pack-refs", "--all")
	gitFixture(t, repo, "reflog", "delete", "HEAD@{1}")
	update("update", " "+abandoned, 3)
	update("delete", "", 2)
	gitFixture(t, repo, "branch", "bulk/004", id)
	gitFixture(t, repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/heads/bulk/007")
	gitFixture(t, repo, "tag", "-am", "TAG_MESSAGE", "annotated")
	gitFixture(t, repo, "notes", "add", "-m", "NOTE_MESSAGE")
	gitFixture(t, repo, "fetch", "-q", ".", "main")
	gitFixture(t, repo, "reflog", "expire", "--expire=all", "refs/heads/bulk/001")
	return repo
}

func TestReftableMatchesFiles(t *testing.T) {
	for _, objectFormat := range []string{"sha1", "sha256"} {
		t.Run(objectFormat, func(t *testing.T) {
			repo := reftableFixture(t, objectFormat)
			read := func() (map[string]string, []sources.Fragment) {
				store, cleanup, err := (&Source{RepoPath: repo}).open(t.Context())
				require.NoError(t, err)
				defer cleanup()
				allRefs, err := store.references()
				require.NoError(t, err)
				refs := make(map[string]string, len(allRefs))
				for _, ref := range allRefs {
					refs[ref.Name().String()] = ref.Hash().String() + " " + ref.Target().String()
				}
				for _, name := range []string{"ORIG_HEAD", "FETCH_HEAD"} {
					ref, err := store.Reference(gitobj.ReferenceName(name))
					require.NoError(t, err)
					require.NotContains(t, refs, name, "root refs are not history roots")
					refs[name] = ref.Hash().String()
				}
				fs := collect(t, &Source{RepoPath: repo, Workers: 1, Include: []string{"commit-messages", "tag-messages", "notes", "reflogs"}})
				for _, f := range fs {
					delete(f.Attributes, sources.AttrGitReflogLog)
					delete(f.Attributes, sources.AttrGitReflogLine)
				}
				return refs, fs
			}
			tables, err := filepath.Glob(filepath.Join(repo, ".git", "reftable", "*.ref"))
			require.NoError(t, err)
			require.Greater(t, len(tables), 5, "updates must stack rather than compact")
			refs, fragments := read()
			gitFixture(t, repo, "refs", "migrate", "--ref-format=files")
			wantRefs, wantFragments := read()
			require.Equal(t, wantRefs, refs)
			require.ElementsMatch(t, wantFragments, fragments)
		})
	}
}

func TestReftableDamage(t *testing.T) {
	repo := reftableFixture(t, "sha1")
	gitDir := filepath.Join(repo, ".git")
	root, err := os.OpenRoot(gitDir)
	require.NoError(t, err)
	defer root.Close()
	stack, err := openReftables(t.Context(), rootFileReader(root), "reftable", 20)
	require.NoError(t, err)
	want, err := stack.readRefs(t.Context())
	require.NoError(t, err)
	compact := func() { gitFixture(t, repo, "pack-refs", "--all") }
	compactingReader := func(path string, limit int64) (string, error) {
		if compact != nil && strings.HasSuffix(path, ".ref") {
			c := compact
			compact = nil
			c()
		}
		return readLimitedRoot(root, path, limit)
	}
	stack, err = openReftables(t.Context(), compactingReader, "reftable", 20)
	require.NoError(t, err, "compaction deletes the tables that were listed")
	require.Len(t, stack, 1)
	refs, err := stack.readRefs(t.Context())
	require.NoError(t, err)
	require.Equal(t, want, refs)

	table := filepath.Join(gitDir, "reftable", stack[0].name)
	raw, err := os.ReadFile(table)
	require.NoError(t, err)
	data := string(raw)
	flip := func(n int) string { return data[:n] + string([]byte{^data[n]}) + data[n+1:] }
	for n := range data {
		_, err := parseReftable("truncated", data[:n], 20)
		require.Error(t, err, "%d of %d bytes", n, len(data))
		if n >= len(data)-68 {
			_, err := parseReftable("footer", flip(n), 20)
			require.Error(t, err, "footer byte %d", n)
		}
	}
	readDamaged := func(data string) (map[gitobj.ReferenceName]*gitobj.Reference, error) {
		damaged, err := parseReftable("damaged", data, 20)
		require.NoError(t, err)
		return reftables{damaged}.readRefs(t.Context())
	}
	require.Equal(t, byte('r'), data[512], "the second block")
	_, err = readDamaged(flip(512))
	require.ErrorContains(t, err, "corrupt")
	// Zero the tail of each of the first blocks. Only padding may go unnoticed.
	for n := 24; n < 4*512; n++ {
		end := (n/512 + 1) * 512
		refs, err := readDamaged(data[:n] + strings.Repeat("\x00", end-n) + data[end:])
		if n%512 == 0 || err != nil {
			require.ErrorContains(t, err, "corrupt", "zeroed from %d", n)
			continue
		}
		require.Equal(t, want, refs, "zeroed from %d", n)
	}
	scan := func() error {
		return (&Source{RepoPath: repo, Include: []string{"reflogs"}}).Fragments(t.Context(), func(sources.Fragment, error) error { return nil })
	}
	require.NoError(t, os.MkdirAll(filepath.Join(gitDir, "worktrees", "removed"), 0700))
	require.NoError(t, scan())
	list := filepath.Join(gitDir, "reftable", "tables.list")
	require.NoError(t, os.WriteFile(list, nil, 0600))
	require.ErrorContains(t, scan(), "lists no tables")
	require.NoError(t, os.Remove(list))
	require.ErrorIs(t, scan(), os.ErrNotExist)
	outside := filepath.Join(t.TempDir(), "outside")
	require.NoError(t, os.Rename(filepath.Join(gitDir, "reftable"), outside))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "tables.list"), []byte(stack[0].name), 0600))
	if err := os.Symlink(outside, filepath.Join(gitDir, "reftable")); err == nil {
		require.ErrorContains(t, scan(), "escapes")
	}
}

// Prefix compression can expand a small table into keys of any total size.
func TestReftableKeyLimit(t *testing.T) {
	varint := func(v int) string {
		out := []byte{byte(v & 0x7f)}
		for v >>= 7; v > 0; v >>= 7 {
			v--
			out = append([]byte{byte(v&0x7f) | 0x80}, out...)
		}
		return string(out)
	}
	// Every record deletes the same key, which for a log ends in NUL and an index.
	table := func(kind string, size, repeats int) reftables {
		value := map[string]string{"r": varint(0), "g": ""}[kind]
		block := varint(0) + varint(size<<3) + strings.Repeat("x", size-9) + "\x00indexing" + value +
			strings.Repeat(varint(size)+varint(0)+value, repeats) + "\x00\x00\x1c\x00\x01"
		header := "REFT\x01" + strings.Repeat("\x00", 19)
		length := binary.BigEndian.AppendUint32(nil, uint32(len(header)+4+len(block)))
		if kind == "g" {
			var packed bytes.Buffer
			z := zlib.NewWriter(&packed)
			_, err := z.Write([]byte(block))
			require.NoError(t, errors.Join(err, z.Close()))
			block = packed.String()
		}
		footer := header + strings.Repeat("\x00", 40)
		sum := binary.BigEndian.AppendUint32(nil, crc32.ChecksumIEEE([]byte(footer)))
		parsed, err := parseReftable("bomb", header+kind+string(length[1:])+block+footer+string(sum), 20)
		require.NoError(t, err)
		return reftables{parsed, parsed}
	}
	for kind, read := range map[string]func(reftables) error{
		"r": func(stack reftables) error { _, err := stack.readRefs(t.Context()); return err },
		"g": func(stack reftables) error {
			return stack.walkLogs(t.Context(), func(_, _ string, _ reflogEntry) error { return nil })
		},
	} {
		// Each table is within the limit, but the stack is not. Overhead dominates short keys.
		for _, size := range []int{9, 64 << 10} {
			half := maxReftableKeyBytes / (size + 128) / 2
			require.NoError(t, read(table(kind, size, half-1)))
			require.ErrorContains(t, read(table(kind, size, half+1)), "keys exceed")
		}
	}
}

func FuzzReftable(f *testing.F) {
	// One small table from Git with refs, a symbolic ref, a tag, and logs.
	seed, err := os.ReadFile(filepath.Join("testdata", "refs.reftable"))
	require.NoError(f, err)
	f.Add(string(seed))
	f.Fuzz(func(t *testing.T, data string) {
		table, err := parseReftable("fuzz", data, 20)
		if err != nil {
			return
		}
		stack := reftables{table, table}
		if refs, err := stack.readRefs(t.Context()); err == nil {
			for name, ref := range refs {
				require.Equal(t, name, ref.Name())
			}
		}
		_ = stack.walkLogs(t.Context(), func(_, _ string, e reflogEntry) error {
			require.False(t, e.old.IsZero() && e.new.IsZero())
			return nil
		})
	})
}

func TestReftableWorktreeHeads(t *testing.T) {
	useReftables(t)

	t.Run("main-and-linked-detached", func(t *testing.T) {
		repo := initRepo(t)
		base := commitFile(t, repo, "file", "BASE\n", "base")
		linked := filepath.Join(t.TempDir(), "linked")
		gitFixture(t, repo, "worktree", "add", "-q", "--detach", linked, base)
		detached := commitFile(t, linked, "secret.txt", "TOKEN_RT_DETACHED\n", "detached")

		// Detach main on its own commit too.
		gitFixture(t, repo, "checkout", "-q", "--detach", base)
		mainDetached := commitFile(t, repo, "main.txt", "TOKEN_RT_MAIN\n", "main detached")

		// Private ref in linked worktree must not leak through worktreeHeads.
		privateCommit := commitFile(t, linked, "priv.txt", "TOKEN_RT_PRIVATE\n", "private")
		gitFixture(t, linked, "update-ref", "refs/worktree/private", privateCommit)
		gitFixture(t, linked, "reset", "-q", "--hard", detached)

		// Pruned/empty worktree directory without reftable/ must be skipped cleanly.
		wtDir := filepath.Join(repo, ".git", "worktrees")
		require.NoError(t, os.MkdirAll(filepath.Join(wtDir, "removed"), 0700))

		// Unborn linked worktree must be skipped cleanly.
		unborn := filepath.Join(t.TempDir(), "unborn")
		gitFixture(t, repo, "worktree", "add", "-q", "--orphan", "-b", "unborn-branch", unborn)

		want := []gitobj.Hash{gitobj.NewHash(mainDetached), gitobj.NewHash(detached)}
		for _, path := range []string{repo, linked} {
			store, cleanup, err := (&Source{RepoPath: path}).open(t.Context())
			require.NoError(t, err)
			heads, err := store.worktreeHeads(t.Context())
			cleanup()
			require.NoError(t, err)
			require.ElementsMatch(t, want, heads, "path=%s", path)
		}
	})

	t.Run("bare-and-linked-detached", func(t *testing.T) {
		src := initRepo(t)
		base := commitFile(t, src, "file", "BASE\n", "base")
		bare := filepath.Join(t.TempDir(), "bare.git")
		gitFixture(t, src, "clone", "-q", "--bare", src, bare)
		linked := filepath.Join(t.TempDir(), "linked")
		gitFixture(t, bare, "worktree", "add", "-q", "--detach", linked, base)
		gitFixture(t, linked, "config", "user.name", "Coverage")
		gitFixture(t, linked, "config", "user.email", "coverage@example.test")
		detached := commitFile(t, linked, "secret.txt", "TOKEN_RT_BARE\n", "detached")

		store, cleanup, err := (&Source{RepoPath: bare}).open(t.Context())
		require.NoError(t, err)
		defer cleanup()
		heads, err := store.worktreeHeads(t.Context())
		require.NoError(t, err)
		require.ElementsMatch(t, []gitobj.Hash{gitobj.NewHash(base), gitobj.NewHash(detached)}, heads)
	})

	t.Run("symlinked-reftable-worktree-rejected", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation can require privileges on Windows")
		}
		repo := initRepo(t)
		base := commitFile(t, repo, "file", "BASE\n", "base")
		linked := filepath.Join(t.TempDir(), "linked")
		gitFixture(t, repo, "worktree", "add", "-q", "--detach", linked, base)

		rtPath := filepath.Join(repo, ".git", "worktrees", "linked", "reftable")
		outside := filepath.Join(t.TempDir(), "outside-rt")
		require.NoError(t, os.Rename(rtPath, outside))
		require.NoError(t, os.Symlink(outside, rtPath))

		store, cleanup, err := (&Source{RepoPath: repo}).open(t.Context())
		require.NoError(t, err)
		_, err = store.worktreeHeads(t.Context())
		cleanup()
		require.Error(t, err)
		require.ErrorContains(t, err, "escapes")
	})
}
