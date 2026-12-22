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
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/go-git/go-billy/v5"
	"github.com/stretchr/testify/require"
)

// useReftables makes git init and git clone create reftable repositories.
func useReftables(t *testing.T) {
	t.Helper()
	t.Setenv("GIT_DEFAULT_REF_FORMAT", "reftable")
	probe := initRepo(t)
	commitFile(t, probe, "file", "probe\n", "probe")
	if err := exec.Command("git", "-C", probe, "refs", "migrate", "--ref-format=files").Run(); err != nil {
		t.Skip("migrating reftables with reflogs requires Git 2.48")
	}
}

// The rest of the suite describes what a ref backend must do. Repeat the tests
// that depend on refs or reflogs but not on how the files backend stores them.
func TestReftableBackend(t *testing.T) {
	useReftables(t)
	for name, test := range map[string]func(*testing.T){
		"BranchMergeConfig":        TestBranchMergeConfig,
		"CommitParents":            TestCommitParents,
		"CommitParentsTagPeels":    TestCommitParentsTagPeels,
		"ExistingDashReference":    TestExistingDashReference,
		"ExternalStores":           TestExternalStores,
		"MatchesGitLog":            TestMatchesGitLog,
		"ObjectResourceCoverage":   TestObjectResourceCoverage,
		"PackedNotesInWorktree":    TestPackedNotesInWorktree,
		"ReflogRootsAndCountLimit": TestReflogRootsAndCountLimit,
		"ReflogsAndWorktrees":      TestReflogsAndWorktrees,
		"RemoteMetadata":           TestRemoteMetadataRepositoryLayouts,
		"ResolveRevision":          TestResolveRevisionAgainstGit,
		"RevisionRangeWithReflogs": TestRevisionRangeWithReflogs,
		"SHA256":                   TestSHA256,
		"Source":                   TestSource,
		"TagMessageAliases":        TestTagMessageAliasesPreserveRefFilters,
		"TagMessages":              TestTagMessages,
		"UnbornLooseArchive":       TestUnbornLooseArchive,
		"UnreachableBlobsAndNotes": TestUnreachableBlobsAndNotesWithoutGit,
		"WorktreePrivateRefs":      TestWorktreePrivateReferences,
	} {
		t.Run(name, test)
	}
}

// reftableFixture builds a stack of multi-block tables that shadow and delete
// each other's refs and log entries.
func reftableFixture(t *testing.T, objectFormat string) string {
	t.Helper()
	useReftables(t)
	t.Setenv("GIT_TEST_REFTABLE_AUTOCOMPACTION", "false")
	repo := t.TempDir()
	gitFixture(t, repo, "init", "-q", "-b", "main", "--object-format="+objectFormat)
	for key, value := range map[string]string{"user.name": "Ref Table", "user.email": "ref@example.test", "reftable.blockSize": "512", "maintenance.auto": "false"} {
		gitFixture(t, repo, "config", key, value)
	}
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
				r, cleanup, err := (&Source{RepoPath: repo}).open(t.Context())
				require.NoError(t, err)
				defer cleanup()
				iter, err := r.Storer.IterReferences()
				require.NoError(t, err)
				refs := make(map[string]string)
				for ref, err := iter.Next(); err == nil; ref, err = iter.Next() {
					refs[ref.Name().String()] = ref.Hash().String() + " " + ref.Target().String()
				}
				for _, name := range []string{"ORIG_HEAD", "FETCH_HEAD"} {
					ref, err := r.Storer.Reference(gitobj.ReferenceName(name))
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

type compactingFS struct {
	billy.Filesystem
	compact func()
}

func (f *compactingFS) Open(name string) (billy.File, error) {
	if compact := f.compact; compact != nil && strings.HasSuffix(name, ".ref") {
		f.compact = nil
		compact()
	}
	return f.Filesystem.Open(name)
}

func TestReftableDamage(t *testing.T) {
	repo := reftableFixture(t, "sha1")
	gitDir := filepath.Join(repo, ".git")
	stack, err := openReftables(t.Context(), storageFS(gitDir), "reftable", 20)
	require.NoError(t, err)
	want, err := stack.readRefs(t.Context())
	require.NoError(t, err)
	fs := &compactingFS{Filesystem: storageFS(gitDir), compact: func() { gitFixture(t, repo, "pack-refs", "--all") }}
	stack, err = openReftables(t.Context(), fs, "reftable", 20)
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
