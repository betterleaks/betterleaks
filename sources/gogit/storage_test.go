//nolint:exhaustruct // Fixtures specify only the fields relevant to each scenario.
package gogit

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/betterleaks/betterleaks/v2/internal/gitfs"
	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/betterleaks/betterleaks/v2/scm"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/stretchr/testify/require"
)

type blockedPackFile struct {
	reads   atomic.Int32
	release chan struct{}
	err     error
}

func (f *blockedPackFile) ReadAt([]byte, int64) (int, error) {
	f.reads.Add(1)
	<-f.release
	return 0, f.err
}

func (*blockedPackFile) Close() error { return nil }

func singleObjectTestIndex(t *testing.T, id gitobj.Hash, offset int64) *gitobj.Index {
	t.Helper()
	pack := gitobj.NewHash(strings.Repeat("c", 40))
	data := []byte{255, 't', 'O', 'c', 0, 0, 0, 2}
	for b := range 256 {
		var n uint32
		if int(id.Bytes()[0]) <= b {
			n = 1
		}
		data = binary.BigEndian.AppendUint32(data, n)
	}
	data = append(data, id.Bytes()...)
	data = binary.BigEndian.AppendUint32(data, 0)
	data = binary.BigEndian.AppendUint32(data, uint32(offset))
	data = append(data, pack.Bytes()...)
	data = append(data, make([]byte, 20)...)
	idx, err := gitobj.OpenIndex(t.Context(), packBytes{bytes.NewReader(data)}, pack)
	require.NoError(t, err)
	t.Cleanup(func() { _ = idx.Close() })
	return idx
}

func TestConcurrentObjectReadSharesErrorAndRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		id := gitobj.NewHash(strings.Repeat("a", 40))
		pf := &blockedPackFile{release: make(chan struct{}), err: errors.New("read failed")}
		pack := &objectPack{idx: 0, index: singleObjectTestIndex(t, id, 12), file: pf, end: 1024, hashSize: 20}
		store := &objectStorage{packs: []*objectPack{pack}, objects: newObjectCache(1), ctx: t.Context(), limit: 1024}
		results := make(chan error, 8)
		for range cap(results) {
			go func() {
				_, err := store.read(id)
				results <- err
			}()
		}
		synctest.Wait() // All callers are waiting on the pack read or the shared load.
		close(pf.release)
		for range cap(results) {
			require.ErrorIs(t, <-results, pf.err)
		}
		require.EqualValues(t, 1, pf.reads.Load())
		_, err := store.read(id)
		require.ErrorIs(t, err, pf.err)
		require.EqualValues(t, 2, pf.reads.Load())
	})
}

func TestWorktreePrivateReferences(t *testing.T) {
	for _, namespace := range []string{"worktree", "bisect", "rewritten"} {
		t.Run(namespace, func(t *testing.T) {
			repo := initRepo(t)
			base := commitFile(t, repo, "file", "TOKEN_BASE\n", "base")
			local := commitFile(t, repo, "file", "TOKEN_LOCAL\n", "local")
			gitFixture(t, repo, "reset", "--hard", base)
			shared := commitFile(t, repo, "file", "TOKEN_MAIN\n", "main")
			gitFixture(t, repo, "reset", "--hard", base)
			linked := filepath.Join(t.TempDir(), "linked")
			gitFixture(t, repo, "worktree", "add", "-qb", "linked", linked)
			require.False(t, worktreeRef("refs/"+namespace), "only refs inside the namespace are private")
			name := "refs/" + namespace + "/private"
			gitFixture(t, repo, "update-ref", name, shared)
			gitFixture(t, repo, "update-ref", name+"-main", shared)
			gitFixture(t, linked, "update-ref", name, local)
			require.Equal(t, map[string]string{"TOKEN_BASE\n": "file:1", "TOKEN_LOCAL\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: linked})))
			require.Equal(t, map[string]string{"TOKEN_BASE\n": "file:1", "TOKEN_MAIN\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo})))
		})
	}
}

func TestReferenceDisappearsDuringEnumeration(t *testing.T) {
	repo := initRepo(t)
	id := commitFile(t, repo, "file", "TOKEN_REMAINING_REF\n", "initial")
	gitFixture(t, repo, "update-ref", "refs/heads/removed", id)
	s, close, err := (&Source{RepoPath: repo}).open(t.Context())
	require.NoError(t, err)
	defer close()
	remove := filepath.Join(repo, ".git", "refs", "heads", "removed")
	err = s.readRefsWith(func(name string) ([]os.FileInfo, error) {
		entries, err := s.readRefDir(name)
		if name == "refs/heads" && remove != "" {
			if rmErr := os.Remove(remove); rmErr != nil {
				return nil, rmErr
			}
			remove = ""
		}
		return entries, err
	})
	require.NoError(t, err)
	require.NotNil(t, s.refs[gitobj.HEAD])
	require.NotNil(t, s.refs[gitobj.ReferenceName("refs/heads/"+gitFixture(t, repo, "branch", "--show-current"))])
	require.NotContains(t, s.refs, gitobj.ReferenceName("refs/heads/removed"))
}

func TestDefaultScanIgnoresReferenceLocks(t *testing.T) {
	for _, packed := range []bool{false, true} {
		t.Run(fmt.Sprintf("packed=%v", packed), func(t *testing.T) {
			repo := initRepo(t)
			base := commitFile(t, repo, "file", "TOKEN_PUBLISHED\n", "published")
			unpublished := commitFile(t, repo, "file", "TOKEN_UNPUBLISHED\n", "pending update")
			gitFixture(t, repo, "reset", "--hard", base)
			if packed {
				gitFixture(t, repo, "pack-refs", "--all")
			}
			heads := filepath.Join(repo, ".git", "refs", "heads")
			require.NoError(t, os.MkdirAll(filepath.Join(heads, "namespace.lock"), 0700))
			require.NoError(t, os.WriteFile(filepath.Join(heads, "namespace.lock", "pending"), []byte(unpublished+"\n"), 0600))
			for _, value := range []string{"", "in progress", unpublished + "\n"} {
				require.NoError(t, os.WriteFile(filepath.Join(heads, "main.lock"), []byte(value), 0600))
				require.Equal(t, map[string]string{"TOKEN_PUBLISHED\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo})))
			}
			// Filtering temporary files must not hide a genuinely broken ref.
			require.NoError(t, os.WriteFile(filepath.Join(heads, "broken"), []byte("not a hash"), 0600))
			require.Error(t, (&Source{RepoPath: repo}).Fragments(t.Context(), func(_ sources.Fragment, err error) error { return err }))
		})
	}
}

func TestAlternateObjectDirectories(t *testing.T) {
	for _, packed := range []bool{false, true} {
		repo := initRepo(t)
		commitFile(t, repo, "file", "TOKEN_ALTERNATE\n", "initial")
		if packed {
			gitFixture(t, repo, "repack", "-adq")
		}
		// Keep both alternates inside the repository, including a cycle and a
		// directory whose name is not objects. No external-object opt-in needed.
		pool := filepath.Join(repo, "pool")
		require.NoError(t, os.Rename(filepath.Join(repo, ".git", "objects"), pool))
		bridge := filepath.Join(repo, "bridge")
		require.NoError(t, os.MkdirAll(filepath.Join(bridge, "info"), 0700))
		require.NoError(t, os.MkdirAll(filepath.Join(repo, ".git", "objects", "info"), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(repo, ".git", "objects", "info", "alternates"), []byte(bridge+"\n"), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(bridge, "info", "alternates"), []byte(pool+"\n"), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(pool, "info", "alternates"), []byte(bridge+"\n"), 0600))
		require.Equal(t, map[string]string{"TOKEN_ALTERNATE\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo})))
		// Nested alternates must pass the same confinement check as direct ones.
		external := filepath.Join(t.TempDir(), "elsewhere")
		require.NoError(t, os.Mkdir(external, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(bridge, "info", "alternates"), []byte(external+"\n"), 0600))
		_, _, err := (&Source{RepoPath: repo}).open(t.Context())
		require.ErrorIs(t, err, ErrExternalStore)
	}
}

func TestObjectDirectoriesFromEnv(t *testing.T) {
	// Git names receive-pack quarantine objects through GIT_OBJECT_DIRECTORY
	// and GIT_ALTERNATE_OBJECT_DIRECTORIES. Both are prefixes of the on-disk
	// objects/info/alternates list and must be visible to the scanner.
	t.Run("object-directory", func(t *testing.T) {
		repo := initRepo(t)
		commitFile(t, repo, "file", "TOKEN_QUARANTINE\n", "initial")
		quarantine := filepath.Join(t.TempDir(), "quarantine")
		require.NoError(t, os.Rename(filepath.Join(repo, ".git", "objects"), quarantine))
		require.NoError(t, os.MkdirAll(filepath.Join(repo, ".git", "objects", "info"), 0700))
		t.Setenv("GIT_OBJECT_DIRECTORY", quarantine)
		require.Equal(t, map[string]string{"TOKEN_QUARANTINE\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo, AllowExternalObjects: true})))
	})
	t.Run("alternate-list", func(t *testing.T) {
		repo := initRepo(t)
		commitFile(t, repo, "file", "TOKEN_ALTERNATE_ENV\n", "initial")
		pool := filepath.Join(t.TempDir(), "pool")
		require.NoError(t, os.Rename(filepath.Join(repo, ".git", "objects"), pool))
		require.NoError(t, os.MkdirAll(filepath.Join(repo, ".git", "objects", "info"), 0700))
		t.Setenv("GIT_ALTERNATE_OBJECT_DIRECTORIES", pool)
		require.Equal(t, map[string]string{"TOKEN_ALTERNATE_ENV\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo, AllowExternalObjects: true})))
	})
	t.Run("confinement", func(t *testing.T) {
		repo := initRepo(t)
		commitFile(t, repo, "file", "TOKEN_CONFINE\n", "initial")
		external := filepath.Join(t.TempDir(), "objects")
		require.NoError(t, os.Rename(filepath.Join(repo, ".git", "objects"), external))
		require.NoError(t, os.MkdirAll(filepath.Join(repo, ".git", "objects", "info"), 0700))
		t.Setenv("GIT_OBJECT_DIRECTORY", external)
		_, _, err := (&Source{RepoPath: repo}).open(t.Context())
		require.ErrorIs(t, err, ErrExternalStore)
		require.Equal(t, map[string]string{"TOKEN_CONFINE\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo, AllowExternalObjects: true})))
	})
	t.Run("relative-internal", func(t *testing.T) {
		// A relative GIT_OBJECT_DIRECTORY resolves against the working
		// directory. When it names a directory inside the repository it is
		// internal storage and needs no external-objects opt-in.
		repo := initRepo(t)
		commitFile(t, repo, "file", "TOKEN_RELATIVE\n", "initial")
		pool := filepath.Join(repo, ".git", "pool")
		require.NoError(t, os.Rename(filepath.Join(repo, ".git", "objects"), pool))
		require.NoError(t, os.MkdirAll(filepath.Join(repo, ".git", "objects", "info"), 0700))
		t.Chdir(repo)
		t.Setenv("GIT_OBJECT_DIRECTORY", filepath.Join(".git", "pool"))
		require.Equal(t, map[string]string{"TOKEN_RELATIVE\n": "file:1"},
			textOccurrences(collect(t, &Source{RepoPath: repo})))
	})
}

func TestMissingConfig(t *testing.T) {
	repo := initRepo(t)
	commitFile(t, repo, "file", "TOKEN_NO_CONFIG\n", "initial")
	require.NoError(t, os.Remove(filepath.Join(repo, ".git", "config")))
	require.Equal(t, map[string]string{"TOKEN_NO_CONFIG\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo})))
}

func TestBranchMergeConfig(t *testing.T) {
	for _, worktree := range []bool{false, true} {
		t.Run(fmt.Sprintf("worktree=%v", worktree), func(t *testing.T) {
			repo := initRepo(t)
			commitFile(t, repo, "file", "TOKEN_REVIEW_BRANCH\n", "initial")
			gitFixture(t, repo, "remote", "add", "origin", "https://github.com/example/origin")
			gitFixture(t, repo, "remote", "add", "review", "https://github.com/example/review")
			configPath := filepath.Join(repo, ".git", "config")
			if worktree {
				gitFixture(t, repo, "config", "extensions.worktreeConfig", "true")
				linked := filepath.Join(t.TempDir(), "linked")
				gitFixture(t, repo, "worktree", "add", "-qb", "linked", linked)
				repo = linked
				configPath = gitFixture(t, repo, "rev-parse", "--git-path", "config.worktree")
			}
			branch := gitFixture(t, repo, "branch", "--show-current")
			args := []string{"config"}
			if worktree {
				args = append(args, "--worktree")
			}
			gitFixture(t, repo, append(args, "branch."+branch+".remote", "review")...)
			// An unrelated local branch must not prevent a scan either.
			gitFixture(t, repo, append(args, "branch.inactive.merge", "refs/pull/84/head")...)
			for _, merge := range []string{"", "refs/heads/main", "refs/pull/83/head", "refs/merge-requests/83/head", "refs/changes/83/12383/1", "refs/tags/v1", "main"} {
				t.Run(merge, func(t *testing.T) {
					gitFixture(t, repo, append(args, "branch."+branch+".merge", merge)...)
					before, err := os.ReadFile(configPath)
					require.NoError(t, err)
					s := &Source{RepoPath: repo}
					store, close, err := s.open(t.Context())
					require.NoError(t, err)
					defer close()
					cfg := store.Config()
					require.Equal(t, merge, cfg.Branches[branch].Merge.String())
					require.Equal(t, "refs/pull/84/head", cfg.Branches["inactive"].Merge.String())
					platform, remote := s.resolveRemote(store)
					require.Equal(t, scm.GitHubPlatform, platform)
					require.Equal(t, "https://github.com/example/review", remote)
					require.Equal(t, map[string]string{"TOKEN_REVIEW_BRANCH\n": "file:1"}, textOccurrences(collect(t, s)))
					after, err := os.ReadFile(configPath)
					require.NoError(t, err)
					require.Equal(t, before, after, "scanning must not rewrite repository config")
				})
			}
		})
	}
}

func TestLooseObjectValidation(t *testing.T) {
	s := &objectStorage{ctx: t.Context(), limit: 1024}
	for _, raw := range []string{"blob 3\x00abc", "blob 3\x00ab", "blob 3\x00abcd", "blob -1\x00", "blob 1025\x00", "blob 0000000000000000000000000000000000000000000000000000000000001x", "bogus 0\x00"} {
		var compressed bytes.Buffer
		w := zlib.NewWriter(&compressed)
		_, err := w.Write([]byte(raw))
		require.NoError(t, err)
		require.NoError(t, w.Close())
		obj, err := s.decodeLoose(&compressed, gitobj.ZeroHash)
		if raw == "blob 3\x00abc" {
			require.NoError(t, err)
			require.Equal(t, "abc", obj.raw)
		} else {
			require.Error(t, err, strings.ReplaceAll(raw, "\x00", "<NUL>"))
		}
	}
}

func TestExistingDashReference(t *testing.T) {
	repo := initRepo(t)
	id := commitFile(t, repo, "file", "TOKEN_DASH_REF\n", "initial")
	gitFixture(t, repo, "update-ref", "refs/heads/-r", id)
	gitFixture(t, repo, "symbolic-ref", "HEAD", "refs/heads/-r")
	for _, packed := range []bool{false, true} {
		if packed {
			gitFixture(t, repo, "pack-refs", "--all")
		}
		require.Equal(t, map[string]string{"TOKEN_DASH_REF\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo})))
	}
}

func TestRepositoryExtensions(t *testing.T) {
	repo := initRepo(t)
	for _, tc := range []struct {
		version, extensions string
		valid               bool
	}{
		{"0", "", true}, {"1", "", true}, {"2", "", false},
		{"01", "", true}, {"1", "objectFormat = SHA1", true},
		{"1", "objectFormat = sha256", true}, {"0", "objectFormat = sha256", false},
		{"1", "objectFormat = unknown", false}, {"1", "refStorage = reftable", true},
		{"0", "refStorage = reftable", false}, {"1", "refStorage = files", true},
		{"1", "refStorage = reftable:///elsewhere", false},
		{"1", "preciousObjects = true", true}, {"1", "preciousObjects = false", true},
		{"1", "preciousObjects = invalid", false}, {"0", "preciousObjects = true", true},
		{"0", "preciousObjects = false", true}, {"0", "preciousObjects = invalid", false},
		{"0", "noop = anything", true},
		{"1", "noop-v1 = anything", true}, {"0", "noop-v1 = anything", false},
		{"0", "worktreeConfig = true", true}, {"1", "relativeWorktrees = true", true},
		{"0", "worktreeConfig = 1", true}, {"0", "worktreeConfig = invalid", false},
		{"0", "relativeWorktrees = true", false}, {"1", "unknown = true", false},
		{"0", "partialClone = origin", true}, {"1", "partialClone = origin", true},
		{"1", "partialClone = ", true},
	} {
		raw := fmt.Sprintf("[core]\nrepositoryFormatVersion = %s\n[extensions]\n%s\n", tc.version, tc.extensions)
		require.NoError(t, os.WriteFile(filepath.Join(repo, ".git", "config"), []byte(raw), 0600))
		_, close, err := (&Source{RepoPath: repo}).open(t.Context())
		if tc.valid {
			require.NoError(t, err, raw)
			close()
		} else {
			require.Error(t, err, raw)
		}
	}
}

func TestPartialClone(t *testing.T) {
	discard := func(_ sources.Fragment, err error) error { return err }

	src := initRepo(t)
	gitFixture(t, src, "config", "uploadpack.allowfilter", "true")
	commitFile(t, src, "README.md", "readme\n", "init")
	commitFile(t, src, "secret.txt", "TOKEN_HISTORICAL\n", "add secret")
	gitFixture(t, src, "rm", "-q", "secret.txt")
	gitFixture(t, src, "commit", "-qm", "remove secret")

	t.Run("blob-none", func(t *testing.T) {
		partial := filepath.Join(t.TempDir(), "partial")
		gitFixture(t, src, "clone", "-q", "--filter=blob:none", fileURL(src), partial)

		err := (&Source{RepoPath: partial}).Fragments(t.Context(), discard)
		require.ErrorIs(t, err, ErrPartialClone)
		require.ErrorIs(t, err, gitobj.ErrObjectNotFound)

		err = (&Source{RepoPath: partial, Include: []string{"unreachable-objects"}, Exclude: []string{"history"}}).Fragments(t.Context(), discard)
		require.ErrorIs(t, err, ErrPartialClone)
		require.ErrorIs(t, err, gitobj.ErrObjectNotFound)

		// Commits exist locally in a blobless clone, so commit-message scans succeed.
		messages := collect(t, &Source{RepoPath: partial, Include: []string{"commit-messages"}, Exclude: []string{"history"}})
		require.NotEmpty(t, messages)

		// A nonexistent full SHA passed to Revision is not mislabeled as a partial-clone error.
		err = (&Source{RepoPath: partial, Revision: strings.Repeat("0", 40)}).Fragments(t.Context(), discard)
		require.ErrorIs(t, err, gitobj.ErrObjectNotFound)
		require.NotErrorIs(t, err, ErrPartialClone)

		// A nonexistent full SHA passed to Commits is not mislabeled as a partial-clone error.
		err = (&Source{RepoPath: partial, Commits: []string{strings.Repeat("0", 40)}}).Fragments(t.Context(), discard)
		require.ErrorIs(t, err, gitobj.ErrObjectNotFound)
		require.NotErrorIs(t, err, ErrPartialClone)

		// A range whose blobs exist locally succeeds without fetching historical blobs.
		gitFixture(t, partial, "config", "user.name", "Partial Test")
		gitFixture(t, partial, "config", "user.email", "partial@example.test")
		commitFile(t, partial, "local.txt", "TOKEN_LOCAL\n", "local commit")
		local := textOccurrences(collect(t, &Source{RepoPath: partial, Revision: "HEAD~1..HEAD"}))
		require.Equal(t, map[string]string{"TOKEN_LOCAL\n": "local.txt:1"}, local)

		// Refetching keeps promisor config in place, yet full history scanning succeeds.
		gitFixture(t, partial, "fetch", "-q", "--refetch", "--no-filter")
		require.Equal(t, "true", gitFixture(t, partial, "config", "remote.origin.promisor"))
		all := textOccurrences(collect(t, &Source{RepoPath: partial}))
		require.Equal(t, "secret.txt:1", all["TOKEN_HISTORICAL\n"])
		require.Equal(t, "local.txt:1", all["TOKEN_LOCAL\n"])
	})

	t.Run("tree-0", func(t *testing.T) {
		partial := filepath.Join(t.TempDir(), "partial")
		gitFixture(t, src, "clone", "-q", "--filter=tree:0", fileURL(src), partial)
		err := (&Source{RepoPath: partial}).Fragments(t.Context(), discard)
		require.ErrorIs(t, err, ErrPartialClone)
		require.ErrorIs(t, err, gitobj.ErrObjectNotFound)
	})

	t.Run("extensions-partialClone", func(t *testing.T) {
		repo := initRepo(t)
		commitFile(t, repo, "secret.txt", "TOKEN_EXT\n", "add")
		blob := gitFixture(t, repo, "rev-parse", "HEAD:secret.txt")
		gitFixture(t, repo, "config", "core.repositoryFormatVersion", "1")
		gitFixture(t, repo, "config", "extensions.partialClone", "origin")

		require.Equal(t, map[string]string{"TOKEN_EXT\n": "secret.txt:1"}, textOccurrences(collect(t, &Source{RepoPath: repo})))

		require.NoError(t, os.Remove(filepath.Join(repo, ".git", "objects", blob[:2], blob[2:])))
		err := (&Source{RepoPath: repo}).Fragments(t.Context(), discard)
		require.ErrorIs(t, err, ErrPartialClone)
		require.ErrorIs(t, err, gitobj.ErrObjectNotFound)
	})

	t.Run("promisor-pack-marker", func(t *testing.T) {
		partial := filepath.Join(t.TempDir(), "partial")
		gitFixture(t, src, "clone", "-q", "--filter=blob:none", fileURL(src), partial)
		require.NoError(t, os.Remove(filepath.Join(partial, ".git", "config")))
		err := (&Source{RepoPath: partial}).Fragments(t.Context(), discard)
		require.ErrorIs(t, err, ErrPartialClone)
		require.ErrorIs(t, err, gitobj.ErrObjectNotFound)
	})

	t.Run("non-partial-missing-object", func(t *testing.T) {
		repo := initRepo(t)
		commitFile(t, repo, "secret.txt", "TOKEN_MISSING\n", "add")
		blob := gitFixture(t, repo, "rev-parse", "HEAD:secret.txt")
		require.NoError(t, os.Remove(filepath.Join(repo, ".git", "objects", blob[:2], blob[2:])))

		err := (&Source{RepoPath: repo}).Fragments(t.Context(), discard)
		require.ErrorIs(t, err, gitobj.ErrObjectNotFound)
		require.NotErrorIs(t, err, ErrPartialClone)
	})
}

func TestWorktreeConfigOverlay(t *testing.T) {
	repo := initRepo(t)
	commitFile(t, repo, "file", "TOKEN_WORKTREE_CONFIG\n", "initial")
	gitFixture(t, repo, "remote", "add", "origin", "https://github.com/example/shared")
	gitFixture(t, repo, "remote", "add", "keep", "https://github.com/example/keep")
	gitFixture(t, repo, "config", "extensions.worktreeConfig", "true")
	linked := filepath.Join(t.TempDir(), "linked")
	gitFixture(t, repo, "worktree", "add", "-qb", "linked", linked)
	gitFixture(t, linked, "config", "--worktree", "remote.origin.url", "https://gitlab.com/example/linked")
	gitFixture(t, linked, "config", "--worktree", "branch.linked.remote", "origin")
	for _, tc := range []struct {
		value   string
		enabled bool
	}{
		{"true", true}, {"TRUE", true}, {"1", true}, {"yes", true}, {"on", true}, {"-2", true},
		{"false", false}, {"0", false}, {"no", false}, {"off", false},
	} {
		t.Run(tc.value, func(t *testing.T) {
			gitFixture(t, repo, "config", "extensions.worktreeConfig", tc.value)
			for _, path := range []string{repo, linked} {
				store, close, err := (&Source{RepoPath: path}).open(t.Context())
				require.NoError(t, err)
				cfg := store.Config()
				want := "https://github.com/example/shared"
				if path == linked && tc.enabled {
					want = "https://gitlab.com/example/linked"
					require.Equal(t, "origin", cfg.Branches["linked"].Remote)
				}
				require.Equal(t, []string{want}, cfg.Remotes["origin"].URLs)
				require.Equal(t, []string{"https://github.com/example/keep"}, cfg.Remotes["keep"].URLs)
				close()
			}
		})
	}
}

func TestWorktreeConfigPreservesSharedSettings(t *testing.T) {
	for _, linked := range []bool{false, true} {
		for _, overlay := range []string{"fetch", "url", "description"} {
			t.Run(fmt.Sprintf("linked=%v/%s", linked, overlay), func(t *testing.T) {
				repo := initRepo(t)
				commitFile(t, repo, "file", "TOKEN_CONFIG\n", "initial")
				gitFixture(t, repo, "remote", "add", "origin", "https://github.com/example/shared")
				gitFixture(t, repo, "remote", "add", "review", "https://github.com/example/review")
				gitFixture(t, repo, "config", "extensions.worktreeConfig", "true")
				gitFixture(t, repo, "config", "url.https://github.com/.insteadOf", "gh:")
				path := repo
				if linked {
					path = filepath.Join(t.TempDir(), "linked")
					gitFixture(t, repo, "worktree", "add", "-qb", "linked", path)
				}
				branch := gitFixture(t, path, "branch", "--show-current")
				gitFixture(t, repo, "config", "branch."+branch+".remote", "review")
				gitFixture(t, repo, "config", "branch."+branch+".merge", "refs/heads/main")
				want := "https://github.com/example/shared"
				switch overlay {
				case "fetch":
					gitFixture(t, path, "config", "--worktree", "remote.origin.fetch", "+refs/heads/topic:refs/remotes/origin/topic")
					gitFixture(t, path, "config", "--worktree", "--add", "remote.origin.fetch", "+refs/tags/*:refs/tags/*")
				case "url":
					gitFixture(t, path, "config", "--worktree", "remote.origin.url", "gh:example/worktree")
					gitFixture(t, path, "config", "--worktree", "--add", "remote.origin.url", "gh:example/mirror")
					want = "https://github.com/example/worktree"
				case "description":
					gitFixture(t, path, "config", "--worktree", "branch."+branch+".description", "worktree description")
				}
				s := &Source{RepoPath: path}
				store, close, err := s.open(t.Context())
				require.NoError(t, err)
				defer close()
				cfg := store.Config()
				require.NotEmpty(t, cfg.Remotes["origin"].URLs)
				require.Equal(t, want, cfg.Remotes["origin"].URLs[0])
				require.Equal(t, "review", cfg.Branches[branch].Remote)
				require.Equal(t, "refs/heads/main", cfg.Branches[branch].Merge.String())
				_, remote := s.resolveRemote(store)
				require.Equal(t, "https://github.com/example/review", remote)
				if overlay == "url" {
					require.Equal(t, []string{want, "https://github.com/example/mirror"}, cfg.Remotes["origin"].URLs)
					require.Len(t, cfg.Remotes["origin"].Fetch, 1, "overlay URL must preserve shared fetch settings")
				}
				if overlay == "fetch" {
					require.Len(t, cfg.Remotes["origin"].Fetch, 2, "all values of the overriding setting must be retained")
				}
			})
		}
	}
}

func TestSymlinkedObjectsDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation can require privileges on Windows")
	}

	t.Run("external-rejected-by-default-and-allowed-with-flag", func(t *testing.T) {
		for _, packed := range []bool{false, true} {
			t.Run(fmt.Sprintf("packed=%v", packed), func(t *testing.T) {
				repo := initRepo(t)
				commitFile(t, repo, "secret.txt", "TOKEN_SYMLINK_OBJECTS\n", "initial")
				if packed {
					gitFixture(t, repo, "repack", "-adq")
				}
				external := filepath.Join(t.TempDir(), "project-objects")
				objectsPath := filepath.Join(repo, ".git", "objects")
				require.NoError(t, os.Rename(objectsPath, external))
				require.NoError(t, os.Symlink(external, objectsPath))

				t.Setenv("PATH", t.TempDir())
				_, _, err := (&Source{RepoPath: repo}).open(t.Context())
				require.ErrorIs(t, err, ErrExternalStore)

				got := textOccurrences(collect(t, &Source{RepoPath: repo, AllowExternalObjects: true}))
				require.Equal(t, map[string]string{"TOKEN_SYMLINK_OBJECTS\n": "secret.txt:1"}, got)
			})
		}
	})

	t.Run("internal-symlink-allowed-without-flag", func(t *testing.T) {
		repo := initRepo(t)
		commitFile(t, repo, "secret.txt", "TOKEN_INTERNAL_LINK\n", "initial")
		internal := filepath.Join(repo, "shared-objects")
		objectsPath := filepath.Join(repo, ".git", "objects")
		require.NoError(t, os.Rename(objectsPath, internal))
		require.NoError(t, os.Symlink(internal, objectsPath))

		t.Setenv("PATH", t.TempDir())
		got := textOccurrences(collect(t, &Source{RepoPath: repo}))
		require.Equal(t, map[string]string{"TOKEN_INTERNAL_LINK\n": "secret.txt:1"}, got)
	})

	t.Run("escape-inside-external-objects-still-rejected", func(t *testing.T) {
		for _, kind := range []string{"loose", "pack", "alternates"} {
			t.Run(kind, func(t *testing.T) {
				repo := initRepo(t)
				commitFile(t, repo, "secret.txt", "TOKEN_NESTED_ESCAPE\n", "initial")
				if kind == "pack" {
					gitFixture(t, repo, "repack", "-adq")
				}
				external := filepath.Join(t.TempDir(), "project-objects")
				objectsPath := filepath.Join(repo, ".git", "objects")
				require.NoError(t, os.Rename(objectsPath, external))
				require.NoError(t, os.Symlink(external, objectsPath))

				outside := filepath.Join(t.TempDir(), "escaped")
				var target string
				switch kind {
				case "loose":
					blob := gitFixture(t, repo, "rev-parse", "HEAD:secret.txt")
					target = filepath.Join(external, blob[:2], blob[2:])
					require.NoError(t, os.Rename(target, outside))
				case "pack":
					packs, err := filepath.Glob(filepath.Join(external, "pack", "*.pack"))
					require.NoError(t, err)
					require.Len(t, packs, 1)
					target = packs[0]
					require.NoError(t, os.Rename(target, outside))
				case "alternates":
					require.NoError(t, os.MkdirAll(filepath.Join(external, "info"), 0700))
					require.NoError(t, os.WriteFile(outside, []byte(external+"\n"), 0600))
					target = filepath.Join(external, "info", "alternates")
				}
				require.NoError(t, os.Symlink(outside, target))

				t.Setenv("PATH", t.TempDir())
				err := (&Source{RepoPath: repo, AllowExternalObjects: true}).Fragments(t.Context(), func(f sources.Fragment, err error) error {
					require.Empty(t, f.Raw, "escaped file inside external objects dir must not be read")
					return err
				})
				require.Error(t, err)
			})
		}
	})

	t.Run("non-directory-and-broken-targets-rejected", func(t *testing.T) {
		makeLinked := func(t *testing.T, target string) string {
			t.Helper()
			repo := initRepo(t)
			commitFile(t, repo, "secret.txt", "TOKEN_BAD_TARGET\n", "initial")
			objectsPath := filepath.Join(repo, ".git", "objects")
			require.NoError(t, os.RemoveAll(objectsPath))
			require.NoError(t, os.Symlink(target, objectsPath))
			return repo
		}

		// Regular file target.
		regFile := filepath.Join(t.TempDir(), "regular")
		require.NoError(t, os.WriteFile(regFile, []byte("not a dir"), 0600))
		repoFile := makeLinked(t, regFile)
		_, _, err := (&Source{RepoPath: repoFile, AllowExternalObjects: true}).open(t.Context())
		require.ErrorContains(t, err, "not a directory")

		// Broken / dangling symlink target.
		repoBroken := makeLinked(t, filepath.Join(t.TempDir(), "does-not-exist"))
		_, _, err = (&Source{RepoPath: repoBroken, AllowExternalObjects: true}).open(t.Context())
		require.ErrorIs(t, err, os.ErrNotExist)

		// FIFO target.
		if mkfifo, err := exec.LookPath("mkfifo"); err == nil {
			fifo := filepath.Join(t.TempDir(), "pipe")
			out, err := exec.Command(mkfifo, fifo).CombinedOutput()
			require.NoError(t, err, "%s", out)
			repoFIFO := makeLinked(t, fifo)
			_, _, err = (&Source{RepoPath: repoFIFO, AllowExternalObjects: true}).open(t.Context())
			require.ErrorContains(t, err, "not a directory")
		}
	})

	t.Run("alternate-cycle-back-to-primary-objects", func(t *testing.T) {
		repo := initRepo(t)
		commitFile(t, repo, "secret.txt", "TOKEN_CYCLE\n", "initial")
		objectsPath := filepath.Join(repo, ".git", "objects")
		require.NoError(t, os.MkdirAll(filepath.Join(objectsPath, "info"), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(objectsPath, "info", "alternates"), []byte(objectsPath+"\n"), 0600))

		store, cleanup, err := (&Source{RepoPath: repo}).open(t.Context())
		require.NoError(t, err)
		defer cleanup()
		require.Len(t, store.objectStores, 1, "canonical seen map must deduplicate self-referencing primary objects")
	})
}

func TestWorktreeHeadsFilesBackend(t *testing.T) {
	t.Run("main-and-linked-detached", func(t *testing.T) {
		repo := initRepo(t)
		base := commitFile(t, repo, "file", "BASE\n", "base")
		linked := filepath.Join(t.TempDir(), "linked")
		gitFixture(t, repo, "worktree", "add", "-q", "--detach", linked, base)
		detached := commitFile(t, linked, "secret.txt", "TOKEN_LINKED_DETACHED\n", "linked detached")

		// Detach main on its own commit too.
		gitFixture(t, repo, "checkout", "-q", "--detach", base)
		mainDetached := commitFile(t, repo, "main.txt", "TOKEN_MAIN_DETACHED\n", "main detached")

		// Create a private worktree ref in linked that must NOT appear in worktreeHeads.
		privateCommit := commitFile(t, linked, "priv.txt", "TOKEN_PRIVATE\n", "private")
		gitFixture(t, linked, "update-ref", "refs/worktree/private", privateCommit)
		gitFixture(t, linked, "reset", "-q", "--hard", detached)

		// Pruned/empty worktree dir, dotfile, and .lock must be skipped cleanly.
		wtDir := filepath.Join(repo, ".git", "worktrees")
		require.NoError(t, os.MkdirAll(filepath.Join(wtDir, "empty"), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(wtDir, ".hidden"), []byte("ignored"), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(wtDir, "pending.lock"), []byte("ignored"), 0600))

		// Unborn symbolic HEAD worktree must be skipped cleanly.
		require.NoError(t, os.MkdirAll(filepath.Join(wtDir, "unborn"), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(wtDir, "unborn", "HEAD"), []byte("ref: refs/heads/does-not-exist\n"), 0600))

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
		detached := commitFile(t, linked, "secret.txt", "TOKEN_BARE_LINKED\n", "detached")

		store, cleanup, err := (&Source{RepoPath: bare}).open(t.Context())
		require.NoError(t, err)
		defer cleanup()
		heads, err := store.worktreeHeads(t.Context())
		require.NoError(t, err)
		require.ElementsMatch(t, []gitobj.Hash{gitobj.NewHash(base), gitobj.NewHash(detached)}, heads)
	})

	t.Run("unreadable-linked-head-warns-and-skips-while-external-symlinks-fail", func(t *testing.T) {
		repo := initRepo(t)
		base := commitFile(t, repo, "file", "TOKEN_BASE\n", "base")
		wtDir := filepath.Join(repo, ".git", "worktrees")
		// Malformed, empty, directory-as-HEAD, symlink-loop, or unreadable (EACCES)
		// linked worktree HEADs must warn and skip without aborting the default scan.
		for _, tc := range []struct{ name, body string }{
			{"bad", "not-a-valid-ref\n"},
			{"empty", ""},
		} {
			require.NoError(t, os.MkdirAll(filepath.Join(wtDir, tc.name), 0700))
			require.NoError(t, os.WriteFile(filepath.Join(wtDir, tc.name, "HEAD"), []byte(tc.body), 0600))
		}
		require.NoError(t, os.MkdirAll(filepath.Join(wtDir, "dirhead", "HEAD"), 0700))
		expectedSkips := int64(3)
		if runtime.GOOS != "windows" {
			require.NoError(t, os.MkdirAll(filepath.Join(wtDir, "loophead"), 0700))
			require.NoError(t, os.Symlink("HEAD", filepath.Join(wtDir, "loophead", "HEAD")))
			expectedSkips++
			if os.Geteuid() != 0 {
				require.NoError(t, os.MkdirAll(filepath.Join(wtDir, "noperm"), 0700))
				noPermHead := filepath.Join(wtDir, "noperm", "HEAD")
				require.NoError(t, os.WriteFile(noPermHead, []byte(base+"\n"), 0600))
				require.NoError(t, os.Chmod(noPermHead, 0))
				t.Cleanup(func() { _ = os.Chmod(noPermHead, 0600) })
				expectedSkips++
			}
		}
		// Stray non-directory files in worktrees/ (e.g. desktop.ini) must be skipped.
		require.NoError(t, os.WriteFile(filepath.Join(wtDir, "desktop.ini"), []byte("[.ShellClassInfo]\n"), 0600))

		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
		metaCtx, meta := sources.WithMetadata(t.Context())
		var got []string
		err := (&Source{RepoPath: repo, Logger: logger}).Fragments(metaCtx, func(f sources.Fragment, err error) error {
			require.NoError(t, err)
			got = append(got, f.Raw)
			return nil
		})
		require.NoError(t, err)
		require.Contains(t, got, "TOKEN_BASE\n")
		require.Contains(t, logs.String(), "skipped unreadable linked worktree")
		require.Equal(t, expectedSkips, meta()["git.skipped_content"])

		if runtime.GOOS == "windows" {
			return
		}
		// A FIFO at a linked worktree HEAD must still fail immediately without blocking.
		if mkfifo, err := exec.LookPath("mkfifo"); err == nil {
			fifoWT := filepath.Join(wtDir, "fifohead")
			require.NoError(t, os.MkdirAll(fifoWT, 0700))
			fifoPath := filepath.Join(fifoWT, "HEAD")
			require.NoError(t, exec.Command(mkfifo, fifoPath).Run())
			err := (&Source{RepoPath: repo}).Fragments(t.Context(), func(sources.Fragment, error) error { return nil })
			require.ErrorIs(t, err, gitfs.ErrSpecialFile)
			require.NoError(t, os.RemoveAll(fifoWT))
		}
		// Internal symlinks staying inside Git storage (main HEAD -> refs/heads/main
		// and .git/worktrees -> real-worktrees) must work per docs/scanning.md.
		internalRepo := initRepo(t)
		internalBase := commitFile(t, internalRepo, "file", "TOKEN_INTERNAL_SYM\n", "base")
		linked := filepath.Join(t.TempDir(), "linked")
		gitFixture(t, internalRepo, "worktree", "add", "-q", "--detach", linked, internalBase)
		gitFixture(t, linked, "config", "user.name", "Coverage")
		gitFixture(t, linked, "config", "user.email", "coverage@example.test")
		commitFile(t, linked, "det.txt", "TOKEN_INTERNAL_WT_DETACHED\n", "detached")
		mainHead := filepath.Join(internalRepo, ".git", "HEAD")
		branchName := strings.TrimSpace(strings.TrimPrefix(readFileText(t, mainHead), "ref: "))
		require.NoError(t, os.Remove(mainHead))
		require.NoError(t, os.Symlink(branchName, mainHead))
		wtReal := filepath.Join(internalRepo, ".git", "real-worktrees")
		require.NoError(t, os.Rename(filepath.Join(internalRepo, ".git", "worktrees"), wtReal))
		require.NoError(t, os.Symlink("real-worktrees", filepath.Join(internalRepo, ".git", "worktrees")))
		internalGot := textOccurrences(collect(t, &Source{RepoPath: internalRepo}))
		require.Contains(t, internalGot, "TOKEN_INTERNAL_SYM\n")
		require.Contains(t, internalGot, "TOKEN_INTERNAL_WT_DETACHED\n")

		// External symlinks in worktrees/ (including dotfile/.lock names) must fail.
		require.NoError(t, os.RemoveAll(wtDir))
		require.NoError(t, os.MkdirAll(wtDir, 0700))
		outside := filepath.Join(t.TempDir(), "outside-wt")
		require.NoError(t, os.MkdirAll(outside, 0700))
		for _, linkName := range []string{"linked-sym", ".hidden-sym", "pending.lock"} {
			linkPath := filepath.Join(wtDir, linkName)
			require.NoError(t, os.Symlink(outside, linkPath))
			store, cleanup, err := (&Source{RepoPath: repo}).open(t.Context())
			require.NoError(t, err)
			_, err = store.worktreeHeads(t.Context())
			cleanup()
			require.Error(t, err, linkName)
			require.ErrorContains(t, err, "escapes", linkName)
			require.NoError(t, os.Remove(linkPath))
		}

		// External symlinked HEAD inside worktree must fail.
		require.NoError(t, os.MkdirAll(filepath.Join(wtDir, "symhead"), 0700))
		outsideHead := filepath.Join(t.TempDir(), "HEAD")
		require.NoError(t, os.WriteFile(outsideHead, []byte(base+"\n"), 0600))
		require.NoError(t, os.Symlink(outsideHead, filepath.Join(wtDir, "symhead", "HEAD")))
		store, cleanup, err := (&Source{RepoPath: repo}).open(t.Context())
		require.NoError(t, err)
		_, err = store.worktreeHeads(t.Context())
		cleanup()
		require.Error(t, err)
		require.ErrorContains(t, err, "escapes")
	})

	t.Run("unreadable-or-regular-worktrees-dir-warns-and-skips-while-fifo-fails", func(t *testing.T) {
		checkWarnSkip := func(t *testing.T, repo string) {
			t.Helper()
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
			metaCtx, meta := sources.WithMetadata(t.Context())
			var got []string
			err := (&Source{RepoPath: repo, Logger: logger}).Fragments(metaCtx, func(f sources.Fragment, err error) error {
				require.NoError(t, err)
				got = append(got, f.Raw)
				return nil
			})
			require.NoError(t, err)
			require.Contains(t, got, "TOKEN_WT_PARENT\n")
			require.Contains(t, logs.String(), "skipped unreadable linked worktree")
			require.Equal(t, int64(1), meta()["git.skipped_content"])
		}

		// Plain regular file at .git/worktrees warns and skips.
		repoFile := initRepo(t)
		commitFile(t, repoFile, "file", "TOKEN_WT_PARENT\n", "base")
		require.NoError(t, os.WriteFile(filepath.Join(repoFile, ".git", "worktrees"), []byte("not a dir\n"), 0600))
		checkWarnSkip(t, repoFile)

		if runtime.GOOS == "windows" {
			return
		}
		// Symlink loop at .git/worktrees warns and skips.
		repoLoop := initRepo(t)
		commitFile(t, repoLoop, "file", "TOKEN_WT_PARENT\n", "base")
		require.NoError(t, os.Symlink("worktrees", filepath.Join(repoLoop, ".git", "worktrees")))
		checkWarnSkip(t, repoLoop)

		// Unreadable .git/worktrees directory (e.g. root-owned 0700 under umask 077) warns and skips.
		if os.Geteuid() != 0 {
			repoPerm := initRepo(t)
			commitFile(t, repoPerm, "file", "TOKEN_WT_PARENT\n", "base")
			wtDir := filepath.Join(repoPerm, ".git", "worktrees")
			require.NoError(t, os.MkdirAll(filepath.Join(wtDir, "wt"), 0700))
			require.NoError(t, os.Chmod(wtDir, 0))
			t.Cleanup(func() { _ = os.Chmod(wtDir, 0700) })
			checkWarnSkip(t, repoPerm)
		}

		// FIFO at .git/worktrees must still fail without blocking.
		if mkfifo, err := exec.LookPath("mkfifo"); err == nil {
			repoFIFO := initRepo(t)
			commitFile(t, repoFIFO, "file", "TOKEN_WT_PARENT\n", "base")
			require.NoError(t, exec.Command(mkfifo, filepath.Join(repoFIFO, ".git", "worktrees")).Run())
			err := (&Source{RepoPath: repoFIFO}).Fragments(t.Context(), func(sources.Fragment, error) error { return nil })
			require.ErrorIs(t, err, gitfs.ErrSpecialFile)
		}
	})
}

func TestExternalStores(t *testing.T) {
	other := newHistory(t)
	noYield := func(sources.Fragment, error) error { return errors.New("yield from external storage") }
	pointer := func(dir, target string) string {
		require.NoError(t, os.MkdirAll(dir, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, ".git"), []byte("gitdir: "+target+"\n"), 0600))
		return dir
	}

	t.Run("gitdir file", func(t *testing.T) {
		dir := pointer(t.TempDir(), filepath.Join(other, ".git"))
		t.Setenv("PATH", t.TempDir())
		require.ErrorIs(t, (&Source{RepoPath: dir}).Fragments(t.Context(), noYield), ErrExternalStore)
		require.NotEmpty(t, textOccurrences(collect(t, &Source{RepoPath: dir, AllowExternalObjects: true})))
	})
	t.Run("shared clone", func(t *testing.T) {
		shared := filepath.Join(t.TempDir(), "shared")
		gitFixture(t, other, "clone", "-q", "--shared", other, shared)
		t.Setenv("PATH", t.TempDir())
		require.ErrorIs(t, (&Source{RepoPath: shared}).Fragments(t.Context(), noYield), ErrExternalStore)
		require.NotEmpty(t, textOccurrences(collect(t, &Source{RepoPath: shared, AllowExternalObjects: true})))
	})
	t.Run("forged worktree", func(t *testing.T) {
		linked := filepath.Join(t.TempDir(), "linked")
		gitFixture(t, other, "worktree", "add", "-q", "--detach", linked)
		t.Setenv("PATH", t.TempDir())
		require.NotEmpty(t, textOccurrences(collect(t, &Source{RepoPath: linked})), "a registered worktree is not external")
		forged := pointer(t.TempDir(), filepath.Join(other, ".git", "worktrees", "linked"))
		require.ErrorIs(t, (&Source{RepoPath: forged}).Fragments(t.Context(), noYield), ErrExternalStore)
	})
	t.Run("commondir", func(t *testing.T) {
		repo := initRepo(t)
		commitFile(t, repo, "file", "TOKEN_LOCAL\n", "local")
		t.Setenv("PATH", t.TempDir())
		require.NoError(t, os.WriteFile(filepath.Join(repo, ".git", "commondir"), []byte(filepath.Join(other, ".git")+"\n"), 0600))
		require.ErrorIs(t, (&Source{RepoPath: repo}).Fragments(t.Context(), noYield), ErrExternalStore)
	})
	t.Run("alternate", func(t *testing.T) {
		repo := initRepo(t)
		commitFile(t, repo, "file", "TOKEN_LOCAL\n", "local")
		t.Setenv("PATH", t.TempDir())
		alternates := filepath.Join(repo, ".git", "objects", "info", "alternates")
		require.NoError(t, os.WriteFile(alternates, []byte(filepath.Join(other, ".git", "objects")+"\n"), 0600))
		require.ErrorIs(t, (&Source{RepoPath: repo, Include: []string{"objects"}, Exclude: []string{"history"}}).Fragments(t.Context(), noYield), ErrExternalStore)
		require.NoError(t, os.WriteFile(alternates, []byte("# comment\n\n"), 0600))
		require.Equal(t, map[string]string{"TOKEN_LOCAL\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo})))
	})
}

func TestUnsafeStorageFiles(t *testing.T) {
	for _, name := range []string{"loose", "fanout", "pack", "idx", "pack-directory", "shallow", "alternates", "info-directory", "commondir"} {
		t.Run(name, func(t *testing.T) {
			repo := initRepo(t)
			commitFile(t, repo, "secret", "TOKEN_LOCAL\n", "root")
			gitDir := filepath.Join(repo, ".git")
			var target string
			switch name {
			case "loose", "fanout":
				id := gitFixture(t, repo, "rev-parse", "HEAD:secret")
				target = filepath.Join(gitDir, "objects", id[:2], id[2:])
				if name == "fanout" {
					target = filepath.Dir(target)
				}
			case "pack", "idx", "pack-directory":
				gitFixture(t, repo, "-c", "pack.writeReverseIndex=true", "repack", "-ad")
				target = filepath.Join(gitDir, "objects", "pack")
				if name != "pack-directory" {
					paths, err := filepath.Glob(filepath.Join(target, "*."+name))
					require.NoError(t, err)
					require.Len(t, paths, 1)
					target = paths[0]
				}
			case "info-directory":
				target = filepath.Join(gitDir, "objects", "info")
			default:
				target = filepath.Join(gitDir, name)
				if name == "alternates" {
					target = filepath.Join(gitDir, "objects", "info", name)
				}
				require.NoError(t, os.WriteFile(target, nil, 0600))
			}
			outside := filepath.Join(t.TempDir(), "outside")
			require.NoError(t, os.Rename(target, outside))
			if err := os.Symlink(outside, target); err != nil {
				t.Skipf("symlink unavailable: %v", err)
			}
			t.Setenv("PATH", t.TempDir())
			for _, allow := range []bool{false, true} {
				s := &Source{RepoPath: repo, AllowExternalObjects: allow}
				err := s.Fragments(t.Context(), func(f sources.Fragment, err error) error {
					require.Empty(t, f.Raw, "must not expose linked content")
					return err
				})
				require.Error(t, err)
			}
		})
	}
	t.Run("rev-ignored", func(t *testing.T) {
		repo := initRepo(t)
		commitFile(t, repo, "secret", "TOKEN_LOCAL\n", "root")
		gitFixture(t, repo, "-c", "pack.writeReverseIndex=true", "repack", "-ad")
		paths, err := filepath.Glob(filepath.Join(repo, ".git", "objects", "pack", "*.rev"))
		require.NoError(t, err)
		require.Len(t, paths, 1)
		revPath := paths[0]
		require.NoError(t, os.Remove(revPath))
		if runtime.GOOS != "windows" {
			if mkfifo, err := exec.LookPath("mkfifo"); err == nil {
				out, err := exec.Command(mkfifo, revPath).CombinedOutput()
				require.NoError(t, err, "%s", out)
				require.Equal(t, map[string]string{"TOKEN_LOCAL\n": "secret:1"}, textOccurrences(collect(t, &Source{RepoPath: repo})))
				require.NoError(t, os.Remove(revPath))
			}
		}
		outside := filepath.Join(t.TempDir(), "outside.rev")
		require.NoError(t, os.WriteFile(outside, []byte("never read"), 0600))
		if err := os.Symlink(outside, revPath); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		t.Setenv("PATH", t.TempDir())
		require.Equal(t, map[string]string{"TOKEN_LOCAL\n": "secret:1"}, textOccurrences(collect(t, &Source{RepoPath: repo})))
	})
	t.Run("pointer symlink", func(t *testing.T) {
		outside := filepath.Join(t.TempDir(), "pointer")
		require.NoError(t, os.WriteFile(outside, []byte("gitdir: /other/repo\n"), 0600))
		pointer := filepath.Join(t.TempDir(), ".git")
		if err := os.Symlink(outside, pointer); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		_, err := readGitFile(pointer)
		require.Error(t, err)
	})
	t.Run("FIFOs", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Unix FIFO fixture")
		}
		mkfifo, err := exec.LookPath("mkfifo")
		if err != nil {
			t.Skip("mkfifo fixture generator unavailable")
		}
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "objects", "info"), 0700))
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "objects", "ab"), 0700))
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "objects", "pack"), 0700))
		root, err := os.OpenRoot(dir)
		require.NoError(t, err)
		defer root.Close()
		objectsRoot, err := os.OpenRoot(filepath.Join(dir, "objects"))
		require.NoError(t, err)
		defer objectsRoot.Close()
		for _, path := range []string{"shallow", "commondir", "objects/info/alternates", "objects/ab/cd", "objects/pack/pack-test.pack"} {
			full := filepath.Join(dir, path)
			out, err := exec.Command(mkfifo, full).CombinedOutput()
			require.NoError(t, err, "%s", out)
			_, _, err = gitfs.OpenRegular(root, path)
			require.ErrorContains(t, err, "not a regular file")
		}
		_, err = readSmallFile(filepath.Join(dir, "commondir"))
		require.ErrorContains(t, err, "not a regular file")
		_, err = readAlternates(objectsRoot)
		require.ErrorContains(t, err, "not a regular file")
		_, err = readShallow(root)
		require.ErrorContains(t, err, "not a regular file")
		out, err := exec.Command(mkfifo, filepath.Join(dir, "refs")).CombinedOutput()
		require.NoError(t, err, "%s", out)
		_, err = gitfs.ReadDir(root, "refs")
		require.ErrorContains(t, err, "not a directory")
	})
}

func TestObjectDirsFromEnv(t *testing.T) {
	t.Setenv("GIT_OBJECT_DIRECTORY", "")
	t.Setenv("GIT_ALTERNATE_OBJECT_DIRECTORIES", "")
	dirs, err := objectDirsFromEnv()
	require.NoError(t, err)
	require.Empty(t, dirs)

	sep := string(filepath.ListSeparator)
	cwd, err := os.Getwd()
	require.NoError(t, err)
	absC, err := filepath.Abs(filepath.FromSlash("/c"))
	require.NoError(t, err)

	t.Setenv("GIT_OBJECT_DIRECTORY", filepath.Join("a", "..", "b"))
	t.Setenv("GIT_ALTERNATE_OBJECT_DIRECTORIES", sep+filepath.FromSlash("/c")+sep+sep+"rel")
	dirs, err = objectDirsFromEnv()
	require.NoError(t, err)
	require.Equal(t, []string{
		filepath.Join(cwd, "b"),
		absC,
		filepath.Join(cwd, "rel"),
	}, dirs)
}

func TestSplitAlternateList(t *testing.T) {
	sep := string(filepath.ListSeparator)

	entries, err := splitAlternateList("  /sp ace  " + sep + "/plain")
	require.NoError(t, err)
	require.Equal(t, []string{"  /sp ace  ", "/plain"}, entries)

	quoted := `"/with` + sep + `sep"` + sep + `"/tab\there"` + sep + `"/quote\"end"`
	entries, err = splitAlternateList(quoted)
	require.NoError(t, err)
	require.Equal(t, []string{"/with" + sep + "sep", "/tab\there", `/quote"end`}, entries)

	entries, err = splitAlternateList(`"/a\101b"`)
	require.NoError(t, err)
	require.Equal(t, []string{"/aAb"}, entries)

	entries, err = splitAlternateList(sep + sep)
	require.NoError(t, err)
	require.Empty(t, entries)

	_, err = splitAlternateList(`"/unterminated`)
	require.Error(t, err)
}

func TestShallowLimits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "shallow")
	require.NoError(t, os.WriteFile(path, []byte(strings.Repeat("1", 40)+"\n"), 0600))
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer root.Close()
	ids, err := readShallow(root)
	require.NoError(t, err)
	require.Len(t, ids, 1)
	require.NoError(t, os.Truncate(path, maxShallowBytes+1))
	_, err = readShallow(root)
	require.ErrorContains(t, err, "exceeds")
}

func TestWorktreeDirFiltering(t *testing.T) {
	repo := initRepo(t)
	base := commitFile(t, repo, "file", "TOKEN_MAIN_WT\n", "base")
	orphan := commitFile(t, repo, "secret", "TOKEN_SKIPPED_DOT_LOCK_WT\n", "orphan")
	gitFixture(t, repo, "reset", "--hard", base)

	worktreesDir := filepath.Join(repo, ".git", "worktrees")
	for _, dir := range []string{".hidden", "pending.lock"} {
		wt := filepath.Join(worktreesDir, dir)
		require.NoError(t, os.MkdirAll(wt, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(wt, "HEAD"), []byte(orphan+"\n"), 0600))
	}
	require.NoError(t, os.WriteFile(filepath.Join(worktreesDir, ".DS_Store"), []byte("x"), 0600))

	got := textOccurrences(collect(t, &Source{RepoPath: repo}))
	require.Contains(t, got, "TOKEN_MAIN_WT\n")
	require.NotContains(t, got, "TOKEN_SKIPPED_DOT_LOCK_WT\n", "dot and .lock directories under worktrees/ must be skipped")

	outside := t.TempDir()
	sym := filepath.Join(worktreesDir, ".sym")
	if err := os.Symlink(outside, sym); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	err := (&Source{RepoPath: repo}).Fragments(t.Context(), func(sources.Fragment, error) error { return nil })
	require.Error(t, err, "external dot-prefixed symlink in worktrees/ must be rejected")
	require.ErrorContains(t, err, "escapes")
}

func readFileText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(b)
}
