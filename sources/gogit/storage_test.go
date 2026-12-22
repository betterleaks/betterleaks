//nolint:exhaustruct // Fixtures specify only the fields relevant to each scenario.
package gogit

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/betterleaks/betterleaks/v2/scm"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/go-git/go-billy/v5"
	"github.com/stretchr/testify/require"
)

type blockedObjectFS struct {
	billy.Filesystem
	opens   atomic.Int32
	release chan struct{}
	err     error
}

func (f *blockedObjectFS) OpenFile(string, int, os.FileMode) (billy.File, error) {
	f.opens.Add(1)
	<-f.release
	return nil, f.err
}

func TestConcurrentObjectReadSharesErrorAndRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fs := &blockedObjectFS{release: make(chan struct{}), err: errors.New("read failed")}
		store := &objectStorage{fs: readOnlyFS{Filesystem: fs}, objects: newObjectCache(1), ctx: t.Context()}
		id := gitobj.NewHash(strings.Repeat("a", 40))
		results := make(chan error, 8)
		for range cap(results) {
			go func() {
				_, err := store.read(id)
				results <- err
			}()
		}
		synctest.Wait() // All callers are waiting on the file or the shared load.
		close(fs.release)
		for range cap(results) {
			require.ErrorIs(t, <-results, fs.err)
		}
		require.EqualValues(t, 1, fs.opens.Load())
		_, err := store.read(id)
		require.ErrorIs(t, err, fs.err)
		require.EqualValues(t, 2, fs.opens.Load())
	})
}

func TestWorktreePrivateReferences(t *testing.T) {
	for _, refFormat := range refFormats(t) {
		t.Run(refFormat, func(t *testing.T) {
			for _, namespace := range []string{"worktree", "bisect", "rewritten"} {
				t.Run(namespace, func(t *testing.T) {
					repo := initRepoWithRefFormat(t, refFormat)
					base := commitFile(t, repo, "file", "TOKEN_BASE\n", "base")
					local := commitFile(t, repo, "file", "TOKEN_LOCAL\n", "local")
					gitFixture(t, repo, "reset", "--hard", base)
					shared := commitFile(t, repo, "file", "TOKEN_MAIN\n", "main")
					gitFixture(t, repo, "reset", "--hard", base)
					linked := filepath.Join(t.TempDir(), "linked")
					gitFixture(t, repo, "worktree", "add", "-qb", "linked", linked)
					name := "refs/" + namespace + "/private"
					mainOnly := "refs/" + namespace + "/main-only"
					gitFixture(t, repo, "update-ref", name, shared)
					gitFixture(t, repo, "update-ref", mainOnly, shared)
					gitFixture(t, linked, "update-ref", name, local)
					t.Setenv("PATH", t.TempDir())
					require.Equal(t, map[string]string{"TOKEN_BASE\n": "file:1", "TOKEN_LOCAL\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: linked})))
					require.Equal(t, map[string]string{"TOKEN_BASE\n": "file:1", "TOKEN_MAIN\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo})))
					r, cleanup, err := (&Source{RepoPath: linked}).open(t.Context())
					require.NoError(t, err)
					defer cleanup()
					_, err = r.Storer.Reference(gitobj.ReferenceName(mainOnly))
					require.ErrorIs(t, err, gitobj.ErrReferenceNotFound, "per-worktree ref in main must not fall back into linked worktree")
				})
			}
		})
	}
}

type disappearingRefFS struct {
	billy.Filesystem
	remove string
}

func (f *disappearingRefFS) ReadDir(name string) ([]os.FileInfo, error) {
	entries, err := f.Filesystem.ReadDir(name)
	if name == "refs/heads" && f.remove != "" {
		if err := os.Remove(f.remove); err != nil {
			return nil, err
		}
		f.remove = ""
	}
	return entries, err
}

func TestReferenceDisappearsDuringEnumeration(t *testing.T) {
	repo := initRepo(t)
	id := commitFile(t, repo, "file", "TOKEN_REMAINING_REF\n", "initial")
	gitFixture(t, repo, "update-ref", "refs/heads/removed", id)
	r, close, err := (&Source{RepoPath: repo}).open(t.Context())
	require.NoError(t, err)
	defer close()
	s := r.Storer.(*objectStorage)
	s.fs.Filesystem = &disappearingRefFS{Filesystem: s.fs.Filesystem, remove: filepath.Join(repo, ".git", "refs", "heads", "removed")}
	refs, err := s.IterReferences()
	require.NoError(t, err)
	defer refs.Close()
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
					r, close, err := s.open(t.Context())
					require.NoError(t, err)
					defer close()
					cfg, err := r.Config()
					require.NoError(t, err)
					require.Equal(t, merge, cfg.Branches[branch].Merge.String())
					require.Equal(t, "refs/pull/84/head", cfg.Branches["inactive"].Merge.String())
					platform, remote := s.resolveRemote(r)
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
		reftable            bool
		errContains         string
	}{
		{version: "0", extensions: "", valid: true},
		{version: "1", extensions: "", valid: true},
		{version: "2", extensions: "", valid: false},
		{version: "01", extensions: "", valid: true},
		{version: "1", extensions: "objectFormat = SHA1", valid: true},
		{version: "1", extensions: "objectFormat = sha256", valid: true},
		{version: "0", extensions: "objectFormat = sha256", valid: false},
		{version: "1", extensions: "objectFormat = unknown", valid: false},
		{version: "1", extensions: "refStorage = files", valid: true, reftable: false},
		{version: "1", extensions: "refStorage = reftable", valid: true, reftable: true},
		{version: "0", extensions: "refStorage = files", valid: false, errContains: "does not support extension: refstorage"},
		{version: "0", extensions: "refStorage = reftable", valid: false, errContains: "does not support extension: refstorage"},
		{version: "1", extensions: "refStorage = REFTABLE", valid: false, errContains: "unsupported Git reference storage format"},
		{version: "1", extensions: "refStorage = Reftable", valid: false, errContains: "unsupported Git reference storage format"},
		{version: "1", extensions: "refStorage = FILES", valid: false, errContains: "unsupported Git reference storage format"},
		{version: "1", extensions: "refStorage = ", valid: false, errContains: "unsupported Git reference storage format"},
		{version: "1", extensions: "refStorage", valid: false, errContains: "unsupported Git reference storage format"},
		{version: "1", extensions: "refStorage = unknown", valid: false, errContains: "unsupported Git reference storage format"},
		{version: "1", extensions: "refStorage = bogus\nrefStorage = reftable", valid: false, errContains: "unsupported Git reference storage format"},
		{version: "1", extensions: "refStorage = files\nrefStorage = reftable", valid: true, reftable: true},
		{version: "1", extensions: "refStorage = reftable\nrefStorage = files", valid: true, reftable: false},
		{version: "1", extensions: "preciousObjects = true", valid: false},
		{version: "0", extensions: "noop = anything", valid: true},
		{version: "1", extensions: "noop-v1 = anything", valid: true},
		{version: "0", extensions: "noop-v1 = anything", valid: false},
		{version: "0", extensions: "worktreeConfig = true", valid: true},
		{version: "1", extensions: "relativeWorktrees = true", valid: true},
		{version: "0", extensions: "worktreeConfig = 1", valid: true},
		{version: "0", extensions: "worktreeConfig = invalid", valid: false},
		{version: "0", extensions: "relativeWorktrees = true", valid: false},
		{version: "1", extensions: "unknown = true", valid: false},
		{version: "0", extensions: "partialClone = origin", valid: true},
		{version: "1", extensions: "partialClone = origin", valid: true},
		{version: "1", extensions: "partialClone = ", valid: true},
	} {
		raw := fmt.Sprintf("[core]\nrepositoryFormatVersion = %s\n[extensions]\n%s\n", tc.version, tc.extensions)
		require.NoError(t, os.WriteFile(filepath.Join(repo, ".git", "config"), []byte(raw), 0600))
		r, close, err := (&Source{RepoPath: repo}).open(t.Context())
		if tc.valid {
			require.NoError(t, err, raw)
			require.Equal(t, tc.reftable, r.Storer.(*objectStorage).reftable, raw)
			close()
		} else {
			require.Error(t, err, raw)
			if tc.errContains != "" {
				require.ErrorContains(t, err, tc.errContains, raw)
			}
		}
	}
}

func TestReftableLazyOpenAndStubSafety(t *testing.T) {
	requireReftableGit(t)

	t.Run("missing-reftable-fails-on-scan-while-open-stays-lazy", func(t *testing.T) {
		repo := initRepoWithRefFormat(t, "reftable")
		id := commitFile(t, repo, "file", "TOKEN_LAZY\n", "initial")
		require.NoError(t, os.RemoveAll(filepath.Join(repo, ".git", "reftable")))
		t.Setenv("PATH", t.TempDir())

		r, cleanup, err := (&Source{RepoPath: repo}).open(t.Context())
		require.NoError(t, err, "open must remain lazy and not touch reftable")
		require.True(t, r.Storer.(*objectStorage).reftable)
		cleanup()

		// Ref-free operations continue to succeed without opening reftable/.
		parents, err := (&Source{RepoPath: repo}).CommitParents(t.Context(), id)
		require.NoError(t, err)
		require.Empty(t, parents)
		require.Equal(t, map[string]string{"TOKEN_LAZY\n": ":1"}, textOccurrences(collect(t, &Source{
			RepoPath: repo,
			Include:  []string{"objects"},
			Exclude:  []string{"history"},
		})))
		require.Equal(t, map[string]string{"TOKEN_LAZY\n": "file:1"}, textOccurrences(collect(t, &Source{
			RepoPath: repo,
			Commits:  []string{id},
		})))

		// Ref- and reflog-backed scans must fail loudly rather than silently scanning nothing.
		discard := func(_ sources.Fragment, err error) error { return err }
		require.Error(t, (&Source{RepoPath: repo}).Fragments(t.Context(), discard))
		require.Error(t, (&Source{RepoPath: repo, Include: []string{"reflogs"}, Exclude: []string{"history"}}).Fragments(t.Context(), discard))
	})

	t.Run("stubs-are-never-read", func(t *testing.T) {
		repo := initRepoWithRefFormat(t, "reftable")
		id := commitFile(t, repo, "file", "TOKEN_REFTABLE\n", "initial")
		gitFixture(t, repo, "tag", "-a", "v1", "-m", "TAG_SECRET")
		gitFixture(t, repo, "notes", "add", "-m", "NOTE_SECRET")

		// Confirm Git installed reftable stubs, then corrupt both so any flat-file
		// read would fail immediately with an invalid ref / unsafe target error.
		headStub := filepath.Join(repo, ".git", "HEAD")
		headsStub := filepath.Join(repo, ".git", "refs", "heads")
		headRaw, err := os.ReadFile(headStub)
		require.NoError(t, err)
		require.Contains(t, string(headRaw), ".invalid")
		headsInfo, err := os.Stat(headsStub)
		require.NoError(t, err)
		require.True(t, headsInfo.Mode().IsRegular())

		require.NoError(t, os.WriteFile(headStub, []byte("ref: ../../../outside\n"), 0600))
		require.NoError(t, os.WriteFile(headsStub, []byte("corrupted stub\n"), 0600))
		t.Setenv("PATH", t.TempDir())

		r, cleanup, err := (&Source{RepoPath: repo}).open(t.Context())
		require.NoError(t, err)
		got, err := r.ResolveRevision("HEAD")
		require.NoError(t, err)
		require.Equal(t, id, got.String())
		cleanup()

		fs := collect(t, &Source{
			RepoPath: repo,
			Include:  []string{"commit-messages", "tag-messages", "notes", "reflogs"},
		})
		require.Equal(t, map[string]string{"TOKEN_REFTABLE\n": "file:1"}, textOccurrences(fs))
		var sawTag, sawNote, sawReflog bool
		for _, f := range fs {
			switch f.Attr(sources.AttrResource) {
			case sources.ResourceGitTagMessage:
				sawTag = sawTag || f.Raw == "TAG_SECRET\n"
			case sources.ResourceGitNote:
				sawNote = sawNote || f.Raw == "NOTE_SECRET\n"
			case sources.ResourceGitReflogMessage:
				sawReflog = true
			}
		}
		require.True(t, sawTag)
		require.True(t, sawNote)
		require.True(t, sawReflog)
	})
}

func TestPartialClone(t *testing.T) {
	fileURL := func(path string) string {
		slashed := filepath.ToSlash(path)
		if !strings.HasPrefix(slashed, "/") {
			slashed = "/" + slashed
		}
		return "file://" + slashed
	}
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
				r, close, err := (&Source{RepoPath: path}).open(t.Context())
				require.NoError(t, err)
				cfg, err := r.Config()
				require.NoError(t, err)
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
				r, close, err := s.open(t.Context())
				require.NoError(t, err)
				defer close()
				cfg, err := r.Config()
				require.NoError(t, err)
				require.NotEmpty(t, cfg.Remotes["origin"].URLs)
				require.Equal(t, want, cfg.Remotes["origin"].URLs[0])
				require.Equal(t, "review", cfg.Branches[branch].Remote)
				require.Equal(t, "refs/heads/main", cfg.Branches[branch].Merge.String())
				_, remote := s.resolveRemote(r)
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
