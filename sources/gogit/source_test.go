//nolint:exhaustruct // Test fixtures specify only the fields relevant to each scenario.
package gogit

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/stretchr/testify/require"
)

var lookupGitBinary = sync.OnceValues(func() (string, error) {
	return exec.LookPath("git")
})

func gitFixture(t *testing.T, repo string, args ...string) string {
	t.Helper()
	return gitInput(t, repo, nil, args...)
}

func gitInput(t *testing.T, repo string, input []byte, args ...string) string {
	t.Helper()
	binary, err := lookupGitBinary()
	if err != nil {
		t.Skip("Git fixture generator unavailable")
	}
	// Commits otherwise spawn detached auto-maintenance, whose worktree-prune task
	// races tests that hand-craft entries under .git/worktrees.
	cmd := exec.Command(binary, append([]string{"-c", "maintenance.auto=false", "-C", repo}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v: %s", args, out)
	return strings.TrimSpace(string(out))
}

func appendGitConfig(t *testing.T, repo, section string) {
	t.Helper()
	config, err := os.OpenFile(filepath.Join(repo, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = config.WriteString(section)
	require.NoError(t, errors.Join(err, config.Close()))
}

func initRepo(t *testing.T) string {
	t.Helper()
	return initRepoFormat(t, "sha1")
}

func initRepoFormat(t *testing.T, objectFormat string) string {
	t.Helper()
	repo := t.TempDir()
	args := []string{"init", "-q", "-b", "main"}
	if objectFormat != "" && objectFormat != "sha1" {
		args = append(args, "--object-format="+objectFormat)
	}
	gitFixture(t, repo, args...)
	// Append directly: two git config processes per repository add up on Windows.
	appendGitConfig(t, repo, "[user]\n\tname = Coverage\n\temail = coverage@example.test\n")
	return repo
}

func commitFile(t *testing.T, repo, name, content, message string) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(repo, name)), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(repo, name), []byte(content), 0600))
	gitFixture(t, repo, "add", "--", name)
	gitFixture(t, repo, "commit", "-qm", message)
	return gitFixture(t, repo, "rev-parse", "HEAD")
}

func makeZip(t *testing.T, entries map[string]string) string {
	t.Helper()
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	slices.Sort(names)
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for _, name := range names {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write([]byte(entries[name]))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return archive.String()
}

func fileURL(path string) string {
	slashed := filepath.ToSlash(path)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	return "file://" + slashed
}

func newHistory(t *testing.T) string {
	t.Helper()
	repo := initRepo(t)
	appendGitConfig(t, repo, "[user]\n\tname = First Author\n\temail = first@example.test\n")
	write := func(name, text string) {
		require.NoError(t, os.WriteFile(filepath.Join(repo, name), []byte(text), 0644))
	}
	commit := func(message, date string) {
		gitFixture(t, repo, "add", ".")
		gitFixture(t, repo, "-c", "user.name="+message, "commit", "-qm", message, "--date", date)
	}
	write("file.txt", "first\nTOKEN_ROOT\nlast\n")
	commit("root", "2001-01-01T00:00:00Z")
	root := gitFixture(t, repo, "rev-parse", "HEAD")
	write("file.txt", "first\nTOKEN_CHANGED\nlast\n")
	commit("modify", "2001-01-02T00:00:00Z")
	gitFixture(t, repo, "mv", "file.txt", "renamed.txt")
	commit("rename", "2001-01-03T00:00:00Z")
	gitFixture(t, repo, "checkout", "-qb", "side", root)
	write("side.txt", "TOKEN_SIDE\n")
	commit("side", "2001-01-04T00:00:00Z")
	gitFixture(t, repo, "checkout", "-q", "main")
	gitFixture(t, repo, "merge", "--no-ff", "side", "-qm", "merge")
	// Local diff helpers and hooks must never execute during object reads.
	write(".gitattributes", "*.txt diff=evil\n")
	commit("attributes", "2001-01-05T00:00:00Z")
	marker := filepath.Join(repo, "executed")
	gitFixture(t, repo, "config", "diff.evil.textconv", "touch "+marker)
	require.NoError(t, os.WriteFile(filepath.Join(repo, ".git", "hooks", "post-checkout"), []byte("#!/bin/sh\ntouch "+marker+"\n"), 0755))
	return repo
}

func collect(t *testing.T, s *Source) []sources.Fragment {
	t.Helper()
	var mu sync.Mutex
	var fragments []sources.Fragment
	require.NoError(t, s.Fragments(t.Context(), func(f sources.Fragment, err error) error {
		require.NoError(t, err)
		mu.Lock()
		defer mu.Unlock()
		fragments = append(fragments, f)
		return nil
	}))
	return fragments
}

func textOccurrences(fs []sources.Fragment) map[string]string {
	result := map[string]string{}
	for _, f := range fs {
		if strings.Contains(f.Raw, "TOKEN_") {
			result[f.Raw] = fmt.Sprintf("%s:%d", f.Attr(sources.AttrPath), f.StartLine)
		}
	}
	return result
}

func TestSource(t *testing.T) {
	repo := newHistory(t)
	expected := map[string]string{"first\nTOKEN_ROOT\nlast\n": "file.txt:1", "TOKEN_CHANGED\n": "file.txt:2", "TOKEN_SIDE\n": "side.txt:1"}
	for _, packed := range []bool{false, true} {
		if packed {
			gitFixture(t, repo, "repack", "-ad")
		}
		t.Run(fmt.Sprintf("packed=%v", packed), func(t *testing.T) {
			t.Setenv("PATH", t.TempDir())
			for _, workers := range []int{1, 4} {
				fs := collect(t, &Source{RepoPath: repo, Workers: workers})
				require.Equal(t, expected, textOccurrences(fs))
				for _, f := range fs {
					require.Len(t, f.Attr(sources.AttrGitSHA), 40)
					require.Len(t, f.Attr(sources.AttrGitBlobSHA), 40)
					require.NotEmpty(t, f.Attr(sources.AttrGitAuthorName))
					require.NotEmpty(t, f.Attr(sources.AttrGitCommitterDate))
					require.Equal(t, sources.ResourceGitPatchContent, f.Attr(sources.AttrResource))
				}
			}
			_, err := os.Stat(filepath.Join(repo, "executed"))
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}

	t.Run("shallow", func(t *testing.T) {
		shallow := filepath.Join(t.TempDir(), "shallow")
		gitFixture(t, repo, "clone", "-q", "--depth=1", fileURL(repo), shallow)
		fs := collect(t, &Source{RepoPath: shallow})
		require.Equal(t, map[string]string{"first\nTOKEN_CHANGED\nlast\n": "renamed.txt:1", "TOKEN_SIDE\n": "side.txt:1"}, textOccurrences(fs))
		boundary := gitFixture(t, shallow, "rev-parse", "HEAD")
		for _, f := range fs {
			require.Equal(t, boundary, f.Attr(sources.AttrGitSHA))
		}
		deeper := filepath.Join(t.TempDir(), "deeper")
		gitFixture(t, repo, "clone", "-q", "--depth=3", fileURL(repo), deeper)
		require.Equal(t, expected["TOKEN_SIDE\n"], textOccurrences(collect(t, &Source{RepoPath: deeper}))["TOKEN_SIDE\n"])
	})
	t.Run("subdirectory", func(t *testing.T) {
		sub := filepath.Join(repo, "sub", "dir")
		require.NoError(t, os.MkdirAll(sub, 0700))
		defer os.RemoveAll(filepath.Join(repo, "sub"))
		require.Equal(t, expected, textOccurrences(collect(t, &Source{RepoPath: sub})))
	})
	t.Run("cancel-slow-consumer", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		entered := make(chan struct{}, 1)
		done := make(chan error, 1)
		go func() {
			done <- (&Source{RepoPath: repo, Workers: 4}).Fragments(ctx, func(sources.Fragment, error) error {
				select {
				case entered <- struct{}{}:
				default:
				}
				<-ctx.Done()
				return ctx.Err()
			})
		}()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("source did not yield")
		}
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(5 * time.Second):
			t.Fatal("canceled source did not stop")
		}
	})
	t.Run("prefilter", func(t *testing.T) {
		fs := collect(t, &Source{RepoPath: repo, Prefilter: func(a map[string]string) bool { return a[sources.AttrPath] != "side.txt" }})
		require.Equal(t, map[string]string{"TOKEN_SIDE\n": "side.txt:1"}, textOccurrences(fs))
		require.Empty(t, collect(t, &Source{RepoPath: repo, MaxBlobBytes: 1, Prefilter: func(map[string]string) bool { return true }}))
	})
	t.Run("author", func(t *testing.T) {
		fs := collect(t, &Source{RepoPath: repo, Author: "modify <"})
		require.Equal(t, map[string]string{"TOKEN_CHANGED\n": "file.txt:2"}, textOccurrences(fs))
	})
	t.Run("messages", func(t *testing.T) {
		fs := collect(t, &Source{RepoPath: repo, Include: []string{"commit-messages"}})
		messages := 0
		for _, f := range fs {
			if f.Attr(sources.AttrResource) == sources.ResourceGitCommitMessage {
				messages++
				require.Empty(t, f.Attr(sources.AttrPath))
			}
		}
		require.Equal(t, 6, messages)
	})
	t.Run("stop", func(t *testing.T) {
		stop := errors.New("consumer stopped")
		err := (&Source{RepoPath: repo, Workers: 4}).Fragments(t.Context(), func(sources.Fragment, error) error { return stop })
		require.ErrorIs(t, err, stop)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		require.ErrorIs(t, (&Source{RepoPath: repo}).Fragments(ctx, func(sources.Fragment, error) error { t.Fatal("yield after cancellation"); return nil }), context.Canceled)
	})
	t.Run("limits", func(t *testing.T) {
		var logs bytes.Buffer
		var yielded atomic.Int32
		logger := slog.New(slog.NewTextHandler(&logs, nil))
		ctx, metadata := sources.WithMetadata(t.Context())
		err := (&Source{RepoPath: repo, MaxBlobBytes: 1, Logger: logger}).Fragments(ctx, func(f sources.Fragment, err error) error {
			if err != nil || f.Attr(sources.AttrPath) != "" {
				yielded.Add(1)
			}
			return nil
		})
		require.NoError(t, err)
		require.Zero(t, yielded.Load(), "every blob in the fixture exceeds one byte")
		require.Contains(t, logs.String(), "skipped Git content over a limit")
		require.Contains(t, logs.String(), "exceeds limit 1")
		require.Greater(t, metadata()["git.skipped_content"], int64(0))
		for _, bad := range []*Source{
			{RepoPath: repo, Author: "["},
			{RepoPath: repo, Include: []string{"reflog-history"}},
			{RepoPath: repo, Revision: "main...side"},
			{RepoPath: repo, MaxBlobBytes: 5 << 30},
			{RepoPath: repo, Workers: 17},
			{RepoPath: repo, DiskCacheMiB: -1},
			{RepoPath: repo, Revision: "main", Commits: []string{strings.Repeat("a", 40)}},
			{RepoPath: repo, Commits: []string{"abc1234"}},
			{RepoPath: repo, Commits: []string{strings.Repeat("a", 40)}, Include: []string{"reflogs"}},
		} {
			require.Error(t, bad.Validate())
		}
	})
	t.Run("bare-and-worktree", func(t *testing.T) {
		bare := filepath.Join(t.TempDir(), "bare")
		gitFixture(t, repo, "clone", "-q", "--bare", repo, bare)
		require.Equal(t, expected, textOccurrences(collect(t, &Source{RepoPath: bare})))
		linked := filepath.Join(t.TempDir(), "linked")
		gitFixture(t, repo, "worktree", "add", "--detach", linked, "HEAD")
		os.Remove(filepath.Join(repo, "executed"))
		require.Equal(t, expected, textOccurrences(collect(t, &Source{RepoPath: linked})))
		_, err := os.Stat(filepath.Join(repo, "executed"))
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

func TestHistoricalPathNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture contains a literal backslash filename")
	}
	repo := newHistory(t)
	old := strings.Repeat("common line\n", 100) + "TOKEN_BEFORE\n"
	require.NoError(t, os.WriteFile(filepath.Join(repo, "before"), []byte(old), 0600))
	gitFixture(t, repo, "add", "before")
	gitFixture(t, repo, "commit", "-qm", "before historical rename")
	name := "\\"
	gitFixture(t, repo, "mv", "before", name)
	require.NoError(t, os.WriteFile(filepath.Join(repo, name), []byte(strings.Repeat("common line\n", 100)+"TOKEN_AFTER\n"), 0600))
	gitFixture(t, repo, "add", "--", name)
	gitFixture(t, repo, "commit", "-qm", "historical rename")
	fs := collect(t, &Source{RepoPath: repo, MaxCount: 1})
	require.Len(t, fs, 1)
	require.Equal(t, name, fs[0].Attr(sources.AttrPath))
	require.Equal(t, "TOKEN_AFTER\n", fs[0].Raw)
	require.Equal(t, 101, fs[0].StartLine)
}

func TestSelectionAndArchives(t *testing.T) {
	repo := initRepo(t)
	commit := func(text, date string) {
		require.NoError(t, os.WriteFile(filepath.Join(repo, "file"), []byte(text), 0644))
		gitFixture(t, repo, "add", ".")
		gitFixture(t, repo, "-c", "user.name=Date Author", "commit", "-qm", text, "--date", date)
		cmd := exec.Command("git", "-C", repo, "commit", "--amend", "--no-edit", "--quiet")
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_COMMITTER_DATE="+date)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
	}
	commit("TOKEN_OLD\n", "2001-01-01T00:00:00Z")
	commit("TOKEN_NEW\n", "2001-01-03T00:00:00Z")
	date := time.Date(2001, 1, 2, 0, 0, 0, 0, time.UTC)
	require.Equal(t, map[string]string{"TOKEN_NEW\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo, Since: &date})))
	require.Equal(t, map[string]string{"TOKEN_OLD\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo, Until: &date})))
	require.Equal(t, map[string]string{"TOKEN_NEW\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo, MaxCount: 1})))

	innerZip := makeZip(t, map[string]string{"deep.txt": "TOKEN_DEPTH2\n"})
	outerZip := makeZip(t, map[string]string{
		"secret.txt": "TOKEN_ARCHIVE\n",
		"nested.zip": innerZip,
		"empty.zip":  "", // Malformed nested archive must not discard siblings.
	})
	require.NoError(t, os.WriteFile(filepath.Join(repo, "archive.zip"), []byte(outerZip), 0600))
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	_, err := gz.Write([]byte("TOKEN_GZIP\n"))
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	data := compressed.Bytes()
	data[len(data)-8] ^= 0xff // corrupt CRC, keeping the contents readable
	require.NoError(t, os.WriteFile(filepath.Join(repo, "corrupt.gz"), data, 0600))
	gitFixture(t, repo, "add", ".")
	gitFixture(t, repo, "commit", "-qm", "archive")

	// MaxArchiveDepth=1 scans outer members but stops before depth-2 nested.zip.
	depth1 := textOccurrences(collect(t, &Source{RepoPath: repo, MaxCount: 1, MaxArchiveDepth: 1}))
	require.Equal(t, map[string]string{
		"TOKEN_ARCHIVE\n": "archive.zip!secret.txt:1",
		"TOKEN_GZIP\n":    "corrupt.gz:1",
	}, depth1)

	// MaxArchiveDepth=2 reaches deep.txt inside nested.zip and logs warnings for empty.zip & corrupt.gz.
	var warnings bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&warnings, nil))
	fs := collect(t, &Source{RepoPath: repo, MaxCount: 1, MaxArchiveDepth: 2, Logger: logger})
	require.Equal(t, map[string]string{
		"TOKEN_ARCHIVE\n": "archive.zip!secret.txt:1",
		"TOKEN_DEPTH2\n":  "archive.zip!nested.zip!deep.txt:1",
		"TOKEN_GZIP\n":    "corrupt.gz:1",
	}, textOccurrences(fs))
	require.Contains(t, warnings.String(), "level=WARN")
	require.Contains(t, warnings.String(), "archive.zip!empty.zip")
	require.Contains(t, warnings.String(), "gzip: invalid checksum")
}

func TestSHA256(t *testing.T) {
	repo := initRepoFormat(t, "sha256")
	commitFile(t, repo, "secret", "TOKEN_SHA256\n", "root")
	gitFixture(t, repo, "repack", "-ad")
	fs := collect(t, &Source{RepoPath: repo})
	require.Len(t, fs, 1)
	require.Len(t, fs[0].Attr(sources.AttrGitBlobSHA), 64)
	require.Len(t, fs[0].Attr(sources.AttrGitSHA), 64)
	root := gitFixture(t, repo, "rev-parse", "HEAD")
	commitFile(t, repo, "secret", "ABANDONED_SHA256\n", "abandoned")
	gitFixture(t, repo, "reset", "--hard", root)
	gitFixture(t, repo, "notes", "add", "-m", "NOTE_SHA256")
	t.Setenv("PATH", t.TempDir())
	fs = collect(t, &Source{RepoPath: repo, Include: []string{"reflogs", "notes"}})
	var abandoned, messages, note bool
	for _, f := range fs {
		abandoned = abandoned || f.Raw == "ABANDONED_SHA256\n"
		if f.Attr(sources.AttrResource) == sources.ResourceGitNote {
			note = true
			require.Equal(t, "NOTE_SHA256\n", f.Raw)
			require.Equal(t, root, f.Attr("git.note_target"))
		}
		if f.Attr(sources.AttrResource) == sources.ResourceGitReflogMessage {
			messages = true
			require.Len(t, f.Attr("git.reflog_old_sha"), 64)
			require.Len(t, f.Attr("git.reflog_new_sha"), 64)
		}
	}
	require.True(t, abandoned)
	require.True(t, messages)
	require.True(t, note)
}

func TestUnreachableBlobsAndNotesWithoutGit(t *testing.T) {
	repo := initRepo(t)
	target := commitFile(t, repo, "file", "COMMITTED_SECRET\n", "MESSAGE_SECRET")
	gitFixture(t, repo, "notes", "add", "-m", "NOTE_OLD_SECRET")
	firstNoteCommit := gitFixture(t, repo, "rev-parse", "refs/notes/commits")
	gitFixture(t, repo, "notes", "add", "-f", "-m", "NOTE_NEW_SECRET")
	gitFixture(t, repo, "notes", "remove", "HEAD")
	require.NoError(t, os.WriteFile(filepath.Join(repo, "uncommitted"), []byte("LOOSE_SECRET\n"), 0600))
	gitFixture(t, repo, "add", "uncommitted")
	looseID := gitFixture(t, repo, "rev-parse", ":uncommitted")
	gitFixture(t, repo, "reset", "-q", "HEAD", "uncommitted")
	require.NoError(t, os.Remove(filepath.Join(repo, "uncommitted")))
	t.Setenv("PATH", t.TempDir())
	fs := collect(t, &Source{RepoPath: repo, Include: []string{"commit-messages", "notes", "unreachable-objects"}})
	var notes []string
	var blobs, patches, messages int
	for _, f := range fs {
		switch f.Attr(sources.AttrResource) {
		case sources.ResourceGitNote:
			notes = append(notes, f.Raw)
			require.Equal(t, target, f.Attr("git.note_target"))
			require.Equal(t, "refs/notes/commits", f.Attr("git.notes_ref"))
			require.Empty(t, f.Attr(sources.AttrPath))
			require.Empty(t, f.Attr(sources.AttrGitRemoteURL))
			if f.Raw == "NOTE_OLD_SECRET\n" {
				require.Equal(t, firstNoteCommit, f.Attr(sources.AttrGitSHA))
			}
		case sources.ResourceGitBlob:
			blobs++
			require.Equal(t, "LOOSE_SECRET\n", f.Raw)
			require.Equal(t, looseID, f.Attr(sources.AttrGitBlobSHA))
			require.Empty(t, f.Attr(sources.AttrGitSHA))
			require.Empty(t, f.Attr(sources.AttrPath))
		case sources.ResourceGitPatchContent:
			patches++
		case sources.ResourceGitCommitMessage:
			messages++
		}
	}
	require.ElementsMatch(t, []string{"NOTE_OLD_SECRET\n", "NOTE_NEW_SECRET\n"}, notes)
	require.Equal(t, 1, blobs)
	require.Equal(t, 1, patches)
	require.Equal(t, 1, messages)
	fs = collect(t, &Source{RepoPath: repo})
	require.Len(t, fs, 1)
	require.Equal(t, "COMMITTED_SECRET\n", fs[0].Raw)
	stop := errors.New("stop loose")
	err := (&Source{RepoPath: repo, Include: []string{"unreachable-objects"}, Prefilter: func(a map[string]string) bool { return a[sources.AttrResource] != sources.ResourceGitBlob }}).Fragments(t.Context(), func(sources.Fragment, error) error { return stop })
	require.ErrorIs(t, err, stop)
}

func TestUnbornLooseArchive(t *testing.T) {
	repo := initRepo(t)
	name := filepath.Join(repo, "no-extension")
	require.NoError(t, os.WriteFile(name, []byte(makeZip(t, map[string]string{"secret.txt": "LOOSE_ARCHIVE_SECRET\n"})), 0600))
	id := gitFixture(t, repo, "hash-object", "-w", name)
	require.NoError(t, os.Remove(name))
	t.Setenv("PATH", t.TempDir())
	fs := collect(t, &Source{RepoPath: repo, Include: []string{"unreachable-objects"}, MaxArchiveDepth: 1})
	require.Len(t, fs, 1)
	require.Equal(t, "LOOSE_ARCHIVE_SECRET\n", fs[0].Raw)
	require.Equal(t, sources.ResourceGitBlob, fs[0].Attr(sources.AttrResource))
	require.Equal(t, id, fs[0].Attr(sources.AttrGitBlobSHA))
	require.Contains(t, fs[0].Attr(sources.AttrPath), "secret.txt")
	require.Empty(t, fs[0].Attr(sources.AttrGitSHA))
	err := (&Source{RepoPath: repo, Revision: "missing"}).Fragments(t.Context(), func(sources.Fragment, error) error { return nil })
	require.ErrorContains(t, err, "resolve revision")
}

func TestPackedNotesInWorktree(t *testing.T) {
	repo := newHistory(t)
	gitFixture(t, repo, "notes", "--ref=review", "add", "-m", "PACKED_NOTE_SECRET")
	gitFixture(t, repo, "gc")
	worktree := filepath.Join(t.TempDir(), "worktree")
	gitFixture(t, repo, "worktree", "add", "--detach", worktree)
	name := filepath.Join(worktree, "uncommitted")
	require.NoError(t, os.WriteFile(name, []byte("WORKTREE_LOOSE_SECRET\n"), 0600))
	id := gitFixture(t, worktree, "hash-object", "-w", name)
	t.Setenv("PATH", t.TempDir())
	fs := collect(t, &Source{RepoPath: worktree, Include: []string{"notes", "unreachable-objects"}, Prefilter: func(a map[string]string) bool {
		return a[sources.AttrResource] == sources.ResourceGitPatchContent
	}})
	require.Len(t, fs, 2)
	for _, f := range fs {
		switch f.Attr(sources.AttrResource) {
		case sources.ResourceGitNote:
			require.Equal(t, "PACKED_NOTE_SECRET\n", f.Raw)
			require.Equal(t, "refs/notes/review", f.Attr("git.notes_ref"))
		case sources.ResourceGitBlob:
			require.Equal(t, "WORKTREE_LOOSE_SECRET\n", f.Raw)
			require.Equal(t, id, f.Attr(sources.AttrGitBlobSHA))
		default:
			t.Fatalf("unexpected resource %q", f.Attr(sources.AttrResource))
		}
	}
}

func TestGitResourceSelection(t *testing.T) {
	repo := initRepo(t)
	commitFile(t, repo, "file", "HISTORY_SECRET\n", "MESSAGE_SECRET")
	gitFixture(t, repo, "notes", "add", "-m", "NOTE_SECRET")
	gitFixture(t, repo, "gc")
	file := filepath.Join(repo, "file")
	require.NoError(t, os.WriteFile(file, []byte("LOOSE_SECRET\n"), 0600))
	gitFixture(t, repo, "hash-object", "-w", file)
	t.Setenv("PATH", t.TempDir())
	for _, tc := range []struct {
		name             string
		include, exclude []string
		want             []string
	}{
		{"default", nil, nil, []string{"HISTORY_SECRET\n"}},
		{"explicit default", []string{"history"}, nil, []string{"HISTORY_SECRET\n"}},
		{"add messages", []string{"commit-messages"}, nil, []string{"HISTORY_SECRET\n", "MESSAGE_SECRET\n"}},
		{"add notes", []string{"notes"}, nil, []string{"HISTORY_SECRET\n", "NOTE_SECRET\n"}},
		{"add unreachable", []string{"unreachable-objects"}, nil, []string{"HISTORY_SECRET\n", "LOOSE_SECRET\n"}},
		{"everything", []string{"notes", "commit-messages", "unreachable-objects"}, nil, []string{"HISTORY_SECRET\n", "LOOSE_SECRET\n", "MESSAGE_SECRET\n", "NOTE_SECRET\n"}},
		{"exclude optional resources", nil, []string{"objects", "unreachable-objects", "commit-messages", "notes"}, []string{"HISTORY_SECRET\n"}},
		{"messages only", []string{"commit-messages"}, []string{"history"}, []string{"MESSAGE_SECRET\n"}},
		{"notes only", []string{"notes"}, []string{"history"}, []string{"NOTE_SECRET\n"}},
		{"messages and notes", []string{"commit-messages", "notes"}, []string{"history"}, []string{"MESSAGE_SECRET\n", "NOTE_SECRET\n"}},
		{"unreachable only", []string{"unreachable-objects"}, []string{"history"}, []string{"LOOSE_SECRET\n"}},
		{"objects only", []string{"objects"}, []string{"history"}, []string{"HISTORY_SECRET\n", "NOTE_SECRET\n", "LOOSE_SECRET\n"}},
		{"objects subsume unreachable", []string{"objects", "unreachable-objects"}, []string{"history"}, []string{"HISTORY_SECRET\n", "NOTE_SECRET\n", "LOOSE_SECRET\n"}},
		{"objects independent of unreachable exclusion", []string{"objects"}, []string{"history", "unreachable-objects"}, []string{"HISTORY_SECRET\n", "NOTE_SECRET\n", "LOOSE_SECRET\n"}},
		{"objects plus history", []string{"objects"}, nil, []string{"HISTORY_SECRET\n", "HISTORY_SECRET\n", "NOTE_SECRET\n", "LOOSE_SECRET\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, f := range collect(t, &Source{RepoPath: repo, Include: tc.include, Exclude: tc.exclude}) {
				got = append(got, f.Raw)
			}
			require.ElementsMatch(t, tc.want, got)
		})
	}
	for _, s := range []Source{
		{Include: []string{"unknown"}}, {Exclude: []string{"unknown"}},
		{Include: []string{""}}, {Exclude: []string{""}},
		{Exclude: []string{"history"}},
		{Include: []string{"merges", "notes"}, Exclude: []string{"history"}},
		{Include: []string{"merge-edits", "notes"}, Exclude: []string{"history"}},
		{Exclude: []string{"history", "notes", "commit-messages"}},
	} {
		s.RepoPath = repo
		require.Error(t, s.Validate())
	}
	for _, resource := range []string{"history", "merges", "merge-edits", "objects", "unreachable-objects", "notes", "commit-messages", "tag-messages", "reflogs"} {
		s := &Source{RepoPath: repo, Include: []string{resource}, Exclude: []string{resource}}
		require.ErrorContains(t, s.Validate(), "both included and excluded")
	}
}

func TestExcludedGitResourcesAreNotRead(t *testing.T) {
	repo := initRepo(t)
	commitID := commitFile(t, repo, "file", "LOOSE_SECRET\n", "MESSAGE_SECRET")
	gitFixture(t, repo, "notes", "add", "-m", "NOTE_SECRET")
	treeID := gitFixture(t, repo, "rev-parse", "HEAD^{tree}")
	t.Setenv("PATH", t.TempDir())
	require.NoError(t, os.Remove(filepath.Join(repo, ".git", "objects", treeID[:2], treeID[2:])))
	messages := &Source{RepoPath: repo, Include: []string{"commit-messages"}, Exclude: []string{"history"}}
	fs := collect(t, messages)
	require.Len(t, fs, 1)
	require.Equal(t, "MESSAGE_SECRET\n", fs[0].Raw)
	stop := errors.New("consumer stopped")
	require.ErrorIs(t, messages.Fragments(t.Context(), func(sources.Fragment, error) error { return stop }), stop)
	err := (&Source{RepoPath: repo}).Fragments(t.Context(), func(sources.Fragment, error) error { return nil })
	require.Error(t, err, "history would need the removed tree")
	require.NoError(t, os.Remove(filepath.Join(repo, ".git", "objects", commitID[:2], commitID[2:])))
	fs = collect(t, &Source{RepoPath: repo, Include: []string{"notes"}, Exclude: []string{"history"}})
	require.Len(t, fs, 1)
	require.Equal(t, "NOTE_SECRET\n", fs[0].Raw)
	fs = collect(t, &Source{RepoPath: repo, Include: []string{"objects"}, Exclude: []string{"history"}})
	var raw []string
	for _, f := range fs {
		raw = append(raw, f.Raw)
	}
	require.ElementsMatch(t, []string{"LOOSE_SECRET\n", "NOTE_SECRET\n"}, raw)
	err = (&Source{RepoPath: repo, Include: []string{"unreachable-objects"}, Exclude: []string{"history"}}).Fragments(t.Context(), func(sources.Fragment, error) error { return nil })
	require.ErrorContains(t, err, "missing from object inventory", "broken reachability must not turn reachable blobs into unreachable ones")
}

func TestObjectScanCancellationAndLinks(t *testing.T) {
	repo := initRepo(t)
	file := filepath.Join(repo, "file")
	require.NoError(t, os.WriteFile(file, []byte("OBJECT_SECRET\n"), 0600))
	id := gitFixture(t, repo, "hash-object", "-w", file)
	t.Setenv("PATH", t.TempDir())
	for _, resource := range []string{"objects", "unreachable-objects"} {
		s := &Source{RepoPath: repo, Include: []string{resource}, Exclude: []string{"history"}}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		require.ErrorIs(t, s.Fragments(ctx, func(sources.Fragment, error) error { t.Fatal("yield after cancellation"); return nil }), context.Canceled)
		stop := errors.New("stop")
		require.ErrorIs(t, s.Fragments(t.Context(), func(sources.Fragment, error) error { return stop }), stop)
	}
	path := filepath.Join(repo, ".git", "objects", id[:2], id[2:])
	outside := filepath.Join(t.TempDir(), "object")
	require.NoError(t, os.Rename(path, outside))
	if err := os.Symlink(outside, path); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	s := &Source{RepoPath: repo, Include: []string{"objects"}, Exclude: []string{"history"}}
	require.ErrorContains(t, s.Fragments(t.Context(), func(sources.Fragment, error) error { t.Fatal("yield from linked object"); return nil }), "not a regular file")
	require.NoError(t, os.Remove(path))
	dir := filepath.Dir(path)
	require.NoError(t, os.Remove(dir))
	require.NoError(t, os.Symlink(filepath.Dir(outside), dir))
	require.ErrorContains(t, s.Fragments(t.Context(), func(sources.Fragment, error) error { t.Fatal("yield from linked object directory"); return nil }), "not a directory")
}

func TestUTF16(t *testing.T) {
	encode := func(s string) string {
		var out []byte
		for _, u := range utf16.Encode([]rune(s)) {
			out = binary.LittleEndian.AppendUint16(out, u)
		}
		return string(out)
	}
	const filler = "# 以上の設定\r\nkey = value\r\n"
	repo := initRepo(t)
	commitFile(t, repo, "late.env", strings.Repeat("# plain\n", 2000)+encode("TOKEN_LATE\r\n"), "append past the binary check")
	commitFile(t, repo, "app.exe", "MZ\x00\x00\x01\x00"+encode("TOKEN_BINARY")+"\x00\x00", "binary")
	// Neither file is binary, even with U+4E00 / U+3000 NULs before any ASCII.
	commitFile(t, repo, "zh.env", encode("第一章\r\nTOKEN_CHINESE\r\n"), "U+4E00 before any ASCII")
	commitFile(t, repo, "short.env", encode("第一章\r\nTOKEN_SHORT"), "U+4E00 and few other NULs")
	commitFile(t, repo, "two_u4e00.env", encode("一一TOKEN_TWO_U4E00"), "two U+4E00 directly before token")
	commitFile(t, repo, "wide.env", encode("　　　　設定\r\nTOKEN_WIDE\r\n"), "wide spaces before any ASCII")
	commitFile(t, repo, "stray.env", encode("\ufeff"+filler+"\x00\r\nTOKEN_NUL\r\n"), "stray NUL")
	commitFile(t, repo, "app.ps1", encode("\ufeff"+filler+"TOKEN_FIRST\r\n"), "create")
	commitFile(t, repo, "app.ps1", encode("\ufeff"+filler+"TOKEN_FIRST\r\nTOKEN_SECOND\r\n"), "edit")
	commitFile(t, repo, "app.ps1", filler+"TOKEN_FIRST\r\nTOKEN_SECOND\r\n", "convert to UTF-8")
	// Blobs this large are checked for NULs before a delta is applied.
	big := "\ufeff" + strings.Repeat(filler, 60_000)
	commitFile(t, repo, "big.reg", encode(big+"TOKEN_BIG\r\n"), "big")
	commitFile(t, repo, "big.reg", encode(big+"TOKEN_BIG\r\nTOKEN_DELTA\r\n"), "big edit")

	check := func(t *testing.T) {
		for _, archives := range []Source{
			{RepoPath: repo},
			{RepoPath: repo, MaxArchiveDepth: 2},
			{RepoPath: repo, MaxArchiveDepth: 2, BuiltinArchiveFormats: true},
		} {
			got := map[string]string{}
			for _, f := range collect(t, &archives) {
				for i, line := range strings.Split(f.Raw, "\r\n") {
					if idx := strings.Index(line, "TOKEN_"); idx >= 0 {
						tok := line[idx:]
						require.NotContains(t, got, tok, "reported twice")
						got[tok] = fmt.Sprintf("%s:%d", f.Attr(sources.AttrPath), f.StartLine+i)
					}
				}
			}
			delete(got, "TOKEN_LATE") // Its fragment mixes line endings.
			require.Equal(t, map[string]string{
				"TOKEN_FIRST": "app.ps1:3", "TOKEN_SECOND": "app.ps1:4",
				"TOKEN_CHINESE": "zh.env:2", "TOKEN_SHORT": "short.env:2",
				"TOKEN_TWO_U4E00": "two_u4e00.env:1", "TOKEN_WIDE": "wide.env:2",
				"TOKEN_NUL": "stray.env:4",
				"TOKEN_BIG": "big.reg:120001", "TOKEN_DELTA": "big.reg:120002",
			}, got)
			require.True(t, slices.ContainsFunc(collect(t, &archives), func(f sources.Fragment) bool {
				return strings.HasSuffix(f.Raw, "# plain\nTOKEN_LATE\r\n")
			}))
		}
	}
	t.Run("loose", check)
	gitFixture(t, repo, "repack", "-adfq")
	t.Run("packed", check)
}
