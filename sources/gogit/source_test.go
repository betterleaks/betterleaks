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
	stdutf16 "unicode/utf16"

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

func encodeGitUTF16(s string, littleEndian, bom bool) []byte {
	var out []byte
	if bom {
		if littleEndian {
			out = append(out, 0xFF, 0xFE)
		} else {
			out = append(out, 0xFE, 0xFF)
		}
	}
	for _, u := range stdutf16.Encode([]rune(s)) {
		if littleEndian {
			out = binary.LittleEndian.AppendUint16(out, u)
		} else {
			out = binary.BigEndian.AppendUint16(out, u)
		}
	}
	return out
}

func TestSourceUTF16HistoryAndObjects(t *testing.T) {
	repo := initRepo(t)
	gitFixture(t, repo, "config", "user.name", "UTF16 Author")
	gitFixture(t, repo, "config", "user.email", "utf16@example.test")

	// Commit 1: UTF-16LE (BOM and BOM-less), UTF-16BE (BOM), UTF-16LE with
	// UTF-8 appended, UTF-8 (>8000 bytes) with UTF-16LE appended, >64 KiB mixed
	// file whose UTF-16 begins right at byte 7,996 (pack sniff cliff), a large
	// UTF-16LE file hitting deltaSniffMinBytes, and a large true binary.
	ps1V1 := "line1\r\nTOKEN_PS1_V1\r\nline3\r\n"
	nobomText := "header\r\nTOKEN_NOBOM\r\n"
	beText := "Windows Registry Editor Version 5.00\r\n\"Secret\"=\"TOKEN_UTF16BE\"\r\n"
	const largeLines = 18000
	largeUTF16 := strings.Repeat("padding line in utf16 script\r\n", largeLines) + "$k = \"TOKEN_LARGE_UTF16\"\r\n"
	require.Greater(t, 2*len(largeUTF16), deltaSniffMinBytes)
	const latePrefixLines = 250
	latePrefix := strings.Repeat("# an ordinary line of settings, nothing to see\r\n", latePrefixLines) // 12,000 bytes (> 8000)
	lateAppended := append([]byte(latePrefix+"K=TOKEN_BEFORE_LATE\n"), encodeGitUTF16("K=TOKEN_LATE_APPEND\r\n", true, false)...)
	mixed := append(encodeGitUTF16("$a = \"TOKEN_MIXED_UTF16\"\r\n", true, true), "API_KEY=TOKEN_MIXED_UTF8\n"...)
	// Cliff fixture: 7,996 bytes of UTF-8 followed by >64 KiB of UTF-16LE with BOM
	// so the first NUL lands at byte 7,999 in pack.go's 8,000-byte sniff window.
	cliffPrefix := strings.Repeat("0123456789abcde\n", 499) + "0123456789a\n"
	require.Len(t, cliffPrefix, 7996)
	cliffBody := strings.Repeat("cliff utf16 line\r\n", 2500) + "K=TOKEN_PACK_CLIFF\r\n"
	cliffFile := append([]byte(cliffPrefix), encodeGitUTF16(cliffBody, true, true)...)
	require.Greater(t, len(cliffFile), 64<<10)
	// >64 KiB BOM-prefixed pure-CJK UTF-16LE blob with zero NULs in the first
	// 8,000 bytes and a secret later, verifying packed sniff + decodeText.
	cjkLarge := strings.Repeat("日本語秘密鍵情報", 5000) + "\r\nK=TOKEN_LARGE_CJK\r\n"
	cjkLargeRaw := encodeGitUTF16(cjkLarge, true, true)
	require.Greater(t, len(cjkLargeRaw), 64<<10)
	require.Equal(t, -1, bytes.IndexByte(cjkLargeRaw[:binarySniffBytes], 0))
	largeBin := append([]byte("\x7fELF\x00binary-header"), bytes.Repeat([]byte("A"), 80<<10)...)

	require.NoError(t, os.WriteFile(filepath.Join(repo, "deploy.ps1"), encodeGitUTF16(ps1V1, true, true), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "nobom.ps1"), encodeGitUTF16(nobomText, true, false), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "export.reg"), encodeGitUTF16(beText, false, true), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "large.ps1"), encodeGitUTF16(largeUTF16, true, true), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "mixed.env"), mixed, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "late.env"), lateAppended, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "cliff.env"), cliffFile, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "cjk_large.txt"), cjkLargeRaw, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "app.bin"), largeBin, 0o600))
	gitFixture(t, repo, "add", ".")
	gitFixture(t, repo, "commit", "-qm", "initial utf16 files")

	// Commit 2: edit only line 3 of deploy.ps1 (still UTF-16LE with BOM) and
	// append a line to large.ps1 (packed delta).
	ps1V2 := "line1\r\nTOKEN_PS1_V1\r\nTOKEN_PS1_V2\r\n"
	require.NoError(t, os.WriteFile(filepath.Join(repo, "deploy.ps1"), encodeGitUTF16(ps1V2, true, true), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "large.ps1"), encodeGitUTF16(largeUTF16+"$k = \"TOKEN_LARGE_V2\"\r\n", true, true), 0o600))
	gitFixture(t, repo, "add", "deploy.ps1", "large.ps1")
	gitFixture(t, repo, "commit", "-qm", "edit deploy.ps1 and large.ps1")

	// Commit 3: convert nobom.ps1 from UTF-16LE to UTF-8 without changing text.
	require.NoError(t, os.WriteFile(filepath.Join(repo, "nobom.ps1"), []byte(nobomText), 0o600))
	gitFixture(t, repo, "add", "nobom.ps1")
	gitFixture(t, repo, "commit", "-qm", "reencode nobom.ps1 to utf8")

	// Repack so >64 KiB packed blobs hit inflateSniffed / binarySkipPolicy.
	gitFixture(t, repo, "repack", "-adf", "--window=10", "--depth=10")

	tokens := []string{
		"TOKEN_PS1_V1", "TOKEN_PS1_V2", "TOKEN_NOBOM", "TOKEN_UTF16BE",
		"TOKEN_LARGE_UTF16", "TOKEN_LARGE_V2", "TOKEN_MIXED_UTF16", "TOKEN_MIXED_UTF8",
		"TOKEN_BEFORE_LATE", "TOKEN_LATE_APPEND", "TOKEN_PACK_CLIFF", "TOKEN_LARGE_CJK",
	}

	for _, builtinArchives := range []bool{false, true} {
		t.Run(fmt.Sprintf("history/builtin=%v", builtinArchives), func(t *testing.T) {
			fs := collect(t, &Source{
				RepoPath:              repo,
				MaxArchiveDepth:       2,
				BuiltinArchiveFormats: builtinArchives,
			})
			seen := map[string][]int{}
			for _, f := range fs {
				require.NotContains(t, f.Raw, "\x7fELF\x00binary-header", "true binary blob should be skipped")
				for _, tok := range tokens {
					if idx := strings.Index(f.Raw, tok); idx >= 0 {
						line := f.StartLine + strings.Count(f.Raw[:idx], "\n")
						seen[tok] = append(seen[tok], line)
					}
				}
			}
			// TOKEN_PS1_V1 and TOKEN_NOBOM appear once each: commit 2's edit only
			// adds line 3, and commit 3's re-encoding to UTF-8 adds no new lines.
			require.Equal(t, []int{2}, seen["TOKEN_PS1_V1"])
			require.Equal(t, []int{3}, seen["TOKEN_PS1_V2"])
			require.Equal(t, []int{2}, seen["TOKEN_NOBOM"])
			require.Equal(t, []int{2}, seen["TOKEN_UTF16BE"])
			require.Equal(t, []int{largeLines + 1}, seen["TOKEN_LARGE_UTF16"])
			require.Equal(t, []int{largeLines + 2}, seen["TOKEN_LARGE_V2"])
			require.Equal(t, []int{1}, seen["TOKEN_MIXED_UTF16"])
			require.Equal(t, []int{2}, seen["TOKEN_MIXED_UTF8"])
			require.Equal(t, []int{latePrefixLines + 1}, seen["TOKEN_BEFORE_LATE"])
			require.Equal(t, []int{latePrefixLines + 2}, seen["TOKEN_LATE_APPEND"])
			require.Equal(t, []int{500 + 2500 + 1}, seen["TOKEN_PACK_CLIFF"])
			require.Equal(t, []int{2}, seen["TOKEN_LARGE_CJK"])
		})
	}

	t.Run("notes", func(t *testing.T) {
		blob := gitFixture(t, repo, "rev-parse", "HEAD~2:nobom.ps1")
		gitFixture(t, repo, "notes", "add", "-C", blob)
		fs := collect(t, &Source{RepoPath: repo, Include: []string{"notes"}, Exclude: []string{sources.GitResourceTypeHistory}})
		require.Len(t, fs, 1)
		require.Equal(t, nobomText, fs[0].Raw)
	})

	t.Run("merge_edits", func(t *testing.T) {
		// Create a diverging branch editing deploy.ps1 (UTF-16LE with BOM) and
		// resolve a merge introducing a new line only in the merge commit.
		gitFixture(t, repo, "checkout", "-q", "-b", "side", "HEAD~1")
		sideText := "line1\r\nTOKEN_PS1_V1\r\nTOKEN_SIDE\r\n"
		require.NoError(t, os.WriteFile(filepath.Join(repo, "deploy.ps1"), encodeGitUTF16(sideText, true, true), 0o600))
		gitFixture(t, repo, "add", "deploy.ps1")
		gitFixture(t, repo, "commit", "-qm", "side edit")
		gitFixture(t, repo, "checkout", "-q", "main")
		_ = gitInputAllowErr(t, repo, "merge", "--no-commit", "--no-ff", "side")
		mergedText := "line1\r\nTOKEN_PS1_V1\r\nTOKEN_PS1_V2\r\nTOKEN_MERGE_EDIT\r\n"
		require.NoError(t, os.WriteFile(filepath.Join(repo, "deploy.ps1"), encodeGitUTF16(mergedText, true, true), 0o600))
		gitFixture(t, repo, "add", "deploy.ps1")
		gitFixture(t, repo, "commit", "-qm", "merge side with edit")

		fs := collect(t, &Source{
			RepoPath: repo,
			Include:  []string{sources.GitResourceTypeMergeEdits},
		})
		var mergeLines []int
		for _, f := range fs {
			if idx := strings.Index(f.Raw, "TOKEN_MERGE_EDIT"); idx >= 0 {
				mergeLines = append(mergeLines, f.StartLine+strings.Count(f.Raw[:idx], "\n"))
			}
		}
		require.Equal(t, []int{4}, mergeLines)
	})

	t.Run("objects", func(t *testing.T) {
		for _, builtinArchives := range []bool{false, true} {
			t.Run(fmt.Sprintf("builtin=%v", builtinArchives), func(t *testing.T) {
				fs := collect(t, &Source{
					RepoPath:              repo,
					Include:               []string{sources.GitResourceTypeObjects},
					Exclude:               []string{sources.GitResourceTypeHistory},
					MaxArchiveDepth:       2,
					BuiltinArchiveFormats: builtinArchives,
				})
				found := map[string]bool{}
				for _, f := range fs {
					for _, tok := range tokens {
						if strings.Contains(f.Raw, tok) {
							found[tok] = true
						}
					}
				}
				for _, tok := range tokens {
					require.True(t, found[tok], "expected %s in objects scan (builtin=%v)", tok, builtinArchives)
				}
			})
		}
	})
}

func gitInputAllowErr(t *testing.T, repo string, args ...string) error {
	t.Helper()
	binary, err := lookupGitBinary()
	if err != nil {
		t.Skip("Git fixture generator unavailable")
	}
	cmd := exec.Command(binary, append([]string{"-c", "maintenance.auto=false", "-C", repo}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
	return cmd.Run()
}
