package sources

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fatih/semgroup"
	"github.com/stretchr/testify/require"
)

// gitFixture is a test repository driven by the Git CLI, without the user's
// global or system configuration.
type gitFixture struct {
	t    *testing.T
	path string
}

func newGitFixture(t *testing.T, initArgs ...string) *gitFixture {
	t.Helper()
	f := &gitFixture{t: t, path: t.TempDir()}
	f.git(append(append([]string{"init", "-q", "-b", "main"}, initArgs...), ".")...)
	f.git("config", "user.name", "Test User")
	f.git("config", "user.email", "test@example.com")
	f.git("config", "commit.gpgSign", "false")
	return f
}

func (f *gitFixture) gitIn(dir, stdin string, args ...string) string {
	f.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = gitConfigIsolationEnv()
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	require.NoError(f.t, err, "git %s: %s", strings.Join(args, " "), out)
	return strings.TrimSpace(string(out))
}

func (f *gitFixture) git(args ...string) string {
	f.t.Helper()
	return f.gitIn(f.path, "", args...)
}

func (f *gitFixture) write(name, content string) {
	f.t.Helper()
	path := filepath.Join(f.path, name)
	require.NoError(f.t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(f.t, os.WriteFile(path, []byte(content), 0o644))
}

func (f *gitFixture) appendConfig(text string) {
	f.t.Helper()
	file, err := os.OpenFile(filepath.Join(f.path, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(f.t, err)
	_, err = file.WriteString(text)
	require.NoError(f.t, errors.Join(err, file.Close()))
}

func (f *gitFixture) commit(message string) string {
	f.t.Helper()
	f.git("add", "-A")
	f.git("commit", "-q", "-m", message)
	return f.git("rev-parse", "HEAD")
}

// signedCommit commits the index with a gpgsig header, which
// log.showSignature asks Git to verify with gpg.program.
func (f *gitFixture) signedCommit(message string) {
	f.t.Helper()
	f.git("add", "-A")
	body := fmt.Sprintf("tree %s\nparent %s\n"+
		"author Test User <test@example.com> 1700000000 +0000\n"+
		"committer Test User <test@example.com> 1700000000 +0000\n"+
		"gpgsig -----BEGIN PGP SIGNATURE-----\n \n -----END PGP SIGNATURE-----\n\n%s\n",
		f.git("write-tree"), f.git("rev-parse", "HEAD"), message)
	f.git("update-ref", "HEAD", f.gitIn(f.path, body, "hash-object", "-t", "commit", "-w", "--stdin"))
}

// scanGit returns the fragments a scan yields, as sorted "sha path:line raw" strings.
func scanGit(t *testing.T, path, mode, logOpts string, opts GitOptions) []string {
	t.Helper()
	ctx := t.Context()
	sema := semgroup.NewGroup(ctx, 4)
	var src Source
	switch mode {
	case "history", "single-worker", "parallel":
		workers := map[string]int{"history": 0, "single-worker": 1, "parallel": 2}[mode]
		src = &Git{RepoPath: path, LogOpts: logOpts, Workers: workers, Sema: sema, MaxArchiveDepth: 2, TrustLocalGitConfig: opts.TrustLocalGitConfig}
	case "command":
		cmd, err := opts.NewLogCmd(ctx, path, logOpts)
		require.NoError(t, err)
		src = &Git{Cmd: cmd, Sema: sema, MaxArchiveDepth: 2}
	case "legacy-parallel":
		src = &ParallelGit{RepoPath: path, LogOpts: logOpts, Workers: 2, Sema: sema, MaxArchiveDepth: 2, TrustLocalGitConfig: opts.TrustLocalGitConfig}
	case "legacy-auto":
		src = &ParallelGit{RepoPath: path, LogOpts: logOpts, Sema: sema, MaxArchiveDepth: 2, TrustLocalGitConfig: opts.TrustLocalGitConfig}
	case "staged", "worktree":
		cmd, err := opts.NewDiffCmd(ctx, path, mode == "staged")
		require.NoError(t, err)
		src = &Git{Cmd: cmd, Sema: sema, MaxArchiveDepth: 2}
	default:
		t.Fatalf("unknown mode %q", mode)
	}
	var (
		mu        sync.Mutex
		fragments []string
		errs      []error
	)
	require.NoError(t, src.Fragments(ctx, func(f Fragment, err error) error {
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		fragments = append(fragments, fmt.Sprintf("%s %s:%d %s", f.Attr(AttrGitSHA), f.Attr(AttrPath), f.StartLine, f.Raw))
		return nil
	}))
	require.NoError(t, sema.Wait())
	require.NoError(t, errors.Join(errs...))
	slices.Sort(fragments)
	return fragments
}

// useTempDir points os.TempDir at a fresh directory and returns it.
func useTempDir(t *testing.T) string {
	dir := t.TempDir()
	for _, key := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(key, dir)
	}
	return dir
}

func requireNoPrivateGitDirectories(t *testing.T, temp string) {
	t.Helper()
	// Apple Git's launcher may leave an xcrun_db cache in TMPDIR. Check the
	// directories owned by the scan rather than unrelated tool caches.
	entries, err := filepath.Glob(filepath.Join(temp, "betterleaks-git-*"))
	require.NoError(t, err)
	require.Empty(t, entries, "private Git directory left behind")
}

var gitScanModes = []string{"history", "parallel", "staged", "worktree"}

func TestGitIsolationBlocksFSMonitor(t *testing.T) {
	f := newGitFixture(t)
	f.write("secret.txt", "HISTORY_SECRET\n")
	f.commit("first")
	f.write("secret.txt", "STAGED_SECRET\n")
	f.git("add", "secret.txt")
	f.write("secret.txt", "WORKTREE_SECRET\n")
	want := make(map[string][]string)
	for _, mode := range []string{"staged", "worktree"} {
		want[mode] = scanGit(t, f.path, mode, "", GitOptions{})
		require.NotEmpty(t, want[mode])
	}

	marker := filepath.Join(t.TempDir(), "fsmonitor-ran")
	f.git("config", "core.fsmonitor", fmt.Sprintf("echo ran >> '%s'; false", filepath.ToSlash(marker)))
	// Positive control: this exact hook executes in a normal working-tree diff.
	f.git("diff", "--no-ext-diff")
	require.FileExists(t, marker)
	require.NoError(t, os.Remove(marker))
	for _, mode := range []string{"staged", "worktree"} {
		require.Equal(t, want[mode], scanGit(t, f.path, mode, "", GitOptions{}))
		require.NoFileExists(t, marker)
	}
}

func TestGitIsolationBlocksRepositoryPrograms(t *testing.T) {
	f := newGitFixture(t)
	f.write(".gitattributes", "*.txt diff=hostile filter=hostile\n")
	f.write("secret.txt", "HISTORY_SECRET_ONE\n")
	f.commit("first")
	f.write("secret.txt", "HISTORY_SECRET_TWO\n")
	f.commit("second")
	f.write("signed.txt", "SIGNED_COMMIT_SECRET\n")
	f.signedCommit("signed")
	f.write("secret.txt", "STAGED_SECRET\n")
	f.git("add", "secret.txt")
	f.write("secret.txt", "WORKTREE_SECRET\n")

	want := make(map[string][]string)
	for _, mode := range gitScanModes {
		want[mode] = scanGit(t, f.path, mode, "", GitOptions{TrustLocalGitConfig: true})
		require.NotEmpty(t, want[mode], mode)
	}

	// Every helper appends to the marker and passes its input through.
	dir := t.TempDir()
	marker := filepath.ToSlash(filepath.Join(dir, "marker"))
	helper := filepath.ToSlash(filepath.Join(dir, "helper"))
	script := fmt.Sprintf("#!/bin/sh\necho \"$0 $*\" >> '%s'\ncat\n", marker)
	require.NoError(t, os.WriteFile(helper, []byte(script), 0o755))
	shell := "'" + helper + "'"
	included := filepath.Join(dir, "included.config")
	require.NoError(t, os.WriteFile(included, []byte(fmt.Sprintf("[diff \"hostile\"]\n\ttextconv = %q\n", shell)), 0o600))
	hooks := filepath.Join(dir, "hooks")
	for _, hooksDir := range []string{hooks, filepath.Join(f.path, ".git", "hooks")} {
		for _, hook := range []string{"post-index-change", "reference-transaction"} {
			require.NoError(t, os.MkdirAll(hooksDir, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(hooksDir, hook), []byte(script), 0o755))
		}
	}
	f.git("config", "include.path", filepath.ToSlash(included))
	for key, value := range map[string]string{
		"diff.hostile.command":  shell,
		"filter.hostile.clean":  shell,
		"filter.hostile.smudge": shell,
		"diff.external":         shell,
		"core.fsmonitor":        shell,
		"core.pager":            shell,
		"core.hooksPath":        filepath.ToSlash(hooks),
		"log.showSignature":     "true",
		"gpg.program":           helper,
	} {
		f.git("config", key, value)
	}
	f.write(".git/info/attributes", "* diff=hostile filter=hostile\n")
	// Make the index stale, so a working-tree diff would refresh and rewrite it.
	future := time.Now().Add(time.Hour)
	require.NoError(t, os.Chtimes(filepath.Join(f.path, ".gitattributes"), future, future))

	original := make(map[string][]byte)
	for _, name := range []string{"config", "index", "HEAD"} {
		data, err := os.ReadFile(filepath.Join(f.path, ".git", name))
		require.NoError(t, err)
		original[name] = data
	}
	for _, mode := range gitScanModes {
		t.Run(mode, func(t *testing.T) {
			require.Equal(t, want[mode], scanGit(t, f.path, mode, "", GitOptions{}))
			require.NoFileExists(t, marker)
		})
	}
	for _, mode := range []string{"history", "parallel"} {
		t.Run(mode+" forced text", func(t *testing.T) {
			got := scanGit(t, f.path, mode, "--all --text -- secret.txt", GitOptions{})
			require.Contains(t, strings.Join(got, "\n"), "HISTORY_SECRET_ONE")
			require.Contains(t, strings.Join(got, "\n"), "HISTORY_SECRET_TWO")
			require.NoFileExists(t, marker)
		})
	}
	for name, data := range original {
		current, err := os.ReadFile(filepath.Join(f.path, ".git", name))
		require.NoError(t, err)
		require.Equal(t, data, current, name)
	}

	// Positive control: trusting the repository runs its textconv and gpg.program.
	cmd, err := GitOptions{TrustLocalGitConfig: true}.NewLogCmd(t.Context(), f.path, "")
	require.NoError(t, err)
	for range cmd.DiffFilesCh() {
	}
	for range cmd.ErrCh() {
	}
	_ = cmd.Wait()
	ran, err := os.ReadFile(marker)
	require.NoError(t, err)
	require.Contains(t, string(ran), "--verify", "gpg.program should run")
	require.Contains(t, string(ran), "secret.txt", "textconv should run")
}

func TestGitIsolationSkipsSubmodules(t *testing.T) {
	sub := newGitFixture(t)
	sub.write("file.txt", "SUBMODULE\n")
	sub.commit("sub")
	f := newGitFixture(t)
	f.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", sub.path, "sub")
	f.commit("add submodule")
	f.write("secret.txt", "WORKTREE_SECRET\n")
	f.git("add", "secret.txt")
	f.write("secret.txt", "WORKTREE_SECRET_TWO\n")
	f.write("sub/file.txt", "DIRTY\n")

	// Checking the dirty submodule would run Git with the submodule's configuration.
	marker := filepath.ToSlash(filepath.Join(t.TempDir(), "marker"))
	f.gitIn(filepath.Join(f.path, "sub"), "", "config", "core.fsmonitor", fmt.Sprintf("echo ran >> '%s'; false", marker))
	for _, mode := range []string{"staged", "worktree"} {
		require.NotEmpty(t, scanGit(t, f.path, mode, "", GitOptions{}), mode)
		require.NoFileExists(t, marker, mode)
	}
}

func TestGitIsolationMatchesTrustedScans(t *testing.T) {
	populate := func(f *gitFixture) {
		f.write("secret.txt", "HISTORY_SECRET\n")
		f.write("sub/nested.txt", "NESTED_SECRET\n")
		f.commit("first")
		f.git("branch", "side")
		f.git("tag", "-a", "-m", "tag", "v1")
		f.write("secret.txt", "SECOND_SECRET\n")
		f.write("archive.zip", string(buildGitHubTestZip(t, map[string]string{"inner.txt": "ARCHIVE_SECRET\n"})))
		f.commit("second")
		f.git("pack-refs", "--all")
		f.write("secret.txt", "STAGED_SECRET\n")
		f.write("sub/nested.txt", "NESTED_STAGED_SECRET\n")
		f.git("add", "-A")
		f.write("secret.txt", "WORKTREE_SECRET\n")
		f.write("sub/nested.txt", "NESTED_WORKTREE_SECRET\n")
	}
	type layout struct {
		name     string
		initArgs []string
		path     func(f *gitFixture) string
		modes    []string
	}
	layouts := []layout{
		{name: "default", modes: gitScanModes},
		{name: "sha256", initArgs: []string{"--object-format=sha256"}, modes: gitScanModes},
		{name: "reftable", initArgs: []string{"--ref-format=reftable"}, modes: gitScanModes},
		{name: "subdirectory", path: func(f *gitFixture) string { return filepath.Join(f.path, "sub") }, modes: gitScanModes},
		{name: "bare", path: func(f *gitFixture) string {
			bare := filepath.Join(t.TempDir(), "bare.git")
			f.git("clone", "-q", "--bare", f.path, bare)
			return bare
		}, modes: []string{"history", "parallel"}},
		{name: "shallow", path: func(f *gitFixture) string {
			shallow := filepath.Join(t.TempDir(), "shallow.git")
			f.git("clone", "-q", "--bare", "--depth=1", "--no-single-branch", "--no-local", f.path, shallow)
			return shallow
		}, modes: []string{"history", "parallel"}},
		{name: "linked worktree", path: func(f *gitFixture) string {
			wt := filepath.Join(t.TempDir(), "wt")
			f.git("worktree", "add", "-q", "-b", "wt", wt)
			f.gitIn(wt, "", "commit", "-q", "--allow-empty", "-m", "worktree")
			require.NoError(t, os.WriteFile(filepath.Join(wt, "wt.txt"), []byte("WT_STAGED_SECRET\n"), 0o644))
			f.gitIn(wt, "", "add", "wt.txt")
			require.NoError(t, os.WriteFile(filepath.Join(wt, "wt.txt"), []byte("WT_WORKTREE_SECRET\n"), 0o644))
			return wt
		}, modes: gitScanModes},
	}
	for _, l := range layouts {
		t.Run(l.name, func(t *testing.T) {
			cmd := exec.Command("git", append(append([]string{"init", "-q"}, l.initArgs...), t.TempDir())...)
			cmd.Env = gitConfigIsolationEnv()
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Skipf("git does not support %v: %s", l.initArgs, out)
			}
			f := newGitFixture(t, l.initArgs...)
			populate(f)
			path := f.path
			if l.path != nil {
				path = l.path(f)
			}
			for _, mode := range l.modes {
				for _, logOpts := range []string{"", "--all", "side..main"} {
					if logOpts != "" && (mode == "staged" || mode == "worktree") {
						continue
					}
					trusted := scanGit(t, path, mode, logOpts, GitOptions{TrustLocalGitConfig: true})
					require.NotEmpty(t, trusted, "%s %s", mode, logOpts)
					require.Equal(t, trusted, scanGit(t, path, mode, logOpts, GitOptions{}), "%s %s", mode, logOpts)
				}
			}
		})
	}
}

func TestGitIsolationHistoryPathspecs(t *testing.T) {
	f := newGitFixture(t)
	for i := range 3 {
		for _, name := range []string{"nested.txt", "sub/nested.txt", "sub/skip.txt", "sub/with space.txt", "sub/deep/inner.txt"} {
			f.write(name, fmt.Sprintf("SECRET_%d_%s\n", i, name))
		}
		f.commit(fmt.Sprintf("commit %d", i))
	}
	path := filepath.Join(f.path, "sub")
	for _, opts := range []string{
		"--all -- nested.txt",
		"--all -- .",
		"--all -- ../nested.txt",
		"--all -- 'with space.txt'",
		"--all -- '*.txt' ':(exclude)skip.txt'",
		"--all -- ':(glob)**/*.txt' ':(exclude)deep/*'",
		"--all -- ':(top)nested.txt'",
		"--all -- ':/nested.txt'",
		"--all -- ':(literal)nested.txt'",
		"--all -- '" + filepath.ToSlash(filepath.Join(path, "nested.txt")) + "'",
	} {
		t.Run(opts, func(t *testing.T) {
			want := scanGit(t, path, "history", opts, GitOptions{TrustLocalGitConfig: true})
			require.NotEmpty(t, want)
			for _, mode := range []string{"history", "parallel"} {
				require.Equal(t, want, scanGit(t, path, mode, opts, GitOptions{}), mode)
			}
		})
	}
	// The caller's working-tree attributes must still not hide history.
	f.write(".gitattributes", "*.txt -diff\n")
	got := scanGit(t, path, "history", "--all -- nested.txt", GitOptions{})
	require.Len(t, got, 3)
}

func TestGitIsolationSymlinkedSource(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation can require privileges on Windows")
	}
	f := newGitFixture(t)
	for i := range 3 {
		f.write("sub/secret.txt", fmt.Sprintf("HISTORY_SECRET_%d\n", i))
		f.write("other.txt", fmt.Sprintf("OTHER_SECRET_%d\n", i))
		f.commit(fmt.Sprintf("commit %d", i))
	}
	f.write("sub/deleted.txt", "DELETED_HISTORY_SECRET\n")
	f.commit("historical file")
	f.git("rm", "sub/deleted.txt")
	f.commit("delete historical file")
	f.write("sub/secret.txt", "STAGED_SECRET\n")
	f.git("add", "sub/secret.txt")
	f.write("sub/secret.txt", "WORKTREE_SECRET\n")
	link := filepath.Join(t.TempDir(), "linked-subdirectory")
	require.NoError(t, os.Symlink(filepath.Join(f.path, "sub"), link))
	for _, mode := range gitScanModes {
		t.Run(mode, func(t *testing.T) {
			logOpts := ""
			if mode == "history" || mode == "parallel" {
				logOpts = "--all -- secret.txt"
			}
			want := scanGit(t, link, mode, logOpts, GitOptions{TrustLocalGitConfig: true})
			require.NotEmpty(t, want)
			require.Equal(t, want, scanGit(t, link, mode, logOpts, GitOptions{}))
		})
	}
	rootLink := filepath.Join(t.TempDir(), "linked-root")
	require.NoError(t, os.Symlink(f.path, rootLink))
	for _, pathspec := range []string{"secret.txt", "deleted.txt", "*.txt"} {
		t.Run("absolute/"+pathspec, func(t *testing.T) {
			opts := "--all -- '" + filepath.ToSlash(filepath.Join(rootLink, "sub", pathspec)) + "'"
			want := scanGit(t, link, "history", opts, GitOptions{TrustLocalGitConfig: true})
			require.NotEmpty(t, want)
			for _, mode := range []string{"history", "parallel"} {
				require.Equal(t, want, scanGit(t, link, mode, opts, GitOptions{}))
			}
		})
	}
	t.Run("absolute-subdirectory-alias-reports-error", func(t *testing.T) {
		pathspec := filepath.Join(link, "secret.txt")
		native := exec.CommandContext(t.Context(), "git", "-C", link, "log", "-p", "--all", "--", pathspec)
		native.Env = gitConfigIsolationEnv()
		out, err := native.CombinedOutput()
		require.Error(t, err)
		require.Contains(t, string(out), "outside repository")
		// This unsupported native path form must fail the scan, rather than
		// reporting success with no findings, in both execution modes.
		for _, parallel := range []bool{false, true} {
			sema := semgroup.NewGroup(t.Context(), 4)
			opts := "--all -- '" + filepath.ToSlash(pathspec) + "'"
			var src Source
			if parallel {
				src = &ParallelGit{RepoPath: link, LogOpts: opts, Workers: 2, Sema: sema}
			} else {
				cmd, err := (GitOptions{}).NewLogCmd(t.Context(), link, opts)
				require.NoError(t, err)
				src = &Git{Cmd: cmd, Sema: sema}
			}
			var reported []error
			err := src.Fragments(t.Context(), func(_ Fragment, err error) error {
				if err != nil {
					reported = append(reported, err)
				}
				return nil
			})
			require.NoError(t, sema.Wait())
			require.Error(t, errors.Join(append(reported, err)...), "parallel=%t", parallel)
		}
	})
}

func TestGitIsolationConfiguredWorktree(t *testing.T) {
	for _, relative := range []bool{false, true} {
		for _, worktreeConfig := range []bool{false, true} {
			t.Run(fmt.Sprintf("relative=%t/worktreeConfig=%t", relative, worktreeConfig), func(t *testing.T) {
				f := newGitFixture(t)
				for i := range 3 {
					f.write("secret.txt", fmt.Sprintf("HISTORY_SECRET_%d\n", i))
					f.write("sub/nested.txt", fmt.Sprintf("NESTED_SECRET_%d\n", i))
					f.commit(fmt.Sprintf("commit %d", i))
				}
				worktree := filepath.Join(f.path, "tree")
				require.NoError(t, os.Mkdir(worktree, 0o755))
				for _, name := range []string{"secret.txt", "sub"} {
					require.NoError(t, os.Rename(filepath.Join(f.path, name), filepath.Join(worktree, name)))
				}
				value := filepath.ToSlash(worktree)
				if relative {
					value = "../tree"
				}
				if worktreeConfig {
					f.git("config", "extensions.worktreeConfig", "true")
					// The per-worktree value must override this common setting.
					f.git("config", "core.worktree", "..")
					f.git("config", "--worktree", "core.worktree", value)
				} else {
					f.git("config", "core.worktree", value)
				}
				for _, name := range []string{"secret.txt", "sub/nested.txt"} {
					require.NoError(t, os.WriteFile(filepath.Join(worktree, name), []byte("STAGED_SECRET\n"), 0o644))
				}
				f.gitIn(worktree, "", "add", "-A")
				for _, name := range []string{"secret.txt", "sub/nested.txt"} {
					require.NoError(t, os.WriteFile(filepath.Join(worktree, name), []byte("WORKTREE_SECRET\n"), 0o644))
				}
				for _, sub := range []string{"", "sub", ".."} {
					for _, mode := range gitScanModes {
						t.Run(filepath.Join(sub, mode), func(t *testing.T) {
							path := filepath.Join(worktree, sub)
							logOpts := ""
							if mode == "history" || mode == "parallel" {
								logOpts = "--all -- ."
							}
							want := scanGit(t, path, mode, logOpts, GitOptions{TrustLocalGitConfig: true})
							require.NotEmpty(t, want)
							require.Equal(t, want, scanGit(t, path, mode, logOpts, GitOptions{}))
						})
					}
				}
			})
		}
	}
}

func TestGitIsolationWorktreeRootPrecedence(t *testing.T) {
	for _, kind := range []string{"linked", "linked-config.worktree", "GIT_WORK_TREE"} {
		t.Run(kind, func(t *testing.T) {
			f := newGitFixture(t)
			for i := range 3 {
				f.write("secret.txt", fmt.Sprintf("HISTORY_SECRET_%d\n", i))
				f.commit(fmt.Sprintf("commit %d", i))
			}
			path := f.path
			if strings.HasPrefix(kind, "linked") {
				path = filepath.Join(t.TempDir(), "linked")
				f.git("worktree", "add", "-q", "-b", "linked", path)
				f.git("config", "core.worktree", filepath.ToSlash(f.path))
				if kind == "linked-config.worktree" {
					f.git("config", "extensions.worktreeConfig", "true")
					layout, err := findGitLayout(path)
					require.NoError(t, err)
					// A relative override is relative to this worktree's Git
					// directory, not the common directory or source argument.
					rel, err := filepath.Rel(layout.gitDir, path)
					require.NoError(t, err)
					f.gitIn(path, "", "config", "--worktree", "core.worktree", filepath.ToSlash(rel))
				}
			} else {
				f.git("config", "core.worktree", "../missing")
				t.Setenv("GIT_WORK_TREE", path)
			}
			require.NoError(t, os.WriteFile(filepath.Join(path, "secret.txt"), []byte("STAGED_SECRET\n"), 0o644))
			f.gitIn(path, "", "add", "secret.txt")
			require.NoError(t, os.WriteFile(filepath.Join(path, "secret.txt"), []byte("WORKTREE_SECRET\n"), 0o644))
			for _, mode := range gitScanModes {
				want := scanGit(t, path, mode, "", GitOptions{TrustLocalGitConfig: true})
				require.NotEmpty(t, want)
				require.Equal(t, want, scanGit(t, path, mode, "", GitOptions{}), mode)
			}
		})
	}
}

func TestGitIsolationExternalWorktree(t *testing.T) {
	for _, kind := range []string{"common-config", "config.worktree", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			f := newGitFixture(t)
			f.write("secret.txt", "HISTORY_SECRET\n")
			f.commit("base")
			f.write("secret.txt", "STAGED_SECRET\n")
			f.git("add", "secret.txt")
			outside := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("EXTERNAL_CANARY\n"), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(outside, ".mailmap"), []byte("Outside User <outside@example.com> <test@example.com>\n"), 0o644))
			configured := outside
			if kind == "symlink" {
				if runtime.GOOS == "windows" {
					t.Skip("symlink creation can require privileges on Windows")
				}
				configured = filepath.Join(f.path, "linked-outside")
				require.NoError(t, os.Symlink(outside, configured))
			}
			if kind == "config.worktree" {
				f.git("config", "extensions.worktreeConfig", "true")
				f.git("config", "--worktree", "core.worktree", filepath.ToSlash(configured))
			} else {
				f.git("config", "core.worktree", filepath.ToSlash(configured))
			}
			// Positive control: Git's ordinary behavior reads this unrelated file.
			trusted := scanGit(t, f.path, "worktree", "", GitOptions{TrustLocalGitConfig: true})
			require.Contains(t, strings.Join(trusted, "\n"), "EXTERNAL_CANARY")
			r, err := openGitRepo(t.Context(), f.path, GitOptions{}, true)
			if r != nil {
				r.Close()
			}
			require.ErrorContains(t, err, "outside the discovered checkout")

			// History still works, but must not copy the external mailmap.
			r, err = openGitRepo(t.Context(), f.path, GitOptions{}, false)
			require.NoError(t, err)
			defer r.Close()
			require.NoFileExists(t, filepath.Join(r.workTree, ".mailmap"))
			require.Contains(t, strings.Join(scanGit(t, f.path, "history", "", GitOptions{}), "\n"), "HISTORY_SECRET")

			// Selecting a different worktree explicitly is a caller decision.
			t.Setenv("GIT_WORK_TREE", outside)
			require.Equal(t, trusted, scanGit(t, f.path, "worktree", "", GitOptions{}))
		})
	}
}

func TestGitIsolationHistoryWithoutCheckout(t *testing.T) {
	for _, kind := range []string{"common-config", "config.worktree", "linked-config.worktree", "saved-git-directory", "GIT_WORK_TREE"} {
		t.Run(kind, func(t *testing.T) {
			f := newGitFixture(t)
			for i := range 3 {
				f.write("secret.txt", fmt.Sprintf("HISTORY_SECRET_%d\n", i))
				f.write("sub/secret.txt", fmt.Sprintf("SUB_HISTORY_SECRET_%d\n", i))
				f.commit(fmt.Sprintf("commit %d", i))
			}
			want := scanGit(t, f.path, "history", "--all", GitOptions{TrustLocalGitConfig: true})
			wantPath := scanGit(t, f.path, "history", "--all -- sub/secret.txt", GitOptions{TrustLocalGitConfig: true})
			missing := filepath.Join(f.path, "missing")
			path := f.path
			if kind == "linked-config.worktree" {
				path = filepath.Join(t.TempDir(), "linked")
				f.git("worktree", "add", "-q", "-b", "linked", path)
			}
			if strings.HasSuffix(kind, "config.worktree") {
				f.git("config", "extensions.worktreeConfig", "true")
				f.gitIn(path, "", "config", "--worktree", "core.worktree", filepath.ToSlash(missing))
			} else if kind == "GIT_WORK_TREE" {
				t.Setenv("GIT_WORK_TREE", missing)
			} else {
				f.git("config", "core.worktree", filepath.ToSlash(missing))
			}
			if kind == "saved-git-directory" {
				path = filepath.Join(t.TempDir(), "saved.git")
				require.NoError(t, os.Rename(filepath.Join(f.path, ".git"), path))
			}
			for _, mode := range []string{"history", "parallel"} {
				require.Equal(t, want, scanGit(t, path, mode, "--all", GitOptions{}), mode)
				require.Equal(t, wantPath, scanGit(t, path, mode, "--all -- sub/secret.txt", GitOptions{}), mode)
				if kind != "saved-git-directory" {
					require.Equal(t, wantPath, scanGit(t, filepath.Join(path, "sub"), mode, "--all -- secret.txt", GitOptions{}), mode)
				}
			}
			_, err := openGitRepo(t.Context(), path, GitOptions{}, true)
			require.Error(t, err, "diff scans require an existing checkout")
		})
	}
}

func TestGitIsolationMailmap(t *testing.T) {
	for _, linked := range []bool{false, true} {
		t.Run(fmt.Sprintf("linked=%t", linked), func(t *testing.T) {
			f := newGitFixture(t)
			f.write(".mailmap", "Canonical User <canonical@example.com> <test@example.com>\n")
			for i := range 3 {
				f.write("sub/secret.txt", fmt.Sprintf("SECRET_%d\n", i))
				f.commit(fmt.Sprintf("commit %d", i))
			}
			path := f.path
			if linked {
				path = filepath.Join(t.TempDir(), "worktree")
				f.git("worktree", "add", "-q", "-b", "worktree", path)
			}
			mailmap := filepath.Join(path, ".mailmap")
			check := func(t *testing.T, want string, trustModes ...bool) {
				t.Helper()
				if len(trustModes) == 0 {
					trustModes = []bool{true, false}
				}
				for _, mode := range []string{"history", "parallel"} {
					for _, trusted := range trustModes {
						sema := semgroup.NewGroup(t.Context(), 4)
						var src Source
						if mode == "history" {
							cmd, err := (GitOptions{TrustLocalGitConfig: trusted}).NewLogCmd(t.Context(), filepath.Join(path, "sub"), "--all -- secret.txt")
							require.NoError(t, err)
							src = &Git{Cmd: cmd, Sema: sema}
						} else {
							src = &ParallelGit{RepoPath: filepath.Join(path, "sub"), LogOpts: "--all -- secret.txt", Workers: 2, Sema: sema, TrustLocalGitConfig: trusted}
						}
						var mu sync.Mutex
						var authors []string
						err := src.Fragments(t.Context(), func(fragment Fragment, err error) error {
							if err != nil {
								return err
							}
							mu.Lock()
							defer mu.Unlock()
							authors = append(authors, fragment.Attr(AttrGitAuthorName)+" <"+fragment.Attr(AttrGitAuthorEmail)+">")
							return nil
						})
						require.NoError(t, err)
						require.NoError(t, sema.Wait())
						require.Equal(t, []string{want, want, want}, authors, "%s trusted=%t", mode, trusted)
					}
				}
			}
			t.Run("committed", func(t *testing.T) { check(t, "Canonical User <canonical@example.com>") })
			require.NoError(t, os.WriteFile(mailmap, []byte("Working User <working@example.com> <test@example.com>\n"), 0o644))
			t.Run("modified", func(t *testing.T) { check(t, "Working User <working@example.com>") })
			require.NoError(t, os.Remove(mailmap))
			t.Run("missing", func(t *testing.T) { check(t, "Test User <test@example.com>") })
			t.Run("symlink", func(t *testing.T) {
				if runtime.GOOS == "windows" {
					t.Skip("symlink creation can require privileges on Windows")
				}
				target := filepath.Join(t.TempDir(), "external-mailmap")
				require.NoError(t, os.WriteFile(target, []byte("External User <external@example.com> <test@example.com>\n"), 0o644))
				require.NoError(t, os.Symlink(target, mailmap))
				// Native Git reports a stderr error for the symlink; isolation
				// ignores it without reading the target.
				check(t, "Test User <test@example.com>", false)
			})
		})
	}
}

func TestGitIsolationWorktreeConfig(t *testing.T) {
	for _, linked := range []bool{false, true} {
		t.Run(fmt.Sprintf("linked=%t", linked), func(t *testing.T) {
			f := newGitFixture(t)
			f.git("config", "core.autocrlf", "false")
			f.write("secret.txt", "UNCHANGED_SECRET\n")
			f.commit("base")
			f.git("config", "extensions.worktreeConfig", "true")
			path := f.path
			if linked {
				path = filepath.Join(t.TempDir(), "worktree")
				f.git("worktree", "add", "-q", "-b", "worktree", path)
			}
			f.gitIn(path, "", "config", "--worktree", "core.autocrlf", "true")
			require.NoError(t, os.WriteFile(filepath.Join(path, "secret.txt"), []byte("UNCHANGED_SECRET\r\n"), 0o644))
			for _, opts := range []GitOptions{{TrustLocalGitConfig: true}, {}} {
				require.Empty(t, scanGit(t, path, "worktree", "", opts))
			}
			require.NoError(t, os.WriteFile(filepath.Join(path, "secret.txt"), []byte("STAGED_SECRET\r\n"), 0o644))
			f.gitIn(path, "", "add", "secret.txt")
			require.NoError(t, os.WriteFile(filepath.Join(path, "secret.txt"), []byte("WORKTREE_SECRET\r\n"), 0o644))
			want := make(map[string][]string)
			for _, mode := range gitScanModes {
				want[mode] = scanGit(t, path, mode, "", GitOptions{TrustLocalGitConfig: true})
			}
			marker := filepath.ToSlash(filepath.Join(t.TempDir(), "marker"))
			f.gitIn(path, "", "config", "--worktree", "core.fsmonitor", "echo hostile > '"+marker+"'")
			layout, err := findGitLayout(path)
			require.NoError(t, err)
			before, err := os.ReadFile(filepath.Join(layout.gitDir, "config.worktree"))
			require.NoError(t, err)
			for _, mode := range gitScanModes {
				require.Equal(t, want[mode], scanGit(t, path, mode, "", GitOptions{}), mode)
			}
			require.NoFileExists(t, marker)
			after, err := os.ReadFile(filepath.Join(layout.gitDir, "config.worktree"))
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}

func TestGitIsolationSparseCheckout(t *testing.T) {
	for _, linked := range []bool{false, true} {
		for _, kind := range []string{"cone", "sparse-index", "non-cone"} {
			t.Run(fmt.Sprintf("%s/linked=%t", kind, linked), func(t *testing.T) {
				f := newGitFixture(t)
				f.write("included/secret.txt", "BASE\n")
				f.write("excluded/file.txt", "EXCLUDED\n")
				f.commit("base")
				path := f.path
				if linked {
					path = filepath.Join(t.TempDir(), "worktree")
					f.git("worktree", "add", "-q", "-b", "worktree", path)
				}
				args := []string{"sparse-checkout", "set", "--cone", "--no-sparse-index", "included"}
				if kind == "sparse-index" {
					args[3] = "--sparse-index"
				} else if kind == "non-cone" {
					args[2], args[4] = "--no-cone", "/included/"
				}
				f.gitIn(path, "", args...)
				file := filepath.Join(path, "included", "secret.txt")
				require.NoError(t, os.WriteFile(file, []byte("STAGED_SECRET\n"), 0o644))
				f.gitIn(path, "", "add", "included/secret.txt")
				require.NoError(t, os.WriteFile(file, []byte("WORKTREE_SECRET\n"), 0o644))
				want := make(map[string][]string)
				for _, mode := range gitScanModes {
					want[mode] = scanGit(t, path, mode, "", GitOptions{TrustLocalGitConfig: true})
					require.NotEmpty(t, want[mode])
				}
				layout, err := findGitLayout(path)
				require.NoError(t, err)
				before := make(map[string][]byte)
				for _, name := range []string{"index", "config.worktree", "info/sparse-checkout"} {
					before[name], err = os.ReadFile(filepath.Join(layout.gitDir, name))
					require.NoError(t, err)
				}
				for _, mode := range gitScanModes {
					require.Equal(t, want[mode], scanGit(t, path, mode, "", GitOptions{}), mode)
				}
				for name, data := range before {
					after, err := os.ReadFile(filepath.Join(layout.gitDir, name))
					require.NoError(t, err)
					require.Equal(t, data, after, name)
				}
			})
		}
	}
}

func TestGitIsolationIncludesOtherWorktreeHeads(t *testing.T) {
	f := newGitFixture(t)
	f.write("secret.txt", "BASE\n")
	f.commit("base")
	wt := filepath.Join(t.TempDir(), "wt")
	f.git("worktree", "add", "-q", "--detach", wt)
	require.NoError(t, os.WriteFile(filepath.Join(wt, "secret.txt"), []byte("DETACHED_WORKTREE_SECRET\n"), 0o644))
	f.gitIn(wt, "", "commit", "-q", "-am", "detached")

	got := strings.Join(scanGit(t, f.path, "history", "--all", GitOptions{}), "\n")
	require.Contains(t, got, "DETACHED_WORKTREE_SECRET")
}

func TestGitIsolationHistoryIgnoresWorkTreeAttributes(t *testing.T) {
	f := newGitFixture(t)
	f.write(".gitattributes", "*.txt -diff\n")
	f.write("secret.txt", "HIDDEN_BY_ATTRIBUTES\n")
	f.commit("first")

	require.NotContains(t, strings.Join(scanGit(t, f.path, "history", "", GitOptions{TrustLocalGitConfig: true}), "\n"), "HIDDEN_BY_ATTRIBUTES")
	require.Contains(t, strings.Join(scanGit(t, f.path, "history", "", GitOptions{}), "\n"), "HIDDEN_BY_ATTRIBUTES")
}

func TestGitIsolationHistoryBinaryAttributes(t *testing.T) {
	for _, attributes := range []string{".git/info/attributes", ".gitattributes"} {
		t.Run(attributes, func(t *testing.T) {
			f := newGitFixture(t)
			f.write(attributes, "*.bin diff\n")
			f.write("secret.bin", "BINARY_SECRET_ONE\x00tail\n")
			f.commit("binary content forced to text by attributes")
			f.write("secret.bin", "BINARY_SECRET_TWO\x00tail\n")
			f.write("other.txt", "SECOND_COMMIT\n")
			f.commit("exercise multiple history workers")

			trusted := scanGit(t, f.path, "history", "", GitOptions{TrustLocalGitConfig: true})
			require.Contains(t, strings.Join(trusted, "\n"), "BINARY_SECRET")
			for _, mode := range []string{"history", "single-worker", "parallel", "legacy-parallel", "legacy-auto"} {
				t.Run(mode, func(t *testing.T) {
					// Isolation deliberately leaves binary classification to Git.
					got := scanGit(t, f.path, mode, "", GitOptions{})
					require.NotContains(t, strings.Join(got, "\n"), "BINARY_SECRET")
					// A caller can include these files without trusting attributes.
					got = scanGit(t, f.path, mode, "--all --text -- secret.bin", GitOptions{})
					require.Len(t, got, 2)
					require.Contains(t, strings.Join(got, "\n"), "BINARY_SECRET_ONE\x00tail")
					require.Contains(t, strings.Join(got, "\n"), "BINARY_SECRET_TWO\x00tail")
				})
			}
		})
	}
}

func TestGitIsolationEnvironment(t *testing.T) {
	t.Run("GIT_INDEX_FILE", func(t *testing.T) {
		f := newGitFixture(t)
		f.write("secret.txt", "BASE\n")
		f.commit("base")
		f.write("secret.txt", "ALTERNATE_INDEX_SECRET\n")
		index := filepath.Join(t.TempDir(), "index")
		cmd := exec.Command("git", "-C", f.path, "add", "secret.txt")
		cmd.Env = append(gitConfigIsolationEnv(), "GIT_INDEX_FILE="+index)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		f.write("secret.txt", "BASE\n")

		t.Setenv("GIT_INDEX_FILE", index)
		require.Contains(t, strings.Join(scanGit(t, f.path, "staged", "", GitOptions{}), "\n"), "ALTERNATE_INDEX_SECRET")
	})

	t.Run("quarantine", func(t *testing.T) {
		// Pre-receive hooks see incoming objects only through these variables.
		f := newGitFixture(t)
		f.write("secret.txt", "BASE\n")
		f.commit("base")
		quarantine := t.TempDir()
		env := []string{
			"GIT_OBJECT_DIRECTORY=" + quarantine,
			"GIT_ALTERNATE_OBJECT_DIRECTORIES=" + filepath.Join(f.path, ".git", "objects"),
		}
		f.write("secret.txt", "QUARANTINED_SECRET\n")
		run := func(stdin string, args ...string) string {
			cmd := exec.Command("git", append([]string{"-C", f.path}, args...)...)
			cmd.Env = append(gitConfigIsolationEnv(), env...)
			cmd.Stdin = strings.NewReader(stdin)
			out, err := cmd.Output()
			require.NoError(t, err)
			return strings.TrimSpace(string(out))
		}
		run("", "add", "secret.txt")
		sha := run("incoming\n", "commit-tree", run("", "write-tree"), "-p", "HEAD")

		for _, e := range env {
			key, value, _ := strings.Cut(e, "=")
			t.Setenv(key, value)
		}
		require.Contains(t, strings.Join(scanGit(t, f.path, "history", sha, GitOptions{}), "\n"), "QUARANTINED_SECRET")
	})

	t.Run("GIT_DIR", func(t *testing.T) {
		f := newGitFixture(t)
		f.write("secret.txt", "GIT_DIR_SECRET\n")
		f.commit("base")
		t.Setenv("GIT_DIR", filepath.Join(f.path, ".git"))
		require.Contains(t, strings.Join(scanGit(t, t.TempDir(), "history", "", GitOptions{}), "\n"), "GIT_DIR_SECRET")
	})
}

func TestGitIsolationFailsClosed(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(t *testing.T, f *gitFixture) string
		staged bool
		errMsg string
	}{
		{name: "not a repository", setup: func(t *testing.T, _ *gitFixture) string { return t.TempDir() }, errMsg: "not a git repository"},
		{name: "staged scan of a bare repository", staged: true, errMsg: "no working tree", setup: func(t *testing.T, f *gitFixture) string {
			bare := filepath.Join(t.TempDir(), "bare.git")
			f.git("clone", "-q", "--bare", f.path, bare)
			return bare
		}},
		{name: "partial clone", errMsg: "--trust-local-git-config", setup: func(t *testing.T, f *gitFixture) string {
			f.appendConfig("[core]\n\trepositoryformatversion = 1\n[extensions]\n\tpartialclone = origin\n")
			return f.path
		}},
		{name: "unknown extension", errMsg: "unsupported repository extension", setup: func(t *testing.T, f *gitFixture) string {
			f.appendConfig("[core]\n\trepositoryformatversion = 1\n[extensions]\n\tfutureformat = true\n")
			return f.path
		}},
		{name: "unknown format version", errMsg: "unsupported repository format version", setup: func(t *testing.T, f *gitFixture) string {
			f.appendConfig("[core]\n\trepositoryformatversion = 2\n")
			return f.path
		}},
		{name: "main repository objects missing", errMsg: "missing object directory", setup: func(t *testing.T, f *gitFixture) string {
			wt := filepath.Join(t.TempDir(), "wt")
			f.git("worktree", "add", "-q", "-b", "wt", wt)
			require.NoError(t, os.RemoveAll(filepath.Join(f.path, ".git", "objects")))
			return wt
		}},
		{name: "symlinked ref", errMsg: "not a regular file", setup: func(t *testing.T, f *gitFixture) string {
			if runtime.GOOS == "windows" {
				t.Skip("symbolic links need privileges on Windows")
			}
			require.NoError(t, os.Symlink(filepath.Join(f.path, ".git", "config"), filepath.Join(f.path, ".git", "refs", "heads", "link")))
			return f.path
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newGitFixture(t)
			f.write("secret.txt", "SECRET\n")
			f.commit("base")
			path := tt.setup(t, f)
			temp := useTempDir(t)
			var err error
			if tt.staged {
				_, err = GitOptions{}.NewDiffCmd(t.Context(), path, true)
			} else {
				_, err = GitOptions{}.NewLogCmd(t.Context(), path, "")
			}
			require.ErrorContains(t, err, tt.errMsg)
			requireNoPrivateGitDirectories(t, temp)
		})
	}
}

func TestGitIsolationAlternateIndexPaths(t *testing.T) {
	for _, linked := range []bool{false, true} {
		for _, subdir := range []bool{false, true} {
			for _, relative := range []bool{false, true} {
				t.Run(fmt.Sprintf("linked=%t/subdir=%t/relative=%t", linked, subdir, relative), func(t *testing.T) {
					f := newGitFixture(t)
					f.write("sub/secret.txt", "BASE\n")
					f.commit("base")
					tree := f.path
					if linked {
						tree = filepath.Join(t.TempDir(), "linked")
						f.git("worktree", "add", "-q", "-b", "linked", tree)
					}
					layout, err := findGitLayout(tree)
					require.NoError(t, err)
					index := filepath.Join(layout.gitDir, "alternate-index")
					t.Setenv("GIT_INDEX_FILE", index)
					f.gitIn(tree, "", "read-tree", "HEAD")
					file := filepath.Join(tree, "sub", "secret.txt")
					require.NoError(t, os.WriteFile(file, []byte("ALTERNATE_INDEX_SECRET\n"), 0o600))
					f.gitIn(tree, "", "add", "sub/secret.txt")
					require.NoError(t, os.WriteFile(file, []byte("BASE\n"), 0o600))
					if relative {
						index, err = filepath.Rel(layout.workTree, index)
						require.NoError(t, err)
						t.Setenv("GIT_INDEX_FILE", index)
					}
					source := tree
					if subdir {
						source = filepath.Join(tree, "sub")
					}
					for _, mode := range []string{"staged", "worktree"} {
						want := scanGit(t, source, mode, "", GitOptions{TrustLocalGitConfig: true})
						require.NotEmpty(t, want)
						if mode == "staged" {
							require.Contains(t, strings.Join(want, "\n"), "ALTERNATE_INDEX_SECRET")
						}
						require.Equal(t, want, scanGit(t, source, mode, "", GitOptions{}))
					}
				})
			}
		}
	}
}

func TestGitIsolationCommonDirectoryOverride(t *testing.T) {
	for _, linked := range []bool{false, true} {
		for _, relative := range []bool{false, true} {
			t.Run(fmt.Sprintf("linked=%t/relative=%t", linked, relative), func(t *testing.T) {
				f := newGitFixture(t)
				f.write("sub/secret.txt", "HISTORY_SECRET\n")
				f.commit("base")
				tree := f.path
				if linked {
					tree = filepath.Join(t.TempDir(), "linked")
					f.git("worktree", "add", "-q", "-b", "linked", tree)
				}
				source := filepath.Join(tree, "sub")
				layout, err := findGitLayout(source)
				require.NoError(t, err)
				dir := layout.commonDir
				if relative {
					dir, err = filepath.Rel(layout.source, dir)
					require.NoError(t, err)
				}
				t.Setenv("GIT_COMMON_DIR", dir)
				if relative {
					_, err := openGitRepo(t.Context(), source, GitOptions{}, false)
					require.ErrorContains(t, err, "relative GIT_COMMON_DIR is not supported")
					return
				}
				want := scanGit(t, source, "history", "--all", GitOptions{TrustLocalGitConfig: true})
				require.NotEmpty(t, want)
				require.Equal(t, want, scanGit(t, source, "history", "--all", GitOptions{}))
				t.Setenv("GIT_COMMON_DIR", t.TempDir())
				temp := useTempDir(t)
				_, err = openGitRepo(t.Context(), source, GitOptions{}, false)
				require.ErrorContains(t, err, "GIT_COMMON_DIR selects a different shared directory")
				requireNoPrivateGitDirectories(t, temp)
			})
		}
	}
}

func TestGitIsolationMetadataLimitsCleanUp(t *testing.T) {
	f := newGitFixture(t)
	f.write("secret.txt", "BASE\n")
	f.commit("base")
	require.NoError(t, os.Truncate(filepath.Join(f.path, ".git", "logs", "HEAD"), gitMetadataMaxFile+1))
	temp := useTempDir(t)
	_, err := openGitRepo(t.Context(), f.path, GitOptions{}, false)
	require.ErrorContains(t, err, "Git metadata byte limit exceeded")
	requireNoPrivateGitDirectories(t, temp)
}

func TestGitRemoteURLWorktreeConfig(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, setting := range []string{"branch remote", "remote URL", "URL rewrite"} {
			t.Run(fmt.Sprintf("enabled=%t/%s", enabled, setting), func(t *testing.T) {
				f := newGitFixture(t)
				f.write("secret.txt", "BASE\n")
				f.commit("base")
				f.git("config", "extensions.worktreeConfig", "true")
				f.git("remote", "add", "origin", "https://example.com/common.git")
				worktree := filepath.Join(t.TempDir(), "linked")
				f.git("worktree", "add", "-q", "-b", "linked", worktree)
				switch setting {
				case "branch remote":
					f.gitIn(worktree, "", "config", "--worktree", "remote.local.url", "https://example.com/linked.git")
					f.gitIn(worktree, "", "config", "--worktree", "branch.linked.remote", "local")
				case "remote URL":
					f.gitIn(worktree, "", "config", "--worktree", "remote.origin.url", "https://example.com/linked.git")
				case "URL rewrite":
					f.gitIn(worktree, "", "config", "--worktree", "url.https://linked.example/.insteadOf", "https://example.com/")
				}
				if !enabled {
					f.git("config", "extensions.worktreeConfig", "false")
				}
				want := f.gitIn(worktree, "", "ls-remote", "--get-url")
				got, err := gitRemoteURL(t.Context(), worktree)
				require.NoError(t, err)
				require.Equal(t, want, got)
			})
		}
	}
}

func TestGitIsolationRemovesPrivateDirectory(t *testing.T) {
	f := newGitFixture(t)
	f.write("archive.zip", string(buildGitHubTestZip(t, map[string]string{"inner.txt": "ARCHIVE_SECRET\n"})))
	f.commit("archive")
	f.write("secret.txt", "STAGED\n")
	f.git("add", "secret.txt")
	temp := useTempDir(t)
	for _, mode := range gitScanModes {
		got := scanGit(t, f.path, mode, "", GitOptions{})
		if mode == "history" || mode == "parallel" {
			require.Contains(t, strings.Join(got, "\n"), "archive.zip!inner.txt")
		}
		requireNoPrivateGitDirectories(t, temp)
	}
}

func TestGitIsolationRemovesPrivateDirectoryOnCancel(t *testing.T) {
	f := newGitFixture(t)
	for i := range 20 {
		f.write("secret.txt", fmt.Sprintf("SECRET_%d\n", i))
		f.write(fmt.Sprintf("archive%d.zip", i), string(buildGitHubTestZip(t, map[string]string{"inner.txt": "ARCHIVE\n"})))
		f.commit(fmt.Sprintf("commit %d", i))
	}
	temp := useTempDir(t)
	for _, workers := range []int{0, 1, 2} {
		ctx, cancel := context.WithCancel(t.Context())
		sema := semgroup.NewGroup(ctx, 1)
		src := &Git{RepoPath: f.path, Workers: workers, Sema: sema, MaxArchiveDepth: 2}
		err := src.Fragments(ctx, func(Fragment, error) error {
			cancel()
			return nil
		})
		_ = sema.Wait()
		cancel()
		require.ErrorIs(t, err, context.Canceled, "workers=%d", workers)
		requireNoPrivateGitDirectories(t, temp)
	}
}

func TestGitRemoteURL(t *testing.T) {
	tests := []struct {
		name   string
		config [][2]string
	}{
		{name: "origin", config: [][2]string{{"remote.origin.url", "git@github.com:org/repo.git"}}},
		{name: "first URL", config: [][2]string{
			{"remote.origin.url", "https://example.com/first.git"},
			{"remote.origin.url", "https://example.com/second.git"},
		}},
		{name: "branch remote", config: [][2]string{
			{"remote.origin.url", "https://example.com/origin.git"},
			{"remote.upstream.url", "https://example.com/upstream.git"},
			{"branch.main.remote", "upstream"},
		}},
		{name: "only remote", config: [][2]string{{"remote.fork.url", "https://example.com/fork.git"}}},
		{name: "no origin among several", config: [][2]string{
			{"remote.a.url", "https://example.com/a.git"},
			{"remote.b.url", "https://example.com/b.git"},
		}},
		{name: "longest insteadOf", config: [][2]string{
			{"remote.origin.url", "work:team/repo.git"},
			{"url.https://short.example/.insteadOf", "work:"},
			{"url.https://long.example/team/.insteadOf", "work:team/"},
		}},
		{name: "no remote"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newGitFixture(t)
			for _, kv := range tt.config {
				f.git("config", "--add", kv[0], kv[1])
			}
			got, err := gitRemoteURL(t.Context(), f.path)
			cmd := exec.Command("git", "-C", f.path, "ls-remote", "--get-url")
			cmd.Env = gitConfigIsolationEnv()
			want, gitErr := cmd.Output()
			if gitErr != nil {
				require.ErrorIs(t, err, errNoGitRemote)
				return
			}
			require.NoError(t, err)
			require.Equal(t, string(bytes.TrimSpace(want)), got)
		})
	}
}

func TestGitRemoteURLDevNullFile(t *testing.T) {
	f := newGitFixture(t)
	f.git("config", "remote.origin.url", "https://example.com/repo.git")
	temp := useTempDir(t)
	if runtime.GOOS == "windows" {
		// git for windows read GIT_DIR=/dev/null as \dev\null on this drive.
		dir := filepath.Join(filepath.VolumeName(temp)+`\`, "dev")
		file := filepath.Join(dir, "null")
		if _, err := os.Lstat(file); errors.Is(err, os.ErrNotExist) {
			if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
				if err := os.Mkdir(dir, 0o755); err != nil {
					t.Skipf("cannot create %s: %v", dir, err)
				}
				t.Cleanup(func() { _ = os.Remove(dir) })
			}
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Skipf("cannot create %s: %v", file, err)
			}
			t.Cleanup(func() { _ = os.Remove(file) })
		}
	}
	got, err := gitRemoteURL(t.Context(), f.path)
	require.NoError(t, err)
	require.Equal(t, "https://example.com/repo.git", got)
	requireNoPrivateGitDirectories(t, temp)
}

func TestGitRemoteURLResets(t *testing.T) {
	const (
		oldURL   = "https://example.com/old.git"
		firstURL = "https://example.com/first.git"
		lastURL  = "https://example.com/last.git"
	)
	// Older Git releases treat empty URLs differently. Assert the documented
	// reset semantics independently of the installed Git version.
	tests := []struct {
		name string
		urls []string
		want string
	}{
		{name: "initial empty URL", urls: []string{"", firstURL}, want: firstURL},
		{name: "first URL after reset", urls: []string{oldURL, "", firstURL, lastURL}, want: firstURL},
		{name: "repeated reset", urls: []string{oldURL, "", firstURL, "", lastURL}, want: lastURL},
		{name: "cleared URLs", urls: []string{oldURL, ""}},
	}
	for _, linked := range []bool{false, true} {
		for _, tt := range tests {
			t.Run(fmt.Sprintf("linked=%t/%s", linked, tt.name), func(t *testing.T) {
				f := newGitFixture(t)
				f.git("config", "remote.origin.url", tt.urls[0])
				source, scope := f.path, "--local"
				if linked {
					f.write("file.txt", "BASE\n")
					f.commit("base")
					f.git("config", "extensions.worktreeConfig", "true")
					source, scope = filepath.Join(t.TempDir(), "linked"), "--worktree"
					f.git("worktree", "add", "-q", "-b", "linked", source)
				}
				for _, url := range tt.urls[1:] {
					f.gitIn(source, "", "config", scope, "--add", "remote.origin.url", url)
				}
				got, err := gitRemoteURL(t.Context(), source)
				if tt.want == "" {
					require.ErrorIs(t, err, errNoGitRemote)
				} else {
					require.NoError(t, err)
				}
				require.Equal(t, tt.want, got)
			})
		}
	}
}

func TestGitPathQuoting(t *testing.T) {
	sep := string(os.PathListSeparator)
	paths, err := splitGitPathList(`/a` + sep + `"/b` + sep + `c\"d"` + sep + sep + `/e`)
	require.NoError(t, err)
	require.Equal(t, []string{"/a", "/b" + sep + `c"d`, "/e"}, paths)
	_, err = splitGitPathList(`"/unterminated`)
	require.Error(t, err)

	require.Equal(t, "/plain path", quoteGitPath("/plain path"))
	require.Equal(t, `"#a\\b\"c"`, quoteGitPath(`#a\b"c`))
	require.Equal(t, `"/a\012b"`, quoteGitPath("/a\nb"))
}
