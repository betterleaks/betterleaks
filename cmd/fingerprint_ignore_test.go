package cmd

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/term"

	"github.com/betterleaks/betterleaks/v2/config"
	blfingerprint "github.com/betterleaks/betterleaks/v2/fingerprint"
	"github.com/betterleaks/betterleaks/v2/internal/logging"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/prefilter"
)

type fakeTerminal struct{ io.Reader }

func (fakeTerminal) Fd() uintptr { return 42 }

func TestFingerprintCommandHashesExactPipedBytes(t *testing.T) {
	input := " secret \n"
	stdout := new(bytes.Buffer)
	stderr := new(bytes.Buffer)
	err := (&FingerprintCmd{}).Run(&commandRuntime{
		Context: context.Background(),
		stdin:   strings.NewReader(input),
		stdout:  stdout,
		stderr:  stderr,
	})
	require.NoError(t, err)
	assert.Equal(t, blfingerprint.Format(blfingerprint.Sum([]byte(input)))+"\n", stdout.String())
	assert.Empty(t, stderr.String())
}

func TestFingerprintTerminalInputUsesHiddenReader(t *testing.T) {
	t.Run("reads hidden secret", func(t *testing.T) {
		stderr := new(bytes.Buffer)
		saved := new(term.State)
		restored := false
		secret, err := readFingerprintInput(
			t.Context(),
			fakeTerminal{strings.NewReader("ignored")},
			stderr,
			terminalPrompt{
				isTerminal: func(int) bool { return true },
				getState: func(fd int) (*term.State, error) {
					assert.Equal(t, 42, fd)
					return saved, nil
				},
				restore: func(int, *term.State) error {
					restored = true
					return nil
				},
				readPassword: func(fd int) ([]byte, error) {
					assert.Equal(t, 42, fd)
					return []byte("hidden"), nil
				},
			},
		)
		require.NoError(t, err)
		assert.Equal(t, []byte("hidden"), secret)
		assert.Equal(t, "Secret: \n", stderr.String())
		assert.False(t, restored)
	})

	t.Run("cancellation unblocks prompt and restores terminal state", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		stderr := new(bytes.Buffer)
		saved := new(term.State)
		started := make(chan struct{})
		release := make(chan struct{})
		readerDone := make(chan struct{})
		promptStarted := false
		defer func() {
			cancel()
			close(release)
			if promptStarted {
				<-readerDone
			}
		}()

		var restoredFD int
		var restoredState *term.State
		var restoreCalls int

		type result struct {
			secret []byte
			err    error
		}
		done := make(chan result, 1)
		go func() {
			secret, err := readFingerprintInput(
				ctx,
				fakeTerminal{strings.NewReader("ignored")},
				stderr,
				terminalPrompt{
					isTerminal: func(int) bool { return true },
					getState: func(fd int) (*term.State, error) {
						assert.Equal(t, 42, fd)
						return saved, nil
					},
					restore: func(fd int, state *term.State) error {
						restoreCalls++
						restoredFD = fd
						restoredState = state
						return nil
					},
					readPassword: func(fd int) ([]byte, error) {
						defer close(readerDone)
						assert.Equal(t, 42, fd)
						close(started)
						<-release
						return nil, io.EOF
					},
				},
			)
			done <- result{secret: secret, err: err}
		}()

		select {
		case <-started:
			promptStarted = true
		case <-time.After(5 * time.Second):
			t.Fatal("terminal prompt did not start reading")
		}
		cancel()

		select {
		case res := <-done:
			require.ErrorIs(t, res.err, context.Canceled)
			assert.Nil(t, res.secret)
		case <-time.After(5 * time.Second):
			t.Fatal("canceling context did not unblock terminal prompt")
		}
		assert.Equal(t, 1, restoreCalls)
		assert.Equal(t, 42, restoredFD)
		assert.Same(t, saved, restoredState)
		assert.Equal(t, "Secret: \n", stderr.String())
	})

	t.Run("pre-canceled context skips prompt", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		stderr := new(bytes.Buffer)
		called := false
		secret, err := readFingerprintInput(
			ctx,
			fakeTerminal{strings.NewReader("ignored")},
			stderr,
			terminalPrompt{
				isTerminal: func(int) bool { return true },
				getState:   func(int) (*term.State, error) { called = true; return nil, nil },
				restore:    func(int, *term.State) error { called = true; return nil },
				readPassword: func(int) ([]byte, error) {
					called = true
					return []byte("hidden"), nil
				},
			},
		)
		require.ErrorIs(t, err, context.Canceled)
		assert.Nil(t, secret)
		assert.False(t, called)
		assert.Empty(t, stderr.String())
	})
}

func TestFingerprintCommandRejectsInvalidInputAndPositionalSecret(t *testing.T) {
	for _, input := range []string{"", strings.Repeat("x", maxFingerprintBytes+1)} {
		stdout := new(bytes.Buffer)
		err := (&FingerprintCmd{}).Run(&commandRuntime{
			Context: context.Background(),
			stdin:   strings.NewReader(input),
			stdout:  stdout,
			stderr:  io.Discard,
		})
		assert.Error(t, err)
		assert.Empty(t, stdout.String())
	}

	_, err := parseCLIForTest(t, "fingerprint", "secret")
	assert.Error(t, err)
}

func ignoreTestConfig() *config.Config {
	return &config.Config{Rules: []config.Rule{{ID: "secret", Regex: `secret-[a-z]+`}}}
}

func writeIgnore(t *testing.T, dir, secret string) string {
	t.Helper()
	path := filepath.Join(dir, ".betterleaksignore")
	err := os.WriteFile(path, []byte(blfingerprint.Format(blfingerprint.Sum([]byte(secret)))+"\n"), 0o600)
	require.NoError(t, err)
	return path
}

func scannerWithIgnoredFingerprints(t *testing.T, cfg *config.Config, hashes []blfingerprint.Hash) *scan.Scanner {
	t.Helper()
	scanner, err := scan.New(cfg, scan.WithIgnoredFingerprints(hashes...))
	require.NoError(t, err)
	return scanner
}

func TestIgnoreFileIsNotAutoLoaded(t *testing.T) {
	t.Setenv(ignoreFileEnv, "")

	t.Run("target root", func(t *testing.T) {
		dir := t.TempDir()
		writeIgnore(t, dir, "secret-root")
		hashes, excluded, err := readIgnoreFile(&commandRuntime{stderr: io.Discard}, "", dir)
		require.NoError(t, err)
		assert.Empty(t, hashes)
		assert.Empty(t, excluded)
	})

	t.Run("single file parent", func(t *testing.T) {
		dir := t.TempDir()
		file := filepath.Join(dir, "input.txt")
		require.NoError(t, os.WriteFile(file, []byte("secret-file"), 0o600))
		writeIgnore(t, dir, "secret-file")
		hashes, excluded, err := readIgnoreFile(&commandRuntime{stderr: io.Discard}, "", file)
		require.NoError(t, err)
		assert.Empty(t, hashes)
		assert.Empty(t, excluded)
	})

	t.Run("cwd", func(t *testing.T) {
		dir := t.TempDir()
		writeIgnore(t, dir, "secret-cwd")
		t.Chdir(dir)
		hashes, excluded, err := readIgnoreFile(&commandRuntime{stderr: io.Discard}, "", "")
		require.NoError(t, err)
		assert.Empty(t, hashes)
		assert.Empty(t, excluded)
	})

	t.Run("gitleaksignore", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, ".gitleaksignore"), []byte("ignored"), 0o600))
		hashes, excluded, err := readIgnoreFile(&commandRuntime{stderr: io.Discard}, "", dir)
		require.NoError(t, err)
		assert.Empty(t, hashes)
		assert.Empty(t, excluded)
	})
}

func TestIgnoreFileCLIAndEnv(t *testing.T) {
	configPath := writeTestConfig(t, "[[rules]]\nid='secret'\nregex='secret-[a-z]+'\n")

	t.Run("implicit ignore files are never auto-loaded", func(t *testing.T) {
		t.Setenv(ignoreFileEnv, "")
		dir := t.TempDir()
		sub := filepath.Join(dir, "sub")
		require.NoError(t, os.Mkdir(sub, 0o700))
		writeIgnore(t, dir, "secret-alpha")
		writeIgnore(t, sub, "secret-alpha")
		file := filepath.Join(sub, "input.txt")
		require.NoError(t, os.WriteFile(file, []byte("secret-alpha\n"), 0o600))
		t.Chdir(dir)

		for _, tc := range []struct {
			name  string
			args  []string
			stdin string
		}{
			{"fs dir", []string{"fs", dir}, ""},
			{"fs file", []string{"fs", file}, ""},
			{"stdin", []string{"stdin"}, "secret-alpha\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root, stdout := newTestCLI(t)
				var logs bytes.Buffer
				root.runtime.stderr = &logs
				if tc.stdin != "" {
					root.SetIn(strings.NewReader(tc.stdin))
				}
				args := append(tc.args, "--config", configPath, "--log-level=debug", "--no-banner", "--no-color", "--exit-code=0", "--output=-")
				root.SetArgs(args)
				require.NoError(t, root.Execute())
				_, findings := decodeScanJSON(t, stdout.Bytes())
				require.Len(t, findings, 1)
				assert.Equal(t, "secret-alpha", findings[0].Match.Value)
				assert.NotContains(t, logs.String(), "using ignore file")
			})
		}

		// Local git repository with .betterleaksignore at repo root does not auto-load it.
		repo := t.TempDir()
		gitCmdT(t, repo, "init", "-q", "-b", "main")
		gitCmdT(t, repo, "config", "user.name", "Ignore Test")
		gitCmdT(t, repo, "config", "user.email", "ignore@example.test")
		writeIgnore(t, repo, "secret-alpha")
		require.NoError(t, os.WriteFile(filepath.Join(repo, "leak.txt"), []byte("secret-alpha\n"), 0o600))
		gitCmdT(t, repo, "add", ".")
		gitCmdT(t, repo, "commit", "-qm", "initial")

		root, stdout := newTestCLI(t)
		var logs bytes.Buffer
		root.runtime.stderr = &logs
		root.SetArgs([]string{"git", repo, "--config", configPath, "--log-level=debug", "--no-banner", "--no-color", "--exit-code=0", "--output=-"})
		require.NoError(t, root.Execute())
		_, findings := decodeScanJSON(t, stdout.Bytes())
		require.Len(t, findings, 1)
		assert.Equal(t, "secret-alpha", findings[0].Match.Value)
		assert.NotContains(t, logs.String(), "using ignore file")
	})

	t.Run("flag and env precedence and debug logging", func(t *testing.T) {
		dirA := t.TempDir()
		dirB := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dirA, "a.txt"), []byte("secret-alpha secret-beta\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dirB, "b.txt"), []byte("secret-alpha secret-beta\n"), 0o600))
		ignoreAlpha := writeIgnore(t, t.TempDir(), "secret-alpha")
		ignoreBeta := writeIgnore(t, t.TempDir(), "secret-beta")
		wantLogLine := func(src string) string {
			var buf bytes.Buffer
			logging.NewConsole(&buf, logging.ConsoleOptions{Level: slog.LevelDebug, NoColor: true}).Debug("using ignore file", "source", src)
			_, line, ok := strings.Cut(strings.TrimSpace(buf.String()), "DBG ")
			require.True(t, ok)
			return line
		}

		// --ignore-file applies across all targets and logs once at debug level.
		t.Setenv(ignoreFileEnv, "")
		root, stdout := newTestCLI(t)
		var logs bytes.Buffer
		root.runtime.stderr = &logs
		root.SetArgs([]string{"fs", dirA, dirB, "--config", configPath, "--ignore-file", ignoreAlpha, "--log-level=debug", "--no-banner", "--no-color", "--exit-code=0", "--output=-"})
		require.NoError(t, root.Execute())
		_, findings := decodeScanJSON(t, stdout.Bytes())
		require.Len(t, findings, 2)
		for _, f := range findings {
			assert.Equal(t, "secret-beta", f.Match.Value)
		}
		assert.Equal(t, 1, strings.Count(logs.String(), "using ignore file"))
		assert.Contains(t, logs.String(), wantLogLine(ignoreAlpha))
		assert.NotContains(t, logs.String(), "env:"+ignoreFileEnv)

		// BETTERLEAKS_IGNORE_FILE loads ignore file and logs env source at debug level.
		t.Setenv(ignoreFileEnv, ignoreAlpha)
		root, stdout = newTestCLI(t)
		logs.Reset()
		root.runtime.stderr = &logs
		root.SetArgs([]string{"fs", dirA, "--config", configPath, "--log-level=debug", "--no-banner", "--no-color", "--exit-code=0", "--output=-"})
		require.NoError(t, root.Execute())
		_, findings = decodeScanJSON(t, stdout.Bytes())
		require.Len(t, findings, 1)
		assert.Equal(t, "secret-beta", findings[0].Match.Value)
		assert.Contains(t, logs.String(), wantLogLine("env:"+ignoreFileEnv+":"+ignoreAlpha))

		// --ignore-file flag overrides BETTERLEAKS_IGNORE_FILE.
		root, stdout = newTestCLI(t)
		logs.Reset()
		root.runtime.stderr = &logs
		root.SetArgs([]string{"fs", dirA, "--config", configPath, "--ignore-file", ignoreBeta, "--log-level=debug", "--no-banner", "--no-color", "--exit-code=0", "--output=-"})
		require.NoError(t, root.Execute())
		_, findings = decodeScanJSON(t, stdout.Bytes())
		require.Len(t, findings, 1)
		assert.Equal(t, "secret-alpha", findings[0].Match.Value)
		assert.Contains(t, logs.String(), wantLogLine(ignoreBeta))
		assert.NotContains(t, logs.String(), "env:"+ignoreFileEnv)

		// Explicit empty --ignore-file="" disables inherited BETTERLEAKS_IGNORE_FILE.
		root, stdout = newTestCLI(t)
		logs.Reset()
		root.runtime.stderr = &logs
		root.SetArgs([]string{"fs", dirA, "--config", configPath, "--ignore-file=", "--log-level=debug", "--no-banner", "--no-color", "--exit-code=0", "--output=-"})
		require.NoError(t, root.Execute())
		_, findings = decodeScanJSON(t, stdout.Bytes())
		require.Len(t, findings, 2)
		assert.NotContains(t, logs.String(), "using ignore file")
	})

	t.Run("missing env ignore file fails and finalizes incomplete report", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("secret-alpha\n"), 0o600))
		t.Setenv(ignoreFileEnv, filepath.Join(t.TempDir(), "missing"))
		root, stdout := newTestCLI(t)
		var exitCode int
		root.runtime.exit = func(code int) { exitCode = code }
		root.SetArgs([]string{"fs", dir, "--config", configPath, "--no-banner", "--no-color", "--exit-code=0", "--output=-"})
		require.NoError(t, root.Execute())
		assert.Equal(t, 2, exitCode)
		metadata, findings := decodeScanJSON(t, stdout.Bytes())
		assert.Equal(t, "incomplete", string(metadata.State))
		assert.Empty(t, findings)
	})

	t.Run("active ignore file exclusion does not bleed into sibling target", func(t *testing.T) {
		t.Setenv(ignoreFileEnv, "")
		dir1 := t.TempDir()
		dir2 := t.TempDir()
		ignore1 := filepath.Join(dir1, ".betterleaksignore")
		// Include a secret inside a comment in both files; only dir1's active ignore file should be excluded.
		ignoreContent := "# secret-comment\n" + blfingerprint.Format(blfingerprint.Sum([]byte("secret-ignored"))) + "\n"
		require.NoError(t, os.WriteFile(ignore1, []byte(ignoreContent), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir2, ".betterleaksignore"), []byte(ignoreContent), 0o600))

		root, stdout := newTestCLI(t)
		root.SetArgs([]string{"fs", dir1, dir2, "--config", configPath, "--ignore-file", ignore1, "--no-banner", "--no-color", "--exit-code=0", "--output=-"})
		require.NoError(t, root.Execute())
		_, findings := decodeScanJSON(t, stdout.Bytes())
		require.Len(t, findings, 1)
		assert.Equal(t, filepath.ToSlash(filepath.Join(dir2, ".betterleaksignore")), findings[0].Location.Path)
		assert.Equal(t, "secret-comment", findings[0].Match.Value)
	})

	t.Run("non-scan commands ignore BETTERLEAKS_IGNORE_FILE", func(t *testing.T) {
		t.Setenv(ignoreFileEnv, filepath.Join(t.TempDir(), "missing"))
		for _, args := range [][]string{
			{"config", "check"}, {"fingerprint"}, {"version"},
			{"validate", "--rule", "token"}, {"analyze", "--rule", "token"},
			{"revoke", "--rule", "token"},
		} {
			_, err := parseCLIForTest(t, args...)
			require.NoError(t, err, "%v", args)
		}
	})
}

func TestExplicitIgnoreOverridesEveryTarget(t *testing.T) {
	one := t.TempDir()
	two := t.TempDir()
	writeIgnore(t, one, "secret-one")
	writeIgnore(t, two, "secret-two")
	explicitDir := t.TempDir()
	explicit := writeIgnore(t, explicitDir, "secret-shared")

	for _, target := range []string{one, two} {
		cfg := ignoreTestConfig()
		hashes, _, err := readIgnoreFile(&commandRuntime{stderr: io.Discard}, explicit, target)
		require.NoError(t, err)
		scanner := scannerWithIgnoredFingerprints(t, cfg, hashes)
		assert.Empty(t, scanner.ScanString("secret-shared"))
		assert.NotEmpty(t, scanner.ScanString("secret-one secret-two"))
	}
}

func TestIgnoreFileComposesWithGlobalFilter(t *testing.T) {
	dir := t.TempDir()
	path := writeIgnore(t, dir, "secret-fingerprint")
	cfg := ignoreTestConfig()
	cfg.FilterExpr = "finding[\"secret\"] == \"secret-config\""

	hashes, _, err := readIgnoreFile(&commandRuntime{stderr: io.Discard}, path, dir)
	require.NoError(t, err)
	scanner := scannerWithIgnoredFingerprints(t, cfg, hashes)

	assert.Empty(t, scanner.ScanString("secret-config secret-fingerprint"))
	assert.NotEmpty(t, scanner.ScanString("secret-visible"))
	assert.Equal(t, "finding[\"secret\"] == \"secret-config\"", cfg.FilterExpr)
}

func TestIgnorePoliciesDoNotLeakBetweenDetectors(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	firstIgnore := writeIgnore(t, first, "secret-first")
	secondIgnore := writeIgnore(t, second, "secret-second")
	cfg := ignoreTestConfig()
	for _, target := range []struct{ path, ignorePath, ignored, visible string }{
		{first, firstIgnore, "secret-first", "secret-second"},
		{second, secondIgnore, "secret-second", "secret-first"},
	} {
		hashes, _, err := readIgnoreFile(&commandRuntime{stderr: io.Discard}, target.ignorePath, target.path)
		require.NoError(t, err)
		scanner := scannerWithIgnoredFingerprints(t, cfg, hashes)
		assert.Empty(t, scanner.ScanString(target.ignored))
		assert.Len(t, scanner.ScanString(target.visible), 1)
		assert.Empty(t, cfg.FilterExpr)
	}
}

func TestIgnoreFileErrorsAndDiagnostics(t *testing.T) {
	_, _, err := readIgnoreFile(&commandRuntime{stderr: io.Discard}, filepath.Join(t.TempDir(), "missing"), "")
	require.ErrorContains(t, err, "open")

	dir := t.TempDir()
	path := writeIgnore(t, dir, "secret-valid")
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = file.WriteString("legacy:path:rule:1\n")
	require.NoError(t, err)
	require.NoError(t, file.Close())

	stderr := new(bytes.Buffer)
	cfg := ignoreTestConfig()
	hashes, _, err := readIgnoreFile(&commandRuntime{stderr: stderr}, path, dir)
	require.NoError(t, err)
	assert.Contains(t, stderr.String(), path+":2:")
	assert.Empty(t, scannerWithIgnoredFingerprints(t, cfg, hashes).ScanString("secret-valid"))

	if runtime.GOOS != "windows" {
		unreadable := filepath.Join(t.TempDir(), "ignore")
		require.NoError(t, os.WriteFile(unreadable, []byte("ignored"), 0o000))
		defer os.Chmod(unreadable, 0o600)
		_, _, err = readIgnoreFile(&commandRuntime{stderr: io.Discard}, unreadable, "")
		assert.Error(t, err)
	}
}

func TestSourceAndFindingFilters(t *testing.T) {
	dir := t.TempDir()
	path := writeIgnore(t, dir, "secret-value")
	cfg := ignoreTestConfig()
	cfg.Path = filepath.Join(dir, "rules.toml")
	cfg.PrefilterExpr = `startsWithAny(attributes.path, ["archived/"])`
	filters, err := loadScanFilters(&commandRuntime{stderr: io.Discard}, cfg, path, dir)
	require.NoError(t, err)

	for _, excluded := range []string{path, ".betterleaksignore", cfg.Path, "archived/test.env"} {
		assert.True(t, filters.shouldSkip(map[string]string{sources.AttrPath: excluded}), excluded)
	}
	assert.False(t, filters.shouldSkip(map[string]string{sources.AttrPath: "kept.env"}))
	scanner := scannerWithIgnoredFingerprints(t, cfg, filters.fingerprints)
	assert.Empty(t, scanner.ScanString("secret-value"))
	assert.Len(t, scanner.ScanString("secret-visible"), 1)

	remote, err := loadScanFilters(&commandRuntime{stderr: io.Discard}, ignoreTestConfig(), path, "")
	require.NoError(t, err)
	assert.Nil(t, remote.shouldSkip)
	assert.Equal(t, filters.fingerprints, remote.fingerprints)
}

func TestActiveIgnoreFileIsExcluded(t *testing.T) {
	dir := t.TempDir()
	path := writeIgnore(t, dir, "secret-value")
	_, excluded, err := readIgnoreFile(&commandRuntime{stderr: io.Discard}, path, dir)
	require.NoError(t, err)
	skip, err := prefilter.Compile("", prefilter.Options{ExcludedPaths: excluded})
	require.NoError(t, err)
	assert.True(t, skip(map[string]string{sources.AttrPath: path}))
	assert.True(t, skip(map[string]string{sources.AttrPath: ".betterleaksignore"}))
}

func TestHMACFingerprintAndIgnoreCLI(t *testing.T) {
	const keyEnv = fingerprintHMACKeyEnv
	const key = "private fingerprint test key"
	t.Setenv(keyEnv, key)
	root, output := newTestCLI(t)
	root.SetArgs([]string{"fingerprint"})
	root.SetIn(strings.NewReader("secret-ignored"))
	require.NoError(t, root.Execute())
	keyedIgnore := output.String()
	require.Equal(t, blfingerprint.Format(blfingerprint.SumWithKey([]byte("secret-ignored"), []byte(key)))+"\n", keyedIgnore)
	plainIgnore := blfingerprint.Format(blfingerprint.Sum([]byte("secret-ignored"))) + "\n"

	flagKey, emptyKey := key, ""
	for _, tc := range []struct {
		name, key, ignore, err string
		flag                   *string
		useKey                 bool
		count                  int
	}{
		{name: "plain default", ignore: plainIgnore, count: 1},
		{name: "keyed ignore", key: key, useKey: true, ignore: keyedIgnore, count: 1},
		{name: "different key", key: "other private key", useKey: true, ignore: keyedIgnore, count: 2},
		{name: "no key", ignore: keyedIgnore, err: "require a fingerprint key"},
		{name: "empty key", useKey: true, ignore: keyedIgnore, err: "must not be empty when set"},
		{name: "plain entry with key", key: key, useKey: true, ignore: plainIgnore, err: "cannot be used with a fingerprint key"},
		{name: "mixed entries", key: key, useKey: true, ignore: plainIgnore + keyedIgnore, err: "cannot be used with a fingerprint key"},
		{name: "flag only", flag: &flagKey, ignore: keyedIgnore, count: 1},
		{name: "flag overrides environment", key: "different environment key", useKey: true, flag: &flagKey, ignore: keyedIgnore, count: 1},
		{name: "flag overrides empty environment", useKey: true, flag: &flagKey, ignore: keyedIgnore, count: 1},
		{name: "empty flag rejects environment fallback", key: key, useKey: true, flag: &emptyKey, ignore: keyedIgnore, err: "--hmac-key must not be empty"},
		{name: "empty flag without environment", flag: &emptyKey, ignore: keyedIgnore, err: "--hmac-key must not be empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(keyEnv, tc.key)
			if !tc.useKey {
				require.NoError(t, os.Unsetenv(keyEnv))
			}
			resolvedKey := tc.key
			var keyArgs []string
			if tc.flag != nil {
				resolvedKey = *tc.flag
				keyArgs = []string{"--hmac-key=" + *tc.flag}
			}
			generator, generated := newTestCLI(t)
			generator.SetArgs(append([]string{"fingerprint"}, keyArgs...))
			generator.SetIn(strings.NewReader("secret-ignored"))
			genErr := generator.Execute()
			if resolvedKey == "" && (tc.flag != nil || tc.useKey) {
				require.ErrorContains(t, genErr, tc.err)
				require.Empty(t, generated.String())
			} else {
				require.NoError(t, genErr)
				require.Equal(t, blfingerprint.Format(blfingerprint.SumWithKey([]byte("secret-ignored"), []byte(resolvedKey)))+"\n", generated.String())
			}
			dir := t.TempDir()
			cfg := filepath.Join(dir, "rules.toml")
			ignore := filepath.Join(dir, ".betterleaksignore")
			reportPath := filepath.Join(dir, "report.json")
			require.NoError(t, os.WriteFile(cfg, []byte("[[rules]]\nid='test'\nregex='secret-[a-z]+'\n"), 0600))
			require.NoError(t, os.WriteFile(ignore, []byte(tc.ignore), 0600))
			root, stdout := newTestCLI(t)
			stderr := new(bytes.Buffer)
			root.runtime.stderr = stderr
			exitCode := 0
			root.runtime.exit = func(code int) { exitCode = code }
			args := []string{"stdin", "-s", "--config", cfg, "--ignore-file", ignore, "-o", reportPath, "--redact=100"}
			root.SetArgs(append(args, keyArgs...))
			root.SetIn(strings.NewReader("secret-ignored secret-visible"))
			err := root.Execute()
			if tc.err != "" {
				require.NoError(t, err)
				require.Equal(t, 2, exitCode)
				require.Contains(t, stderr.String(), tc.err)
				require.NoFileExists(t, reportPath)
				return
			}
			require.NoError(t, err)
			data, err := os.ReadFile(reportPath)
			require.NoError(t, err)
			_, findings := decodeScanJSON(t, data)
			require.Len(t, findings, tc.count)
			for _, f := range findings {
				require.Equal(t, "REDACTED", f.Match.Value)
				h, err := blfingerprint.Parse(f.Match.Fingerprint)
				require.NoError(t, err)
				require.Equal(t, resolvedKey != "", h.IsHMAC())
			}
			expected := blfingerprint.Format(blfingerprint.SumWithKey([]byte("secret-visible"), []byte(resolvedKey)))
			require.Contains(t, string(data), expected)
			for _, text := range []string{string(data), stdout.String(), stderr.String()} {
				require.NotContains(t, text, "secret-visible")
				require.NotContains(t, text, key)
				if resolvedKey != "" {
					require.NotContains(t, text, blfingerprint.Format(blfingerprint.Sum([]byte("secret-visible"))))
				}
			}
		})
	}
	t.Setenv(keyEnv, "")
	root, output = newTestCLI(t)
	root.SetArgs([]string{"fingerprint"})
	root.SetIn(strings.NewReader("secret-visible"))
	require.ErrorContains(t, root.Execute(), "must not be empty when set")
	require.Empty(t, output.String())
	require.NoError(t, os.Unsetenv(keyEnv))
	root, output = newTestCLI(t)
	root.SetArgs([]string{"fingerprint"})
	root.SetIn(strings.NewReader("secret-ignored"))
	require.NoError(t, root.Execute())
	require.Equal(t, plainIgnore, output.String())
	_, err := parseCLIForTest(t, "fingerprint", "--hmac-key-env", keyEnv)
	require.Error(t, err, "the removed flag must not be accepted")
}
