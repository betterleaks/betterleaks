package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func runCLIExitCode(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	root, stdout := newTestCLI(t)
	var stderr bytes.Buffer
	root.runtime.stderr = &stderr
	if stdin != "" {
		root.runtime.stdin = strings.NewReader(stdin)
	}
	const exitSentinel = "test-cli-exit"
	code := 0
	root.runtime.exit = func(n int) {
		code = n
		panic(exitSentinel)
	}
	func() {
		defer func() {
			if r := recover(); r != nil && r != exitSentinel {
				panic(r)
			}
		}()
		if err := runCLIWithErrorHandling(expandRuleFlagShorthands(args), root.runtime); err != nil {
			root.runtime.fatal(err.Error())
		}
	}()
	return code, stdout.String(), stderr.String()
}

//nolint:exhaustruct // Test cases only specify stdin when needed.
func TestCLIExitCodes(t *testing.T) {
	configPath := writeTestConfig(t, "[[rules]]\nid = 'test-secret'\nregex = 'SECRET_[A-Z]+'\n")
	badConfigPath := writeTestConfig(t, "not valid toml = [\n")

	cleanDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(cleanDir, "clean.txt"), []byte("nothing here\n"), 0o600))

	leakDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(leakDir, "leak.txt"), []byte("SECRET_FOUND\n"), 0o600))

	missingPath := filepath.Join(t.TempDir(), "does-not-exist")

	for _, tc := range []struct {
		name     string
		stdin    string
		args     []string
		wantCode int
	}{
		{
			name:     "clean scan",
			args:     []string{"fs", cleanDir, "--config", configPath, "--no-banner"},
			wantCode: 0,
		},
		{
			name:     "findings default exit code",
			args:     []string{"fs", leakDir, "--config", configPath, "--no-banner", "-s"},
			wantCode: 1,
		},
		{
			name:     "findings custom exit code",
			args:     []string{"fs", leakDir, "--config", configPath, "--no-banner", "-s", "--exit-code=10"},
			wantCode: 10,
		},
		{
			name:     "findings suppressed with exit code 0",
			args:     []string{"fs", leakDir, "--config", configPath, "--no-banner", "-s", "--exit-code=0"},
			wantCode: 0,
		},
		{
			name:     "incomplete fs scan exits 2 even with exit-code=0",
			args:     []string{"fs", leakDir, missingPath, "--config", configPath, "--no-banner", "-s", "--exit-code=0"},
			wantCode: 2,
		},
		{
			name:     "incomplete fs scan exits 2 even with exit-code=10",
			args:     []string{"fs", leakDir, missingPath, "--config", configPath, "--no-banner", "-s", "--exit-code=10"},
			wantCode: 2,
		},
		{
			name:     "missing fs target",
			args:     []string{"fs", missingPath, "--config", configPath, "--no-banner"},
			wantCode: 2,
		},
		{
			name:     "missing git target",
			args:     []string{"git", missingPath, "--config", configPath, "--no-banner"},
			wantCode: 2,
		},
		{
			name:     "missing config file",
			args:     []string{"fs", cleanDir, "--config", missingPath, "--no-banner"},
			wantCode: 2,
		},
		{
			name:     "malformed config file",
			args:     []string{"fs", cleanDir, "--config", badConfigPath, "--no-banner"},
			wantCode: 2,
		},
		{
			name:     "unknown flag",
			args:     []string{"fs", "--definitely-unknown-flag", cleanDir},
			wantCode: 2,
		},
		{
			name:     "invalid flag value",
			args:     []string{"fs", "--jobs=-1", cleanDir},
			wantCode: 2,
		},
		{
			name:     "missing required flag",
			args:     []string{"validate"},
			wantCode: 2,
		},
		{
			name:     "unknown subcommand or target",
			args:     []string{"nonexistent-subcommand-target"},
			wantCode: 2,
		},
		{
			name:     "config check valid",
			args:     []string{"config", "check", configPath},
			wantCode: 0,
		},
		{
			name:     "config check invalid",
			args:     []string{"config", "check", badConfigPath},
			wantCode: 2,
		},
		{
			name:     "redact with secrets exits 0",
			stdin:    "token=SECRET_FOUND\n",
			args:     []string{"redact", "--config", configPath},
			wantCode: 0,
		},
		{
			name:     "redact unknown flag exits 2",
			stdin:    "hello\n",
			args:     []string{"redact", "--definitely-unknown-flag"},
			wantCode: 2,
		},
		{
			name:     "version flag",
			args:     []string{"-V"},
			wantCode: 0,
		},
		{
			name:     "help flag",
			args:     []string{"--help"},
			wantCode: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLIExitCode(t, tc.stdin, tc.args...)
			require.Equal(t, tc.wantCode, code, "stdout=%q stderr=%q", stdout, stderr)
		})
	}
}

func TestCLIExitCode2Warning(t *testing.T) {
	configPath := writeTestConfig(t, "[[rules]]\nid = 'test-secret'\nregex = 'SECRET_[A-Z]+'\n")

	cleanDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(cleanDir, "clean.txt"), []byte("nothing here\n"), 0o600))

	leakDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(leakDir, "leak.txt"), []byte("SECRET_FOUND\n"), 0o600))

	for _, tc := range []struct {
		name     string
		dir      string
		exitFlag string
		wantCode int
		wantWarn bool
	}{
		{name: "clean with exit-code=2 warns", dir: cleanDir, exitFlag: "--exit-code=2", wantCode: 0, wantWarn: true},
		{name: "findings with exit-code=2 warns and exits 2", dir: leakDir, exitFlag: "--exit-code=2", wantCode: 2, wantWarn: true},
		{name: "findings with exit-code=10 does not warn", dir: leakDir, exitFlag: "--exit-code=10", wantCode: 10, wantWarn: false},
		{name: "findings with default exit-code does not warn", dir: leakDir, exitFlag: "", wantCode: 1, wantWarn: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"fs", tc.dir, "--config", configPath, "--no-banner", "--no-color", "--output=-"}
			if tc.exitFlag != "" {
				args = append(args, tc.exitFlag)
			}
			code, stdout, stderr := runCLIExitCode(t, "", args...)
			require.Equal(t, tc.wantCode, code, "stderr=%q", stderr)
			// Report output on stdout must remain valid JSON without log lines.
			decodeScanJSON(t, []byte(stdout))
			if tc.wantWarn {
				require.Contains(t, stderr, "--exit-code=2 matches the exit code for errors and incomplete scans")
			} else {
				require.NotContains(t, stderr, "--exit-code=2")
			}
		})
	}
}
