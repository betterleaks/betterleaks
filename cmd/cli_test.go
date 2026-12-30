package cmd

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"time"
	stdutf16 "unicode/utf16"

	"github.com/alecthomas/kong"
	configpkg "github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/fingerprint"
	"github.com/betterleaks/betterleaks/v2/internal/logging"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/version"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCLIParserForTest(t *testing.T) (*CLI, *cliParser) {
	t.Helper()
	cli := &CLI{}
	root, _ := newTestCLI(t)
	parser, err := newCLIParser(cli, root.runtime)
	require.NoError(t, err)
	return cli, parser
}

func parseCLIForTest(t *testing.T, args ...string) (*CLI, error) {
	t.Helper()
	cli, parser := newCLIParserForTest(t)
	_, err := parser.Parse(expandRuleFlagShorthands(args))
	return cli, err
}

func TestAutoShorthand(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
	}{
		{name: "current directory", args: []string{"."}},
		{name: "relative directory", args: []string{"testdata"}},
		{name: "absolute path", args: []string{t.TempDir()}},
		{name: "file", args: []string{"config.toml"}},
		{name: "multiple paths", args: []string{"src", "config.toml"}},
		{name: "command name as path", args: []string{"./git"}},
		{name: "source limits", args: []string{".", "--max-target-megabytes=20", "--max-archive-depth=2"}},
		{name: "flags after path", args: []string{".", "--analyze", "--follow-symlinks", "-j", "2"}},
		{name: "flags before path", args: []string{"--analyze", "-j", "2", "."}},
		{name: "bundled provider flags before path", args: []string{"-av", "."}},
		{name: "bundled provider flags after path", args: []string{".", "-va"}},
		{name: "global flag value matches command", args: []string{"--config", "git", "."}},
		{name: "scan flag value matches command", args: []string{"--output", "git", "."}},
		{name: "literal flag as path", args: []string{"--", "--analyze"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cli, parser := newCLIParserForTest(t)
			parsed, err := parser.Parse(test.args)
			require.NoError(t, err)
			require.Equal(t, "auto <target>", parsed.Command())

			explicit, err := parseCLIForTest(t, append([]string{"filesystem"}, test.args...)...)
			require.NoError(t, err)
			require.Equal(t, explicit.Directory.ScanFlags, cli.Auto.ScanFlags)
			require.Equal(t, explicit.Directory.Paths, cli.Auto.Targets)
			require.Equal(t, explicit.Directory.FollowSymlinks, cli.Auto.FollowSymlinks)
			require.Equal(t, explicit.Directory.MaxTargetMegabytes, cli.Auto.MaxTargetMegabytes)
			require.Equal(t, explicit.Directory.MaxArchiveDepth, cli.Auto.MaxArchiveDepth)
			require.Equal(t, explicit.GlobalFlags, cli.GlobalFlags)
		})
	}
}

func TestAutoShorthandPreservesCommands(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		args    []string
		command string
	}{
		{args: []string{"filesystem", "."}, command: "filesystem <path>"},
		{args: []string{"fs", "."}, command: "filesystem <path>"},
		{args: []string{"git", "."}, command: "git <repo>"},
		{args: []string{"stdin"}, command: "stdin"},
		{args: []string{"validate", "--rule", "token"}, command: "validate"},
		{args: []string{"analyze", "--rule", "token"}, command: "analyze"},
		{args: []string{"revoke", "--rule", "token"}, command: "revoke"},
		{args: []string{"version"}, command: "version"},
		{args: []string{"--config", "config.toml", "git", "."}, command: "git <repo>"},
	} {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			t.Parallel()
			_, parser := newCLIParserForTest(t)
			parsed, err := parser.Parse(test.args)
			require.NoError(t, err)
			require.Equal(t, test.command, parsed.Command())

		})
	}
}

func TestInitLogConfiguresOnlyCommandRuntime(t *testing.T) {
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })

	var globalOutput bytes.Buffer
	globalLogger := logging.NewConsole(&globalOutput, logging.ConsoleOptions{
		Level:   slog.LevelDebug,
		NoColor: true,
	})
	slog.SetDefault(globalLogger)

	var commandOutput bytes.Buffer
	runtime := &commandRuntime{stderr: &commandOutput}
	err := initLog(
		&GlobalFlags{LogLevel: "debug", RegexEngine: "re2"},
		&kong.Context{},
		runtime,
	)
	require.NoError(t, err)

	runtime.Logger().Debug("command message")
	slog.Debug("global message")

	assert.Contains(t, commandOutput.String(), "command message")
	assert.NotContains(t, commandOutput.String(), "global message")
	assert.Contains(t, globalOutput.String(), "global message")
	assert.NotContains(t, globalOutput.String(), "command message")
	assert.Same(t, globalLogger, slog.Default())
}

type testCLI struct {
	args    []string
	runtime *commandRuntime
}

func (c *testCLI) SetArgs(args []string) { c.args = args }
func (c *testCLI) SetIn(stdin io.Reader) { c.runtime.stdin = stdin }
func (c *testCLI) Execute() error        { return runCLI(c.args, c.runtime) }

func newTestCLI(t *testing.T) (*testCLI, *bytes.Buffer) {
	t.Helper()

	// A character device represents absent piped input without using process stdin.
	stdin, err := os.Open(os.DevNull)
	require.NoError(t, err)
	t.Cleanup(func() { _ = stdin.Close() })
	stdout := new(bytes.Buffer)
	runtime := &commandRuntime{
		Context: t.Context(),
		stdin:   stdin,
		stdout:  stdout,
		stderr:  io.Discard,
		exit:    func(int) {},
	}
	return &testCLI{runtime: runtime}, stdout
}

func TestPreCommitHookCommands(t *testing.T) {
	manifest, err := os.ReadFile("../.pre-commit-hooks.yaml")
	require.NoError(t, err)
	var entries []string
	for _, line := range strings.Split(string(manifest), "\n") {
		if entry, ok := strings.CutPrefix(line, "  entry: "); ok {
			entries = append(entries, entry)
		}
	}
	require.Len(t, entries, 3)

	repo := t.TempDir()
	t.Chdir(repo)
	git := func(args ...string) {
		t.Helper()
		out, err := exec.Command("git", args...).CombinedOutput()
		require.NoError(t, err, "%s", out)
	}
	git("init", "--quiet")
	git("config", "color.ui", "always")
	// The producer's fixed prefixes must keep paths intact under user settings.
	git("config", "diff.noprefix", "true")
	require.NoError(t, os.Mkdir("dir", 0o700))
	configPath := filepath.Join(t.TempDir(), "rules.toml")
	require.NoError(t, os.WriteFile(configPath, []byte("[[rules]]\nid='hook-secret'\nregex='SECRET_PRIVATE'\n"), 0o600))

	for _, entry := range entries {
		t.Run(entry, func(t *testing.T) {
			shell, pipeline, ok := strings.Cut(entry, " -o pipefail -c '")
			require.True(t, ok)
			wantProducer := []string{"git", "diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "--src-prefix=a/", "--dst-prefix=b/"}
			if shell != "bash" {
				require.Regexp(t, `^--entrypoint=bash ghcr\.io/betterleaks/betterleaks:v2\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$`, shell)
				wantProducer = append([]string{"git", "-c", "safe.directory=/src"}, wantProducer[1:]...)
			}
			producer, scannerArgs, ok := strings.Cut(pipeline, " | betterleaks ")
			require.True(t, ok)
			producerArgs := strings.Fields(producer)
			require.Equal(t, wantProducer, producerArgs)
			// A CRLF checkout leaves a carriage return after the trailing dummy $0.
			scannerArgs = strings.TrimSuffix(scannerArgs, "\r")
			for name, ending := range map[string]string{"LF": "", "CRLF": "\r"} {
				t.Run(name, func(t *testing.T) {
					scannerScript, dummyArg0, ok := strings.Cut(strings.TrimSpace(scannerArgs+ending), "' ")
					require.True(t, ok)
					require.Equal(t, "--", dummyArg0)
					args := strings.Fields(scannerScript)
					require.Equal(t, []string{"stdin", "--git-diff", "--redact", `"$@"`}, args)
					args = args[:len(args)-1]
					require.NotContains(t, args, "--validate")
					require.NotContains(t, args, "--analyze")
					for _, secret := range []bool{false, true} {
						t.Run(fmt.Sprintf("secret=%t", secret), func(t *testing.T) {
							// Make the working copy disagree with the staged content.
							staged, unstaged := "ordinary content\n", "SECRET_PRIVATE\n"
							if secret {
								staged, unstaged = unstaged, staged
							}
							require.NoError(t, os.WriteFile("dir/input.txt", []byte(staged), 0o600))
							git("add", "dir/input.txt")
							require.NoError(t, os.WriteFile("dir/input.txt", []byte(unstaged), 0o600))
							root, output := newTestCLI(t)
							code := 0
							root.runtime.exit = func(n int) { code = n; panic(n) }
							patch, err := exec.Command(producerArgs[0], producerArgs[1:]...).Output()
							require.NoError(t, err)
							root.SetIn(bytes.NewReader(patch))
							root.SetArgs(append(append([]string{}, args...), "--no-banner", "--config", configPath))
							func() {
								defer func() {
									if p := recover(); p != nil {
										if _, ok := p.(int); !ok {
											panic(p)
										}
									}
								}()
								require.NoError(t, root.Execute())
							}()
							if secret {
								require.Equal(t, 1, code)
								require.Contains(t, output.String(), "REDACTED")
								require.Contains(t, output.String(), "dir/input.txt")
							} else {
								require.Zero(t, code)
								require.Empty(t, output.String())
							}
							require.NotContains(t, output.String(), "SECRET_PRIVATE")
						})
					}
				})
			}
		})
	}
}

func TestRedactedTraceOutput(t *testing.T) {
	for _, test := range []struct {
		name, globalFilter, ruleFilter, suffix, extraRules, message string
	}{
		{name: "allow comment", suffix: " # betterleaks:allow", message: "allow signature found"},
		{name: "global filter", globalFilter: "filter='true'\n", message: "skipping finding: global filter"},
		{name: "rule filter", ruleFilter: "filter='true'\n", message: "skipping finding: rule filter"},
		{name: "specificity", extraRules: "\n[[rules]]\nid='specific'\nregex='(?P<other>OTHER_PRIVATE):(?P<secret>SECRET_PRIVATE)'\nvalueGroup=2\nspecificity=200\n", message: "more specific rule takes precedence"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "rules.toml")
			config := test.globalFilter + "[[rules]]\nid='fixture'\nregex='(?P<other>OTHER_PRIVATE):(?P<secret>SECRET_PRIVATE)'\nvalueGroup=2\n" + test.ruleFilter + test.extraRules
			require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
			root, output := newTestCLI(t)
			var logs bytes.Buffer
			root.runtime.stderr = &logs
			root.SetIn(strings.NewReader("OTHER_PRIVATE:SECRET_PRIVATE" + test.suffix))
			root.SetArgs([]string{"stdin", "--config", path, "--redact", "--log-level=trace", "--no-banner"})
			require.NoError(t, root.Execute())
			require.Contains(t, logs.String(), test.message)
			for _, secret := range []string{"SECRET_PRIVATE", "OTHER_PRIVATE"} {
				require.NotContains(t, logs.String(), secret)
				require.NotContains(t, output.String(), secret)
			}
		})
	}
}

func TestRedactedOutputMasksNeighborSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.toml")
	config := "[[rules]]\nid='alpha'\nregex='ALPHA_[A-Z]+'\n" +
		"[[rules]]\nid='beta'\nregex='BETA_[A-Z]+'\n" +
		"[[rules]]\nid='block'\nregex='''begin\\s+ALPHA_[A-Z]+\\s+(BLOCK_[A-Z]+)'''\n"
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	secrets := []string{"ALPHA_PRIVATE", "BETA_PRIVATE", "BLOCK_PRIVATE"}
	for _, test := range []struct{ name, input, context string }{
		// Each finding's text contains another finding's value.
		{name: "same line", input: "ALPHA_PRIVATE BETA_PRIVATE\n"},
		{name: "context", input: "ALPHA_PRIVATE\nBETA_PRIVATE\n", context: "2L"},
		{name: "multiline match", input: "begin ALPHA_PRIVATE\nBLOCK_PRIVATE\n"},
	} {
		for _, format := range [][]string{nil, {"--jsonl", "--output=-"}} {
			for _, redact := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%v/redact=%v", test.name, format, redact), func(t *testing.T) {
					args := append([]string{"stdin", "--config", path, "--no-banner", "--no-color", "--exit-code=0"}, format...)
					if test.context != "" {
						args = append(args, "--match-context="+test.context)
					}
					if redact {
						args = append(args, "--redact")
					}
					root, output := newTestCLI(t)
					root.SetIn(strings.NewReader(test.input))
					root.SetArgs(args)
					require.NoError(t, root.Execute())
					for _, secret := range secrets {
						if !strings.Contains(test.input, secret) {
							continue
						}
						if redact {
							require.NotContains(t, output.String(), secret)
						} else {
							require.Contains(t, output.String(), secret)
						}
					}
				})
			}
		}
	}
}

func TestDeprecatedScanCommandsRemoved(t *testing.T) {
	for _, command := range []string{"detect", "protect", "dir", "directory", "file", "files"} {
		// Removed command names and aliases are ordinary paths for the auto shorthand.
		cli, parser := newCLIParserForTest(t)
		parsed, err := parser.Parse([]string{command})
		require.NoError(t, err)
		require.Equal(t, "auto <target>", parsed.Command())
		require.Equal(t, []string{command}, cli.Auto.Targets)
	}
}

type testErrorWriter struct{ err error }

func (w testErrorWriter) Write([]byte) (int, error) { return 0, w.err }

func TestImplicitURLScanAndExplicitOverrides(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "rules.toml")
	require.NoError(t, os.WriteFile(configPath, []byte(`[[rules]]
id = "fixture-secret"
regex = 'fixture-secret-[a-z]+'
keywords = ["fixture-secret-"]
`), 0o600))
	var probes, downloads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/info/refs") {
			probes.Add(1)
			http.NotFound(w, r)
			return
		}
		downloads.Add(1)
		_, _ = io.WriteString(w, "fixture-secret-value\n")
	}))
	defer srv.Close()
	for _, command := range []string{"", "auto", "url", "filesystem"} {
		t.Run(command, func(t *testing.T) {
			probes.Store(0)
			downloads.Store(0)
			root, output := newTestCLI(t)
			var logs bytes.Buffer
			root.runtime.stderr = &logs
			var code int
			root.runtime.exit = func(n int) { code = n }
			args := []string{"--config", configPath}
			if command != "" {
				args = append(args, command)
			}
			args = append(args, strings.Replace(srv.URL, "http://", "http://user:password@", 1)+"/secret.txt?token=private#fragment", "--jsonl", "--no-banner", "--exit-code", "0")
			root.SetArgs(args)
			require.NoError(t, root.Execute())
			if command == "" || command == "auto" {
				require.Contains(t, logs.String(), "auto: selected source")
			} else {
				require.NotContains(t, logs.String(), "auto:")
			}
			require.NotContains(t, output.String(), "auto:", "logs must not mix with JSONL output")
			if command == "filesystem" {
				require.NotZero(t, code)
				require.Zero(t, probes.Load())
				require.Zero(t, downloads.Load())
				return
			}
			require.Zero(t, code)
			metadata, _ := decodeScanJSONL(t, output.Bytes())
			assert.Equal(t, report.ScanSource{Type: "url", Targets: []string{srv.URL + "/secret.txt"}}, metadata.Source)
			require.Contains(t, output.String(), "fixture-secret-value")
			require.Contains(t, output.String(), "url.content")
			require.EqualValues(t, 1, downloads.Load())
			if command == "url" {
				require.Zero(t, probes.Load())
			} else {
				require.EqualValues(t, 1, probes.Load())
			}
		})
	}
}

func TestAutoArchiveDownloadAndExclusion(t *testing.T) {
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	entry, err := zw.Create("secret.txt")
	require.NoError(t, err)
	_, err = io.WriteString(entry, "fixture-secret-value\n")
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/info/refs") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="bundle.zip"`)
		_, _ = w.Write(archive.Bytes())
	}))
	defer srv.Close()
	for _, command := range []string{"", "auto", "url"} {
		for _, exclude := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/exclude=%t", command, exclude), func(t *testing.T) {
				config := `[[rules]]
id = "fixture-secret"
regex = 'fixture-secret-[a-z]+'
keywords = ["fixture-secret-"]
`
				if exclude {
					config = fmt.Sprintf(`prefilter = 'attributes["resource"] == "url.content" && attributes["url"] == "%s/download" && attributes["path"] == "download!secret.txt"'`, srv.URL) + "\n" + config
				}
				configPath := filepath.Join(t.TempDir(), "rules.toml")
				require.NoError(t, os.WriteFile(configPath, []byte(config), 0o600))
				root, output := newTestCLI(t)
				var code int
				root.runtime.exit = func(n int) { code = n }
				args := []string{"--config", configPath}
				if command != "" {
					args = append(args, command)
				}
				root.SetArgs(append(args, srv.URL+"/download", "--jsonl", "--no-banner"))
				require.NoError(t, root.Execute())
				if exclude {
					_, findings := decodeScanJSONL(t, output.Bytes())
					require.Empty(t, findings)
					require.Zero(t, code)
				} else {
					require.Contains(t, output.String(), "fixture-secret-value")
					require.Contains(t, output.String(), "download!secret.txt")
					require.Equal(t, 1, code)
				}
			})
		}
	}
}

func TestImplicitTargetsRejectAmbiguityBeforeFetching(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(401)
	}))
	defer srv.Close()
	for _, args := range [][]string{
		{srv.URL, t.TempDir()},
		{srv.URL, srv.URL + "/other"},
		{srv.URL, "--include", "commit-messages"},
		{srv.URL, "--token", "secret"},
		{srv.URL, "--follow-symlinks"},
		{"auto", srv.URL, "--follow-symlinks=false"},
	} {
		root, _ := newTestCLI(t)
		root.SetArgs(args)
		require.Error(t, root.Execute())
	}
	require.Zero(t, requests.Load())
	root, _ := newTestCLI(t)
	root.SetArgs([]string{srv.URL})
	require.ErrorContains(t, root.Execute(), "select git or url explicitly")
	require.EqualValues(t, 1, requests.Load(), "inconclusive discovery must not download the target")
}

func TestRemoteGitFlagsAndTokens(t *testing.T) {
	for _, flag := range []string{"--staged", "--unstaged"} {
		_, err := parseCLIForTest(t, "git", "https://example.com/repo", flag)
		require.ErrorContains(t, err, "unknown flag")
	}
	// Unsupported transports and missing paths fail before scanning starts.
	for _, target := range []string{"git@github.com:owner/repo.git", "ssh://git@github.com/owner/repo.git", "git://github.com/owner/repo.git"} {
		_, err := parseCLIForTest(t, "git", target)
		require.ErrorContains(t, err, "SSH and git:// URLs are not supported; use an HTTPS URL such as https://github.com/owner/repo")
	}
	_, err := parseCLIForTest(t, "git", filepath.Join(t.TempDir(), "missing"))
	require.ErrorContains(t, err, "does not exist")
	cli, err := parseCLIForTest(t, "git", "https://example.com/repo", "--token", "explicit", "--include", "commit-messages")
	require.NoError(t, err)
	require.Equal(t, "explicit", cli.Git.Token)
	t.Setenv("GITHUB_TOKEN", "github")
	t.Setenv("GITLAB_TOKEN", "gitlab")
	t.Setenv("HUGGINGFACE_TOKEN", "huggingface")
	for _, tc := range []struct{ target, token string }{
		{"https://github.com/owner/repo", "github"},
		{"https://gitlab.com/group/repo", "gitlab"},
		{"https://huggingface.co/owner/model", "huggingface"},
		{"https://example.com/repo", ""},
		{"http://github.com/owner/repo", ""},
		{"https://github.com:1234/owner/repo", ""},
		{"https://user:password@github.com/owner/repo", ""},
	} {
		require.Equal(t, tc.token, remoteGitToken(tc.target))
	}
}

func TestSourceHelpDoesNotFetch(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer srv.Close()
	for _, args := range [][]string{
		nil, {"--help"}, {srv.URL, "--help"}, {srv.URL, "--version"}, {srv.URL, "-V"}, {"auto", srv.URL, "--help"}, {"git", srv.URL, "--help"}, {"url", srv.URL, "--help"},
	} {
		root, _ := newTestCLI(t)
		root.runtime.exit = func(code int) { require.Zero(t, code); panic("help exit") }
		root.SetArgs(args)
		require.PanicsWithValue(t, "help exit", func() { _ = root.Execute() })
	}
	require.Zero(t, requests.Load())
}

func TestVersionFlags(t *testing.T) {
	for _, args := range [][]string{{"-V"}, {"--version"}, {"fs", ".", "-V"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			root, output := newTestCLI(t)
			root.runtime.exit = func(code int) { require.Zero(t, code); panic("version exit") }
			root.SetArgs(args)
			require.PanicsWithValue(t, "version exit", func() { _ = root.Execute() })
			require.Equal(t, version.Version+"\n", output.String())
		})
	}
}

func TestImplicitRemoteGitScansHistoryWithExplicitConfig(t *testing.T) {
	local := t.TempDir()
	t.Chdir(local)
	require.NoError(t, os.WriteFile(".betterleaks.toml", []byte(`[[rules]]
id = "fixture-secret"
regex = 'fixture-secret-[a-z]+'
keywords = ["fixture-secret-"]
`), 0o600))
	repo := t.TempDir()
	gitCommand := func(args ...string) {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
	}
	gitCommand("init", "--quiet")
	gitCommand("config", "user.name", "Fixture")
	gitCommand("config", "user.email", "fixture@example.com")
	require.NoError(t, os.WriteFile(filepath.Join(repo, "secret.txt"), []byte("fixture-secret-deleted\n"), 0o600))
	gitCommand("add", ".")
	gitCommand("commit", "--quiet", "-m", "add file")
	gitCommand("rm", "secret.txt")
	// This must be scanned as content, never loaded as configuration.
	require.NoError(t, os.WriteFile(filepath.Join(repo, ".betterleaks.toml"), []byte("invalid TOML ["), 0o600))
	gitCommand("add", ".")
	gitCommand("commit", "--quiet", "-m", "remove secret")
	root := t.TempDir()
	gitCommand("clone", "--bare", repo, filepath.Join(root, "repo"))
	git, err := exec.LookPath("git")
	require.NoError(t, err)
	backend := &cgi.Handler{
		Path: git,
		Args: []string{"http-backend"},
		Env:  []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"},
	}
	srv := httptest.NewServer(backend)
	defer srv.Close()
	for _, explicit := range []bool{false, true} {
		cli, output := newTestCLI(t)
		cli.runtime.exit = func(code int) { require.Zero(t, code) }
		args := []string{srv.URL + "/repo", "--config", filepath.Join(local, ".betterleaks.toml"), "--jsonl", "--no-banner", "--exit-code", "0", "-j", "1"}
		if explicit {
			args = append([]string{"git"}, args...)
		}
		cli.SetArgs(args)
		require.NoError(t, cli.Execute())
		require.Contains(t, output.String(), "fixture-secret-deleted")
		require.Contains(t, output.String(), "git.patch_content")
	}
}

func TestLeadingFlagsMatchCommandLocalFlags(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		args []string
		want []string
	}{
		{"boolean", []string{"--no-banner", "fs", "."}, []string{"fs", "--no-banner", "."}},
		{"output", []string{"--output", "out.json", "filesystem", "."}, []string{"filesystem", "--output", "out.json", "."}},
		{"scalar order", []string{"--output=first.json", "-j2", "fs", "--output=last.json", "-j0", "."}, []string{"fs", "--output=first.json", "-j2", "--output=last.json", "-j0", "."}},
		{"boolean override", []string{"--no-banner", "fs", "--no-banner=false", "."}, []string{"fs", "--no-banner", "--no-banner=false", "."}},
		{"repeated flags", []string{"-ir", "first", "fs", "--isolate-rule", "second", "."}, []string{"fs", "--isolate-rule", "first", "--isolate-rule", "second", "."}},
		{"short flags", []string{"-sj2", "-oout.json", "fs", "."}, []string{"fs", "-sj2", "-oout.json", "."}},
		{"bundled provider flags", []string{"-av", "fs", "."}, []string{"fs", "--analyze", "--validate", "."}},
		{"reversed bundled provider flags", []string{"-va", "git", "."}, []string{"git", "--validate", "--analyze", "."}},
		{"implicit redaction", []string{"--redact", "fs", "."}, []string{"fs", "--redact", "."}},
		{"partial redaction", []string{"--redact=20", "fs", "."}, []string{"fs", "--redact=20", "."}},
		{"command as output", []string{"--output", "git", "fs", "."}, []string{"fs", "--output", "git", "."}},
		{"command as config", []string{"--config", "git", "--analyze", "fs", "."}, []string{"fs", "--config", "git", "--analyze", "."}},
		{"source flag", []string{"--revision=HEAD", "--analyze", "git", "."}, []string{"git", "--revision=HEAD", "--analyze", "."}},
		{"include flag", []string{"--include=notes", "--analyze", "git", "."}, []string{"git", "--include=notes", "--analyze", "."}},
		{"credential flag", []string{"--rule", "token", "--jsonl", "analyze", "secret"}, []string{"analyze", "--rule", "token", "--jsonl", "secret"}},
		{"nested command", []string{"--analysis", "config", "show", "ids"}, []string{"config", "show", "ids", "--analysis"}},
		{"between nested commands", []string{"config", "--analysis", "show", "--validation", "ids"}, []string{"config", "show", "ids", "--analysis", "--validation"}},
		{"auto", []string{"--analyze", "--output=out.json", "target"}, []string{"auto", "--analyze", "--output=out.json", "target"}},
		{"explicit auto", []string{"--analyze", "auto", "target"}, []string{"auto", "--analyze", "target"}},
		{"command after path", []string{"--analyze", "target", "fs"}, []string{"auto", "--analyze", "target", "fs"}},
		{"literal command path", []string{"--analyze", "--", "fs"}, []string{"auto", "--analyze", "--", "fs"}},
		{"literal flag path", []string{"--", "--analyze", "fs"}, []string{"auto", "--", "--analyze", "fs"}},
		{"explicit literal paths", []string{"--analyze", "fs", "--", "--no-banner", "git"}, []string{"fs", "--analyze", "--", "--no-banner", "git"}},
		{"nested literal path", []string{"config", "show", "--", "ids"}, []string{"config", "show", "toml", "--", "ids"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			actual, err := parseCLIForTest(t, test.args...)
			require.NoError(t, err)
			expected, err := parseCLIForTest(t, test.want...)
			require.NoError(t, err)
			assert.Equal(t, expected, actual)
		})
	}
}

func TestLeadingFlagsAcrossCommands(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"fs", "."}, {"filesystem", "."}, {"auto", "."}, {"git", "."}, {"stdin"},
		{"url", "https://example.com/file"}, {"github", "https://github.com/example/repo"},
		{"gitlab", "https://gitlab.com/example/repo"}, {"huggingface", "https://huggingface.co/example/repo"},
		{"hf", "https://huggingface.co/example/repo"}, {"s3", "s3://example"},
	} {
		t.Run(args[0], func(t *testing.T) {
			t.Parallel()
			prefix := []string{"-av", "--no-banner", "--redact", "--output=out.json"}
			actual, err := parseCLIForTest(t, append(prefix, args...)...)
			require.NoError(t, err)
			local := append([]string{args[0]}, prefix...)
			local = append(local, args[1:]...)
			expected, err := parseCLIForTest(t, local...)
			require.NoError(t, err)
			assert.Equal(t, expected, actual)
		})
	}
}

func TestLeadingFlagsRejectInvalidScopeAndValues(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"--analyze", "validate"}, "unknown flag --analyze"},
		{[]string{"--no-banner", "config", "show", "ids"}, "unknown flag --no-banner"},
		{[]string{"--staged", "fs", "."}, "unknown flag --staged"},
		{[]string{"--unstaged", "fs", "."}, "unknown flag --unstaged"},
		{[]string{"git", "--staged", "--unstaged"}, "unknown flag"},
		{[]string{"--unstaged", "git", "--staged"}, "unknown flag"},
		{[]string{"git", "--pre-commit"}, "unknown flag --pre-commit"},
		{[]string{"git", "--staged", "--include=commit-messages"}, "unknown flag"},
		{[]string{"git", "--unstaged", "--include=commit-messages"}, "unknown flag"},
		{[]string{"--rule", "token", "fs", "."}, "unknown flag --rule"},
		{[]string{"--bad-opt", "fs", "."}, "unknown flag --bad-opt"},
		{[]string{"--max-target-megabytes=1", "git", "."}, "unknown flag --max-target-megabytes"},
		{[]string{"s3", "s3://example", "--max-target-megabytes=1"}, "unknown flag --max-target-megabytes"},
		{[]string{"stdin", "--max-target-megabytes=1"}, "unknown flag --max-target-megabytes"},
		{[]string{"--max-archive-depth=2", "stdin"}, "unknown flag --max-archive-depth"},
		{[]string{"fs", ".", "--status=valid"}, "--status requires --validate or --analyze"},
		{[]string{"stdin", "--status=not-a-status"}, "--status requires --validate or --analyze"},
		{[]string{"validate"}, "--rule"},
		{[]string{"analyze"}, "--rule"},
		{[]string{"revoke"}, "--rule"},
		{[]string{"--jobs=bad", "fs", "."}, "--jobs"},
		{[]string{"--jobs=-1", "fs", "."}, "--jobs must be non-negative"},
		{[]string{"--redact=bad", "fs", "."}, "invalid redaction percentage"},
		{[]string{"--output"}, "--output"},
	} {
		t.Run(fmt.Sprint(test.args), func(t *testing.T) {
			t.Parallel()
			_, err := parseCLIForTest(t, test.args...)
			require.ErrorContains(t, err, test.want)
		})
	}
}

func TestLeadingScanFlagsTakeEffect(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	configPath := writeTestConfig(t, fmt.Sprintf(`[[rules]]
id = "fixture-token"
regex = 'fixture-secret-[a-z]+'
validate = '''let r = http.get(%q); {"result": "valid"}'''
`, server.URL))
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "input.txt")
	require.NoError(t, os.WriteFile(inputPath, []byte("fixture-secret-alpha\n"), 0o600))
	for _, mode := range []string{"before", "after", "auto"} {
		t.Run(mode, func(t *testing.T) {
			previousBanner := bannerPrinted
			bannerPrinted = false
			t.Cleanup(func() { bannerPrinted = previousBanner })
			root, stdout := newTestCLI(t)
			var stderr bytes.Buffer
			root.runtime.stderr = &stderr
			outputPath := filepath.Join(t.TempDir(), "report.json")
			flags := []string{"--config", configPath, "--no-banner", "--redact", "--output", outputPath, "--exit-code=0"}
			var args []string
			switch mode {
			case "before":
				args = append(flags, "fs", inputPath)
			case "after":
				args = append([]string{"fs", inputPath}, flags...)
			case "auto":
				args = append(flags, inputPath)
			}
			root.SetArgs(args)
			require.NoError(t, root.Execute())
			assert.False(t, bannerPrinted)
			assert.NotContains(t, stderr.String(), plainLogo)
			assert.Zero(t, requests.Load(), "default scans must not make provider requests")
			raw, err := os.ReadFile(outputPath)
			require.NoError(t, err)
			assert.NotContains(t, string(raw), "fixture-secret-alpha")
			assert.NotContains(t, stdout.String(), "fixture-secret-alpha")
			assert.NotContains(t, stderr.String(), "fixture-secret-alpha")
			_, findings := decodeScanJSON(t, raw)
			require.Len(t, findings, 1)
			assert.Equal(t, "REDACTED", findings[0].Match.Value)
			assert.True(t, findings[0].Analysis.IsZero())
		})
	}
}

func TestScanReportMultipleTargets(t *testing.T) {
	configPath := writeTestConfig(t, "[[rules]]\nid='token'\nregex='TOKEN_[AB]'\n[[rules]]\nid='unused'\nregex='NEVER_MATCH'\n")
	cfg, err := configpkg.LoadFile(configPath)
	require.NoError(t, err)
	unselectedHash := cfg.Hash()
	cfg.Rules = cfg.Rules[:1]
	wantHash := cfg.Hash()
	require.NotEqual(t, unselectedHash, wantHash)
	wantRuleHash, err := cfg.RuleHash("token")
	require.NoError(t, err)
	var targets []string
	for _, token := range []string{"TOKEN_A", "TOKEN_A", "TOKEN_B"} {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, ".betterleaks.toml"), []byte("invalid TOML ["), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "input.txt"), []byte(token), 0o600))
		targets = append(targets, dir)
	}
	for _, jsonl := range []bool{false, true} {
		t.Run(fmt.Sprintf("jsonl=%t", jsonl), func(t *testing.T) {
			root, stdout := newTestCLI(t)
			var logs bytes.Buffer
			root.runtime.stderr = &logs
			args := append([]string{"fs"}, targets...)
			args = append(args, "--config", configPath, "--no-banner", "--exit-code=0", "--disable-rule=unused", "--output=-")
			if jsonl {
				args = append(args, "--jsonl")
			}
			before := time.Now()
			root.SetArgs(args)
			require.NoError(t, root.Execute())
			var metadata report.ScanMetadata
			var findings []report.Finding
			if jsonl {
				metadata, findings = decodeScanJSONL(t, stdout.Bytes())
			} else {
				metadata, findings = decodeScanJSON(t, stdout.Bytes())
			}
			assert.Equal(t, wantHash, metadata.ConfigHash)
			assert.Empty(t, metadata.Error)
			assert.Equal(t, "filesystem", metadata.Source.Type)
			assert.Equal(t, targets, metadata.Source.Targets)
			assert.Equal(t, map[string]any{"fs.files_scanned": float64(6)}, metadata.Source.Metadata)
			assert.Equal(t, uint64(3*(len("TOKEN_A")+len("invalid TOML ["))), metadata.BytesScanned)
			assert.False(t, metadata.Started.Before(before))
			assert.False(t, metadata.Finished.Before(metadata.Started))
			assert.False(t, metadata.Finished.After(time.Now()))
			for _, timestamp := range []time.Time{metadata.Started, metadata.Finished} {
				_, offset := timestamp.Zone()
				assert.Zero(t, offset)
			}
			require.Len(t, findings, 3)
			for _, finding := range findings {
				assert.Equal(t, wantRuleHash, finding.RuleHash)
				assert.Equal(t, fingerprint.Format(fingerprint.Sum([]byte(finding.Match.Value))), finding.Match.Fingerprint)
			}
			assert.Equal(t, 3, strings.Count(logs.String(), "starting scan"))
			assert.Equal(t, 3, strings.Count(logs.String(), wantHash))
			assert.Equal(t, 1, strings.Count(logs.String(), "Disabling rules"), "config selection runs once per invocation")
			assert.NotContains(t, stdout.String(), "starting scan")
		})
	}
}

func TestScanIgnoresImplicitConfigFiles(t *testing.T) {
	t.Setenv("BETTERLEAKS_CONFIG", "")
	t.Setenv("BETTERLEAKS_CONFIG_TOML", "")
	cwd := t.TempDir()
	t.Chdir(cwd)
	require.NoError(t, os.WriteFile(".betterleaks.toml", []byte("invalid TOML ["), 0o600))
	var targets []string
	for range 2 {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, ".betterleaks.toml"), []byte("invalid TOML ["), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "input.txt"), []byte("GITHUB_TOKEN=ghp_aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5\n"), 0o600)) // betterleaks:allow
		targets = append(targets, dir)
	}
	root, stdout := newTestCLI(t)
	args := append([]string{"fs"}, targets...)
	root.SetArgs(append(args, "--no-banner", "--exit-code=0", "--isolate-rule=github-pat", "--output=-"))
	require.NoError(t, root.Execute())
	metadata, findings := decodeScanJSON(t, stdout.Bytes())
	require.Len(t, findings, 2)
	defaults, err := configpkg.Default()
	require.NoError(t, err)
	rule, ok := defaults.Rule("github-pat")
	require.True(t, ok)
	defaults.Rules = []configpkg.Rule{rule}
	assert.Equal(t, defaults.Hash(), metadata.ConfigHash)
}

func TestFilesystemSetupFailureFinalizesIncompleteReport(t *testing.T) {
	for _, jsonl := range []bool{false, true} {
		for _, failure := range []string{"second target", "finding filter", "source prefilter"} {
			t.Run(fmt.Sprintf("%s/jsonl=%t", failure, jsonl), func(t *testing.T) {
				configText := "[[rules]]\nid='token'\nregex='TOKEN'\n"
				switch failure {
				case "finding filter":
					configText = "filter='finding.'\n" + configText
				case "source prefilter":
					configText = "prefilter='attributes.'\n" + configText
				}
				configPath := writeTestConfig(t, configText)
				cfg, err := configpkg.LoadFile(configPath)
				require.NoError(t, err)
				dir := t.TempDir()
				const content = "TOKEN\n"
				require.NoError(t, os.WriteFile(filepath.Join(dir, "input.txt"), []byte(content), 0o600))
				args := []string{"fs", dir}
				wantCount := 0
				var wantBytes uint64
				if failure == "second target" {
					args = append(args, filepath.Join(t.TempDir(), "missing"))
					wantCount, wantBytes = 1, uint64(len(content))
				}
				wantSource := report.ScanSource{Type: "filesystem", Targets: args[1:]}
				args = append(args, "--config", configPath, "--no-banner", "--exit-code=0", "--output=-")
				if jsonl {
					args = append(args, "--jsonl")
				}
				root, stdout := newTestCLI(t)
				var exits []int
				root.runtime.exit = func(code int) { exits = append(exits, code) }
				root.SetArgs(args)
				require.NoError(t, root.Execute())
				assert.Equal(t, []int{2}, exits)
				var metadata report.ScanMetadata
				var findings []report.Finding
				if jsonl {
					metadata, findings = decodeScanJSONL(t, stdout.Bytes())
				} else {
					metadata, findings = decodeScanJSON(t, stdout.Bytes())
				}
				assert.Equal(t, report.ScanStateIncomplete, metadata.State)
				assert.NotEmpty(t, metadata.Error)
				assert.Equal(t, wantSource.Type, metadata.Source.Type)
				assert.Equal(t, wantSource.Targets, metadata.Source.Targets)
				if wantCount > 0 {
					assert.Equal(t, map[string]any{"fs.files_scanned": float64(1)}, metadata.Source.Metadata)
				} else {
					assert.Nil(t, metadata.Source.Metadata)
				}
				assert.Equal(t, cfg.Hash(), metadata.ConfigHash)
				assert.Equal(t, wantBytes, metadata.BytesScanned)
				assert.Equal(t, wantCount, metadata.NumFindings)
				require.Len(t, findings, wantCount)
				if wantCount > 0 {
					assert.Equal(t, "TOKEN", findings[0].Match.Value)
				}
			})
		}
	}
}

func TestStdinReadFailureFinalizesIncompleteReport(t *testing.T) {
	configPath := writeTestConfig(t, "[[rules]]\nid='token'\nregex='TOKEN'\n")
	for _, args := range [][]string{
		{"stdin"},
		{"git", t.TempDir(), "--commit-list-file=-"},
	} {
		t.Run(args[0], func(t *testing.T) {
			root, stdout := newTestCLI(t)
			root.SetIn(iotest.ErrReader(fmt.Errorf("input failed")))
			var logs bytes.Buffer
			root.runtime.stderr = &logs
			var exitCode int
			root.runtime.exit = func(code int) { exitCode = code }
			root.SetArgs(append(args, "--config", configPath, "--no-banner", "--output=-"))
			require.NoError(t, root.Execute())
			metadata, findings := decodeScanJSON(t, stdout.Bytes())
			assert.Equal(t, report.ScanStateIncomplete, metadata.State)
			assert.Equal(t, 2, exitCode)
			assert.Empty(t, findings)
			assert.Zero(t, metadata.BytesScanned)
			assert.Contains(t, logs.String(), "input failed")
		})
	}
}

type blockedStdin struct {
	started chan struct{}
	release chan struct{}
}

func (r *blockedStdin) Read([]byte) (int, error) {
	close(r.started)
	<-r.release
	return 0, io.EOF
}

func TestStdinCancellationFinalizesIncompleteReport(t *testing.T) {
	configPath := writeTestConfig(t, "[[rules]]\nid='token'\nregex='TOKEN'\n")
	for _, args := range [][]string{
		{"stdin"},
		{"stdin", "--git-diff"},
		{"git", t.TempDir(), "--commit-list-file=-"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			input := &blockedStdin{started: make(chan struct{}), release: make(chan struct{})}
			root, stdout := newTestCLI(t)
			root.runtime.Context = ctx
			root.SetIn(input)
			var exitCode int
			root.runtime.exit = func(code int) { exitCode = code }
			root.SetArgs(append(args, "--config", configPath, "--no-banner", "--output=-"))
			done := make(chan error, 1)
			finished := make(chan struct{})
			defer func() {
				cancel()
				close(input.release)
				<-finished
			}()
			go func() {
				defer close(finished)
				done <- root.Execute()
			}()
			select {
			case <-input.started:
			case <-time.After(5 * time.Second):
				t.Fatal("scan did not start reading stdin")
			}
			cancel()
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Fatal("canceling the scan did not interrupt the stdin read")
			}
			metadata, findings := decodeScanJSON(t, stdout.Bytes())
			assert.Equal(t, report.ScanStateIncomplete, metadata.State)
			assert.Equal(t, 2, exitCode)
			assert.Empty(t, findings)
			assert.Zero(t, metadata.BytesScanned)
		})
	}
}

func TestNonScanCommandsCancelBlockedStdin(t *testing.T) {
	configPath := writeTestConfig(t, "[[rules]]\nid='token'\nregex='TOKEN'\nvalidate='{\"result\":\"valid\"}'\n")
	for _, args := range [][]string{
		{"validate", "--rule", "token", "--config", configPath},
		{"fingerprint"},
	} {
		t.Run(args[0], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			input := &blockedStdin{started: make(chan struct{}), release: make(chan struct{})}
			root, _ := newTestCLI(t)
			root.runtime.Context = ctx
			root.SetIn(input)
			root.SetArgs(args)
			done := make(chan error, 1)
			finished := make(chan struct{})
			defer func() {
				cancel()
				close(input.release)
				<-finished
			}()
			go func() {
				defer close(finished)
				done <- root.Execute()
			}()
			select {
			case <-input.started:
			case <-time.After(5 * time.Second):
				t.Fatal("command did not start reading stdin")
			}
			cancel()
			select {
			case err := <-done:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(5 * time.Second):
				t.Fatal("canceling context did not interrupt stdin read")
			}
		})
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestDirectoryMultiTargetCancellationStopsRemainingTargets(t *testing.T) {
	configPath := writeTestConfig(t, "[[rules]]\nid='token'\nregex='SECRET_[AB]'\n")
	dirA := t.TempDir()
	dirB := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dirA, "a.txt"), []byte("SECRET_A\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dirB, "b.txt"), []byte("SECRET_B\n"), 0o600))

	t.Run("before first target", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		root, stdout := newTestCLI(t)
		root.runtime.Context = ctx
		var exitCode int
		root.runtime.exit = func(code int) { exitCode = code }
		root.SetArgs([]string{"fs", dirA, dirB, "--config", configPath, "--no-banner", "--output=-"})
		require.NoError(t, root.Execute())

		metadata, findings := decodeScanJSON(t, stdout.Bytes())
		assert.Equal(t, report.ScanStateIncomplete, metadata.State)
		assert.Equal(t, "context canceled", metadata.Error)
		assert.Equal(t, 2, exitCode)
		assert.Empty(t, findings)
		assert.Zero(t, metadata.BytesScanned)
	})

	t.Run("after first target", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		root, stdout := newTestCLI(t)
		root.runtime.Context = ctx
		root.runtime.stdout = writerFunc(func(p []byte) (int, error) {
			n, err := stdout.Write(p)
			if bytes.Contains(p, []byte("SECRET_A")) {
				cancel()
			}
			return n, err
		})
		var exitCode int
		root.runtime.exit = func(code int) { exitCode = code }
		root.SetArgs([]string{"fs", dirA, dirB, "--config", configPath, "--no-banner", "--output=-"})
		require.NoError(t, root.Execute())

		metadata, findings := decodeScanJSON(t, stdout.Bytes())
		assert.Equal(t, report.ScanStateIncomplete, metadata.State)
		assert.Equal(t, "context canceled", metadata.Error)
		assert.Equal(t, 2, exitCode)
		require.Len(t, findings, 1)
		assert.Equal(t, "SECRET_A", findings[0].Match.Value)
		assert.Equal(t, map[string]any{"fs.files_scanned": float64(1)}, metadata.Source.Metadata)
	})
}

func TestSIGTERMFinalizesIncompleteReports(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGTERM is not supported on Windows")
	}
	t.Parallel()
	configPath := writeTestConfig(t, "[[rules]]\nid='test-token'\nregex='SECRET_[A-Z0-9]{10}'\n")
	binary := os.Getenv("BETTERLEAKS_TEST_BINARY")
	if binary == "" {
		binary = filepath.Join(t.TempDir(), "betterleaks")
		build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "..")
		out, err := build.CombinedOutput()
		require.NoErrorf(t, err, "build betterleaks binary: %s", out)
	}

	var env []string
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "BETTERLEAKS_") {
			env = append(env, entry)
		}
	}

	const secret = "SECRET_0123456789"
	for _, tc := range []struct {
		name  string
		file  string
		jsonl bool
	}{
		{name: "json", file: "report.json", jsonl: false},
		{name: "jsonl", file: "report.jsonl", jsonl: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			reportPath := filepath.Join(dir, tc.file)
			stderrPath := filepath.Join(dir, "stderr.log")
			stderrFile, err := os.Create(stderrPath)
			require.NoError(t, err)
			defer stderrFile.Close()

			cmd := exec.Command(binary, "stdin", "--config", configPath, "--no-banner", "-s", "-o", reportPath)
			cmd.Env = env
			stdin, err := cmd.StdinPipe()
			require.NoError(t, err)
			cmd.Stderr = stderrFile
			require.NoError(t, cmd.Start())

			waitCh := make(chan error, 1)
			go func() {
				waitCh <- cmd.Wait()
			}()
			waited := false
			t.Cleanup(func() {
				_ = stdin.Close()
				if waited {
					return
				}
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				select {
				case <-waitCh:
				case <-time.After(5 * time.Second):
				}
			})

			// Stream one finding with a blank line (\n\n) so the stream reader
			// flushes the chunk immediately while stdin stays open mid-scan.
			_, err = stdin.Write([]byte(secret + "\n\n"))
			require.NoError(t, err)

			readStderr := func() string {
				b, _ := os.ReadFile(stderrPath)
				return string(b)
			}
			deadline := time.Now().Add(10 * time.Second)
			var partial []byte
			for {
				partial, _ = os.ReadFile(reportPath)
				if bytes.Contains(partial, []byte(secret)) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("timed out waiting for streamed finding in %s; stderr:\n%s", reportPath, readStderr())
				}
				time.Sleep(10 * time.Millisecond)
			}
			require.NotContains(t, string(partial), `"scan"`, "report should still be open before SIGTERM")

			require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))

			var waitErr error
			select {
			case waitErr = <-waitCh:
				waited = true
			case <-time.After(10 * time.Second):
				t.Fatalf("process did not exit after SIGTERM; stderr:\n%s", readStderr())
			}

			var exitErr *exec.ExitError
			require.ErrorAs(t, waitErr, &exitErr, "stderr:\n%s", readStderr())
			assert.Equal(t, 2, exitErr.ExitCode(), "expected graceful incomplete exit code 2; stderr:\n%s", readStderr())

			data, err := os.ReadFile(reportPath)
			require.NoError(t, err)
			var metadata report.ScanMetadata
			var findings []report.Finding
			if tc.jsonl {
				metadata, findings = decodeScanJSONL(t, data)
			} else {
				metadata, findings = decodeScanJSON(t, data)
			}
			assert.Equal(t, report.ScanStateIncomplete, metadata.State)
			assert.Equal(t, "context canceled", metadata.Error)
			assert.Equal(t, 1, metadata.NumFindings)
			require.Len(t, findings, 1)
			assert.Equal(t, secret, findings[0].Match.Value)
		})
	}
}

func TestCorruptArchiveWarningKeepsScanComplete(t *testing.T) {
	configPath := writeTestConfig(t, "[[rules]]\nid='token'\nregex='TOKEN'\n")
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "bad.gz"), []byte{0x1f, 0x8b, 0x08, 0x00}, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "input.txt"), []byte("TOKEN\n"), 0o600))
	root, stdout := newTestCLI(t)
	var logs bytes.Buffer
	root.runtime.stderr = &logs
	var exitCode int
	root.runtime.exit = func(code int) { exitCode = code }
	root.SetArgs([]string{"fs", dir, "--config", configPath, "--no-banner", "--no-color", "--exit-code=0", "--output=-"})
	require.NoError(t, root.Execute())
	metadata, findings := decodeScanJSON(t, stdout.Bytes())
	assert.Equal(t, report.ScanStateComplete, metadata.State)
	assert.Zero(t, exitCode)
	require.Len(t, findings, 1)
	assert.Contains(t, logs.String(), "could not read compressed file")
}

func TestFilesystemScansPackagedGem(t *testing.T) {
	const token = "ghp_aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5" // betterleaks:allow
	var data bytes.Buffer
	gz := gzip.NewWriter(&data)
	_, err := gz.Write(containerCLITar(t, map[string][]byte{"lib/example.rb": []byte(token)}))
	require.NoError(t, err)
	require.NoError(t, gz.Close())

	path := filepath.Join(t.TempDir(), "example.gem")
	require.NoError(t, os.WriteFile(path, containerCLITar(t, map[string][]byte{"data.tar.gz": data.Bytes()}), 0o600))
	root, stdout := newTestCLI(t)
	root.SetArgs([]string{"fs", path, "--isolate-rule=github-pat", "--no-banner", "--exit-code=0", "--output=-"})
	require.NoError(t, root.Execute())
	metadata, findings := decodeScanJSON(t, stdout.Bytes())
	require.Equal(t, report.ScanStateComplete, metadata.State)
	require.Len(t, findings, 1)
	require.Equal(t, token, findings[0].Match.Value)
	require.Equal(t, filepath.ToSlash(path)+"!data.tar.gz!lib/example.rb", findings[0].Location.Path)
}

func TestGitMisnamedArchiveKeepsScanComplete(t *testing.T) {
	var data bytes.Buffer
	zw := zip.NewWriter(&data)
	entry, err := zw.Create("sample.txt")
	require.NoError(t, err)
	_, err = io.WriteString(entry, "TOKEN_INSIDE\n")
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	repo := t.TempDir()
	gitCmdT(t, repo, "init", "-q")
	require.NoError(t, os.WriteFile(filepath.Join(repo, "bundle.gz"), data.Bytes(), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "damaged.gz"), []byte{0x1f, 0x8b, 0x08, 0x00}, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "binary.dat"), []byte("\x00TOKEN_BINARY"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "other.txt"), []byte("TOKEN_OUTSIDE\n"), 0o600))
	gitCmdT(t, repo, "add", ".")
	gitCmdT(t, repo, "-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "fixtures")

	root, stdout := newTestCLI(t)
	configPath := writeTestConfig(t, "[[rules]]\nid='token'\nregex='TOKEN_[A-Z]+'\n")
	root.SetArgs([]string{"git", repo, "--config", configPath, "--no-banner", "--exit-code=0", "--output=-"})
	require.NoError(t, root.Execute())
	metadata, findings := decodeScanJSON(t, stdout.Bytes())
	require.Equal(t, report.ScanStateComplete, metadata.State)
	var paths []string
	for _, f := range findings {
		paths = append(paths, f.Location.Path)
	}
	require.ElementsMatch(t, []string{"bundle.gz!sample.txt", "other.txt"}, paths)
}

func TestUTF16DetectionAcrossGitFSAndStdin(t *testing.T) {
	encodeLE := func(s string, bom bool) []byte {
		var out []byte
		if bom {
			out = append(out, 0xFF, 0xFE)
		}
		for _, u := range stdutf16.Encode([]rune(s)) {
			out = binary.LittleEndian.AppendUint16(out, u)
		}
		return out
	}

	const token = "TOKEN_UTF16_REPRO_987654"
	const line = "$token = \"" + token + "\"\r\n"

	repo := t.TempDir()
	gitCmdT(t, repo, "init", "-q", "-b", "main")
	bomFile := filepath.Join(repo, "bom.ps1")
	noBomFile := filepath.Join(repo, "nobom.ps1")
	utf8File := filepath.Join(repo, "utf8.ps1")
	lateEnv := filepath.Join(repo, "late.env")
	require.NoError(t, os.WriteFile(bomFile, encodeLE(line, true), 0o600))
	require.NoError(t, os.WriteFile(noBomFile, encodeLE(line, false), 0o600))
	require.NoError(t, os.WriteFile(utf8File, []byte(line), 0o600))
	lateData := append([]byte(strings.Repeat("# ordinary config line\r\n", 400)), encodeLE(line, false)...)
	require.NoError(t, os.WriteFile(lateEnv, lateData, 0o600))
	gitCmdT(t, repo, "add", "bom.ps1", "nobom.ps1", "late.env")
	gitCmdT(t, repo, "-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "add utf16 scripts")

	configPath := writeTestConfig(t, "[[rules]]\nid='token'\nregex='TOKEN_[A-Z0-9_]+'\nkeywords=['token_']\n")

	// Reference fingerprint from UTF-8 fs scan.
	rootUTF8, outUTF8 := newTestCLI(t)
	rootUTF8.SetArgs([]string{"fs", utf8File, "--config", configPath, "--no-banner", "--exit-code=0", "--output=-"})
	require.NoError(t, rootUTF8.Execute())
	_, refFindings := decodeScanJSON(t, outUTF8.Bytes())
	require.Len(t, refFindings, 1)
	wantFingerprint := refFindings[0].Match.Fingerprint

	// fs scan on BOM, BOM-less UTF-16LE, and 12 KB UTF-8 + UTF-16LE append files.
	for _, tc := range []struct {
		path     string
		wantLine int
	}{
		{bomFile, 1},
		{noBomFile, 1},
		{lateEnv, 401},
	} {
		root, stdout := newTestCLI(t)
		root.SetArgs([]string{"fs", tc.path, "--config", configPath, "--no-banner", "--exit-code=0", "--output=-"})
		require.NoError(t, root.Execute())
		metadata, findings := decodeScanJSON(t, stdout.Bytes())
		require.Equal(t, report.ScanStateComplete, metadata.State)
		require.Len(t, findings, 1, tc.path)
		require.Equal(t, token, findings[0].Match.Value)
		require.Equal(t, wantFingerprint, findings[0].Match.Fingerprint)
		require.Equal(t, tc.wantLine, findings[0].Location.StartLine)
		require.NotContains(t, findings[0].Match.Line, "\x00")
	}

	// git history scan.
	rootGit, outGit := newTestCLI(t)
	rootGit.SetArgs([]string{"git", repo, "--config", configPath, "--no-banner", "--exit-code=0", "--output=-"})
	require.NoError(t, rootGit.Execute())
	gitMeta, gitFindings := decodeScanJSON(t, outGit.Bytes())
	require.Equal(t, report.ScanStateComplete, gitMeta.State)
	require.Len(t, gitFindings, 3)
	for _, f := range gitFindings {
		require.Equal(t, token, f.Match.Value)
		require.Equal(t, wantFingerprint, f.Match.Fingerprint)
	}

	// git --include=objects --exclude=history scan.
	rootObj, outObj := newTestCLI(t)
	rootObj.SetArgs([]string{"git", repo, "--include=objects", "--exclude=history", "--config", configPath, "--no-banner", "--exit-code=0", "--output=-"})
	require.NoError(t, rootObj.Execute())
	objMeta, objFindings := decodeScanJSON(t, outObj.Bytes())
	require.Equal(t, report.ScanStateComplete, objMeta.State)
	require.Len(t, objFindings, 3)

	// stdin scan on UTF-16LE and 12 KB mixed UTF-8 + UTF-16LE inputs.
	for _, tc := range []struct {
		name     string
		input    []byte
		wantLine int
	}{
		{"utf16le", encodeLE(line, false), 1},
		{"late_12kb_mixed", lateData, 401},
	} {
		rootStdin, outStdin := newTestCLI(t)
		rootStdin.SetIn(bytes.NewReader(tc.input))
		rootStdin.SetArgs([]string{"stdin", "--config", configPath, "--no-banner", "--exit-code=0", "--output=-"})
		require.NoError(t, rootStdin.Execute())
		stdinMeta, stdinFindings := decodeScanJSON(t, outStdin.Bytes())
		require.Equal(t, report.ScanStateComplete, stdinMeta.State, tc.name)
		require.Len(t, stdinFindings, 1, tc.name)
		require.Equal(t, token, stdinFindings[0].Match.Value, tc.name)
		require.Equal(t, wantFingerprint, stdinFindings[0].Match.Fingerprint, tc.name)
		require.Equal(t, tc.wantLine, stdinFindings[0].Location.StartLine, tc.name)
	}

	// stdin --git-diff stays UTF-8 and must not corrupt subsequent files in a
	// patch when an earlier hunk contains raw UTF-16 bytes.
	patch := append(
		[]byte("diff --git a/a.ps1 b/a.ps1\nnew file mode 100644\n--- /dev/null\n+++ b/a.ps1\n@@ -0,0 +1 @@\n+"),
		encodeLE("a=1\n", false)...,
	)
	patch = append(patch, []byte("\ndiff --git a/b.txt b/b.txt\nnew file mode 100644\n--- /dev/null\n+++ b/b.txt\n@@ -0,0 +1 @@\n+"+line)...)
	rootDiff, outDiff := newTestCLI(t)
	rootDiff.SetIn(bytes.NewReader(patch))
	rootDiff.SetArgs([]string{"stdin", "--git-diff", "--config", configPath, "--no-banner", "--exit-code=0", "--output=-"})
	require.NoError(t, rootDiff.Execute())
	diffMeta, diffFindings := decodeScanJSON(t, outDiff.Bytes())
	require.Equal(t, report.ScanStateComplete, diffMeta.State)
	require.Len(t, diffFindings, 1)
	require.Equal(t, token, diffFindings[0].Match.Value)
	require.Equal(t, "b.txt", diffFindings[0].Location.Path)
}
