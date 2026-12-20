package cmd

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/pipeline"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/gogit"
	"github.com/stretchr/testify/require"
)

func TestScanReportErrorAndSourceMetadata(t *testing.T) {
	configPath := writeTestConfig(t, "[[rules]]\nid='secret'\nregex='SECRET_[A-Z]+'\n")

	t.Run("git partial clone reports error and metadata", func(t *testing.T) {
		src := t.TempDir()
		gitCmdT(t, src, "init", "-q", "-b", "main")
		gitCmdT(t, src, "config", "user.name", "Meta Test")
		gitCmdT(t, src, "config", "user.email", "meta@example.test")
		gitCmdT(t, src, "config", "uploadpack.allowfilter", "true")
		require.NoError(t, os.WriteFile(filepath.Join(src, "README.md"), []byte("readme\n"), 0o600))
		gitCmdT(t, src, "add", ".")
		gitCmdT(t, src, "commit", "-qm", "init")
		require.NoError(t, os.WriteFile(filepath.Join(src, "settings.py"), []byte("SECRET_OLD\n"), 0o600))
		gitCmdT(t, src, "add", ".")
		gitCmdT(t, src, "commit", "-qm", "add")
		gitCmdT(t, src, "rm", "-q", "settings.py")
		gitCmdT(t, src, "commit", "-qm", "remove")

		slashed := filepath.ToSlash(src)
		if !strings.HasPrefix(slashed, "/") {
			slashed = "/" + slashed
		}
		partial := filepath.Join(t.TempDir(), "partial")
		gitCmdT(t, src, "clone", "-q", "--filter=blob:none", "file://"+slashed, partial)

		root, stdout := newTestCLI(t)
		root.SetArgs([]string{"git", partial, "--config", configPath, "--no-banner", "--output=-"})
		require.NoError(t, root.Execute())

		metadata, _ := decodeScanJSON(t, stdout.Bytes())
		require.Equal(t, report.ScanStateIncomplete, metadata.State)
		require.Contains(t, metadata.Error, "partial clone is missing required Git objects")
		require.Equal(t, true, metadata.Source.Metadata["git.partial_clone"])
	})

	t.Run("git shallow clone reports shallow and commits_scanned", func(t *testing.T) {
		src := t.TempDir()
		gitCmdT(t, src, "init", "-q", "-b", "main")
		gitCmdT(t, src, "config", "user.name", "Meta Test")
		gitCmdT(t, src, "config", "user.email", "meta@example.test")
		require.NoError(t, os.WriteFile(filepath.Join(src, "a.txt"), []byte("one\n"), 0o600))
		gitCmdT(t, src, "add", ".")
		gitCmdT(t, src, "commit", "-qm", "first")
		require.NoError(t, os.WriteFile(filepath.Join(src, "b.txt"), []byte("two\n"), 0o600))
		gitCmdT(t, src, "add", ".")
		gitCmdT(t, src, "commit", "-qm", "second")

		slashed := filepath.ToSlash(src)
		if !strings.HasPrefix(slashed, "/") {
			slashed = "/" + slashed
		}
		shallow := filepath.Join(t.TempDir(), "shallow")
		gitCmdT(t, src, "clone", "-q", "--depth=1", "file://"+slashed, shallow)

		root, stdout := newTestCLI(t)
		root.SetArgs([]string{"git", shallow, "--config", configPath, "--no-banner", "--exit-code=0", "--output=-"})
		require.NoError(t, root.Execute())

		metadata, _ := decodeScanJSON(t, stdout.Bytes())
		require.Equal(t, report.ScanStateComplete, metadata.State)
		require.Empty(t, metadata.Error)
		require.Equal(t, map[string]any{
			"git.shallow":         true,
			"git.commits_scanned": float64(1),
		}, metadata.Source.Metadata)
	})

	t.Run("fs multi-target rolls up namespaced counts and surfaces underlying error", func(t *testing.T) {
		dirA := t.TempDir()
		dirB := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dirA, "a.txt"), []byte("hello\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dirB, "b.txt"), []byte("world\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dirB, "big.bin"), bytes.Repeat([]byte("x"), 1_500_000), 0o600))

		root, stdout := newTestCLI(t)
		root.SetArgs([]string{"fs", dirA, dirB, "--max-target-megabytes=1", "--config", configPath, "--no-banner", "--exit-code=0", "--output=-"})
		require.NoError(t, root.Execute())

		metadata, _ := decodeScanJSON(t, stdout.Bytes())
		require.Equal(t, report.ScanStateComplete, metadata.State)
		require.Empty(t, metadata.Error)
		require.Equal(t, map[string]any{
			"fs.files_scanned": float64(2),
			"fs.files_skipped": float64(1),
		}, metadata.Source.Metadata)

		missing := filepath.Join(t.TempDir(), "missing")
		root, stdout = newTestCLI(t)
		root.SetArgs([]string{"fs", dirA, missing, "--config", configPath, "--no-banner", "--exit-code=0", "--output=-"})
		require.NoError(t, root.Execute())

		metadata, _ = decodeScanJSON(t, stdout.Bytes())
		require.Equal(t, report.ScanStateIncomplete, metadata.State)
		require.Contains(t, metadata.Error, "missing")
		require.NotContains(t, metadata.Error, "error(s) encountered during scan")
		require.Equal(t, map[string]any{
			"fs.files_scanned": float64(1),
		}, metadata.Source.Metadata)
	})

	t.Run("nested multi-repo provider rolls up namespaced metadata", func(t *testing.T) {
		makeRepo := func(commits int) string {
			repo := t.TempDir()
			gitCmdT(t, repo, "init", "-q", "-b", "main")
			gitCmdT(t, repo, "config", "user.name", "Meta Test")
			gitCmdT(t, repo, "config", "user.email", "meta@example.test")
			for i := range commits {
				name := filepath.Join(repo, "file"+string(rune('a'+i))+".txt")
				require.NoError(t, os.WriteFile(name, []byte("hello\n"), 0o600))
				gitCmdT(t, repo, "add", ".")
				gitCmdT(t, repo, "commit", "-qm", "commit")
			}
			return repo
		}
		repos := []struct {
			name string
			path string
		}{
			{"acme/api", makeRepo(2)},
			{"acme/web", makeRepo(1)},
		}

		// Simulate an outer provider (like github/gitlab) invoking gogit.Source per repo.
		nested := sourceFunc(func(ctx context.Context, yield sources.FragmentsFunc) error {
			sources.AddMetadataCount(ctx, "github.repos_skipped", 1)
			for _, repo := range repos {
				sources.AddMetadataCount(ctx, "github.repos_scanned", 1)
				src := &gogit.Source{RepoPath: repo.path} //nolint:exhaustruct // Defaults apply.
				if err := src.Fragments(ctx, yield); err != nil {
					return err
				}
			}
			return nil
		})

		cfg, err := config.LoadFile(configPath)
		require.NoError(t, err)
		scanner, err := scan.New(cfg)
		require.NoError(t, err)
		runner, err := pipeline.New(scanner, nil)
		require.NoError(t, err)

		summary, err := runner.Scan(t.Context(), nested, nil)
		require.NoError(t, err)
		require.Equal(t, map[string]any{
			"github.repos_scanned": int64(2),
			"github.repos_skipped": int64(1),
			"git.commits_scanned":  int64(3),
		}, summary.Metadata)
	})

	t.Run("url scan error redacts credentials and query tokens", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
		}))
		defer srv.Close()

		secretURL := strings.Replace(srv.URL, "http://", "http://user:supersecret@", 1) + "/file.txt?token=privatequery#frag"
		root, stdout := newTestCLI(t)
		root.SetArgs([]string{"url", secretURL, "--config", configPath, "--no-banner", "--output=-"})
		require.NoError(t, root.Execute())

		raw := stdout.String()
		metadata, _ := decodeScanJSON(t, stdout.Bytes())
		require.Equal(t, report.ScanStateIncomplete, metadata.State)
		require.NotEmpty(t, metadata.Error)
		require.NotContains(t, metadata.Error, "supersecret")
		require.NotContains(t, metadata.Error, "privatequery")
		require.NotContains(t, raw, "supersecret")
		require.NotContains(t, raw, "privatequery")
	})
}

func TestFormatScanError(t *testing.T) {
	require.Empty(t, formatScanError(nil))

	joined := errors.Join(
		&url.Error{Op: "Get", URL: "https://alice:secret1@example.com/a?tok=one", Err: errors.New("boom a")},
		&url.Error{Op: "Get", URL: "https://bob:secret2@example.com/b?tok=two", Err: errors.New("boom b")},
	)
	got := formatScanError(joined)
	require.NotContains(t, got, "\n")
	require.Contains(t, got, "; ")
	require.NotContains(t, got, "secret1")
	require.NotContains(t, got, "secret2")
	require.NotContains(t, got, "tok=one")
	require.NotContains(t, got, "tok=two")
	require.Contains(t, got, "https://example.com/a")
	require.Contains(t, got, "https://example.com/b")

	multi := &multipleErrors{
		msg:  "2 error(s)",
		errs: []error{errors.New("first"), errors.Join(errors.New("second"), errors.New("third"))},
	}
	require.Equal(t, "first; second; third", formatScanError(multi))

	emptyMulti := &multipleErrors{msg: "fallback message", errs: nil}
	require.Equal(t, "fallback message", formatScanError(emptyMulti))

	longASCII := strings.Repeat("a", maxScanErrorBytes+100)
	gotLong := formatScanError(errors.New(longASCII))
	require.Len(t, gotLong, maxScanErrorBytes)
	require.True(t, strings.HasSuffix(gotLong, "... (truncated)"))

	// Multi-byte runes crossing the cut boundary must stay valid UTF-8.
	longUTF8 := "x" + strings.Repeat("é", maxScanErrorBytes)
	gotUTF8 := formatScanError(errors.New(longUTF8))
	require.LessOrEqual(t, len(gotUTF8), maxScanErrorBytes)
	require.True(t, utf8.ValidString(gotUTF8))
	require.True(t, strings.HasSuffix(gotUTF8, "... (truncated)"))
}
