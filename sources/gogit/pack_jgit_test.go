package gogit

import (
	"crypto/sha1"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOpenPacks_JGitNamedPackfile(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "git %v failed: %s", args, string(out))
	}

	runGit("init", "--object-format=sha1")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello world\n"), 0o600))
	runGit("add", "README.md")
	runGit("-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "-m", "initial")
	runGit("-c", "pack.writeReverseIndex=false", "-c", "repack.writeBitmaps=false", "repack", "-ad")

	packDir := filepath.Join(dir, ".git", "objects", "pack")
	entries, err := os.ReadDir(packDir)
	require.NoError(t, err)

	var renamed bool
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".idx") {
			continue
		}
		base := strings.TrimSuffix(entry.Name(), ".idx")
		// Simulate JGit naming: valid 40-hex hash that differs from the packfile trailer checksum.
		sum := sha1.Sum([]byte("jgit-pack-name:" + base))
		jgitName := "pack-" + hex.EncodeToString(sum[:])
		require.NotEqual(t, base, jgitName)
		require.NoError(t, os.Rename(filepath.Join(packDir, base+".pack"), filepath.Join(packDir, jgitName+".pack")))
		require.NoError(t, os.Rename(filepath.Join(packDir, base+".idx"), filepath.Join(packDir, jgitName+".idx")))
		renamed = true
	}
	require.True(t, renamed, "expected at least one packfile after git repack")

	src := &Source{RepoPath: dir}
	store, cleanup, err := src.open(t.Context())
	require.NoError(t, err)
	require.Len(t, store.packs, 1)
	cleanup()

	// Corrupting the embedded pack checksum in the index must still be rejected.
	entries, err = os.ReadDir(packDir)
	require.NoError(t, err)
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".idx") {
			continue
		}
		idxPath := filepath.Join(packDir, entry.Name())
		data, readErr := os.ReadFile(idxPath)
		require.NoError(t, readErr)
		data[len(data)-40] ^= 0xff
		require.NoError(t, os.Chmod(idxPath, 0o600))
		require.NoError(t, os.WriteFile(idxPath, data, 0o600))
	}
	_, _, err = src.open(t.Context())
	require.ErrorContains(t, err, "checksum mismatch")
}
