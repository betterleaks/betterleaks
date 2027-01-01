package gogit

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/betterleaks/betterleaks/v2/internal/gitfs"
	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	git "github.com/go-git/go-git/v5"
)

// ErrExternalStore reports Git storage outside the scanned repository. A
// repository can name other directories through a .git file, commondir,
// symlinked objects directory, or objects/info/alternates, and Git itself names
// them through GIT_OBJECT_DIRECTORY and GIT_ALTERNATE_OBJECT_DIRECTORIES.
var ErrExternalStore = errors.New("git storage is outside the scanned repository")

type layout struct {
	root, gitDir, common string // Worktree/bare root, per-worktree gitDir, shared common dir.
}

func discover(path string) (layout, error) {
	dir, err := filepath.Abs(path)
	if err != nil {
		return layout{}, err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return layout{}, err
	}
	if !info.IsDir() {
		dir = filepath.Dir(dir)
	}
	for {
		dotGit := filepath.Join(dir, ".git")
		if info, err := os.Stat(dotGit); err == nil {
			if info.IsDir() {
				return newLayout(dir, dotGit)
			}
			if !info.Mode().IsRegular() {
				return layout{}, fmt.Errorf("%s is not a file or directory", dotGit)
			}
			gitDir, err := readGitFile(dotGit)
			if err != nil {
				return layout{}, err
			}
			return newLayout(dir, gitDir)
		} else if !errors.Is(err, os.ErrNotExist) {
			return layout{}, err
		}
		if isGitDir(dir) {
			return newLayout(dir, dir)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return layout{}, fmt.Errorf("%w: %s", git.ErrRepositoryNotExists, path)
		}
		dir = parent
	}
}

func newLayout(root, gitDir string) (layout, error) {
	l := layout{root: root, gitDir: gitDir, common: gitDir}
	if common, err := readSmallFile(filepath.Join(gitDir, "commondir")); err == nil {
		l.common = resolveFrom(gitDir, strings.TrimSpace(common))
	} else if !errors.Is(err, os.ErrNotExist) {
		return layout{}, err
	}
	for _, dir := range []string{l.gitDir, l.common} {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			return layout{}, fmt.Errorf("%w: %s", git.ErrRepositoryNotExists, dir)
		}
	}
	return l, nil
}

func isGitDir(dir string) bool {
	if info, err := os.Stat(filepath.Join(dir, "HEAD")); err != nil || !info.Mode().IsRegular() {
		return false
	}
	if _, err := os.Stat(filepath.Join(dir, "commondir")); err == nil {
		return true
	}
	objects, oErr := os.Stat(filepath.Join(dir, "objects"))
	refs, rErr := os.Stat(filepath.Join(dir, "refs"))
	return oErr == nil && rErr == nil && objects.IsDir() && refs.IsDir()
}

func readGitFile(path string) (string, error) {
	data, err := readSmallFile(path)
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(data, "\n")
	target, ok := strings.CutPrefix(strings.TrimSpace(line), "gitdir: ")
	if !ok {
		return "", fmt.Errorf("%s has no gitdir line", path)
	}
	return resolveFrom(filepath.Dir(path), strings.TrimSpace(target)), nil
}

func (l layout) storeRoot() (string, error) {
	root, err := filepath.EvalSymlinks(l.root)
	if err != nil {
		return "", err
	}
	if inside, err := within(root, l.gitDir); err != nil {
		return "", err
	} else if !inside {
		main, ok := l.registeredWorktree()
		if !ok {
			return "", fmt.Errorf("%w: %s", ErrExternalStore, l.gitDir)
		}
		root = main
	}
	if inside, err := within(root, l.common); err != nil || !inside {
		return "", errors.Join(err, fmt.Errorf("%w: %s", ErrExternalStore, l.common))
	}
	return root, nil
}

func (l layout) registeredWorktree() (string, bool) {
	worktrees := filepath.Dir(l.gitDir)
	if filepath.Base(worktrees) != "worktrees" || !samePath(l.common, filepath.Dir(worktrees)) {
		return "", false
	}
	back, err := readSmallFile(filepath.Join(l.gitDir, "gitdir"))
	if err != nil || !samePath(resolveFrom(l.gitDir, strings.TrimSpace(back)), filepath.Join(l.root, ".git")) {
		return "", false
	}
	main := l.common
	if filepath.Base(main) == ".git" {
		main = filepath.Dir(main)
	}
	main, err = filepath.EvalSymlinks(main)
	return main, err == nil
}

func objectDirsFromEnv() ([]string, error) {
	entries, err := splitAlternateList(os.Getenv("GIT_ALTERNATE_OBJECT_DIRECTORIES"))
	if err != nil {
		return nil, err
	}
	if objDir := os.Getenv("GIT_OBJECT_DIRECTORY"); objDir != "" {
		entries = append([]string{objDir}, entries...)
	}
	dirs := make([]string, 0, len(entries))
	for _, entry := range entries {
		abs, err := filepath.Abs(entry)
		if err != nil {
			return nil, err
		}
		dirs = append(dirs, abs)
	}
	return dirs, nil
}

// splitAlternateList parses GIT_ALTERNATE_OBJECT_DIRECTORIES with Git's grammar:
// entries are separated by filepath.ListSeparator; '"' starts a C-quoted path.
func splitAlternateList(value string) ([]string, error) {
	sep := byte(filepath.ListSeparator)
	var entries []string
	for i := 0; i < len(value); {
		if value[i] == '"' {
			unquoted, next, err := unquoteCStyle(value, i)
			if err != nil {
				return nil, err
			}
			entries = append(entries, unquoted)
			i = next
			if i < len(value) && value[i] == sep {
				i++
			}
			continue
		}
		if j := strings.IndexByte(value[i:], sep); j < 0 {
			if value[i:] != "" {
				entries = append(entries, value[i:])
			}
			break
		} else {
			if j > 0 {
				entries = append(entries, value[i:i+j])
			}
			i += j + 1
		}
	}
	return entries, nil
}

func unquoteCStyle(value string, start int) (string, int, error) {
	const escChars, escBytes = "abfnrtv\\\"", "\a\b\f\n\r\t\v\\\""
	var b strings.Builder
	for i := start + 1; i < len(value); {
		c := value[i]
		i++
		if c == '"' {
			return b.String(), i, nil
		}
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		if i >= len(value) {
			return "", 0, errors.New("unterminated escape in GIT_ALTERNATE_OBJECT_DIRECTORIES")
		}
		e := value[i]
		i++
		if idx := strings.IndexByte(escChars, e); idx >= 0 {
			b.WriteByte(escBytes[idx])
		} else if e >= '0' && e <= '7' {
			oct := e - '0'
			for k := 0; k < 2 && i < len(value) && value[i] >= '0' && value[i] <= '7'; k++ {
				oct = oct*8 + (value[i] - '0')
				i++
			}
			b.WriteByte(oct)
		} else {
			return "", 0, fmt.Errorf("unsupported escape %q in GIT_ALTERNATE_OBJECT_DIRECTORIES", e)
		}
	}
	return "", 0, errors.New("unterminated quote in GIT_ALTERNATE_OBJECT_DIRECTORIES")
}

func readAlternates(root *os.Root) ([]string, error) {
	data, err := readLimitedRoot(root, "info/alternates", maxAlternatesBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var paths []string
	for line := range strings.SplitSeq(data, "\n") {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !filepath.IsAbs(line) {
			return nil, errors.New("relative object alternates are not supported")
		}
		paths = append(paths, filepath.Clean(line))
	}
	return paths, nil
}

func within(root, path string) (bool, error) {
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && withinResolved(root, resolved), err
}

func withinResolved(root, resolved string) bool {
	rel, err := filepath.Rel(root, resolved)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func samePath(a, b string) bool {
	a, errA := filepath.EvalSymlinks(a)
	b, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && a == b
}

func resolveFrom(dir, path string) string {
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	return filepath.Clean(path)
}

func readSmallFile(path string) (string, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer root.Close()
	return readLimitedRoot(root, filepath.Base(path), maxPathFileBytes)
}

func readLimitedRoot(root *os.Root, path string, limit int64) (string, error) {
	f, _, err := gitfs.OpenRegular(root, path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > limit {
		return "", fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return string(data), nil
}

type objectStore struct {
	root *os.Root
	pool *gitfs.FilePool
}

func (s objectStore) openPack(name string, usePool, mmap bool) (gitfs.ReadOnlyFile, error) {
	if usePool && s.pool != nil {
		return s.pool.OpenRoot(s.root, name, mmap)
	}
	f, err := gitfs.OpenFile(s.root, name, mmap)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (s objectStore) readFanoutDir(prefix string) ([]os.FileInfo, error) {
	if info, err := s.root.Lstat(prefix); err == nil && !info.IsDir() {
		return nil, fmt.Errorf("loose object directory %q is not a directory", prefix)
	}
	entries, err := gitfs.ReadDir(s.root, prefix)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if gitobj.IsHash(prefix+entry.Name()) && !entry.Mode().IsRegular() {
			return nil, fmt.Errorf("loose object %s is not a regular file", prefix+entry.Name())
		}
	}
	return entries, nil
}
