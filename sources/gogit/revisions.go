package gogit

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/betterleaks/betterleaks/v2/internal/gitfs"
	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/betterleaks/betterleaks/v2/internal/logging"
	"github.com/betterleaks/betterleaks/v2/sources"
)

func worktreeRef(name string) bool {
	rest, ok := strings.CutPrefix(name, "refs/")
	namespace, _, nested := strings.Cut(rest, "/")
	return !ok || nested && (namespace == "bisect" || namespace == "rewritten" || namespace == "worktree")
}

func (s *objectStorage) refRoot(name string) *os.Root {
	if s.isWorktree() && worktreeRef(name) {
		return s.gitRoot
	}
	return s.commonRoot
}

func (s *objectStorage) loadRefs() error {
	s.refsOnce.Do(func() { s.refsErr = s.readRefsWith(s.readRefDir) })
	return s.refsErr
}

func (s *objectStorage) loadPackedRefs() error {
	s.packedOnce.Do(func() { s.packedErr = s.readPackedRefs() })
	return s.packedErr
}

func (s *objectStorage) readPackedRefs() error {
	if s.reftable {
		return s.readReftableRefs()
	}
	s.packedRefs = make(map[gitobj.ReferenceName]*gitobj.Reference)
	f, _, err := gitfs.OpenRegular(s.commonRoot, "packed-refs")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		line := scanner.Text()
		if line == "" || line[0] == '#' || line[0] == '^' {
			continue
		}
		id, name, ok := strings.Cut(line, " ")
		if !ok {
			return errors.New("malformed packed Git reference")
		}
		ref, err := s.parseRef(name, id)
		if err != nil {
			return err
		}
		s.packedRefs[ref.Name()] = ref
	}
	return scanner.Err()
}

func (s *objectStorage) readReftableDir(ctx context.Context, root *os.Root, dir string) (map[gitobj.ReferenceName]*gitobj.Reference, error) {
	stack, err := openReftables(ctx, rootFileReader(root), dir, s.objectHashSize())
	if err != nil {
		return nil, err
	}
	return stack.readRefs(ctx)
}

func (s *objectStorage) readReftableRefs() error {
	refs, err := s.readReftableDir(s.ctx, s.commonRoot, "reftable")
	if err != nil {
		return err
	}
	if s.isWorktree() {
		local, err := s.readReftableDir(s.ctx, s.gitRoot, "reftable")
		if err != nil {
			return err
		}
		maps.DeleteFunc(refs, func(name gitobj.ReferenceName, _ *gitobj.Reference) bool { return worktreeRef(name.String()) })
		maps.Copy(refs, local)
	}
	s.packedRefs = refs
	return nil
}

func (s *objectStorage) readRefDir(path string) ([]os.FileInfo, error) {
	clean := filepath.ToSlash(filepath.Clean(path))
	root := s.commonRoot
	if s.isWorktree() && strings.HasPrefix(clean, "refs/") && worktreeRef(clean+"/") {
		root = s.gitRoot
	}
	entries, err := gitfs.ReadDir(root, clean)
	if err != nil {
		return nil, err
	}
	if clean == "refs" && s.isWorktree() {
		private := func(name string) bool { return worktreeRef("refs/" + name + "/") }
		entries = slices.DeleteFunc(entries, func(e os.FileInfo) bool { return private(e.Name()) })
		if local, err := gitfs.ReadDir(s.gitRoot, clean); err == nil {
			for _, entry := range local {
				if private(entry.Name()) {
					entries = append(entries, entry)
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return slices.DeleteFunc(entries, func(e os.FileInfo) bool {
		return strings.HasPrefix(e.Name(), ".") || strings.HasSuffix(e.Name(), ".lock")
	}), nil
}

func (s *objectStorage) readRefsWith(listDir func(string) ([]os.FileInfo, error)) error {
	if err := s.loadPackedRefs(); err != nil {
		return err
	}
	s.refs = maps.Clone(s.packedRefs)
	if s.reftable {
		maps.DeleteFunc(s.refs, func(name gitobj.ReferenceName, _ *gitobj.Reference) bool {
			return name != gitobj.HEAD && !strings.HasPrefix(name.String(), "refs/")
		})
		return nil
	}
	var walk func(string, int) error
	walk = func(path string, depth int) error {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		if depth > 128 {
			return errors.New("git reference nesting exceeds 128")
		}
		entries, err := listDir(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		for _, e := range entries {
			name := path + "/" + e.Name()
			if e.IsDir() {
				if err := walk(name, depth+1); err != nil {
					return err
				}
				continue
			}
			raw, err := readLimitedRoot(s.refRoot(name), name, 1<<20)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			ref, err := s.parseRef(name, strings.TrimSpace(raw))
			if err != nil {
				return err
			}
			s.refs[ref.Name()] = ref
		}
		return nil
	}
	if err := walk("refs", 0); err != nil {
		return err
	}
	if raw, err := readLimitedRoot(s.gitRoot, "HEAD", 1<<20); err != nil {
		return err
	} else if ref, err := s.parseRef("HEAD", strings.TrimSpace(raw)); err != nil {
		return err
	} else {
		s.refs[ref.Name()] = ref
	}
	return nil
}

func (s *objectStorage) parseRef(name, value string) (*gitobj.Reference, error) {
	n := gitobj.ReferenceName(name)
	if !n.IsSafe() {
		return nil, fmt.Errorf("unsafe Git reference name %q", name)
	}
	if target, ok := strings.CutPrefix(value, "ref: "); ok {
		t := gitobj.ReferenceName(target)
		if !t.IsSafe() {
			return nil, fmt.Errorf("unsafe Git symbolic reference target %q", target)
		}
		return gitobj.NewSymbolicReference(n, t), nil
	}
	if end := strings.IndexAny(value, " \t\r\n"); end > 0 {
		value = value[:end]
	}
	if !gitobj.IsHash(value) || len(value) != s.objectHashSize()*2 {
		return nil, fmt.Errorf("invalid Git ref %s", name)
	}
	return gitobj.NewHashReference(n, gitobj.NewHash(value)), nil
}

func (s *objectStorage) Reference(name gitobj.ReferenceName) (*gitobj.Reference, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	if !name.IsSafe() {
		return nil, gitobj.ErrReferenceNotFound
	}
	if s.reftable && name != "FETCH_HEAD" && name != "MERGE_HEAD" {
		return s.packedRef(name)
	}
	root := s.refRoot(name.String())
	if info, err := root.Stat(name.String()); err == nil && !info.IsDir() {
		if raw, err := readLimitedRoot(root, name.String(), 1<<20); err == nil && len(raw) > 0 {
			return s.parseRef(name.String(), strings.TrimSpace(raw))
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return s.packedRef(name)
}

func (s *objectStorage) packedRef(name gitobj.ReferenceName) (*gitobj.Reference, error) {
	if err := s.loadPackedRefs(); err != nil {
		return nil, err
	}
	if r := s.packedRefs[name]; r != nil {
		return r, nil
	}
	return nil, gitobj.ErrReferenceNotFound
}

func (s *objectStorage) references() ([]*gitobj.Reference, error) {
	if err := s.loadRefs(); err != nil {
		return nil, err
	}
	refs := make([]*gitobj.Reference, 0, len(s.refs))
	for _, r := range s.refs {
		refs = append(refs, r)
	}
	slices.SortFunc(refs, func(a, b *gitobj.Reference) int { return strings.Compare(a.Name().String(), b.Name().String()) })
	return refs, nil
}

// isFatalWorktreeError reports errors that must abort a scan even on an
// unselected linked worktree: context cancellation, os.Root path escapes,
// and special files (FIFOs, devices, sockets).
func isFatalWorktreeError(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	if errors.Is(err, gitfs.ErrSpecialFile) {
		return true
	}
	var pathErr *os.PathError
	return errors.As(err, &pathErr) && strings.Contains(pathErr.Err.Error(), "escapes")
}

// forEachWorktreeDir visits the common Git directory (linked=false), every
// registered worktree under <common>/worktrees/<name> (linked=true), and any
// manually configured worktree gitDir (linked=true). Lookups go through os.Root
// so symlinks staying inside Git storage work (matching docs/scanning.md) while
// symlinks escaping commonRoot and FIFOs/devices fail. Benign stray regular
// files (e.g. desktop.ini) and dot/lock entries under worktrees/ are skipped,
// and unreadable linked worktree entries (e.g. EACCES, ELOOP) warn and skip.
func (s *objectStorage) forEachWorktreeDir(ctx context.Context, fn func(root *os.Root, dir string, linked bool) error) error {
	if err := ctx.Err(); err != nil || s.commonRoot == nil {
		return err
	}
	if err := fn(s.commonRoot, "", false); err != nil {
		return err
	}
	switch info, err := s.commonRoot.Stat("worktrees"); {
	case err == nil && !info.IsDir():
		if !info.Mode().IsRegular() {
			return gitfs.ErrSpecialFile
		}
		s.warnWorktree(ctx, "worktrees", errors.New("git worktrees path is not a directory"))
	case err == nil:
		entries, err := gitfs.ReadDir(s.commonRoot, "worktrees")
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			if isFatalWorktreeError(ctx, err) {
				return err
			}
			s.warnWorktree(ctx, "worktrees", err)
			break
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			name, wtPath := entry.Name(), filepath.Join("worktrees", entry.Name())
			wtInfo, err := s.commonRoot.Stat(wtPath)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				if isFatalWorktreeError(ctx, err) {
					return err
				}
				s.warnWorktree(ctx, wtPath, err)
				continue
			}
			if !wtInfo.IsDir() {
				if !wtInfo.Mode().IsRegular() {
					return gitfs.ErrSpecialFile
				}
				continue
			}
			if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".lock") {
				continue
			}
			if err := fn(s.commonRoot, wtPath, true); err != nil {
				return err
			}
		}
	case !errors.Is(err, os.ErrNotExist):
		if isFatalWorktreeError(ctx, err) {
			return err
		}
		s.warnWorktree(ctx, "worktrees", err)
	}
	if s.isWorktree() {
		if rel, err := filepath.Rel(s.commonDir, s.gitDir); err != nil || (rel != "." && filepath.Dir(rel) != "worktrees") {
			return fn(s.gitRoot, "", true)
		}
	}
	return ctx.Err()
}

func (s *objectStorage) warnWorktree(ctx context.Context, target string, err error) {
	sources.AddMetadataCount(ctx, "git.skipped_content", 1)
	logging.OrDiscard(s.logger).Warn("skipped unreadable linked worktree", "path", target, "error", err)
}

// worktreeHeads collects main HEAD and every linked worktree HEAD (files and
// reftable) through commonRoot without exposing private worktree refs. Main
// HEAD uses s.Reference when scanning the main repository; unreadable linked
// worktree HEADs (EACCES, ELOOP, directory-as-HEAD, empty/corrupt ref) warn and
// skip so a damaged side worktree does not abort the default scan, while
// os.Root confinement escapes, FIFOs/devices, and cancellation still fail.
func (s *objectStorage) worktreeHeads(ctx context.Context) ([]gitobj.Hash, error) {
	seen, heads := make(map[gitobj.Hash]struct{}), []gitobj.Hash(nil)
	addRef := func(ref *gitobj.Reference) error {
		if ref == nil {
			return nil
		}
		if ref.Type() == gitobj.SymbolicReference {
			resolved, err := s.resolveSharedRef(ref.Target())
			if err != nil {
				if errors.Is(err, gitobj.ErrReferenceNotFound) {
					return nil
				}
				return err
			}
			ref = resolved
		}
		if id := ref.Hash(); !id.IsZero() {
			if _, dup := seen[id]; !dup {
				seen[id] = struct{}{}
				heads = append(heads, id)
			}
		}
		return nil
	}
	err := s.forEachWorktreeDir(ctx, func(root *os.Root, dir string, linked bool) error {
		if !linked && !s.isWorktree() {
			ref, err := s.Reference(gitobj.HEAD)
			if err != nil && !errors.Is(err, gitobj.ErrReferenceNotFound) {
				return err
			}
			return addRef(ref)
		}
		if s.reftable {
			target := filepath.Join(dir, "reftable")
			info, err := root.Stat(target)
			if err != nil {
				if linked && errors.Is(err, os.ErrNotExist) {
					return nil
				}
				if linked && !isFatalWorktreeError(ctx, err) {
					s.warnWorktree(ctx, target, err)
					return nil
				}
				return err
			}
			if !info.IsDir() {
				if !info.Mode().IsRegular() {
					return gitfs.ErrSpecialFile
				}
				if linked {
					s.warnWorktree(ctx, target, fmt.Errorf("git storage %q is not a directory", target))
					return nil
				}
				return fmt.Errorf("git storage %q is not a directory", target)
			}
			refs, err := s.readReftableDir(ctx, root, target)
			if err != nil {
				if linked && !isFatalWorktreeError(ctx, err) {
					s.warnWorktree(ctx, target, err)
					return nil
				}
				return err
			}
			return addRef(refs[gitobj.HEAD])
		}
		target := filepath.Join(dir, "HEAD")
		raw, err := readLimitedRoot(root, target, 1<<20)
		if err != nil {
			if linked && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if linked && !isFatalWorktreeError(ctx, err) {
				s.warnWorktree(ctx, target, err)
				return nil
			}
			return err
		}
		ref, err := s.parseRef("HEAD", strings.TrimSpace(raw))
		if err != nil {
			if linked {
				s.warnWorktree(ctx, target, err)
				return nil
			}
			return err
		}
		return addRef(ref)
	})
	return heads, err
}

func (s *objectStorage) resolveSharedRef(name gitobj.ReferenceName) (*gitobj.Reference, error) {
	for range 64 {
		if worktreeRef(name.String()) {
			return nil, gitobj.ErrReferenceNotFound
		}
		ref, err := s.Reference(name)
		if err != nil || ref.Type() != gitobj.SymbolicReference {
			return ref, err
		}
		name = ref.Target()
	}
	return nil, fmt.Errorf("symbolic reference cycle at %s", name)
}

func (s *objectStorage) CommitObject(id gitobj.Hash) (*gitobj.Commit, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	b := id.Bytes()
	slot := (int(b[0])<<8 | int(b[1])) & (len(s.commits) - 1)
	if c := s.commits[slot].Load(); c != nil && c.Hash == id {
		return c, nil
	}
	o, err := s.EncodedObject(gitobj.CommitObject, id)
	if err != nil {
		return nil, err
	}
	c, err := gitobj.DecodeCommit(s, o)
	if err == nil && o.Size() <= 4<<10 {
		s.commits[slot].Store(c)
	}
	return c, err
}

func (s *objectStorage) peelCommit(ctx context.Context, id gitobj.Hash) (*gitobj.Commit, error) {
	for range maxTagNesting {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		kind, err := s.ObjectType(id)
		if err != nil {
			return nil, err
		}
		switch kind {
		case gitobj.CommitObject:
			return s.CommitObject(id)
		case gitobj.TagObject:
			o, err := s.EncodedObject(gitobj.TagObject, id)
			if err != nil {
				return nil, err
			}
			tag, err := gitobj.DecodeTag(s, o)
			if err != nil {
				return nil, err
			}
			id = tag.Target
		case gitobj.BlobObject, gitobj.TreeObject:
			return nil, nil
		default:
			return nil, fmt.Errorf("invalid history tip type %s", kind)
		}
	}
	return nil, fmt.Errorf("annotated tag nesting exceeds %d levels", maxTagNesting)
}

func (s *objectStorage) revisionBase(ctx context.Context, name string) (*gitobj.Commit, error) {
	hexLen := s.objectHashSize() * 2
	if len(name) == hexLen && gitobj.IsHash(name) {
		c, err := s.peelCommit(ctx, gitobj.NewHash(name))
		if errors.Is(err, gitobj.ErrObjectNotFound) || (err == nil && c == nil) {
			return nil, gitobj.ErrObjectNotFound
		}
		return c, err
	}
	if len(name) > 0 && len(name) < hexLen {
		hexName := name
		if len(name)%2 != 0 {
			hexName += "0"
		}
		if _, err := hex.DecodeString(hexName); err == nil {
			var candidate *gitobj.Commit
			var candidateID gitobj.Hash
			var resolveErr error
			err := s.ForEachHashWithPrefix(strings.ToLower(name), func(id gitobj.Hash) bool {
				if candidate != nil && id == candidateID {
					return true
				}
				c, err := s.peelCommit(ctx, id)
				if err != nil && !errors.Is(err, gitobj.ErrObjectNotFound) {
					resolveErr = err
					return false
				}
				if c == nil {
					return true
				}
				if candidate != nil {
					resolveErr = fmt.Errorf("ambiguous revision %q", name)
					return false
				}
				candidate, candidateID = c, id
				return true
			})
			if err != nil || resolveErr != nil {
				return nil, errors.Join(err, resolveErr)
			}
			if candidate != nil {
				return candidate, nil
			}
		}
	}
	for _, pattern := range []string{"%s", "refs/%s", "refs/tags/%s", "refs/heads/%s", "refs/remotes/%s", "refs/remotes/%s/HEAD"} {
		ref, err := gitobj.ResolveReference(s, gitobj.ReferenceName(fmt.Sprintf(pattern, name)))
		if err == nil {
			c, err := s.peelCommit(ctx, ref.Hash())
			if errors.Is(err, gitobj.ErrObjectNotFound) || (err == nil && c == nil) {
				return nil, gitobj.ErrReferenceNotFound
			}
			return c, err
		}
		if !errors.Is(err, gitobj.ErrReferenceNotFound) {
			return nil, err
		}
	}
	return nil, gitobj.ErrReferenceNotFound
}

func (s *objectStorage) resolveCommit(ctx context.Context, rev gitobj.Revision) (*gitobj.Commit, error) {
	text := string(rev)
	cut := strings.IndexAny(text, "^~")
	if cut < 0 {
		cut = len(text)
	}
	base := text[:cut]
	if base == "@" {
		base = "HEAD"
	}
	if base == "" {
		return nil, gitobj.ErrReferenceNotFound
	}
	c, err := s.revisionBase(ctx, base)
	if err != nil {
		return nil, err
	}
	for tail := text[cut:]; tail != ""; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		op, tailRest := tail[0], tail[1:]
		tail = tailRest
		if op != '^' && op != '~' {
			return nil, errors.New("unsupported Git revision suffix")
		}
		if op == '^' && strings.HasPrefix(tail, "{") {
			selector, rest, ok := strings.Cut(tail[1:], "}")
			if !ok {
				return nil, errors.New("unterminated Git revision suffix")
			}
			tail = rest
			if selector == "" || selector == "commit" {
				continue
			}
			if !strings.HasPrefix(selector, "/") {
				return nil, errors.New("revision must resolve to a commit")
			}
			if c, err = s.searchCommitMessage(ctx, c, selector[1:]); err != nil {
				return nil, err
			}
			continue
		}
		n, depth := 0, 1
		for n < len(tail) && tail[n] >= '0' && tail[n] <= '9' {
			n++
		}
		if n > 0 {
			if depth, err = strconv.Atoi(tail[:n]); err != nil {
				return nil, err
			}
			tail = tail[n:]
		}
		if op == '^' {
			if depth == 0 {
				continue
			}
			if depth > len(c.ParentHashes) {
				return nil, io.EOF
			}
			if c, err = s.CommitObject(c.ParentHashes[depth-1]); err != nil {
				return nil, err
			}
			continue
		}
		for range depth {
			if len(c.ParentHashes) == 0 {
				return nil, io.EOF
			}
			if c, err = s.CommitObject(c.ParentHashes[0]); err != nil {
				return nil, err
			}
		}
	}
	return c, nil
}

func (s *objectStorage) searchCommitMessage(ctx context.Context, start *gitobj.Commit, pattern string) (*gitobj.Commit, error) {
	negate := strings.HasPrefix(pattern, "!-")
	if negate {
		pattern = pattern[2:]
	} else if strings.HasPrefix(pattern, "!!") {
		pattern = pattern[1:]
	} else if strings.HasPrefix(pattern, "!") {
		return nil, errors.New("unsupported Git message search modifier")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	pending, seen := []gitobj.Hash{start.Hash}, make(map[gitobj.Hash]bool)
	for len(pending) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[id] {
			continue
		}
		seen[id] = true
		candidate, err := s.CommitObject(id)
		if err != nil {
			return nil, err
		}
		if re.MatchString(candidate.Message) != negate {
			return candidate, nil
		}
		for j := len(candidate.ParentHashes) - 1; j >= 0; j-- {
			pending = append(pending, candidate.ParentHashes[j])
		}
	}
	return nil, fmt.Errorf("no commit message matches %q", pattern)
}
