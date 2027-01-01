package gogit

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/betterleaks/betterleaks/v2/internal/gitfs"
	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/betterleaks/betterleaks/v2/sources"
)

// Reflogs are local journals, not Git objects. Stream them without keeping a
// reverse index or sorting by timestamps. Every entry's message is scanned;
// when roots is set, every recorded old and new commit becomes a history root.
func (s *Source) reflogs(ctx context.Context, store *objectStorage, roots *history, yield sources.FragmentsFunc) error {
	hashLength := store.objectHashSize() * 2
	emit := func(log, ref string, line int, e reflogEntry) error {
		attrs := map[string]string{
			sources.AttrResource:            sources.ResourceGitReflogMessage,
			sources.AttrGitReflogRef:        ref,
			sources.AttrGitReflogActorName:  e.name,
			sources.AttrGitReflogActorEmail: e.email,
			sources.AttrGitReflogDate:       e.when.UTC().Format(time.RFC3339),
			sources.AttrGitReflogOldSHA:     e.old.String(),
			sources.AttrGitReflogNewSHA:     e.new.String(),
			sources.AttrGitReflogLog:        log,
		}
		if line > 0 { // Reftables have no lines.
			attrs[sources.AttrGitReflogLine] = strconv.Itoa(line)
		}
		if s.Prefilter == nil || !s.Prefilter(attrs) {
			if err := yield(sources.Fragment{Raw: e.message, StartLine: 1, StartColumnOffset: 0, Attributes: attrs}, nil); err != nil {
				return err
			}
		}
		if roots != nil {
			for _, id := range []gitobj.Hash{e.old, e.new} {
				if id.IsZero() {
					continue
				}
				if err := roots.tip(ctx, id); err != nil {
					if line > 0 {
						return fmt.Errorf("reflog %s line %d: %w", log, line, err)
					}
					return fmt.Errorf("reflog %s ref %s: %w", log, ref, err)
				}
				if ref == stashRef {
					roots.stashes[id] = struct{}{}
				}
			}
		}
		return nil
	}
	visit := func(root *os.Root, name, ref string) error {
		f, _, err := gitfs.OpenRegular(root, name)
		if err != nil {
			return err
		}
		defer f.Close()
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 4096), maxReflogRecord)
		scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
			if atEOF && len(data) > 0 && !bytes.ContainsRune(data, '\n') {
				return 0, nil, errors.New("unterminated reflog entry")
			}
			return bufio.ScanLines(data, atEOF)
		})
		for line := 1; scanner.Scan(); line++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			e, err := parseReflog(scanner.Text(), hashLength)
			if err != nil {
				return fmt.Errorf("reflog %s line %d: %w", name, line, err)
			}
			if err := emit(name, ref, line, e); err != nil {
				return err
			}
		}
		if err := scanner.Err(); err != nil {
			return fmt.Errorf("reflog %s: %w", name, err)
		}
		return ctx.Err()
	}
	return store.forEachWorktreeDir(ctx, func(root *os.Root, dir string, linked bool) error {
		if store.reftable {
			rtDir := filepath.Join(dir, "reftable")
			if _, err := root.Stat(rtDir); linked && errors.Is(err, os.ErrNotExist) {
				return nil // Ignore what is left of a removed worktree.
			}
			stack, err := openReftables(ctx, rootFileReader(root), rtDir, hashLength/2)
			if err != nil {
				return err
			}
			return stack.walkLogs(ctx, func(table, ref string, e reflogEntry) error {
				return emit(filepath.Join(rtDir, table), ref, 0, e)
			})
		}
		return walkReflogs(ctx, root, filepath.Join(dir, "logs"), "", 0, visit)
	})
}

// Confine reads to the Git directory. Never follow journal symlinks or open
// device nodes/FIFOs. Read directories in batches instead of retaining all logs.
func walkReflogs(ctx context.Context, root *os.Root, name, ref string, depth int, visit func(*os.Root, string, string) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxReflogDepth {
		return fmt.Errorf("reflog directory nesting exceeds %d levels", maxReflogDepth)
	}
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) && depth == 0 {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().IsRegular() {
		if depth == 0 {
			return fmt.Errorf("reflog directory %s is a file", name)
		}
		return visit(root, name, ref)
	}
	if !info.IsDir() {
		return fmt.Errorf("reflog path %s is not a regular file or directory", name)
	}
	dir, err := root.Open(name)
	if err != nil {
		return err
	}
	defer dir.Close()
	for {
		entries, err := dir.ReadDir(256)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		for _, entry := range entries {
			childRef := entry.Name()
			if ref != "" {
				childRef = ref + "/" + childRef
			}
			if err := walkReflogs(ctx, root, filepath.Join(name, entry.Name()), childRef, depth+1, visit); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

type reflogEntry struct {
	old, new             gitobj.Hash
	name, email, message string
	when                 time.Time
}

func parseReflog(line string, hashLength int) (reflogEntry, error) {
	bad := errors.New("malformed reflog entry") // Never echo secret-bearing input.
	header, message, _ := strings.Cut(line, "\t")
	fields := strings.SplitN(header, " ", 3)
	if len(fields) != 3 || len(fields[0]) != hashLength || !gitobj.IsHash(fields[0]) || len(fields[1]) != hashLength || !gitobj.IsHash(fields[1]) {
		return reflogEntry{}, bad
	}
	emailEnd := strings.LastIndex(fields[2], "> ")
	emailStart := strings.LastIndex(fields[2], " <")
	if emailStart < 0 || emailEnd <= emailStart+1 {
		return reflogEntry{}, bad
	}
	stamp := fields[2][emailEnd+2:]
	zone := stamp[max(0, len(stamp)-5):]
	if _, err := time.Parse("-0700", zone); err != nil || len(stamp) < 7 || stamp[len(stamp)-6] != ' ' || zone[1:3] >= "24" || zone[3:] >= "60" {
		return reflogEntry{}, bad
	}
	seconds, err := strconv.ParseInt(stamp[:len(stamp)-6], 10, 64)
	if err != nil {
		return reflogEntry{}, bad
	}
	when := time.Unix(seconds, 0).UTC()
	if when.Year() < 0 || when.Year() > 9999 {
		return reflogEntry{}, bad
	}
	return reflogEntry{
		old:     gitobj.NewHash(fields[0]),
		new:     gitobj.NewHash(fields[1]),
		name:    fields[2][:emailStart],
		email:   fields[2][emailStart+2 : emailEnd],
		message: message,
		when:    when,
	}, nil
}
