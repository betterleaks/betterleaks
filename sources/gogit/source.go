// Package gogit scans committed additions with a read-only Git object reader.
// It never invokes Git, hooks, filters, or diff helpers. URL scans fetch an
// HTTP(S) clone; local repository scans do not use a network transport.
// Every bound on work per object, diff, and commit is defined in limits.go.
package gogit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/betterleaks/betterleaks/v2/internal/gitclone"
	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/betterleaks/betterleaks/v2/internal/logging"
	"github.com/betterleaks/betterleaks/v2/internal/urlredact"
	"github.com/betterleaks/betterleaks/v2/scm"
	"github.com/betterleaks/betterleaks/v2/sources"
	"golang.org/x/sync/errgroup"
)

// Source scans the history reachable from HEAD, linked worktree HEADs, and
// every non-note ref, comparing each commit with its first parent and scanning
// added lines. Merge commits are walked but not diffed by default; merges
// compares with the first parent and merge-edits scans only lines absent from
// all parents. Stash commits are always scanned as merge-edits.
// Content exceeding a limit is skipped with a warning on Logger. Fields must
// not change while Fragments runs, but one Source can be scanned concurrently.
type Source struct {
	RepoPath string
	// URL fetches branches, tags and notes into a temporary bare repository over
	// HTTP(S), excluding host review refs by default. Mutually exclusive with RepoPath.
	URL, Token string
	// CloneRefs adds fully qualified refs or patterns with at most one '*' to
	// the URL fetch. CloneAllRefs fetches every advertised ref under refs/.
	CloneRefs    []string
	CloneAllRefs bool
	// Revision starts history at one revision, or selects a range "A..B".
	// Empty scans HEAD, linked worktree HEADs, and every non-note ref.
	Revision string
	// Commits selects full commit IDs without walking ancestors. Nil uses
	// Revision; an empty slice selects no commits. Mutually exclusive with
	// Revision and reflogs.
	Commits []string
	// Since and Until filter committer time inclusively without pruning ancestors.
	Since, Until *time.Time
	// Author and Committer are Go regular expressions over "Name <email>".
	Author, Committer string
	// MaxCount limits selected commits (and note commits per notes ref). Zero is unlimited.
	MaxCount int
	// Workers defaults to GOMAXPROCS, at most 16.
	Workers int
	// CacheMiB limits cached materialized content bytes (including metadata
	// overhead). Zero selects a repository-aware default (24-224 MiB).
	CacheMiB int
	// DiskCacheMiB is retained for Go SDK compatibility and is ignored; the
	// scanner uses bounded in-memory caches without creating temporary cache files.
	//
	// Deprecated: this field has no effect.
	DiskCacheMiB int
	// MaxBlobBytes defaults to 64 MiB. Larger blobs are skipped with a warning.
	MaxBlobBytes int64
	// Include and Exclude accept history, merges, merge-edits, objects,
	// unreachable-objects, commit-messages, notes, tag-messages, and reflogs.
	Include, Exclude []string
	// AllowExternalObjects permits Git storage outside the repository: a .git
	// file, commondir, symlinked objects directory, or object alternate that
	// points elsewhere, including GIT_OBJECT_DIRECTORY and
	// GIT_ALTERNATE_OBJECT_DIRECTORIES. Registered linked worktrees are always allowed.
	AllowExternalObjects bool
	Prefilter            sources.PrefilterFunc
	// MaxArchiveDepth controls nested archive expansion; zero disables it.
	MaxArchiveDepth int
	// BuiltinArchiveFormats enables faster probing for bundled archive formats.
	BuiltinArchiveFormats bool
	Logger                *slog.Logger
	// Platform and RemoteURL control finding links.
	Platform  scm.Platform
	RemoteURL string
}

var _ sources.Source = (*Source)(nil)

type scanPlan struct {
	sel    selection
	accept func(*gitobj.Commit) bool
}

func (s *Source) Validate() error {
	_, err := s.prepare()
	return err
}

func (s *Source) prepare() (scanPlan, error) {
	var empty scanPlan
	switch {
	case (s.RepoPath == "") == (s.URL == ""):
		return empty, errors.New("git source requires either a local repository path or an HTTP(S) URL")
	case s.URL == "" && (len(s.CloneRefs) > 0 || s.CloneAllRefs):
		return empty, errors.New("clone-ref and clone-all-refs require an HTTP(S) repository URL")
	case s.Workers < 0 || s.Workers > maxWorkers:
		return empty, fmt.Errorf("git workers must be between 0 and %d", maxWorkers)
	case s.CacheMiB < 0 || s.CacheMiB > maxCacheMiB:
		return empty, fmt.Errorf("git cache must be between 0 and %d MiB", maxCacheMiB)
	case s.DiskCacheMiB < 0 || s.DiskCacheMiB > maxCacheMiB:
		return empty, fmt.Errorf("git disk cache must be between 0 and %d MiB", maxCacheMiB)
	case s.MaxBlobBytes < 0 || s.MaxBlobBytes > maxBlobBytesLimit:
		return empty, fmt.Errorf("git max blob size must be between 0 and %d MiB", maxBlobBytesLimit>>20)
	case s.MaxCount < 0:
		return empty, errors.New("git max commit count must not be negative")
	case s.Since != nil && s.Until != nil && s.Until.Before(*s.Since):
		return empty, errors.New("until must not precede since")
	case strings.Contains(s.Revision, "..."):
		return empty, errors.New("symmetric revision ranges (A...B) are not supported; use A..B")
	case s.Commits != nil && s.Revision != "":
		return empty, errors.New("commit list and revision are mutually exclusive")
	}
	for _, id := range s.Commits {
		if !gitobj.IsHash(id) {
			return empty, fmt.Errorf("invalid commit ID %q; use a full object ID", id)
		}
	}
	if err := (gitclone.CloneOptions{Refs: s.CloneRefs, AllRefs: s.CloneAllRefs}).Validate(); err != nil {
		return empty, err
	}
	var author, committer *regexp.Regexp
	for _, f := range []struct {
		pattern string
		dst     **regexp.Regexp
	}{{s.Author, &author}, {s.Committer, &committer}} {
		if f.pattern != "" {
			re, err := regexp.Compile(f.pattern)
			if err != nil {
				return empty, fmt.Errorf("invalid identity filter: %w", err)
			}
			*f.dst = re
		}
	}
	sel, err := s.selection()
	if err != nil {
		return empty, err
	}
	if s.Commits != nil && sel.reflogs {
		return empty, errors.New("commit list and reflogs are mutually exclusive")
	}
	var accept func(*gitobj.Commit) bool
	if s.Since != nil || s.Until != nil || author != nil || committer != nil {
		since, until := s.Since, s.Until
		accept = func(c *gitobj.Commit) bool {
			return !(since != nil && c.Committer.When.Before(*since)) &&
				!(until != nil && c.Committer.When.After(*until)) &&
				(author == nil || author.MatchString(c.Author.Name+" <"+c.Author.Email+">")) &&
				(committer == nil || committer.MatchString(c.Committer.Name+" <"+c.Committer.Email+">"))
		}
	}
	return scanPlan{sel: sel, accept: accept}, nil
}

type selection struct {
	history, messages, reflogs bool
	merges, mergeEdits         bool
	notes, tags                bool
	objects, unreachable       bool
}

//nolint:exhaustruct // Resources not on by default start false.
func (s *Source) selection() (selection, error) {
	sel := selection{history: true}
	flags := map[string]*bool{
		sources.GitResourceTypeHistory:            &sel.history,
		sources.GitResourceTypeMerges:             &sel.merges,
		sources.GitResourceTypeMergeEdits:         &sel.mergeEdits,
		sources.GitResourceTypeCommitMessages:     &sel.messages,
		sources.GitResourceTypeReflogs:            &sel.reflogs,
		sources.GitResourceTypeNotes:              &sel.notes,
		sources.GitResourceTypeTagMessages:        &sel.tags,
		sources.GitResourceTypeObjects:            &sel.objects,
		sources.GitResourceTypeUnreachableObjects: &sel.unreachable,
	}
	for _, list := range [][]string{s.Include, s.Exclude} {
		for _, name := range list {
			if flags[name] == nil {
				return selection{}, fmt.Errorf("unsupported Git resource %q; supported: history, merges, merge-edits, objects, unreachable-objects, commit-messages, notes, tag-messages, reflogs", name)
			}
		}
	}
	for _, name := range s.Include {
		if slices.Contains(s.Exclude, name) {
			return selection{}, fmt.Errorf("git resource %q cannot be both included and excluded", name)
		}
		*flags[name] = true
	}
	for _, name := range s.Exclude {
		*flags[name] = false
	}
	if !sel.history {
		for _, name := range []string{sources.GitResourceTypeMerges, sources.GitResourceTypeMergeEdits} {
			if slices.Contains(s.Include, name) {
				return selection{}, fmt.Errorf("including %s requires history", name)
			}
		}
		sel.merges, sel.mergeEdits = false, false
	}
	if sel == (selection{}) {
		return selection{}, errors.New("git resource selection leaves nothing to scan")
	}
	return sel, nil
}

func (sel selection) scope() commitResources {
	var scope commitResources
	if sel.history {
		scope |= scanPatches
	}
	if sel.messages {
		scope |= scanMessages
	}
	return scope
}

type commitResources uint8

const (
	scanMessages commitResources = 1 << iota
	scanPatches
)

func (s *Source) workerCount() int {
	if s.Workers > 0 {
		return s.Workers
	}
	return min(runtime.GOMAXPROCS(0), maxWorkers)
}

func (s *Source) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	plan, err := s.prepare()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.URL != "" {
		logger, start := logging.OrDiscard(s.Logger), time.Now()
		logger.Info("starting clone", "url", urlredact.PublicString(s.URL))
		options := gitclone.CloneOptions{Refs: s.CloneRefs, AllRefs: s.CloneAllRefs}
		return gitclone.CloneToTempDir(ctx, s.URL, s.Token, "betterleaks-git-*", options, func(path string) error {
			logger.Info("clone complete, starting scan", "duration", time.Since(start).Round(time.Millisecond))
			local := *s
			local.RepoPath, local.URL, local.Token, local.CloneRefs, local.CloneAllRefs = path, "", "", nil, false
			err := local.Fragments(ctx, yield)
			if s.Revision != "" && !s.CloneAllRefs && errors.Is(err, gitobj.ErrReferenceNotFound) {
				return fmt.Errorf("%w; --revision selects fetched history; use --clone-ref=refs/... to fetch additional refs", err)
			}
			return err
		})
	}
	store, cleanup, err := s.open(ctx)
	if err != nil {
		return err
	}
	defer cleanup()
	sel := plan.sel
	resolved := *s
	if sel.history || sel.messages || sel.tags {
		resolved.Platform, resolved.RemoteURL = s.resolveRemote(store)
	}
	if store.partialClone {
		sources.SetMetadataFlag(ctx, "git.partial_clone")
	}
	if len(store.shallow) > 0 {
		sources.SetMetadataFlag(ctx, "git.shallow")
	}
	run := func() error {
		var walk *history
		if sel.scope() != 0 {
			if walk, err = resolved.history(ctx, store); err != nil {
				return err
			}
		}
		if sel.reflogs {
			if err := resolved.reflogs(ctx, store, walk, yield); err != nil {
				return err
			}
		}
		if walk != nil {
			if err := resolved.commits(ctx, walk, plan, yield); err != nil {
				return err
			}
			if sel.tags || sel.notes || sel.objects || sel.unreachable {
				store.objects.Clear()
			}
		}
		if sel.tags {
			if err := resolved.tagMessages(ctx, store, yield); err != nil {
				return err
			}
		}
		if sel.notes {
			if err := resolved.notes(ctx, store, plan.accept, yield); err != nil {
				return err
			}
		}
		if sel.objects || sel.unreachable {
			return resolved.blobs(ctx, store, !sel.objects, yield)
		}
		return ctx.Err()
	}
	if err := run(); err != nil {
		if store.partialClone && errors.Is(err, missingObjectError{}) {
			return fmt.Errorf("%w: %w", ErrPartialClone, err)
		}
		return err
	}
	return nil
}

func (s *Source) commits(ctx context.Context, walk *history, plan scanPlan, yield sources.FragmentsFunc) error {
	sel, accept := plan.sel, plan.accept
	workers, scope := s.workerCount(), sel.scope()
	var scanned atomic.Int64
	defer func() { sources.AddMetadataCount(ctx, "git.commits_scanned", scanned.Load()) }()
	group, workCtx := errgroup.WithContext(ctx)
	jobs := make(chan *gitobj.Commit, workers)
	for range workers {
		group.Go(func() error {
			w := worker{
				source: s, store: walk.store,
				differ: lineDiffer{}, //nolint:exhaustruct // Per-worker scratch starts empty.
				scope:  scope, merges: sel.merges, mergeEdits: sel.mergeEdits, stashes: walk.stashes,
			}
			for {
				select {
				case <-workCtx.Done():
					return workCtx.Err()
				case commit, ok := <-jobs:
					if !ok {
						return nil
					}
					if err := w.commit(workCtx, commit, yield); err != nil {
						return fmt.Errorf("commit %s: %w", commit.Hash, err)
					}
					scanned.Add(1)
				}
			}
		})
	}
	group.Go(func() error {
		defer close(jobs)
		for selected := 0; s.MaxCount == 0 || selected < s.MaxCount; {
			commit, err := walk.next(workCtx)
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
			if accept != nil && !accept(commit) {
				continue
			}
			selected++
			_, stashed := walk.stashes[commit.Hash]
			if !sel.merges && !sel.mergeEdits && !sel.messages && !stashed && len(walk.store.parents(commit)) > 1 {
				continue
			}
			select {
			case jobs <- commit:
			case <-workCtx.Done():
				return workCtx.Err()
			}
		}
		return nil
	})
	return group.Wait()
}

func commitAttributes(c *gitobj.Commit, extra int) map[string]string {
	attrs := make(map[string]string, 8+extra)
	attrs[sources.AttrGitSHA] = c.Hash.String()
	attrs[sources.AttrGitAuthorName] = c.Author.Name
	attrs[sources.AttrGitAuthorEmail] = c.Author.Email
	attrs[sources.AttrGitDate] = c.Author.When.UTC().Format(time.RFC3339)
	attrs[sources.AttrGitMessage] = c.Message
	attrs[sources.AttrGitCommitterName] = c.Committer.Name
	attrs[sources.AttrGitCommitterEmail] = c.Committer.Email
	attrs[sources.AttrGitCommitterDate] = c.Committer.When.UTC().Format(time.RFC3339)
	return attrs
}

type worker struct {
	source             *Source
	store              *objectStorage
	differ             lineDiffer
	scope              commitResources
	merges, mergeEdits bool
	stashes            map[gitobj.Hash]struct{}
}

func (s *Source) checkBlobSize(id gitobj.Hash, size int64) error {
	limit := s.MaxBlobBytes
	if limit == 0 {
		limit = defaultMaxBlobBytes
	}
	if size > limit {
		return limitf("blob %s size %d exceeds limit %d", id, size, limit)
	}
	return nil
}

func (s *Source) skip(ctx context.Context, err error, format string, args ...any) {
	sources.AddMetadataCount(ctx, "git.skipped_content", 1)
	logging.OrDiscard(s.Logger).Warn("skipped Git content over a limit", "content", fmt.Sprintf(format, args...), "error", err)
}

func (w *worker) commit(ctx context.Context, c *gitobj.Commit, yield sources.FragmentsFunc) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var attrs map[string]string
	ensureAttrs := func() map[string]string {
		if attrs != nil {
			return attrs
		}
		attrs = commitAttributes(c, 5)
		if w.source.RemoteURL != "" {
			attrs[sources.AttrGitRemoteURL], attrs[sources.AttrGitPlatform] = w.source.RemoteURL, w.source.Platform.String()
		}
		return attrs
	}
	parents := w.store.parents(c)
	_, stashed := w.stashes[c.Hash]
	scanPatch := w.scope&scanPatches != 0 && (len(parents) <= 1 || w.merges || w.mergeEdits || stashed)
	if w.scope&scanMessages != 0 {
		messageAttrs := ensureAttrs()
		if scanPatch {
			messageAttrs = maps.Clone(messageAttrs)
		}
		messageAttrs[sources.AttrResource] = sources.ResourceGitCommitMessage
		if w.source.Prefilter == nil || !w.source.Prefilter(messageAttrs) {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := yield(sources.Fragment{Raw: c.Message, StartLine: 1, StartColumnOffset: 0, Attributes: messageAttrs}, nil); err != nil {
				return err
			}
		}
	}
	if !scanPatch {
		return nil
	}
	var baseAttrs map[string]string
	scanEntry := func(to gitobj.ChangeEntry, more bool, run func(attrs map[string]string, cloneAttrs bool) error) error {
		if err := ctx.Err(); err != nil || to.Name == "" {
			return err
		}
		if baseAttrs == nil {
			baseAttrs = ensureAttrs()
			baseAttrs[sources.AttrResource] = sources.ResourceGitPatchContent
		}
		baseAttrs[sources.AttrPath], baseAttrs[sources.AttrGitBlobSHA] = to.Name, to.TreeEntry.Hash.String()
		if w.source.Prefilter != nil && w.source.Prefilter(baseAttrs) {
			return nil
		}
		if err := run(baseAttrs, more); isLimit(err) {
			w.source.skip(ctx, err, "commit %s path %q", c.Hash, to.Name)
		} else if err != nil {
			return fmt.Errorf("path %q: %w", to.Name, err)
		}
		return nil
	}
	skipOrErr := func(err error) error {
		if isLimit(err) {
			w.source.skip(ctx, err, "commit %s", c.Hash)
			return nil
		}
		return err
	}
	if len(parents) > 1 && !w.merges {
		merges, err := mergeChanges(ctx, w.store, c, parents)
		if err != nil {
			return skipOrErr(err)
		}
		for i, mc := range merges {
			if err := scanEntry(mc.to, i+1 < len(merges), func(a map[string]string, clone bool) error {
				return w.mergeEdit(ctx, mc.to, mc.from, a, clone, yield)
			}); err != nil {
				return err
			}
		}
		return nil
	}
	var parent gitobj.Hash
	if len(parents) > 0 {
		parent = parents[0]
	}
	changes, err := treeChanges(ctx, w.store, c, parent)
	if err != nil {
		return skipOrErr(err)
	}
	for i, change := range changes {
		if err := scanEntry(change.To, i+1 < len(changes), func(a map[string]string, clone bool) error {
			return w.change(ctx, change, a, clone, yield)
		}); err != nil {
			return err
		}
	}
	return nil
}

// CommitParents resolves a single commit revision (no ranges or ^{/pattern}
// searches) from local RepoPath and returns its parent commit IDs in recorded
// order, respecting shallow boundaries and AllowExternalObjects confinement.
func (s *Source) CommitParents(ctx context.Context, rev string) ([]string, error) {
	switch {
	case s.RepoPath == "":
		return nil, errors.New("git commit metadata requires a local repository path")
	case rev == "":
		return nil, errors.New("git commit metadata requires a revision")
	case strings.Contains(rev, ".."):
		return nil, errors.New("git commit metadata requires a single revision, not a range")
	case strings.Contains(rev, "^{/"):
		return nil, errors.New("git commit metadata does not support message-search revisions")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store, cleanup, err := s.open(ctx)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	commit, err := store.resolveCommit(ctx, gitobj.Revision(rev))
	if err != nil {
		return nil, err
	}
	parents := store.parents(commit)
	ids := make([]string, len(parents))
	for i, p := range parents {
		ids[i] = p.String()
	}
	return ids, nil
}
