package gogit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/betterleaks/betterleaks/v2/scm"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/go-git/go-git/v5/plumbing/filemode"
)

func (s *Source) notes(ctx context.Context, store *objectStorage, accept func(*gitobj.Commit) bool, yield sources.FragmentsFunc) error {
	refs, err := store.references()
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := ref.Name()
		if !strings.HasPrefix(name.String(), "refs/notes/") {
			continue
		}
		resolved, err := gitobj.ResolveReference(store, name)
		if err != nil {
			return fmt.Errorf("notes ref %s: %w", name, err)
		}
		walk := newWalk(store)
		if err := walk.tip(ctx, resolved.Hash()); err != nil {
			return fmt.Errorf("notes ref %s: %w", name, err)
		}
		for selected := 0; s.MaxCount == 0 || selected < s.MaxCount; {
			commit, err := walk.next(ctx)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return err
			}
			if accept != nil && !accept(commit) {
				continue
			}
			selected++
			if err := s.noteVersion(ctx, store, name.String(), commit, yield); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Source) noteVersion(ctx context.Context, store *objectStorage, ref string, commit *gitobj.Commit, yield sources.FragmentsFunc) error {
	var parent gitobj.Hash
	if parents := store.parents(commit); len(parents) > 0 {
		parent = parents[0]
	}
	changes, err := rawTreeChanges(ctx, store, commit, parent)
	if isLimit(err) {
		s.skip(ctx, err, "notes commit %s", commit.Hash)
		return nil
	}
	if err != nil {
		return err
	}
	for _, change := range changes {
		if change.To.Name == "" || change.To.TreeEntry.Mode == filemode.Submodule {
			continue
		}
		id := change.To.TreeEntry.Hash
		attrs := commitAttributes(commit, 4)
		attrs[sources.AttrResource] = sources.ResourceGitNote
		attrs[sources.AttrGitNotesRef], attrs[sources.AttrGitBlobSHA] = ref, id.String()
		if target := strings.ReplaceAll(change.To.Name, "/", ""); len(target) == id.Size()*2 && gitobj.IsHash(target) {
			attrs[sources.AttrGitNoteTarget] = target
		}
		if s.Prefilter != nil && s.Prefilter(attrs) {
			continue
		}
		obj, err := store.read(id)
		if isLimit(err) {
			s.skip(ctx, err, "note %s", id)
			continue
		}
		if err != nil {
			return err
		}
		if obj.kind != gitobj.BlobObject {
			return gitobj.ErrObjectNotFound
		}
		if err := s.checkBlobSize(id, obj.Size()); err != nil {
			s.skip(ctx, err, "note %s", id)
			continue
		}
		text, _, err := decodeText(ctx, obj.raw)
		if err != nil {
			return err
		}
		if err := yield(sources.Fragment{Raw: text, StartLine: 1, StartColumnOffset: 0, Attributes: attrs}, nil); err != nil {
			return err
		}
	}
	return nil
}

func (s *Source) tagMessages(ctx context.Context, store *objectStorage, yield sources.FragmentsFunc) error {
	refs, err := store.references()
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if !ref.Name().IsTag() {
			continue
		}
		resolved, err := gitobj.ResolveReference(store, ref.Name())
		if err != nil {
			return err
		}
		id := resolved.Hash()
		for depth := 0; ; depth++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			if depth == maxTagNesting {
				return fmt.Errorf("annotated tag nesting exceeds %d levels", maxTagNesting)
			}
			kind, err := store.ObjectType(id)
			if err != nil {
				return fmt.Errorf("tag ref %s: %w", resolved.Name(), err)
			}
			if kind != gitobj.TagObject {
				break
			}
			obj, err := store.EncodedObject(gitobj.TagObject, id)
			if err != nil {
				return fmt.Errorf("tag ref %s: %w", resolved.Name(), err)
			}
			tag, err := gitobj.DecodeTag(store, obj)
			if err != nil {
				return err
			}
			attrs := map[string]string{
				sources.AttrResource:        sources.ResourceGitTagMessage,
				sources.AttrGitTagName:      tag.Name,
				sources.AttrGitTaggerName:   tag.Tagger.Name,
				sources.AttrGitTaggerEmail:  tag.Tagger.Email,
				sources.AttrGitTaggerDate:   tag.Tagger.When.UTC().Format(time.RFC3339),
				sources.AttrGitTagSHA:       tag.Hash.String(),
				sources.AttrGitTagTarget:    tag.Target.String(),
				sources.AttrGitTagSourceRef: resolved.Name().String(),
			}
			if depth == 0 {
				attrs[sources.AttrGitTagRef] = resolved.Name().String()
				if s.RemoteURL != "" {
					attrs[sources.AttrGitRemoteURL], attrs[sources.AttrGitPlatform] = s.RemoteURL, s.Platform.String()
				}
			}
			if s.Prefilter == nil || !s.Prefilter(attrs) {
				if err := yield(sources.Fragment{Raw: tag.Message, StartLine: 1, StartColumnOffset: 0, Attributes: attrs}, nil); err != nil {
					return err
				}
			}
			if tag.TargetType != gitobj.TagObject {
				break
			}
			id = tag.Target
		}
	}
	return nil
}

func (s *Source) resolveRemote(store *objectStorage) (scm.Platform, string) {
	if s.Platform == scm.NoPlatform || s.RemoteURL != "" {
		return scm.ResolveRemoteURL(s.Platform, s.RemoteURL)
	}
	cfg := store.Config()
	if cfg == nil {
		return s.Platform, ""
	}
	name := "origin"
	if len(cfg.Remotes) == 1 {
		for n := range cfg.Remotes {
			name = n
		}
	}
	if head, err := store.Reference(gitobj.HEAD); err == nil && head.Type() == gitobj.SymbolicReference && head.Target().IsBranch() {
		if branch := cfg.Branches[head.Target().Short()]; branch != nil && branch.Remote != "" {
			name = branch.Remote
		}
	}
	if remote := cfg.Remotes[name]; remote != nil && len(remote.URLs) > 0 {
		return scm.ResolveRemoteURL(s.Platform, remote.URLs[0])
	}
	return s.Platform, ""
}
