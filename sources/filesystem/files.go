package filesystem

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"

	"github.com/betterleaks/betterleaks/v2/internal/logging"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/charlievieth/fastwalk"
	"golang.org/x/sync/errgroup"
)

type filePath struct {
	path    string
	symlink string
}

// walkCallbackError distinguishes callback failures from directory read failures
// when fastwalk reports either through a second walk callback.
type walkCallbackError struct{ err error }

func (e *walkCallbackError) Error() string { return e.err.Error() }
func (e *walkCallbackError) Unwrap() error { return e.err }

// Files is a source for yielding fragments from a collection of files
type Files struct {
	// Logger receives source diagnostics. A nil logger disables logging.
	Logger          *slog.Logger
	Prefilter       sources.PrefilterFunc
	FollowSymlinks  bool // Follow file and directory links; visit each directory once.
	MaxFileSize     int
	Path            string
	MaxArchiveDepth int
	// BuiltinArchiveFormats enables faster probing for the formats bundled with
	// Betterleaks. Leave it false when using additional archives.RegisterFormat matchers.
	BuiltinArchiveFormats bool
}

// walkFiles calls yield concurrently from directory walkers; yield must be safe
// for concurrent use.
func (s *Files) walkFiles(ctx context.Context, yield func(filePath) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := os.Lstat(s.Path)
	if err != nil {
		return err
	}
	logger := logging.OrDiscard(s.Logger)
	visit := func(path string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			var callbackErr *walkCallbackError
			if errors.As(walkErr, &callbackErr) {
				return walkErr
			}
			logger.Warn("skipping directory", "path", path, "error", walkErr)
			return nil
		}
		if fastwalk.DirEntryDepth(entry) == 0 {
			path = s.Path
			// fastwalk stats its root; retain the caller's symlink identity.
			entry = fs.FileInfoToDirEntry(root)
		}
		name := filePath{path: path}
		mode := entry.Type()
		var info fs.FileInfo
		if mode&fs.ModeSymlink != 0 {
			if !s.FollowSymlinks {
				return nil
			}
			realPath, err := filepath.EvalSymlinks(path)
			if err != nil {
				sources.AddMetadataCount(ctx, "fs.files_skipped", 1)
				logger.Warn("skipping symlink", "path", path, "error", err)
				return nil
			}
			info, err = os.Stat(realPath)
			if err != nil {
				sources.AddMetadataCount(ctx, "fs.files_skipped", 1)
				logger.Warn("skipping symlink", "path", path, "error", err)
				return nil
			}
			mode = info.Mode()
			name = filePath{path: realPath, symlink: path}
		}

		if shouldSkipPath(s.Prefilter, path) || (name.symlink != "" && shouldSkipPath(s.Prefilter, name.path)) {
			if mode.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !mode.IsRegular() {
			return nil
		}

		// Directory entries supply the type. Only a size limit needs metadata;
		// otherwise even empty files go through the reader.
		if s.MaxFileSize > 0 {
			if info == nil {
				var err error
				info, err = entry.Info()
				if err != nil {
					sources.AddMetadataCount(ctx, "fs.files_skipped", 1)
					logger.Warn("skipping file", "path", path, "error", err)
					return nil
				}
			}
			if !info.Mode().IsRegular() || info.Size() == 0 {
				return nil
			}
			if info.Size() > int64(s.MaxFileSize) {
				sources.AddMetadataCount(ctx, "fs.files_skipped", 1)
				logger.Warn("skipping file: too large", "path", path,
					"max_size_mb", s.MaxFileSize/1_000_000, "size_mb", info.Size()/1_000_000)
				return nil
			}
		}

		if err := yield(name); err != nil {
			return &walkCallbackError{err: err}
		}
		return nil
	}

	rootIsDir := root.IsDir()
	if !rootIsDir && s.FollowSymlinks && root.Mode()&fs.ModeSymlink != 0 {
		if info, err := os.Stat(s.Path); err == nil {
			rootIsDir = info.IsDir()
		}
	}
	if !rootIsDir {
		return visit(s.Path, fs.FileInfoToDirEntry(root), nil)
	}
	// Clean once so descendant paths match filepath.Join. Preserve the root's
	// original spelling in visit. Native separators also preserve Windows paths.
	walkRoot := filepath.Clean(s.Path)
	walkConfig := fastwalk.Config{}
	if s.FollowSymlinks {
		deduplicated := fastwalk.IgnoreDuplicateDirs(visit)
		return fastwalk.Walk(&walkConfig, walkRoot, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				// A read-error callback revisits a directory. Deduplicating it
				// would turn a recoverable read failure into an escaping SkipDir.
				return visit(path, entry, err)
			}
			return deduplicated(path, entry, nil)
		})
	}
	return fastwalk.Walk(&walkConfig, walkRoot, visit)
}

// Fragments yields fragments from files discovered under the path
func (s *Files) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	return s.fragments(ctx, false, func(fragment sources.Fragment, _ *[]byte, err error) error {
		return yield(fragment, err)
	})
}

func (s *Files) fragments(ctx context.Context, owned bool, yield ownedYieldFunc) error {
	var scanned, skipped atomic.Int64
	defer func() {
		sources.AddMetadataCount(ctx, "fs.files_scanned", scanned.Load())
		sources.AddMetadataCount(ctx, "fs.files_skipped", skipped.Load())
	}()
	g, groupCtx := errgroup.WithContext(ctx)
	// Extra readers retain buffers and decompressor workspaces while detection catches up.
	workers := max(runtime.GOMAXPROCS(0), 1)
	paths := make(chan filePath, workers)
	for range workers {
		g.Go(func() error {
			for name := range paths {
				if err := groupCtx.Err(); err != nil {
					return err
				}
				if err := s.readFile(groupCtx, name, owned, &scanned, &skipped, yield); err != nil {
					return err
				}
			}
			return nil
		})
	}
	producerErr := s.walkFiles(groupCtx, func(name filePath) error {
		select {
		case paths <- name:
			return nil
		case <-groupCtx.Done():
			return groupCtx.Err()
		}
	})
	close(paths)
	workerErr := g.Wait()
	// Workers can finish successfully while the caller cancels. Check the
	// caller's context after joining; Wait cancels groupCtx even on success.
	return errors.Join(producerErr, workerErr, ctx.Err())
}

func (s *Files) readFile(ctx context.Context, name filePath, owned bool, scanned, skipped *atomic.Int64, yield ownedYieldFunc) error {
	f, err := os.Open(name.path)
	if err != nil {
		skipped.Add(1)
		if os.IsPermission(err) {
			logging.OrDiscard(s.Logger).Warn("skipping file: permission denied", "path", name.path)
		}
		return nil
	}

	defer f.Close()

	file := File{
		Logger:                s.Logger,
		Content:               f,
		Path:                  name.path,
		Symlink:               name.symlink,
		Prefilter:             s.Prefilter,
		MaxArchiveDepth:       s.MaxArchiveDepth,
		BuiltinArchiveFormats: s.BuiltinArchiveFormats,
		prefiltered:           true,
	}

	if err := file.fragments(ctx, owned, yield, false, true); err != nil {
		return err
	}
	scanned.Add(1)
	return nil
}
