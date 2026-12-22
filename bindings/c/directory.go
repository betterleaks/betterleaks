//go:build cgo && betterleaks_ffi

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/filesystem"
	"golang.org/x/sys/unix"
)

// Pin the caller's directory before starting the asynchronous scan. Every
// descendant is opened by a single name relative to its already-open parent.
// Joined paths are used only for prefilters and reporting.
type directorySource struct {
	root      *os.File
	maxBytes  int64
	prefilter sources.PrefilterFunc
	logger    *slog.Logger
}

const readFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC | unix.O_NOCTTY

func (s *nativeScanner) openDirectory(path string, logger *slog.Logger) (*directorySource, error) {
	// O_NOFOLLOW applies to the last component. A trailing slash or "/."
	// would force the OS to resolve a symlink first. Preserve "/" and avoid
	// cleaning interior ".." components, which could change the requested root.
	for len(path) > 1 && (strings.HasSuffix(path, "/") || strings.HasSuffix(path, "/.")) {
		path = path[:len(path)-1]
	}
	root, err := os.OpenFile(path, readFlags|unix.O_DIRECTORY, 0)
	if errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
		return nil, failure(statusInvalid, "scan_directory requires a directory, not a symlink or file")
	}
	if err != nil {
		return nil, &apiError{statusScan, err}
	}
	return &directorySource{root: root, maxBytes: int64(s.maxInputBytes), prefilter: s.prefilter, logger: logger}, nil
}

// Apply file exclusions before opening a file or reporting a size warning.
// Prune a directory only when its path is excluded both with and without
// fs.content. A predicate that allows only fs.content would otherwise prune
// every directory because directories have no resource attribute.
func (s *directorySource) skip(path string, directory bool) bool {
	if s.prefilter == nil {
		return false
	}
	attrs := map[string]string{sources.AttrPath: path}
	if directory && !s.prefilter(attrs) {
		return false
	}
	attrs[sources.AttrResource] = sources.ResourceFileContent
	return s.prefilter(attrs)
}

func (s *directorySource) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	if s.skip(s.root.Name(), true) {
		return nil
	}
	return s.walk(ctx, s.root, yield)
}

func (s *directorySource) walk(ctx context.Context, dir *os.File, yield sources.FragmentsFunc) error {
	for ctx.Err() == nil {
		// ReadDir can fall back to a path-based lstat for unknown types.
		// Keep metadata lookups relative to the same pinned parent as openat.
		names, err := dir.Readdirnames(128)
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return err
			}
			path := filepath.Join(dir.Name(), name)
			var stat unix.Stat_t
			if err := unix.Fstatat(int(dir.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				s.logger.Warn("skipping directory entry", "path", path, "error", err)
				continue
			}
			kind := stat.Mode & unix.S_IFMT
			if kind != unix.S_IFDIR && kind != unix.S_IFREG {
				continue
			}
			if s.skip(path, kind == unix.S_IFDIR) {
				continue
			}
			flags := readFlags
			if kind == unix.S_IFDIR {
				flags |= unix.O_DIRECTORY
			}
			fd, err := unix.Openat(int(dir.Fd()), name, flags, 0)
			if err != nil {
				s.logger.Warn("skipping directory entry", "path", path, "error", err)
				continue
			}
			if err := s.visit(ctx, os.NewFile(uintptr(fd), path), yield); err != nil {
				return err
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.logger.Warn("skipping directory", "path", dir.Name(), "error", err)
			}
			return ctx.Err()
		}
	}
	return ctx.Err()
}

func (s *directorySource) visit(ctx context.Context, file *os.File, yield sources.FragmentsFunc) error {
	defer file.Close()
	// The entry may have changed since enumeration. Decide whether to
	// recurse or read using the descriptor we actually opened.
	info, err := file.Stat()
	if err != nil {
		s.logger.Warn("skipping directory entry", "path", file.Name(), "error", err)
		return ctx.Err()
	}
	if info.IsDir() {
		return s.walk(ctx, file, yield)
	}
	// O_NONBLOCK avoids waiting for a writer if a FIFO replaced a file.
	if !info.Mode().IsRegular() || info.Size() > s.maxBytes {
		s.logger.Warn("skipping unreadable, non-regular or oversized file", "path", file.Name())
		return ctx.Err()
	}
	stop := context.AfterFunc(ctx, func() { _ = file.Close() })
	defer stop()
	return s.read(ctx, file.Name(), file, yield)
}

func (s *directorySource) read(ctx context.Context, path string, content io.Reader, yield sources.FragmentsFunc) error {
	// Content can grow after Stat. Probe separately so even a provisional
	// finding can never contain a byte beyond the configured limit.
	bounded := &io.LimitedReader{R: content, N: s.maxBytes}
	// File also checks fragment-specific attributes such as fs.first_fragment.
	src := filesystem.File{Content: bounded, Path: path, Prefilter: s.prefilter, Logger: s.logger}
	if err := src.Fragments(ctx, yield); err != nil {
		return err
	}
	if bounded.N == 0 {
		var extra [1]byte
		_, err := io.ReadFull(content, extra[:])
		if err == nil {
			s.logger.Warn("skipping file content beyond max_input_bytes", "path", path)
		} else if !errors.Is(err, io.EOF) {
			return err
		}
	}
	return ctx.Err()
}
