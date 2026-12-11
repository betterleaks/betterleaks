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

func (s *directorySource) skip(path string) bool {
	return s.prefilter != nil && s.prefilter(map[string]string{sources.AttrPath: path})
}

func (s *directorySource) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	if s.skip(s.root.Name()) {
		return nil
	}
	return s.walk(ctx, s.root, yield)
}

func (s *directorySource) walk(ctx context.Context, dir *os.File, yield sources.FragmentsFunc) error {
	for ctx.Err() == nil {
		entries, err := dir.ReadDir(128)
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !entry.IsDir() && !entry.Type().IsRegular() {
				continue
			}
			path := filepath.Join(dir.Name(), entry.Name())
			if s.skip(path) {
				continue
			}
			flags := readFlags
			if entry.IsDir() {
				flags |= unix.O_DIRECTORY
			}
			fd, err := unix.Openat(int(dir.Fd()), entry.Name(), flags, 0)
			if err != nil {
				s.logger.Warn("skipping directory entry", "path", path, "error", err)
				continue
			}
			if err := s.visit(ctx, os.NewFile(uintptr(fd), path), entry.IsDir(), yield); err != nil {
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

func (s *directorySource) visit(ctx context.Context, file *os.File, directory bool, yield sources.FragmentsFunc) error {
	defer file.Close()
	if directory {
		return s.walk(ctx, file, yield)
	}
	// O_NONBLOCK avoids waiting for a writer if a FIFO replaced a file.
	// Check the opened descriptor before reading any content.
	stop := context.AfterFunc(ctx, func() { _ = file.Close() })
	defer stop()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > s.maxBytes {
		s.logger.Warn("skipping unreadable, non-regular or oversized file", "path", file.Name())
		return ctx.Err()
	}
	return s.read(ctx, file.Name(), file, yield)
}

func (s *directorySource) read(ctx context.Context, path string, content io.Reader, yield sources.FragmentsFunc) error {
	// Content can grow after Stat. Probe separately so even a provisional
	// finding can never contain a byte beyond the configured limit.
	bounded := &io.LimitedReader{R: content, N: s.maxBytes}
	src := filesystem.File{Content: bounded, Path: path, Logger: s.logger}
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
