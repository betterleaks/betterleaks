package filesystem

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/betterleaks/betterleaks/v2/internal/chunkpool"
	"github.com/betterleaks/betterleaks/v2/internal/logging"
	"github.com/betterleaks/betterleaks/v2/internal/ownedsource"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/internal/stream"
	"github.com/mholt/archives"
)

type seekReaderAt interface {
	io.ReaderAt
	io.Seeker
}

// One budget per traversal. Nested decoders charge each layer of work,
// including nested entry probes and strict checksum verification.
type archiveBudget struct {
	mu          sync.Mutex
	bytesLeft   int64
	entriesLeft int
	err         error
}

const maxArchiveStream = 512 << 20
const maxArchiveSpool = 2 << 30

var errArchiveLimit = errors.New("archive expansion limit exceeded")

func newArchiveBudget(size int64, entries int) *archiveBudget {
	var b archiveBudget
	b.bytesLeft, b.entriesLeft = size, entries
	return &b
}

func (b *archiveBudget) remaining() (int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.bytesLeft, b.err
}

func (b *archiveBudget) startEntry() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.entriesLeft == 0 {
		b.err = errArchiveLimit
	}
	if b.err == nil {
		b.entriesLeft--
	}
	return b.err
}

func (b *archiveBudget) checkSize(size int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if size > b.bytesLeft {
		b.err = errArchiveLimit
	}
	return b.err
}

func (b *archiveBudget) charge(n int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.bytesLeft {
		b.bytesLeft = 0
		b.err = errArchiveLimit
	} else {
		b.bytesLeft -= n
	}
	return b.err
}

type archiveReader struct {
	src    io.Reader
	budget *archiveBudget
	left   int64
}

func (r *archiveReader) Read(p []byte) (int, error) {
	left, err := r.budget.remaining()
	if err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if r.left < 0 {
		return 0, errArchiveLimit
	}
	remaining := min(r.left, left)
	// Probe one byte at the boundary so an exact fit still reaches EOF.
	// Never hold the budget lock across Read. A decoder can read ahead on
	// another goroutine or charge this same budget recursively.
	n, err := r.src.Read(p[:min(int64(len(p)), max(1, remaining))])
	if limitErr := r.budget.charge(int64(n)); limitErr != nil {
		return 0, limitErr
	}
	r.left -= int64(n)
	if r.left < 0 {
		return 0, errArchiveLimit
	}
	return n, err
}

// Meter the decoder itself so both the library and the strict archive path
// account for the bytes they read, including skipped content and trailers.
type budgetCompression struct {
	archives.Compression
	budget *archiveBudget
}

type archiveReadCloser struct {
	*archiveReader
	io.Closer
}

func (c budgetCompression) OpenReader(src io.Reader) (io.ReadCloser, error) {
	r, err := c.Compression.OpenReader(src)
	if err != nil {
		return nil, err
	}
	return &archiveReadCloser{&archiveReader{r, c.budget, maxArchiveStream}, r}, nil
}

func (s *File) withArchiveBudget(yield ownedYieldFunc) (*File, ownedYieldFunc) {
	if s.archiveDepth != 0 && s.budget != nil {
		return s, yield
	}
	root := *s
	if root.budget == nil {
		root.budget = newArchiveBudget(2<<30, 100_000)
	}
	if !s.StrictArchives {
		return &root, yield
	}
	// Nested readers can propagate the same limit through several walkers.
	var reportedLimit bool
	return &root, func(fragment sources.Fragment, buf *[]byte, err error) error {
		if errors.Is(err, errArchiveLimit) {
			if reportedLimit {
				chunkpool.Put(buf)
				return nil
			}
			reportedLimit = true
		}
		return yield(fragment, buf, err)
	}
}

// File is a source for yielding fragments from a file or other reader
type File struct {
	// Logger receives source diagnostics. A nil logger disables logging.
	Logger *slog.Logger
	// Content is the stream to scan. File does not close it. The caller owns
	// the reader and must interrupt any blocked Read when canceling.
	Content io.Reader
	// Path is the resolved real path of the file
	Path string
	// Attributes supply source metadata, including an optional resource override.
	// Path and archive entry paths are always derived from Path.
	Attributes map[string]string
	// Symlink represents a symlink to the file if that's how it was discovered
	Symlink string
	// Prefilter is a callback that decides whether to skip a file based on its
	// attributes (e.g. path). If nil, no skipping is performed.
	Prefilter sources.PrefilterFunc
	// MaxArchiveDepth limits how deep the sources will explore nested archives
	MaxArchiveDepth int
	// DetectArchive identifies archives by content even at depth zero, so explicit
	// callers can report strict depth limits. Positive MaxArchiveDepth enables
	// content identification automatically. Inherited by nested archive entries.
	DetectArchive bool
	// StrictArchives reports archive read failures and depth limits through
	// yield, marking coverage incomplete instead of only logging a warning.
	StrictArchives bool
	// BuiltinArchiveFormats enables faster probing for the formats bundled with
	// Betterleaks. Leave it false when using additional archives.RegisterFormat
	// matchers. Inherited by nested archive entries.
	BuiltinArchiveFormats bool
	// outerPaths is the list of container paths (e.g. archives) that lead to
	// this file
	outerPaths []string
	// archiveDepth is the current archive nesting depth
	archiveDepth int
	budget       *archiveBudget
	// prefiltered marks a filesystem file accepted by its walker. The
	// walker owns its filtering; archive entries are checked independently.
	prefiltered bool
	// decompressed keeps a compressed filename from identifying its already
	// decoded stream as the same format again. Inspect this stream by content.
	decompressed bool
}

type ownedYieldFunc = ownedsource.YieldFunc

func init() {
	ownedsource.Register(func(ctx context.Context, s *File, yield ownedsource.YieldFunc) error {
		return s.fragments(ctx, true, yield, false, false)
	})
	ownedsource.Register(func(ctx context.Context, s *Files, yield ownedsource.YieldFunc) error {
		return s.fragments(ctx, true, yield)
	})
}

// Fragments yields fragments for this source.
func (s *File) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	return s.fragments(ctx, false, func(fragment sources.Fragment, _ *[]byte, err error) error {
		return yield(fragment, err)
	}, false, false)
}

// ArchiveFragments expands this file only if it is an archive. Git uses it
// for binary blobs, which have no text patch to scan.
func (s *File) ArchiveFragments(ctx context.Context, yield sources.FragmentsFunc) error {
	return s.fragments(ctx, false, func(fragment sources.Fragment, _ *[]byte, err error) error {
		return yield(fragment, err)
	}, true, false)
}

func (s *File) fragments(ctx context.Context, owned bool, yield ownedYieldFunc, archiveOnly, atStart bool) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.prefiltered && s.Prefilter != nil && s.Prefilter(s.attributes(s.FullPath())) {
		return nil
	}
	// Archive walkers may log errors. Preserve callback errors for every caller.
	var yieldErr error
	emit := yield
	yield = func(fragment sources.Fragment, buf *[]byte, err error) error {
		if yieldErr != nil {
			chunkpool.Put(buf)
			return yieldErr
		}
		if err == nil && !s.prefiltered && s.Prefilter != nil && s.Prefilter(fragment.Attributes) {
			chunkpool.Put(buf)
			return nil
		}
		yieldErr = emit(fragment, buf, err)
		return yieldErr
	}
	var probed builtinProbeResult
	defer func() {
		chunkpool.Put(probed.buf)
		if yieldErr != nil {
			err = yieldErr
		}
		if err == nil {
			err = ctx.Err()
		}
	}()
	var format archives.Format
	content := s.Content
	archiveName := s.Path
	if ext := filepath.Ext(archiveName); strings.EqualFold(ext, ".tgz") {
		// The archive library's filename matching requires .tar.gz. Keep the
		// original path for prefilters and finding attribution.
		archiveName = strings.TrimSuffix(archiveName, ext) + ".tar.gz"
	}

	// Enabled archive scanning identifies containers independently of their names.
	if s.DetectArchive || s.MaxArchiveDepth > 0 {
		if s.BuiltinArchiveFormats && !hasBrotliExtension(archiveName) {
			probed = probeBuiltinContent(ctx, content, atStart)
			format, err = probed.format, probed.err
			if probed.stream != nil {
				content = probed.stream
			}
		} else {
			format, content, err = identifyContent(ctx, content)
			// Brotli has no magic bytes, so short binary files can decode as
			// brotli by chance (betterleaks#522). Trust a brotli content match
			// only when the name agrees.
			if _, ok := format.(archives.Brotli); ok && err == nil && !hasBrotliExtension(archiveName) {
				format, err = nil, archives.NoMatch
			}
		}
		// Preserve named malformed-archive recovery in permissive mode. Strict
		// callers must still receive the original identification error. Plain
		// package-manager state files can have gzip suffixes, so a .gz name
		// whose content matches no format stays a plain file.
		noMatch := errors.Is(err, archives.NoMatch)
		plainGzip := noMatch && hasGzipExtension(archiveName)
		if err != nil && !s.decompressed && !plainGzip && (noMatch || !s.StrictArchives) {
			if !s.BuiltinArchiveFormats || hasBuiltinArchiveName(archiveName) {
				format, _, err = archives.Identify(ctx, archiveName, nil)
			}
		}
	} else if filepath.Ext(s.Path) == ".tar" {
		format, content, err = archives.Identify(ctx, s.Path, content)
	} else if !s.BuiltinArchiveFormats || hasBuiltinArchiveName(archiveName) {
		format, _, err = archives.Identify(ctx, archiveName, nil)
	} else {
		err = archives.NoMatch
	}

	if s.StrictArchives && err != nil && !errors.Is(err, archives.NoMatch) {
		var empty sources.Fragment
		return yield(empty, nil, fmt.Errorf("identify archive %q: %w", s.FullPath(), err))
	}

	// Process the file as an archive if there's no error && Identify returns
	// a format; but if there's an error or no format, just swallow the error
	// and fall back on treating it like a normal file and let fileFragments
	// decide what to do with it.
	if err == nil && format != nil {
		if s.archiveDepth+1 > s.MaxArchiveDepth {
			if s.StrictArchives {
				var empty sources.Fragment
				return yield(empty, nil, fmt.Errorf("archive %q exceeds max archive depth %d", s.FullPath(), s.MaxArchiveDepth))
			}
			// Warn if the feature is enabled; else emit a trace log.
			if s.MaxArchiveDepth != 0 {
				logging.OrDiscard(s.Logger).Warn("skipping archive: exceeds max archive depth",
					"path", s.FullPath(),
					"max_archive_depth", s.MaxArchiveDepth,
				)
			} else {
				logging.OrDiscard(s.Logger).Log(ctx, logging.LevelTrace, "skipping archive: exceeds max archive depth",
					"path", s.FullPath(),
					"max_archive_depth", s.MaxArchiveDepth,
				)
			}
			return nil
		}
		if probed.buf != nil || probed.stream != nil {
			content, err = rewindForArchive(s.Content, &probed, atStart)
			if err != nil {
				return err
			}
		}
		if extractor, ok := format.(archives.Extractor); ok {
			s.extractorFragmentsOwned(ctx, extractor, content, owned, yield)
			return nil
		}
		if decompressor, ok := format.(archives.Decompressor); ok {
			s.decompressorFragmentsOwned(ctx, decompressor, content, owned, yield)
			return nil
		}
		logging.OrDiscard(s.Logger).Warn("skipping unknown archive type", "path", s.FullPath())
		if s.StrictArchives {
			var empty sources.Fragment
			return yield(empty, nil, fmt.Errorf("unsupported archive type at %q", s.FullPath()))
		}
	}

	if archiveOnly {
		return nil
	}
	isArchiveContent := s.archiveDepth > 0
	if probed.buf != nil && probed.stream == nil {
		buf := probed.buf
		probed.buf = nil
		return s.fileFragmentsPreloaded(ctx, content, buf, probed.n, probed.eof, isArchiveContent, owned, yield)
	}
	return s.fileFragments(ctx, content, isArchiveContent, owned, yield)
}

// extractorFragments recursively crawls archives and yields fragments
func (s *File) extractorFragments(ctx context.Context, extractor archives.Extractor, reader io.Reader, yield sources.FragmentsFunc) {
	s.extractorFragmentsOwned(ctx, extractor, reader, false, func(fragment sources.Fragment, _ *[]byte, err error) error {
		return yield(fragment, err)
	})
}

func (s *File) extractorFragmentsOwned(ctx context.Context, extractor archives.Extractor, reader io.Reader, owned bool, yield ownedYieldFunc) {
	s, yield = s.withArchiveBudget(yield)
	if compressed, ok := extractor.(archives.CompressedArchive); ok && compressed.Compression != nil {
		compressed.Compression = budgetCompression{compressed.Compression, s.budget}
		extractor = compressed
	}
	// Malformed archives can make the extraction library panic (e.g. a tiny
	// .rar whose block header encodes a bogus size). Recover here so a bad
	// archive is skipped with a warning instead of killing the process. This
	// guard sits inside extractorFragments (rather than at the dispatch site)
	// so it protects every nesting level: extractorFragments recurses into
	// nested entries via file.fragments below.
	defer func() {
		if r := recover(); r != nil {
			logging.OrDiscard(s.Logger).Warn("skipping archive: panic during extraction", "path", s.FullPath(), "panic", fmt.Sprint(r))
			s.archiveFailure(yield, fmt.Errorf("archive extraction panic: %v", r))
		}
	}()

	// CompressedArchive stops at the inner archive's EOF, which may precede
	// the compression checksum. In strict mode own the decoder and drain it.
	if compressed, ok := extractor.(archives.CompressedArchive); ok && s.StrictArchives {
		inner, err := compressed.Compression.OpenReader(reader)
		if err != nil {
			s.archiveFailure(yield, err)
			return
		}
		var stopped error
		emit := yield
		yield = func(fragment sources.Fragment, buf *[]byte, err error) error {
			if stopped != nil {
				chunkpool.Put(buf)
				return stopped
			}
			stopped = emit(fragment, buf, err)
			return stopped
		}
		defer func() {
			if err := inner.Close(); err != nil && stopped == nil {
				s.archiveFailure(yield, err)
			}
		}()
		defer func() {
			if stopped == nil && ctx.Err() == nil {
				if err := drainArchive(ctx, inner); err != nil {
					s.archiveFailure(yield, err)
				}
			}
		}()
		extractor, reader = compressed.Extraction, inner
	}

	if _, isSeekReaderAt := reader.(seekReaderAt); !isSeekReaderAt {
		switch extractor.(type) {
		case archives.SevenZip, archives.Zip:
			tmpfile, err := os.CreateTemp("", "betterleaks-archive-")
			if err != nil {
				logging.OrDiscard(s.Logger).Warn("could not create archive tmp file", "error", err, "path", s.FullPath())
				s.archiveFailure(yield, err)
				return
			}
			defer func() {
				_ = tmpfile.Close()
				_ = os.Remove(tmpfile.Name())
			}()

			err = copyArchive(ctx, tmpfile, reader, maxArchiveSpool)
			if err != nil {
				logging.OrDiscard(s.Logger).Warn("could not copy archive file", "error", err, "path", s.FullPath())
				s.archiveFailure(yield, err)
				return
			}

			reader = tmpfile
		}
	}

	err := extractor.Extract(ctx, reader, func(_ context.Context, d archives.FileInfo) error {
		if err := s.budget.startEntry(); err != nil {
			return err
		}
		path := filepath.Clean(d.NameInArchive)
		if !d.Mode().IsRegular() {
			logging.OrDiscard(s.Logger).Log(ctx, logging.LevelTrace, "skipping non-regular file", "path", path)
			return nil
		}

		if s.Prefilter != nil && shouldSkipPath(func(attrs map[string]string) bool {
			return s.Prefilter(s.attributes(attrs[sources.AttrPath]))
		}, path) {
			logging.OrDiscard(s.Logger).Debug("skipping file: global prefilter", "path", s.FullPath())
			return nil
		}

		if d.Size() > maxArchiveStream {
			logging.OrDiscard(s.Logger).Warn("skipping oversized archive entry", "path", path)
			return s.archiveFailure(yield, fmt.Errorf("entry %q: %w", path, errArchiveLimit))
		}
		if err := s.budget.checkSize(d.Size()); err != nil {
			return err
		}
		innerReader, err := d.Open()
		if err != nil {
			logging.OrDiscard(s.Logger).Warn("could not open archive inner file", "error", err, "path", s.FullPath())
			return s.archiveFailure(yield, err)
		}
		defer innerReader.Close()

		file := &File{
			Logger:                s.Logger,
			Content:               &archiveReader{innerReader, s.budget, maxArchiveStream},
			budget:                s.budget,
			Path:                  path,
			Attributes:            s.Attributes,
			Symlink:               s.Symlink,
			Prefilter:             s.Prefilter,
			outerPaths:            append(s.outerPaths, filepath.ToSlash(s.Path)),
			MaxArchiveDepth:       s.MaxArchiveDepth,
			DetectArchive:         s.DetectArchive,
			StrictArchives:        s.StrictArchives,
			BuiltinArchiveFormats: s.BuiltinArchiveFormats,
			archiveDepth:          s.archiveDepth + 1,
		}

		if err := file.fragments(ctx, owned, yield, false, false); err != nil {
			return err
		}
		_, err = s.budget.remaining()
		return err
	})

	if err != nil {
		logging.OrDiscard(s.Logger).Warn("error reading archive", "error", err, "path", s.FullPath())
		s.archiveFailure(yield, err)
	}
}

// decompressorFragments inspects each decoded stream for further archives or
// compression. A compression-only wrapper consumes one archive-depth level.
func (s *File) decompressorFragments(ctx context.Context, decompressor archives.Decompressor, reader io.Reader, yield sources.FragmentsFunc) {
	s.decompressorFragmentsOwned(ctx, decompressor, reader, false, func(fragment sources.Fragment, _ *[]byte, err error) error {
		return yield(fragment, err)
	})
}

func (s *File) decompressorFragmentsOwned(ctx context.Context, decompressor archives.Decompressor, reader io.Reader, owned bool, yield ownedYieldFunc) {
	s, yield = s.withArchiveBudget(yield)
	// Register recovery before cleanup so it runs last and can also catch a
	// panic from closing a malformed decompressor reader.
	defer func() {
		if r := recover(); r != nil {
			logging.OrDiscard(s.Logger).Warn("skipping compressed file: panic during decompression", "path", s.FullPath(), "panic", fmt.Sprint(r))
			s.archiveFailure(yield, fmt.Errorf("archive decompression panic: %v", r))
		}
	}()

	innerReader, err := decompressor.OpenReader(reader)
	if err != nil {
		logging.OrDiscard(s.Logger).Warn("could not read compressed file", "error", err, "path", s.FullPath())
		s.archiveFailure(yield, err)
		return
	}
	defer func() {
		if err := innerReader.Close(); err != nil {
			s.archiveFailure(yield, err)
		}
	}()

	inner := *s
	inner.Content = &archiveReader{innerReader, s.budget, maxArchiveStream}
	inner.archiveDepth++
	inner.DetectArchive = true
	inner.decompressed = true
	if err := inner.fragments(ctx, owned, yield, false, false); err != nil {
		logging.OrDiscard(s.Logger).Warn("error reading compressed file", "error", err, "path", s.FullPath())
		s.archiveFailure(yield, err)
		return
	}
	if s.StrictArchives && ctx.Err() == nil {
		if err := drainArchive(ctx, inner.Content); err != nil {
			s.archiveFailure(yield, err)
		}
	}
}

// Temporary storage has its own limit. Only the upstream entry or decoder
// reader charges expanded bytes. Probe EOF without writing past the cap.
func copyArchive(ctx context.Context, dst io.Writer, src io.Reader, limit int64) error {
	r := archiveDrainReader{ctx: ctx, reader: src}
	n, err := io.Copy(dst, io.LimitReader(r, limit))
	if err != nil || n < limit {
		return err
	}
	var probe [1]byte
	_, err = io.ReadFull(r, probe[:])
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("temporary archive copy exceeds %d bytes", limit)
}

// Drain through Read, not an optional WriterTo fast path. In particular, LZ4's
// WriterTo returns EOF as an error after Read has exhausted the stream. Read
// also retains any partially consumed decoder buffer when checking trailers.
func drainArchive(ctx context.Context, reader io.Reader) error {
	_, err := io.Copy(io.Discard, archiveDrainReader{ctx: ctx, reader: reader})
	return err
}

type archiveDrainReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r archiveDrainReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func (s *File) archiveFailure(yield ownedYieldFunc, err error) error {
	if s.StrictArchives {
		// Fragments' wrapper retains callback errors, including errors returned
		// inside the archive library's callback or panic recovery.
		var empty sources.Fragment
		return yield(empty, nil, fmt.Errorf("archive %q: %w", s.FullPath(), err))
	}
	return nil
}

// fileFragments adds filesystem policy and metadata to source-neutral reader
// fragments.
func (s *File) fileFragments(ctx context.Context, content io.Reader, isArchiveContent, owned bool, yield ownedYieldFunc) error {
	return s.fileFragmentsPreloaded(ctx, content, nil, 0, false, isArchiveContent, owned, yield)
}

func (s *File) fileFragmentsPreloaded(ctx context.Context, content io.Reader, preBuf *[]byte, preN int, preEOF, isArchiveContent, owned bool, yield ownedYieldFunc) error {
	fullPath := s.FullPath()
	fragmentPath := fullPath
	if isWindows {
		fragmentPath = filepath.ToSlash(fullPath)
	}
	symlink := s.Symlink
	if symlink != "" && isWindows {
		symlink = filepath.ToSlash(symlink)
	}
	firstFragment := true
	var restAttrs map[string]string

	handleChunk := func(raw string, buf *[]byte, line, columnOffset int, readErr error) error {
		fragment := sources.Fragment{Raw: raw, StartLine: line, StartColumnOffset: columnOffset}
		if owned && !firstFragment && readErr == nil {
			if restAttrs == nil {
				restAttrs = s.attributes(fragmentPath)
				restAttrs[sources.AttrFSFirstFragment] = "false"
				if symlink != "" {
					restAttrs[sources.AttrFSSymlink] = symlink
				}
			}
			fragment.Attributes = restAttrs
			return yield(fragment, buf, nil)
		}

		first := "false"
		if firstFragment {
			first = "true"
		}
		fragment.Attributes = s.attributes(fragmentPath)
		fragment.SetAttr(sources.AttrFSFirstFragment, first)

		if readErr != nil {
			chunkpool.Put(buf)
			if isArchiveContent {
				logging.OrDiscard(s.Logger).Warn("could not read archive content", "error", readErr, "path", fullPath)
				if s.StrictArchives {
					return yield(fragment, nil, fmt.Errorf("archive content %q: %w", fullPath, readErr))
				}
				return nil
			}
			return yield(fragment, nil, fmt.Errorf("could not read file: %w", readErr))
		}

		if symlink != "" {
			fragment.SetAttr(sources.AttrFSSymlink, symlink)
		}

		firstFragment = false
		return yield(fragment, buf, nil)
	}

	if owned {
		if preBuf != nil {
			return stream.ReadOwnedPreloaded(ctx, content, preBuf, preN, preEOF, handleChunk)
		}
		return stream.ReadOwned(ctx, content, handleChunk)
	}
	if preBuf != nil {
		return stream.ReadPreloaded(ctx, content, preBuf, preN, preEOF, func(raw string, line, columnOffset int, readErr error) error {
			return handleChunk(raw, nil, line, columnOffset, readErr)
		})
	}
	return stream.Read(ctx, content, func(raw string, line, columnOffset int, readErr error) error {
		return handleChunk(raw, nil, line, columnOffset, readErr)
	})
}

// Copy source metadata so fragment-specific changes don't affect other fragments.
// Callers may override the resource type; the supplied path always takes precedence.
func (s *File) attributes(path string) map[string]string {
	attrs := make(map[string]string, len(s.Attributes)+2)
	attrs[sources.AttrResource] = sources.ResourceFileContent
	maps.Copy(attrs, s.Attributes)
	attrs[sources.AttrPath] = path
	return attrs
}

// FullPath returns the File.Path with any preceding outer paths
func (s *File) FullPath() string {
	if len(s.outerPaths) > 0 {
		return strings.Join(
			// outerPaths have already been normalized to slash
			append(s.outerPaths, s.Path),
			sources.InnerPathSeparator,
		)
	}

	return s.Path
}
