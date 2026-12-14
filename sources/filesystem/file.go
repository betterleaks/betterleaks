package filesystem

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"

	"github.com/betterleaks/betterleaks/v2/internal/chunkpool"
	"github.com/betterleaks/betterleaks/v2/internal/logging"
	"github.com/betterleaks/betterleaks/v2/internal/ownedsource"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/internal/stream"
	"github.com/mholt/archives"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

var (
	bomUTF8    = []byte{0xEF, 0xBB, 0xBF}
	bomUTF16LE = []byte{0xFF, 0xFE}
	bomUTF16BE = []byte{0xFE, 0xFF}
)

func hasBOM(head []byte) bool {
	return bytes.HasPrefix(head, bomUTF8) || bytes.HasPrefix(head, bomUTF16LE) || bytes.HasPrefix(head, bomUTF16BE)
}

// decodeBOM returns content transcoded to plain UTF-8 when it starts with a
// UTF-8 or UTF-16 byte order mark, so byte/ASCII-oriented rule regexes can
// match it. Content without a BOM is returned without a transcoder. A regular
// *os.File is probed in place so it keeps the stream package's readahead path.
//
// Note: only UTF-8/UTF-16 BOMs are recognized, not UTF-32 or BOM-less
// UTF-16, and a binary file that happens to start with a UTF-16 BOM is
// misdecoded. Move to content-based charset detection if that matters.
func decodeBOM(content io.Reader) io.Reader {
	if f, ok := content.(*os.File); ok {
		if pos, err := f.Seek(0, io.SeekCurrent); err == nil {
			var head [3]byte
			n, _ := f.ReadAt(head[:], pos)
			if !hasBOM(head[:n]) {
				return f
			}
			return transform.NewReader(f, unicode.BOMOverride(transform.Nop))
		}
	}
	head := make([]byte, len(bomUTF8))
	n, err := io.ReadFull(content, head)
	head = head[:n]
	if errors.Is(err, io.ErrUnexpectedEOF) {
		err = io.EOF
	}
	replay := &replayReader{head: head, err: err, r: content}
	if !hasBOM(head) {
		return replay
	}
	return transform.NewReader(replay, unicode.BOMOverride(transform.Nop))
}

// replayReader returns bytes already consumed to sniff a BOM, followed by the
// rest of r. The first Read tops up from r in the same call, so the read sizes
// the stream package sees match an unwrapped reader's.
type replayReader struct {
	head []byte
	err  error // error from the sniff, reported once head is drained
	r    io.Reader
}

func (r *replayReader) Read(p []byte) (int, error) {
	if len(r.head) == 0 {
		if r.err != nil {
			err := r.err
			r.err = nil
			return 0, err
		}
		return r.r.Read(p)
	}
	n := copy(p, r.head)
	r.head = r.head[n:]
	if len(r.head) == 0 && r.err == nil && n < len(p) {
		m, err := r.r.Read(p[n:])
		return n + m, err
	}
	return n, nil
}

type seekReaderAt interface {
	io.ReaderAt
	io.Seeker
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
	// DetectArchive also identifies archives by content, for downloads whose
	// paths do not have a filename extension. Inherited by nested archive entries.
	DetectArchive bool
	// StrictArchives reports archive read failures and depth limits through
	// yield, marking coverage incomplete instead of only logging a warning.
	StrictArchives bool
	// outerPaths is the list of container paths (e.g. archives) that lead to
	// this file
	outerPaths []string
	// archiveDepth is the current archive nesting depth
	archiveDepth int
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
		return s.fragments(ctx, true, yield)
	})
	ownedsource.Register(func(ctx context.Context, s *Files, yield ownedsource.YieldFunc) error {
		return s.fragments(ctx, true, yield)
	})
}

// Fragments yields fragments for the this source
func (s *File) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	return s.fragments(ctx, false, func(fragment sources.Fragment, _ *[]byte, err error) error {
		return yield(fragment, err)
	})
}

func (s *File) fragments(ctx context.Context, owned bool, yield ownedYieldFunc) (err error) {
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
	defer func() {
		if yieldErr != nil {
			err = yieldErr
		}
		if err == nil {
			err = ctx.Err()
		}
	}()
	var format archives.Format
	stream := s.Content
	archiveName := s.Path
	if ext := filepath.Ext(archiveName); strings.EqualFold(ext, ".tgz") {
		// The archive library's filename matching requires .tar.gz. Keep the
		// original path for prefilters and finding attribution.
		archiveName = strings.TrimSuffix(archiveName, ext) + ".tar.gz"
	}

	// Downloads may have opaque names. Local .tar files also need content
	// inspection because their compression is not always reflected in the name.
	if s.DetectArchive {
		format, stream, err = archives.Identify(ctx, "", stream)
		// Plain package-manager state files can have gzip suffixes.
		if errors.Is(err, archives.NoMatch) && !s.decompressed &&
			!strings.EqualFold(filepath.Ext(archiveName), ".gz") {
			format, _, err = archives.Identify(ctx, archiveName, nil)
		}
	} else if filepath.Ext(s.Path) == ".tar" {
		format, stream, err = archives.Identify(ctx, s.Path, stream)
	} else {
		format, _, err = archives.Identify(ctx, archiveName, nil)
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
		if extractor, ok := format.(archives.Extractor); ok {
			s.extractorFragmentsOwned(ctx, extractor, stream, owned, yield)
			return nil
		}
		if decompressor, ok := format.(archives.Decompressor); ok {
			s.decompressorFragmentsOwned(ctx, decompressor, stream, owned, yield)
			return nil
		}
		logging.OrDiscard(s.Logger).Warn("skipping unknown archive type", "path", s.FullPath())
		if s.StrictArchives {
			var empty sources.Fragment
			return yield(empty, nil, fmt.Errorf("unsupported archive type at %q", s.FullPath()))
		}
	}

	isArchiveContent := s.archiveDepth > 0
	return s.fileFragments(ctx, decodeBOM(stream), isArchiveContent, owned, yield)
}

// extractorFragments recursively crawls archives and yields fragments
func (s *File) extractorFragments(ctx context.Context, extractor archives.Extractor, reader io.Reader, yield sources.FragmentsFunc) {
	s.extractorFragmentsOwned(ctx, extractor, reader, false, func(fragment sources.Fragment, _ *[]byte, err error) error {
		return yield(fragment, err)
	})
}

func (s *File) extractorFragmentsOwned(ctx context.Context, extractor archives.Extractor, reader io.Reader, owned bool, yield ownedYieldFunc) {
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

			_, err = io.Copy(tmpfile, reader)
			if err != nil {
				logging.OrDiscard(s.Logger).Warn("could not copy archive file", "error", err, "path", s.FullPath())
				s.archiveFailure(yield, err)
				return
			}

			reader = tmpfile
		}
	}

	err := extractor.Extract(ctx, reader, func(_ context.Context, d archives.FileInfo) error {
		path := filepath.Clean(d.NameInArchive)
		if !d.Mode().IsRegular() {
			logging.OrDiscard(s.Logger).Log(ctx, logging.LevelTrace, "skipping non-regular file", "path", path)
			return nil
		}

		innerReader, err := d.Open()
		if err != nil {
			logging.OrDiscard(s.Logger).Warn("could not open archive inner file", "error", err, "path", s.FullPath())
			return s.archiveFailure(yield, err)
		}
		defer innerReader.Close()

		if s.Prefilter != nil && shouldSkipPath(func(attrs map[string]string) bool {
			return s.Prefilter(s.attributes(attrs[sources.AttrPath]))
		}, path) {
			logging.OrDiscard(s.Logger).Debug("skipping file: global prefilter", "path", s.FullPath())
			return nil
		}

		file := &File{
			Logger:          s.Logger,
			Content:         innerReader,
			Path:            path,
			Attributes:      s.Attributes,
			Symlink:         s.Symlink,
			Prefilter:       s.Prefilter,
			outerPaths:      append(s.outerPaths, filepath.ToSlash(s.Path)),
			MaxArchiveDepth: s.MaxArchiveDepth,
			DetectArchive:   s.DetectArchive,
			StrictArchives:  s.StrictArchives,
			archiveDepth:    s.archiveDepth + 1,
		}

		return file.fragments(ctx, owned, yield)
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
	inner.Content = innerReader
	inner.archiveDepth++
	inner.DetectArchive = true
	inner.decompressed = true
	if err := inner.fragments(ctx, owned, yield); err != nil {
		logging.OrDiscard(s.Logger).Warn("error reading compressed file", "error", err, "path", s.FullPath())
		s.archiveFailure(yield, err)
		return
	}
	if s.StrictArchives && ctx.Err() == nil {
		if err := drainArchive(ctx, innerReader); err != nil {
			s.archiveFailure(yield, err)
		}
	}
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
		return stream.ReadOwned(ctx, content, handleChunk)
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
