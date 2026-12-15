package filesystem

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"unsafe"

	"github.com/betterleaks/betterleaks/v2/internal/chunkpool"
	"github.com/mholt/archives"
)

const builtinProbeMinRead = 512

// builtinProbeResult holds the outcome of probing a stream against Betterleaks'
// built-in archive formats. When buf != nil, the caller owns it and must either
// transfer it to stream.Read*Preloaded or return it via chunkpool.Put.
type builtinProbeResult struct {
	format archives.Format
	stream io.Reader // non-nil when stream must replace s.Content (replay or error)
	buf    *[]byte
	n      int
	eof    bool
	start  int64
	seeked bool
	err    error
}

// MaybeBuiltinArchive reports whether an in-memory blob with the given name and
// contents could match any built-in archive format by content or filename.
// Callers use it to skip archive setup for plain binary blobs without allocating.
func MaybeBuiltinArchive(name, raw string) bool {
	if len(raw) > 0 {
		h := unsafe.Slice(unsafe.StringData(raw), min(len(raw), builtinProbeMinRead))
		if possibleBuiltinArchive(h) {
			return true
		}
	}
	return hasBuiltinArchiveNameOrTgz(name)
}

func possibleBuiltinArchive(h []byte) bool {
	if matchBuiltinCompression(h) != nil {
		return true
	}
	if arch, ext := matchBuiltinArchiveHeader(h); arch != nil || ext != nil {
		return true
	}
	return couldBeTar(h)
}

// probeBuiltinContent reads up to one scanner chunk into a pooled buffer and
// checks built-in archive signatures with zero allocations on the non-archive
// fast path. On a miss, the pooled buffer and original reader are preserved so
// stream.ReadOwnedPreloaded can scan without copying or losing *os.File readahead.
func probeBuiltinContent(ctx context.Context, content io.Reader, atStart bool) builtinProbeResult {
	buf := chunkpool.Get()
	n, readErr := io.ReadAtLeast(content, *buf, builtinProbeMinRead)
	eof := false
	switch readErr {
	case nil:
	case io.EOF, io.ErrUnexpectedEOF:
		eof = true
	default:
		if f, ok := content.(*os.File); ok {
			chunkpool.Put(buf)
			var seekErr error
			if atStart {
				_, seekErr = f.Seek(0, io.SeekStart)
			} else if pos, err := f.Seek(0, io.SeekCurrent); err == nil {
				_, seekErr = f.Seek(pos-int64(n), io.SeekStart)
			}
			return builtinProbeResult{stream: content, err: errors.Join(readErr, seekErr)}
		}
		var prefix []byte
		if n > 0 {
			prefix = append([]byte(nil), (*buf)[:n]...)
		}
		chunkpool.Put(buf)
		var replay io.Reader = errReader{err: readErr}
		if len(prefix) > 0 {
			replay = io.MultiReader(bytes.NewReader(prefix), replay)
		}
		return builtinProbeResult{stream: replay, err: readErr}
	}

	h := (*buf)[:n]
	comp := matchBuiltinCompression(h)
	var arch archives.Archival
	var ext archives.Extraction
	isTar := false
	if comp == nil {
		arch, ext = matchBuiltinArchiveHeader(h)
		if arch == nil && ext == nil {
			isTar = couldBeTar(h)
		}
	}
	if comp == nil && arch == nil && ext == nil && !isTar {
		return builtinProbeResult{buf: buf, n: n, eof: eof, err: archives.NoMatch}
	}

	// Fixed-magic non-compression archives (ZIP, RAR, 7z) need no further probing.
	if comp == nil && (arch != nil || ext != nil) {
		var format archives.Format = ext
		if arch != nil {
			format = arch
		}
		return builtinProbeResult{format: format, buf: buf, n: n, eof: eof}
	}

	// Confirm tar headers or inspect compressed payloads for compound archives.
	// Seekable *os.File reads past h via ReadAt without moving the file cursor.
	var probe io.Reader
	var rec *recordingReader
	var start int64
	var seeked bool
	if eof {
		probe = bytes.NewReader(h)
	} else if f, ok := content.(*os.File); ok {
		if atStart {
			seeked = true
		} else if pos, err := f.Seek(0, io.SeekCurrent); err == nil {
			start = pos - int64(n)
			seeked = true
		}
		if seeked {
			section := io.NewSectionReader(f, start, math.MaxInt64-start)
			probe = io.NewSectionReader(cachedHeader{section, h}, 0, section.Size())
		}
	}
	if probe == nil {
		rec = &recordingReader{r: content}
		probe = io.MultiReader(bytes.NewReader(h), rec)
	}

	var format archives.Format
	var err error
	if comp != nil {
		format, err = identifyCompressedBuiltin(ctx, comp, probe)
	} else {
		mr, matchErr := (archives.Tar{}).Match(ctx, "", probe)
		if matchErr != nil && !errors.Is(matchErr, io.EOF) {
			err = fmt.Errorf("matching tar: %w", matchErr)
		} else if mr.ByStream {
			format = archives.Tar{}
		} else {
			err = archives.NoMatch
		}
	}

	res := builtinProbeResult{
		format: format,
		buf:    buf,
		n:      n,
		eof:    eof,
		start:  start,
		seeked: seeked,
		err:    err,
	}
	if rec != nil && rec.buf.Len() > 0 {
		// Non-seekable reader advanced past h; preserve the extra bytes.
		res.stream = io.MultiReader(bytes.NewReader(h), bytes.NewReader(rec.buf.Bytes()), content)
	}
	return res
}

// rewindForArchive prepares a reader positioned at the start of content for
// archive extraction or decompression. If it rewinds a seekable *os.File, it
// releases res.buf immediately; otherwise res.buf remains owned by the caller
// until extraction completes.
func rewindForArchive(content io.Reader, res *builtinProbeResult, atStart bool) (io.Reader, error) {
	if f, ok := content.(*os.File); ok && res.buf != nil {
		var start int64
		seekable := res.seeked
		if seekable {
			start = res.start
		} else if atStart {
			seekable = true
		} else if pos, err := f.Seek(0, io.SeekCurrent); err == nil {
			start = pos - int64(res.n)
			seekable = true
		}
		if seekable {
			chunkpool.Put(res.buf)
			res.buf = nil
			if _, err := f.Seek(start, io.SeekStart); err != nil {
				return nil, err
			}
			return f, nil
		}
	}
	if res.stream != nil {
		return res.stream, nil
	}
	if res.buf != nil {
		h := (*res.buf)[:res.n]
		if res.eof {
			return bytes.NewReader(h), nil
		}
		return io.MultiReader(bytes.NewReader(h), content), nil
	}
	return content, nil
}

func identifyCompressedBuiltin(ctx context.Context, comp archives.Compression, probe io.Reader) (archives.Format, error) {
	rc, err := comp.OpenReader(probe)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return comp, nil
		}
		return nil, fmt.Errorf("matching %s: %w", comp.Extension(), err)
	}
	defer rc.Close()

	var inner [builtinProbeMinRead]byte
	inN, readErr := io.ReadFull(rc, inner[:])
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("matching %s: %w", comp.Extension(), readErr)
	}
	head := inner[:inN]
	if arch, ext := matchBuiltinArchiveHeader(head); arch != nil || ext != nil {
		return archives.CompressedArchive{Archival: arch, Extraction: ext, Compression: comp}, nil
	}
	if inN == builtinProbeMinRead && couldBeTar(head) {
		var tarStream io.Reader = bytes.NewReader(head)
		if readErr == nil {
			tarStream = io.MultiReader(tarStream, rc)
		}
		mr, err := (archives.Tar{}).Match(ctx, "", tarStream)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("matching tar: %w", err)
		}
		if mr.ByStream {
			return archives.CompressedArchive{Archival: archives.Tar{}, Extraction: archives.Tar{}, Compression: comp}, nil
		}
	}
	return comp, nil
}

// Matchers read and rewind the same header repeatedly. Buffer disk reads,
// allowing matchers such as PAX tar to read past the prefix when necessary.
func identifyContent(ctx context.Context, content io.Reader) (archives.Format, io.Reader, error) {
	f, ok := content.(*os.File)
	if !ok {
		return archives.Identify(ctx, "", content)
	}
	offset, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		// An os.File can also be a pipe, which only supports sequential reads.
		return archives.Identify(ctx, "", struct{ io.Reader }{f})
	}
	file := io.NewSectionReader(f, offset, math.MaxInt64-offset)
	var header [1024]byte
	n, err := file.ReadAt(header[:], 0)
	var probe io.Reader = bytes.NewReader(header[:n])
	if err == nil {
		probe = io.NewSectionReader(cachedHeader{file, header[:]}, 0, file.Size())
	} else if err != io.EOF {
		return nil, f, err
	}
	format, _, err := archives.Identify(ctx, "", probe)
	return format, f, err
}

type cachedHeader struct {
	io.ReaderAt
	header []byte
}

func (r cachedHeader) ReadAt(p []byte, off int64) (int, error) {
	if off >= 0 && off <= int64(len(r.header)-len(p)) {
		return copy(p, r.header[off:]), nil
	}
	return r.ReaderAt.ReadAt(p, off)
}

type recordingReader struct {
	r   io.Reader
	buf bytes.Buffer
}

func (r *recordingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.buf.Write(p[:n])
	}
	return n, err
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

// matchBuiltinCompression identifies built-in compression formats from a
// fixed-size prefix without allocating. Brotli has no magic bytes and is
// matched only when the filename carries a .br extension.
func matchBuiltinCompression(h []byte) archives.Compression {
	if len(h) < 2 {
		return nil
	}
	switch h[0] {
	case 0x1f:
		if h[1] == 0x8b {
			return archives.Gz{}
		}
	case 0x28:
		if len(h) >= 4 && h[1] == 0xb5 && h[2] == 0x2f && h[3] == 0xfd {
			return archives.Zstd{}
		}
		if isValidZlibHeader(h[0], h[1]) {
			return archives.Zlib{}
		}
	case 'B':
		if len(h) >= 3 && h[1] == 'Z' && h[2] == 'h' {
			return archives.Bz2{}
		}
	case 0xfd:
		if len(h) >= 6 && h[1] == '7' && h[2] == 'z' && h[3] == 'X' && h[4] == 'Z' && h[5] == 0 {
			return archives.Xz{}
		}
	case 0x04:
		if len(h) >= 4 && h[1] == 0x22 && h[2] == 0x4d && h[3] == 0x18 {
			return archives.Lz4{}
		}
	case 'L':
		if len(h) >= 4 && h[1] == 'Z' && h[2] == 'I' && h[3] == 'P' {
			return archives.Lzip{}
		}
	case 0xff:
		if len(h) >= 9 && h[1] == 0x06 && h[2] == 0x00 && h[3] == 0x00 {
			if string(h[4:9]) == "MinLz" {
				return archives.MinLZ{}
			}
			if len(h) >= 10 && string(h[4:10]) == "sNaPpY" {
				return archives.Sz{}
			}
		}
	case 0x08, 0x18, 0x38, 0x48, 0x58, 0x68, 0x78:
		if isValidZlibHeader(h[0], h[1]) {
			return archives.Zlib{}
		}
	}
	return nil
}

// isValidZlibHeader matches the 32 RFC 1950 non-FDICT headers accepted by
// archives.Zlib.Match without allocating a map.
func isValidZlibHeader(first, second byte) bool {
	return first&0x0f == 8 && first <= 0x78 && second&0x20 == 0 && (uint16(first)<<8|uint16(second))%31 == 0
}

// matchBuiltinArchiveHeader identifies fixed-magic built-in archive formats.
func matchBuiltinArchiveHeader(h []byte) (archives.Archival, archives.Extraction) {
	if len(h) < 4 {
		return nil, nil
	}
	switch h[0] {
	case 'P':
		if h[1] == 'K' && ((h[2] == 3 && h[3] == 4) || (h[2] == 5 && h[3] == 6)) {
			return archives.Zip{}, archives.Zip{}
		}
	case 'R':
		if len(h) >= 7 && h[1] == 'a' && h[2] == 'r' && h[3] == '!' && h[4] == 0x1a && h[5] == 0x07 &&
			(h[6] == 0 || (len(h) >= 8 && h[6] == 1 && h[7] == 0)) {
			return nil, archives.Rar{}
		}
	case '7':
		if len(h) >= 6 && h[1] == 'z' && h[2] == 0xbc && h[3] == 0xaf && h[4] == 0x27 && h[5] == 0x1c {
			return nil, archives.SevenZip{}
		}
	}
	return nil, nil
}

// couldBeTar reports whether h starts with a non-zero 512-byte block whose
// octal tar header checksum at bytes [148:156] matches the block's unsigned
// or signed byte sum (the exact precondition checked by archive/tar).
func couldBeTar(h []byte) bool {
	if len(h) < builtinProbeMinRead {
		return false
	}
	field := h[148:156]
	start := 0
	for start < 8 && (field[start] == ' ' || field[start] == 0) {
		start++
	}
	end := 8
	for end > start && (field[end-1] == ' ' || field[end-1] == 0) {
		end--
	}
	var want int64
	for i := start; i < end; i++ {
		c := field[i]
		if c == 0 {
			break
		}
		if c < '0' || c > '7' {
			return false
		}
		want = want<<3 | int64(c-'0')
	}
	var unsigned, signed int64
	nonZero := false
	for i := range builtinProbeMinRead {
		c := h[i]
		if c != 0 {
			nonZero = true
		}
		if i >= 148 && i < 156 {
			c = ' '
		}
		unsigned += int64(c)
		signed += int64(int8(c))
	}
	return nonZero && (want == unsigned || want == signed)
}

func hasBrotliExtension(name string) bool {
	base := baseName(name)
	dot := strings.LastIndexByte(base, '.')
	return dot >= 0 && len(base)-dot == 3 && strings.EqualFold(base[dot:], ".br")
}

func hasGzipExtension(name string) bool {
	base := baseName(name)
	dot := strings.LastIndexByte(base, '.')
	return dot >= 0 && len(base)-dot == 3 && strings.EqualFold(base[dot:], ".gz")
}

func baseName(name string) string {
	end := len(name)
	for end > 0 && (name[end-1] == '/' || (isWindows && name[end-1] == '\\')) {
		end--
	}
	if end == 0 {
		return ""
	}
	start := end
	for start > 0 && name[start-1] != '/' && (!isWindows || name[start-1] != '\\') {
		start--
	}
	return name[start:end]
}

func isBuiltinArchiveExt(ext string) bool {
	switch len(ext) {
	case 3:
		return strings.EqualFold(ext, ".gz") ||
			strings.EqualFold(ext, ".xz") ||
			strings.EqualFold(ext, ".lz") ||
			strings.EqualFold(ext, ".mz") ||
			strings.EqualFold(ext, ".sz") ||
			strings.EqualFold(ext, ".s2") ||
			strings.EqualFold(ext, ".br") ||
			strings.EqualFold(ext, ".zz") ||
			strings.EqualFold(ext, ".7z")
	case 4:
		return strings.EqualFold(ext, ".zip") ||
			strings.EqualFold(ext, ".tar") ||
			strings.EqualFold(ext, ".rar") ||
			strings.EqualFold(ext, ".bz2") ||
			strings.EqualFold(ext, ".lz4") ||
			strings.EqualFold(ext, ".zst")
	}
	return false
}

func hasBuiltinArchiveName(name string) bool {
	base := baseName(name)
	lastDot := strings.LastIndexByte(base, '.')
	if lastDot < 0 {
		return false
	}
	if isBuiltinArchiveExt(base[lastDot:]) {
		return true
	}
	rest := base[:lastDot]
	for {
		dot := strings.IndexByte(rest, '.')
		if dot < 0 {
			return false
		}
		rest = rest[dot+1:]
		next := strings.IndexByte(rest, '.')
		seg := rest
		if next >= 0 {
			seg = rest[:next]
		}
		if len(seg) == 3 && strings.EqualFold(seg, "tar") {
			return true
		}
	}
}

func hasBuiltinArchiveNameOrTgz(name string) bool {
	base := baseName(name)
	lastDot := strings.LastIndexByte(base, '.')
	if lastDot >= 0 && len(base)-lastDot == 4 && strings.EqualFold(base[lastDot:], ".tgz") {
		return true
	}
	return hasBuiltinArchiveName(name)
}
