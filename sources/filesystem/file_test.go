package filesystem

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	stdutf16 "unicode/utf16"

	"github.com/betterleaks/betterleaks/v2/internal/chunkpool"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/internal/stream"
	"github.com/klauspost/compress/gzip"
	"github.com/mholt/archives"
	"github.com/stretchr/testify/require"
)

func TestIdentifyContentReadsPastCachedHeader(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "archive"))
	require.NoError(t, err)
	defer f.Close()
	const prefix = "prefix before archive"
	_, err = io.WriteString(f, prefix)
	require.NoError(t, err)
	tw := tar.NewWriter(f)
	// The tar reader must consume the extended header to reach the first file.
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name: "member", Mode: 0600, PAXRecords: map[string]string{"comment": strings.Repeat("x", 4096)},
	}))
	require.NoError(t, tw.Close())
	_, err = f.Seek(int64(len(prefix)), io.SeekStart)
	require.NoError(t, err)
	format, content, err := identifyContent(t.Context(), f)
	require.NoError(t, err)
	require.IsType(t, archives.Tar{}, format)
	require.Same(t, f, content)
	pos, err := f.Seek(0, io.SeekCurrent)
	require.NoError(t, err)
	require.EqualValues(t, len(prefix), pos)
}

func TestFileBrotliCompression(t *testing.T) {
	const content = "ARCHIVE_TEST_SECRET\n"
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "token.txt", Mode: 0600, Size: int64(len(content))}))
	_, err := io.WriteString(tw, content)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"plain.txt.br", []byte(content)},
		{"archive.tar.br", archive.Bytes()},
	} {
		var compressed bytes.Buffer
		w, err := (archives.Brotli{}).OpenWriter(&compressed)
		require.NoError(t, err)
		_, err = w.Write(tc.data)
		require.NoError(t, err)
		require.NoError(t, w.Close())
		for _, detect := range []bool{false, true} {
			mode := "directory"
			if detect {
				mode = "container"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				s := File{Path: tc.name, Content: bytes.NewReader(compressed.Bytes()), MaxArchiveDepth: 8, DetectArchive: detect, StrictArchives: detect}
				var fragments []string
				require.NoError(t, s.Fragments(t.Context(), func(f sources.Fragment, err error) error {
					require.NoError(t, err)
					fragments = append(fragments, f.Raw)
					return nil
				}))
				require.Equal(t, []string{content}, fragments)
			})
		}
	}
}

// Brotli has no signature, so content detection only trusts it with a .br
// name. Other files that happen to decode as brotli are scanned as-is.
func TestFileBrotliContentNeedsExtension(t *testing.T) {
	var compressed bytes.Buffer
	w, err := (archives.Brotli{}).OpenWriter(&compressed)
	require.NoError(t, err)
	_, err = io.WriteString(w, "ARCHIVE_TEST_SECRET\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())
	format, _, err := archives.Identify(t.Context(), "", bytes.NewReader(compressed.Bytes()))
	require.NoError(t, err)
	require.IsType(t, archives.Brotli{}, format)

	s := File{Path: "Mawson", Content: bytes.NewReader(compressed.Bytes()), MaxArchiveDepth: 8, DetectArchive: true, StrictArchives: true}
	var fragments []string
	require.NoError(t, s.Fragments(t.Context(), func(f sources.Fragment, err error) error {
		require.NoError(t, err)
		fragments = append(fragments, f.Raw)
		return nil
	}))
	require.Equal(t, []string{compressed.String()}, fragments)
}

// panicReader panics on the first Read, emulating a decompressor that blows up
// on malformed content after OpenReader already succeeded.
type panicReader struct {
	closed bool
}

func (p *panicReader) Read([]byte) (int, error) {
	panic("boom during read")
}

func (p *panicReader) Close() error {
	p.closed = true
	return nil
}

// panicDecompressor is an archives.Decompressor whose reader panics. When
// panicOnOpen is set, OpenReader itself panics instead.
type panicDecompressor struct {
	reader      io.ReadCloser
	openErr     error
	panicOnOpen bool
}

func (d *panicDecompressor) OpenReader(_ io.Reader) (io.ReadCloser, error) {
	if d.panicOnOpen {
		panic("boom during open")
	}
	return d.reader, d.openErr
}

type closePanicReader struct {
	io.Reader
}

func (*closePanicReader) Close() error {
	panic("boom during close")
}

func TestFile_decompressorFragments_recoversAndClosesReader(t *testing.T) {
	t.Run("panic while reading closes the inner reader", func(t *testing.T) {
		pr := &panicReader{}
		s := &File{Path: "evil.lz"}

		require.NotPanics(t, func() {
			s.decompressorFragments(
				t.Context(),
				&panicDecompressor{reader: pr},
				strings.NewReader("irrelevant"),
				func(sources.Fragment, error) error { return nil },
			)
		})

		require.True(t, pr.closed, "inner reader should be closed after a recovered panic")
	})

	t.Run("panic inside OpenReader is recovered", func(t *testing.T) {
		s := &File{Path: "evil.lz"}

		require.NotPanics(t, func() {
			s.decompressorFragments(
				t.Context(),
				&panicDecompressor{panicOnOpen: true},
				strings.NewReader("irrelevant"),
				func(sources.Fragment, error) error { return nil },
			)
		})
	})

	t.Run("typed nil reader returned with an error is not closed", func(t *testing.T) {
		var typedNilReader *panicReader
		yielded := false
		s := &File{Path: "evil.gz"}

		require.NotPanics(t, func() {
			s.decompressorFragments(
				t.Context(),
				&panicDecompressor{
					reader:  typedNilReader,
					openErr: errors.New("invalid header"),
				},
				strings.NewReader("irrelevant"),
				func(sources.Fragment, error) error {
					yielded = true
					return nil
				},
			)
		})

		require.False(t, yielded)
	})

	t.Run("panic while closing the inner reader is recovered", func(t *testing.T) {
		s := &File{Path: "evil.gz"}

		require.NotPanics(t, func() {
			s.decompressorFragments(
				t.Context(),
				&panicDecompressor{
					reader: &closePanicReader{Reader: strings.NewReader("")},
				},
				strings.NewReader("irrelevant"),
				func(sources.Fragment, error) error { return nil },
			)
		})
	})
}

// panicExtractor is an archives.Extractor whose Extract panics, emulating a
// decoder (e.g. rardecode) that blows up on a malformed archive header.
type panicExtractor struct{}

func (panicExtractor) Extract(context.Context, io.Reader, archives.FileHandler) error {
	panic("boom during extract")
}

func TestFile_extractorFragments_recoversPanic(t *testing.T) {
	s := &File{Path: "evil.rar"}

	require.NotPanics(t, func() {
		s.extractorFragments(
			t.Context(),
			panicExtractor{},
			strings.NewReader("irrelevant"),
			func(sources.Fragment, error) error { return nil },
		)
	})
}

// TestFile_Fragments_malformedRarDoesNotPanic drives the real 16-byte RAR5
// payload through the public entry point. Before the extractorFragments
// recover() guard, this panicked with "slice bounds out of range [3:1]" inside
// rardecode and killed the process.
func TestFile_Fragments_malformedRarDoesNotPanic(t *testing.T) {
	// RAR5 signature followed by 8 zero bytes -> block header parses size = 0.
	payload := "Rar!\x1a\x07\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
	s := &File{
		Content:         strings.NewReader(payload),
		Path:            "evil.rar",
		MaxArchiveDepth: 5,
	}

	require.NotPanics(t, func() {
		err := s.Fragments(t.Context(), func(sources.Fragment, error) error { return nil })
		require.NoError(t, err)
	})
}

// TestFile_Fragments_malformedGzipDoesNotPanic drives a gzip header with an
// invalid compression method through the public entry point. OpenReader
// returns an error and an io.ReadCloser interface holding a nil *gzip.Reader.
func TestFile_Fragments_malformedGzipDoesNotPanic(t *testing.T) {
	payload := "\x1f\x8b\x02\x00\x00\x00\x00\x00\x00\x03"
	yielded := false
	s := &File{
		Content:         strings.NewReader(payload),
		Path:            "evil.gz",
		MaxArchiveDepth: 5,
	}

	require.NotPanics(t, func() {
		err := s.Fragments(t.Context(), func(sources.Fragment, error) error {
			yielded = true
			return nil
		})
		require.NoError(t, err)
	})
	require.False(t, yielded)
}

func TestFile_Fragments_marksFirstFragment(t *testing.T) {
	s := &File{
		Content: strings.NewReader(strings.Repeat("a", stream.BufferSize-2) + "\n\nbb\n\n"),
		Path:    "example.txt",
	}

	var fragments []sources.Fragment
	require.NoError(t, s.Fragments(t.Context(), func(fragment sources.Fragment, err error) error {
		require.NoError(t, err)
		fragments = append(fragments, fragment)
		return nil
	}))

	require.Len(t, fragments, 2)
	require.Equal(t, strings.Repeat("a", stream.BufferSize-2)+"\n\n", fragments[0].Raw)
	require.Equal(t, "bb\n\n", fragments[1].Raw)
	require.Equal(t, "true", fragments[0].Attr(sources.AttrFSFirstFragment))
	require.Equal(t, "false", fragments[1].Attr(sources.AttrFSFirstFragment))
}

func TestFileLZ4StrictEndOfStream(t *testing.T) {
	const text = "Package: example\nDescription: package-index-test-content\n"
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "Packages", Mode: 0600, Size: int64(len(text))}))
	_, err := tw.Write([]byte(text))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	for _, tc := range []struct {
		name    string
		content []byte
	}{
		{"plain", []byte(text)},
		{"empty", nil},
		{"tar", archive.Bytes()},
	} {
		for _, damage := range []string{"none", "checksum", "truncated"} {
			t.Run(tc.name+"/"+damage, func(t *testing.T) {
				var compressed bytes.Buffer
				w, err := (archives.Lz4{}).OpenWriter(&compressed)
				require.NoError(t, err)
				_, err = w.Write(tc.content)
				require.NoError(t, err)
				require.NoError(t, w.Close())
				data := compressed.Bytes()
				switch damage {
				case "checksum":
					data[len(data)-1] ^= 0xff
				case "truncated":
					data = data[:len(data)-2]
				}
				src := &File{Content: bytes.NewReader(data), Path: "Packages.lz4", DetectArchive: true, StrictArchives: true, MaxArchiveDepth: 8}
				var content strings.Builder
				var errs []error
				err = src.Fragments(t.Context(), func(fragment sources.Fragment, err error) error {
					if err != nil {
						errs = append(errs, err)
					} else {
						content.WriteString(fragment.Raw)
					}
					return nil
				})
				require.NoError(t, err)
				if damage == "none" {
					require.Empty(t, errs)
					if tc.name != "empty" {
						require.Contains(t, content.String(), text)
					}
				} else {
					require.NotEmpty(t, errs)
				}
			})
		}
	}
}

func TestFileDetectArchivePlainGzipNames(t *testing.T) {
	const content = "auto\n/usr/share/man/man7/builtins.7.gz\n\n/usr/share/man/man7/bash-builtins.7.gz\n10\n"
	readers := map[string]func(*testing.T) io.Reader{
		"seekable": func(*testing.T) io.Reader {
			return strings.NewReader(content)
		},
		"stream": func(*testing.T) io.Reader {
			return io.LimitReader(strings.NewReader(content), int64(len(content)))
		},
		"tar member": func(t *testing.T) io.Reader {
			var archive bytes.Buffer
			writer := tar.NewWriter(&archive)
			var header tar.Header
			header.Name = "member"
			header.Mode = 0600
			header.Size = int64(len(content))
			require.NoError(t, writer.WriteHeader(&header))
			_, err := io.WriteString(writer, content)
			require.NoError(t, err)
			require.NoError(t, writer.Close())
			reader := tar.NewReader(&archive)
			_, err = reader.Next()
			require.NoError(t, err)
			return reader
		},
	}
	for _, name := range []string{"builtins.7.gz", "plain.GZ", "plain.tgz", "plain.TGZ", "plain.tar.gz", "plain.txt"} {
		for kind, reader := range readers {
			t.Run(name+"/"+kind, func(t *testing.T) {
				var source File
				source.Content = reader(t)
				source.Path = name
				source.DetectArchive = true
				source.StrictArchives = true
				source.MaxArchiveDepth = 8
				var output strings.Builder
				err := source.Fragments(t.Context(), func(fragment sources.Fragment, err error) error {
					if err != nil {
						return err
					}
					require.Equal(t, name, fragment.Attr(sources.AttrPath))
					output.WriteString(fragment.Raw)
					return nil
				})
				require.NoError(t, err)
				require.Equal(t, content, output.String())
			})
		}
	}
}

func TestFileDetectArchiveGzipIntegrity(t *testing.T) {
	const content = "plain gzip test content\n"
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, err := io.WriteString(writer, content)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	checksum := bytes.Clone(compressed.Bytes())
	checksum[len(checksum)-8] ^= 1
	for _, tc := range []struct {
		name    string
		path    string
		data    []byte
		wantErr error
	}{
		{
			name:    "valid gzip",
			path:    "payload.gz",
			data:    compressed.Bytes(),
			wantErr: nil,
		},
		{
			name:    "gzip without extension",
			path:    "payload",
			data:    compressed.Bytes(),
			wantErr: nil,
		},
		{
			name:    "invalid compression method",
			path:    "payload.gz",
			data:    []byte{0x1f, 0x8b, 0, 0, 0, 0, 0, 0, 0, 3},
			wantErr: gzip.ErrHeader,
		},
		{
			name:    "checksum failure",
			path:    "payload.gz",
			data:    checksum,
			wantErr: gzip.ErrChecksum,
		},
		{
			name:    "truncated gzip",
			path:    "payload.gz",
			data:    compressed.Bytes()[:compressed.Len()-4],
			wantErr: io.ErrUnexpectedEOF,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var source File
			source.Content = bytes.NewReader(tc.data)
			source.Path = tc.path
			source.DetectArchive = true
			source.StrictArchives = true
			source.MaxArchiveDepth = 8
			var output strings.Builder
			err := source.Fragments(t.Context(), func(fragment sources.Fragment, err error) error {
				if err == nil {
					output.WriteString(fragment.Raw)
				}
				return err
			})
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, content, output.String())
		})
	}
}

func encodeTestUTF16(s string, littleEndian, bom bool) []byte {
	var out []byte
	if bom {
		if littleEndian {
			out = append(out, 0xFF, 0xFE)
		} else {
			out = append(out, 0xFE, 0xFF)
		}
	}
	for _, u := range stdutf16.Encode([]rune(s)) {
		if littleEndian {
			out = binary.LittleEndian.AppendUint16(out, u)
		} else {
			out = binary.BigEndian.AppendUint16(out, u)
		}
	}
	return out
}

type firstReadErrReader struct {
	data []byte
	err  error
	done bool
}

func (r *firstReadErrReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	n := copy(p, r.data)
	return n, r.err
}

//nolint:exhaustruct // Test fixtures specify only the fields relevant to each scenario.
func TestFileUTF16Decoding(t *testing.T) {
	const sample = "# 日本語 🔑\r\n$token = \"TOKEN_UTF16_TEST\"\r\n"

	for _, tc := range []struct {
		name         string
		littleEndian bool
		bom          bool
	}{
		{"utf16le_bom", true, true},
		{"utf16le_nobom", true, false},
		{"utf16be_bom", false, true},
		{"utf16be_nobom", false, false},
	} {
		data := encodeTestUTF16(sample, tc.littleEndian, tc.bom)
		for _, archiveDepth := range []int{0, 8} {
			for _, owned := range []bool{false, true} {
				t.Run(tc.name, func(t *testing.T) {
					f := &File{
						Content:               iotest.OneByteReader(bytes.NewReader(data)),
						Path:                  "deploy.ps1",
						MaxArchiveDepth:       archiveDepth,
						BuiltinArchiveFormats: archiveDepth > 0,
					}
					var got strings.Builder
					err := f.fragments(t.Context(), owned, func(frag sources.Fragment, buf *[]byte, err error) error {
						require.NoError(t, err)
						got.WriteString(frag.Raw)
						chunkpool.Put(buf)
						return nil
					}, false, false)
					require.NoError(t, err)
					require.Equal(t, sample, got.String())
				})
			}
		}
	}

	t.Run("multichunk_line_numbers", func(t *testing.T) {
		const padLines = 4000
		pad := strings.Repeat("padding line of powershell script\r\n", padLines)
		text := pad + "$token = \"TOKEN_LATE_CHUNK\"\r\n"
		data := encodeTestUTF16(text, true, true)

		path := filepath.Join(t.TempDir(), "large.ps1")
		require.NoError(t, os.WriteFile(path, data, 0o600))
		f, err := os.Open(path)
		require.NoError(t, err)
		defer f.Close()

		src := &File{Content: f, Path: path, MaxArchiveDepth: 8, BuiltinArchiveFormats: true}
		var chunks []sources.Fragment
		require.NoError(t, src.Fragments(t.Context(), func(frag sources.Fragment, err error) error {
			require.NoError(t, err)
			chunks = append(chunks, frag)
			return nil
		}))
		require.Greater(t, len(chunks), 1, "expected multi-chunk UTF-16 file")

		var combined strings.Builder
		var secretLine int
		for _, c := range chunks {
			combined.WriteString(c.Raw)
			if idx := strings.Index(c.Raw, "TOKEN_LATE_CHUNK"); idx >= 0 {
				secretLine = c.StartLine + strings.Count(c.Raw[:idx], "\n")
			}
		}
		require.Equal(t, text, combined.String())
		require.Equal(t, padLines+1, secretLine)
	})

	t.Run("nested_in_zip_and_gzip", func(t *testing.T) {
		utf16Data := encodeTestUTF16(sample, true, true)

		var gz bytes.Buffer
		gw := gzip.NewWriter(&gz)
		_, err := gw.Write(utf16Data)
		require.NoError(t, err)
		require.NoError(t, gw.Close())

		var zp bytes.Buffer
		zw := zip.NewWriter(&zp)
		entry, err := zw.Create("inner.ps1")
		require.NoError(t, err)
		_, err = entry.Write(utf16Data)
		require.NoError(t, err)
		require.NoError(t, zw.Close())

		for _, tc := range []struct {
			name string
			data []byte
		}{
			{"deploy.ps1.gz", gz.Bytes()},
			{"bundle.zip", zp.Bytes()},
		} {
			src := &File{
				Content:               bytes.NewReader(tc.data),
				Path:                  tc.name,
				MaxArchiveDepth:       8,
				BuiltinArchiveFormats: true,
			}
			var got strings.Builder
			require.NoError(t, src.Fragments(t.Context(), func(frag sources.Fragment, err error) error {
				require.NoError(t, err)
				got.WriteString(frag.Raw)
				return nil
			}))
			require.Equal(t, sample, got.String(), tc.name)
		}
	})

	t.Run("preserves_mid_stream_error", func(t *testing.T) {
		boom := errors.New("disk read error")
		utf16Data := encodeTestUTF16(sample, true, true)
		src := &File{
			Content:         io.MultiReader(bytes.NewReader(utf16Data), errReader{err: boom}),
			Path:            "broken.ps1",
			MaxArchiveDepth: 0,
		}
		var got strings.Builder
		var gotErr error
		_ = src.Fragments(t.Context(), func(frag sources.Fragment, err error) error {
			if err != nil {
				gotErr = err
				return nil
			}
			got.WriteString(frag.Raw)
			return nil
		})
		require.ErrorIs(t, gotErr, boom)
		require.Equal(t, sample, got.String())

		// Also verify non-EOF errors returned alongside >= builtinProbeMinRead
		// bytes on the very first Read are never dropped.
		bigUTF8 := bytes.Repeat([]byte("line of plain text\n"), 40) // > 512 bytes
		srcBig := &File{
			Content:         &firstReadErrReader{data: bigUTF8, err: boom, done: false},
			Path:            "broken.txt",
			MaxArchiveDepth: 0,
		}
		var gotBig strings.Builder
		var gotBigErr error
		_ = srcBig.Fragments(t.Context(), func(frag sources.Fragment, err error) error {
			if err != nil {
				gotBigErr = err
				return nil
			}
			gotBig.WriteString(frag.Raw)
			return nil
		})
		require.ErrorIs(t, gotBigErr, boom)
		require.Equal(t, string(bigUTF8), gotBig.String())
	})

	t.Run("appended_utf8_and_late_utf16", func(t *testing.T) {
		const appended = "API_KEY=TOKEN_APPENDED_AS_UTF8\n"
		data := append(encodeTestUTF16(sample, true, true), appended...)
		src := &File{Content: bytes.NewReader(data), Path: "deploy.ps1"}
		var got strings.Builder
		require.NoError(t, src.Fragments(t.Context(), func(frag sources.Fragment, err error) error {
			require.NoError(t, err)
			got.WriteString(frag.Raw)
			return nil
		}))
		require.Equal(t, sample+appended, got.String())

		// PowerShell >> onto a 12 KB UTF-8 .env file (past the 8,000-byte mark),
		// tested across builtin probing, archives.Identify (BuiltinArchiveFormats=false),
		// chunked readers, and compressed gzip entries.
		prefix := strings.Repeat("# an ordinary line of settings, nothing to see\r\n", 250)
		late := "GITHUB_TOKEN=TOKEN_LATE_APPEND\r\n"
		mixed := append([]byte(prefix), encodeTestUTF16(late, true, false)...)

		var gzMixed bytes.Buffer
		gw := gzip.NewWriter(&gzMixed)
		_, err := gw.Write(mixed)
		require.NoError(t, err)
		require.NoError(t, gw.Close())

		for _, tc := range []struct {
			name    string
			content func() io.Reader
			path    string
			builtin bool
		}{
			{"builtin_reader", func() io.Reader { return bytes.NewReader(mixed) }, ".env", true},
			{"archives_identify_reader", func() io.Reader { return bytes.NewReader(mixed) }, ".env", false},
			{"chunked_reader", func() io.Reader { return iotest.OneByteReader(bytes.NewReader(mixed)) }, ".env", false},
			{"gzip_entry", func() io.Reader { return bytes.NewReader(gzMixed.Bytes()) }, ".env.gz", true},
		} {
			srcLate := &File{
				Content:               tc.content(),
				Path:                  tc.path,
				MaxArchiveDepth:       8,
				DetectArchive:         true,
				BuiltinArchiveFormats: tc.builtin,
			}
			var gotLate strings.Builder
			require.NoError(t, srcLate.Fragments(t.Context(), func(frag sources.Fragment, err error) error {
				require.NoError(t, err)
				gotLate.WriteString(frag.Raw)
				return nil
			}), tc.name)
			require.Equal(t, prefix+late, gotLate.String(), tc.name)
		}
	})

	t.Run("binary_not_transcoded", func(t *testing.T) {
		bin := []byte{0xFF, 0xFE, 0x00, 0x00, 'a', 0, 0, 0}
		src := &File{Content: bytes.NewReader(bin), Path: "utf32.bin", MaxArchiveDepth: 8, BuiltinArchiveFormats: true}
		var got strings.Builder
		require.NoError(t, src.Fragments(t.Context(), func(frag sources.Fragment, err error) error {
			require.NoError(t, err)
			got.WriteString(frag.Raw)
			return nil
		}))
		require.Equal(t, string(bin), got.String())
	})

	t.Run("bom_only_yields_no_fragments", func(t *testing.T) {
		for _, bom := range [][]byte{{0xFF, 0xFE}, {0xFE, 0xFF}} {
			for _, depth := range []int{0, 8} {
				for _, owned := range []bool{false, true} {
					f := &File{
						Content:               bytes.NewReader(bom),
						Path:                  "empty.ps1",
						MaxArchiveDepth:       depth,
						BuiltinArchiveFormats: depth > 0,
					}
					count := 0
					err := f.fragments(t.Context(), owned, func(frag sources.Fragment, buf *[]byte, err error) error {
						require.NoError(t, err)
						count++
						chunkpool.Put(buf)
						return nil
					}, false, false)
					require.NoError(t, err)
					require.Equal(t, 0, count)
				}
			}
		}
	})

	t.Run("tolerates_single_empty_read", func(t *testing.T) {
		utf16Data := encodeTestUTF16(sample, true, true)
		var once bool
		r := readerFunc(func(p []byte) (int, error) {
			if !once {
				once = true
				return 0, nil
			}
			n := copy(p, utf16Data)
			utf16Data = utf16Data[n:]
			if len(utf16Data) == 0 {
				return n, io.EOF
			}
			return n, nil
		})
		src := &File{Content: r, Path: "deploy.ps1", MaxArchiveDepth: 0}
		var got strings.Builder
		require.NoError(t, src.Fragments(t.Context(), func(frag sources.Fragment, err error) error {
			require.NoError(t, err)
			got.WriteString(frag.Raw)
			return nil
		}))
		require.Equal(t, sample, got.String())
	})

	t.Run("strict_archive_corrupt_utf16_gzip", func(t *testing.T) {
		var gz bytes.Buffer
		gw := gzip.NewWriter(&gz)
		_, err := gw.Write(encodeTestUTF16(sample, true, true))
		require.NoError(t, err)
		require.NoError(t, gw.Close())
		// Flip a checksum byte in the gzip trailer.
		corrupt := append([]byte(nil), gz.Bytes()...)
		corrupt[len(corrupt)-5] ^= 0xFF
		src := &File{
			Content:               bytes.NewReader(corrupt),
			Path:                  "bad.ps1.gz",
			MaxArchiveDepth:       8,
			DetectArchive:         true,
			StrictArchives:        true,
			BuiltinArchiveFormats: true,
		}
		err = src.Fragments(t.Context(), func(_ sources.Fragment, fragErr error) error {
			return fragErr
		})
		require.ErrorIs(t, err, gzip.ErrChecksum)
	})
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
