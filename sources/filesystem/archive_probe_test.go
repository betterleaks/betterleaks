package filesystem

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/internal/chunkpool"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/internal/stream"
	"github.com/mholt/archives"
	"github.com/stretchr/testify/require"
)

// Compare the built-in probe with the registry on the same extensionless file.
func TestBuiltinArchiveProbe(t *testing.T) {
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name: "member", Mode: 0600,
		PAXRecords: map[string]string{"comment": strings.Repeat("x", stream.BufferSize+1)},
	}))
	require.NoError(t, tw.Close())

	check := func(t *testing.T, data []byte) {
		t.Helper()
		want, _, wantErr := archives.Identify(t.Context(), "", bytes.NewReader(data))
		path := filepath.Join(t.TempDir(), "opaque")
		require.NoError(t, os.WriteFile(path, data, 0600))
		f, err := os.Open(path)
		require.NoError(t, err)
		defer f.Close()
		res := probeBuiltinContent(t.Context(), f, true)
		defer func() { chunkpool.Put(res.buf) }()
		if wantErr == nil {
			require.NoError(t, res.err)
			require.Equal(t, want.Extension(), res.format.Extension())
		} else {
			require.ErrorIs(t, wantErr, archives.NoMatch)
			require.ErrorIs(t, res.err, archives.NoMatch)
		}
		// Verify full stream contents are intact whether rewound for archive or read via preloaded buffer.
		r, err := rewindForArchive(f, &res, true)
		require.NoError(t, err)
		raw, err := io.ReadAll(r)
		require.NoError(t, err)
		require.Equal(t, data, raw)
	}
	for _, size := range []int{0, 512, stream.BufferSize - 1, stream.BufferSize, stream.BufferSize + 1} {
		check(t, bytes.Repeat([]byte("x"), size))
	}
	check(t, archive.Bytes())
	for _, name := range []string{"files.zip", "files.7z"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "archives", name))
		require.NoError(t, err)
		check(t, data)
	}
	check(t, []byte("Rar!\x1a\x07\x01\x00"))
	for _, codec := range []archives.Compression{
		archives.Gz{}, archives.Zlib{}, archives.Bz2{}, archives.Xz{},
		archives.Lz4{}, archives.Lzip{}, archives.MinLZ{}, archives.Sz{}, archives.Zstd{},
	} {
		t.Run(codec.Extension(), func(t *testing.T) {
			var out bytes.Buffer
			w, err := codec.OpenWriter(&out)
			require.NoError(t, err)
			_, err = w.Write(archive.Bytes())
			require.NoError(t, err)
			require.NoError(t, w.Close())
			check(t, out.Bytes())
		})
	}
}

// A ZIP with a prepended stub is identified by name. Extraction needs the
// original end-of-file offset after the worker has read ahead.
func TestBuiltinArchiveProbePrefixedZIP(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("member.txt")
	require.NoError(t, err)
	_, err = io.WriteString(w, "contents")
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	path := filepath.Join(t.TempDir(), "package.zip")
	require.NoError(t, os.WriteFile(path, append(bytes.Repeat([]byte("#"), stream.BufferSize+1), buf.Bytes()...), 0600))
	files := Files{Path: path, MaxArchiveDepth: 1, BuiltinArchiveFormats: true}
	var fragments []string
	require.NoError(t, files.Fragments(t.Context(), func(f sources.Fragment, err error) error {
		fragments = append(fragments, f.Raw)
		return err
	}))
	require.Equal(t, []string{"contents"}, fragments)
}

func TestBuiltinArchiveProbeBrotliRequiresExtension(t *testing.T) {
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	body := []byte("BROTLI_MEMBER_SECRET\n")
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "member.txt", Mode: 0o600, Size: int64(len(body))}))
	_, err := tw.Write(body)
	require.NoError(t, err)
	require.NoError(t, tw.Close())

	var compressed bytes.Buffer
	w, err := (archives.Brotli{}).OpenWriter(&compressed)
	require.NoError(t, err)
	_, err = w.Write(archive.Bytes())
	require.NoError(t, err)
	require.NoError(t, w.Close())

	// Named with .br: extracted even without .tar in the filename.
	namedPath := filepath.Join(t.TempDir(), "opaque.br")
	require.NoError(t, os.WriteFile(namedPath, compressed.Bytes(), 0o600))
	var got []string
	files := Files{Path: namedPath, MaxArchiveDepth: 2, BuiltinArchiveFormats: true}
	require.NoError(t, files.Fragments(t.Context(), func(f sources.Fragment, err error) error {
		require.NoError(t, err)
		got = append(got, f.Raw)
		return nil
	}))
	require.Equal(t, []string{string(body)}, got)
}

func TestIsValidZlibHeaderMatchesArchives(t *testing.T) {
	var buf [2]byte
	var r bytes.Reader
	for b0 := range 256 {
		for b1 := range 256 {
			buf[0], buf[1] = byte(b0), byte(b1)
			r.Reset(buf[:])
			mr, err := (archives.Zlib{}).Match(t.Context(), "", &r)
			require.NoError(t, err)
			require.Equal(t, mr.ByStream, isValidZlibHeader(byte(b0), byte(b1)), "header %02x%02x", b0, b1)
		}
	}
}

func TestHasBuiltinArchiveNameMatchesArchives(t *testing.T) {
	cases := []string{
		"", "file", "file.go", "README.md", "dir/file.txt", "tar.txt", "a/b.tar/plain.txt",
		"archive.zip", "ARCHIVE.ZIP", "archive.tar", ".tar", "foo.tar.gz", "foo.tar.gz.sha256",
		"foo.TAR.bak", "foo.gz", "foo.xz", "foo.lz", "foo.mz", "foo.sz", "foo.s2", "foo.br",
		"foo.zz", "foo.7z", "foo.rar", "foo.bz2", "foo.lz4", "foo.zst", "foo.jar", "foo.gem",
	}
	for _, name := range cases {
		_, _, err := archives.Identify(t.Context(), name, nil)
		want := err == nil
		require.Equal(t, want, hasBuiltinArchiveName(name), "name=%q", name)
	}
}

func TestMaybeBuiltinArchive(t *testing.T) {
	require.False(t, MaybeBuiltinArchive("image.dat", "\x89PNG\r\n\x1a\n"+strings.Repeat("x", 1024)))
	require.False(t, MaybeBuiltinArchive("doc.bin", "%PDF-1.7\n"+strings.Repeat("x", 1024)))
	require.True(t, MaybeBuiltinArchive("bundle.jar", "PK\x03\x04rest"))
	require.True(t, MaybeBuiltinArchive("bundle.zip", "not a zip"))
	require.True(t, MaybeBuiltinArchive("bundle.tgz", "not a tgz"))
	require.True(t, MaybeBuiltinArchive("opaque", "\x1f\x8b\x08\x00"))
}
