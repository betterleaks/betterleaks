//nolint:exhaustruct // Test fixtures specify only the fields relevant to each scenario.
package gogit

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1" //nolint:gosec // Git SHA-1 pack trailer for test fixture.
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/betterleaks/betterleaks/v2/internal/gitfs"
	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/betterleaks/betterleaks/v2/internal/gitpack"
	format "github.com/go-git/go-git/v5/plumbing/format/config"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/semaphore"
)

type packBytes struct{ *bytes.Reader }

func (packBytes) Close() error { return nil }

// packEntry is one inflated pack record. Deltas name their base by offset
// (OFS) or by object ID (REF).
type packEntry struct {
	kind       gitobj.ObjectType
	baseOffset int64
	baseID     gitobj.Hash
	raw        string
}

// inflate reads the record at offset. A delta's instructions are inflated only
// when deltas is set; otherwise its header is enough to find the base.
func (s *objectStorage) inflate(p *objectPack, offset int64, deltas bool) (packEntry, error) {
	var e packEntry
	if offset < 12 || offset >= p.end {
		return e, errors.New("git pack offset out of bounds")
	}
	inflater := packInflaters.Get().(*packInflater)
	defer func() {
		inflater.reset()
		packInflaters.Put(inflater)
	}()
	header, err := inflater.readHeader(p, offset, s.limit)
	if errors.Is(err, gitpack.ErrLimit) {
		return e, limitf("%s", err)
	}
	if err != nil {
		return e, err
	}
	e.kind, e.baseOffset, e.baseID = header.Type, header.BaseOffset, header.BaseID
	if e.kind.IsDelta() && !deltas {
		return e, nil
	}
	e.raw, err = inflater.inflateReader(s.ctx, p, int(header.Size))
	return e, err
}

func TestPackedObjectBounds(t *testing.T) {
	var compressed bytes.Buffer
	z := zlib.NewWriter(&compressed)
	_, err := z.Write([]byte("abc"))
	require.NoError(t, err)
	require.NoError(t, z.Close())
	good := append([]byte{0x33}, compressed.Bytes()...)
	badChecksum := bytes.Clone(good)
	badChecksum[len(badChecksum)-1] ^= 1
	for _, tc := range []struct {
		name  string
		data  []byte
		valid bool
	}{
		{"valid", good, true},
		{"invalid-type", []byte{0x50}, false},
		{"truncated-header", []byte{0xb0}, false},
		{"overflow", append([]byte{0xb0}, bytes.Repeat([]byte{0xff}, 10)...), false},
		{"invalid-zlib", []byte{0x33, 0, 0}, false},
		{"bad-zlib-checksum", badChecksum, false},
		{"truncated-zlib", good[:len(good)-1], false},
		{"overrun", append([]byte{0x32}, compressed.Bytes()...), false},
		{"short-result", append([]byte{0x34}, compressed.Bytes()...), false},
		{"zero-delta-offset", []byte{0x60, 0}, false},
		{"delta-offset-before-header", []byte{0x60, 1}, false},
		{"truncated-reference", []byte{0x70, 1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := append(make([]byte, 12), tc.data...)
			p := &objectPack{file: packBytes{bytes.NewReader(data)}, end: int64(len(data)), hashSize: 20}
			s := &objectStorage{ctx: t.Context(), limit: 1024}
			e, err := s.inflate(p, 12, true)
			if !tc.valid {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, gitobj.BlobObject, e.kind)
			require.Equal(t, "abc", e.raw)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			s.ctx = ctx
			_, err = s.inflate(p, 12, true)
			require.ErrorIs(t, err, context.Canceled)
		})
	}
}

func FuzzPackedObject(f *testing.F) {
	f.Add([]byte{0xb0, 0xff, 0xff})
	f.Add([]byte{0x60, 0})
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 65536 {
			t.Skip()
		}
		data := append(make([]byte, 12), input...)
		p := &objectPack{file: packBytes{bytes.NewReader(data)}, end: int64(len(data)), hashSize: 20}
		s := &objectStorage{ctx: t.Context(), limit: 65536}
		e, err := s.inflate(p, 12, true)
		if err == nil {
			require.LessOrEqual(t, len(e.raw), 65536)
		}
	})
}

func TestPackedObjects(t *testing.T) {
	// Import the same history in one Git process per case. Starting Git for
	// every add and commit is particularly expensive on Windows.
	var history bytes.Buffer
	// Shared binary content exercises delta checkpoint selection under the
	// fixture's 1 MiB cache budget.
	padding := strings.Repeat("\x00π\t\xff", 64<<10)
	for revision := range 20 {
		var content strings.Builder
		content.WriteString(padding)
		for line := range 1000 {
			value := 0
			if line%37 == 0 {
				value = revision
			}
			fmt.Fprintf(&content, "line %04d with some shared content %d\n", line, value)
		}
		fmt.Fprintf(&history, "commit refs/heads/main\ncommitter Pack Test <pack@example.test> %d +0000\ndata <<END\n%d\nEND\n", 1700000000+revision, revision)
		fmt.Fprintf(&history, "M 100644 inline data\ndata %d\n%s\n", content.Len(), content.String())
	}
	for _, objectFormat := range []format.ObjectFormat{format.SHA1, format.SHA256} {
		for _, offsets := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/offsets=%v", objectFormat, offsets), func(t *testing.T) {
				repo := t.TempDir()
				gitFixture(t, repo, "init", "-q", "-b", "main", "--object-format="+string(objectFormat))
				gitInput(t, repo, history.Bytes(), "fast-import", "--quiet")
				gitFixture(t, repo, "-c", "pack.writeReverseIndex=true", "-c", fmt.Sprintf("repack.useDeltaBaseOffset=%t", offsets),
					"repack", "-adf", "--window=20", "--depth=20")
				r, cleanup, err := (&Source{RepoPath: repo, CacheMiB: 1}).open(t.Context())
				require.NoError(t, err)
				defer cleanup()
				store := r.Storer.(*objectStorage)
				require.Len(t, store.packs, 1)
				p := store.packs[0]
				iter, err := p.index.Entries()
				require.NoError(t, err)
				defer iter.Close()
				count, deltas := 0, 0
				for {
					e, err := iter.Next()
					if err == io.EOF {
						break
					}
					require.NoError(t, err)
					entry, err := store.inflate(p, int64(e.Offset), true)
					require.NoError(t, err)
					if entry.kind.IsDelta() {
						deltas++
						want := gitobj.REFDeltaObject
						if offsets {
							want = gitobj.OFSDeltaObject
						}
						require.Equal(t, want, entry.kind)
					}
					store.objects.Clear() // Exercise reconstruction, not an earlier cache hit.
					kind, err := store.ObjectType(e.Hash)
					require.NoError(t, err)
					o, err := store.read(e.Hash)
					require.NoError(t, err)
					require.Equal(t, o.Type(), kind)
					h := gitobj.NewHasher(objectFormat, o.Type(), o.Size())
					h.Write([]byte(o.raw))
					require.Equal(t, e.Hash, h.Sum())
					count++
				}
				require.Equal(t, 60, count)
				require.Greater(t, deltas, 10)
			})
		}
	}
}

func TestPackWithoutReverseIndex(t *testing.T) {
	repo := newHistory(t)
	gitFixture(t, repo, "-c", "pack.writeReverseIndex=false", "repack", "-ad")
	r, cleanup, err := (&Source{RepoPath: repo}).open(t.Context())
	require.NoError(t, err)
	require.Len(t, r.Storer.(*objectStorage).packs, 1, "packs without .rev use a compact reverse permutation")
	cleanup()
	t.Setenv("PATH", t.TempDir())
	fs := collect(t, &Source{RepoPath: repo})
	require.Equal(t, "file.txt:2", textOccurrences(fs)["TOKEN_CHANGED\n"])
}

func TestApplyDelta(t *testing.T) {
	for _, tc := range []struct {
		name, base, delta, want string
	}{
		{"copy-and-literal", "abc", "\x03\x04\x90\x03\x01d", "abcd"},
		{"empty-base", "", "\x00\x03\x03abc", "abc"},
		{"empty-result", "abc", "\x03\x00", ""},
		{"offset", "abcdef", "\x06\x03\x91\x02\x03", "cde"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := gitpack.ApplyDelta(t.Context(), tc.base, tc.delta, 1<<20)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
	base := strings.Repeat("x", 65536)
	header := binary.AppendUvarint(nil, uint64(len(base)))
	header = binary.AppendUvarint(header, uint64(len(base)))
	header = append(header, 0x80)
	got, err := gitpack.ApplyDelta(t.Context(), base, string(header), 1<<20)
	require.NoError(t, err)
	require.Equal(t, base, got)
	for _, delta := range []string{
		"", "\x80", "\x03", "\x04\x00", "\x03\x04\x04abc",
		"\x03\x01\x00", "\x03\x01\x01x\x01y", "\x03\x03\x91\x02\x03",
		"\x03\x03\x90", "\x03\x04\x90\x03", "\x03\x00\x00",
		"\x03" + strings.Repeat("\xff", 10),
	} {
		_, err := gitpack.ApplyDelta(t.Context(), "abc", delta, 1<<20)
		require.Error(t, err, "%x", delta)
	}
	_, err = gitpack.ApplyDelta(t.Context(), "abc", "\x03\x04\x90\x03\x01d", 3)
	require.ErrorContains(t, err, "limit")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = gitpack.ApplyDelta(ctx, "abc", "\x03\x03\x90\x03", 10)
	require.ErrorIs(t, err, context.Canceled)
}

func FuzzApplyDelta(f *testing.F) {
	f.Add("abc", "\x03\x04\x90\x03\x01d")
	f.Add("abcdef", "\x06\x03\x91\x02\x03")
	f.Add("abc", "\x03\x00")
	f.Fuzz(func(t *testing.T, base, delta string) {
		if len(base) == 0 || len(base) > 65536 || len(delta) > 65536 {
			t.Skip()
		}
		// Keep the reference decoder's allocation bounded too.
		_, n := binary.Uvarint([]byte(delta))
		if n <= 0 {
			return
		}
		size, n := binary.Uvarint([]byte(delta[n:]))
		if n <= 0 || size > 1<<20 {
			return
		}
		want, wantErr := packfile.PatchDelta([]byte(base), []byte(delta))
		got, err := gitpack.ApplyDelta(t.Context(), base, delta, 1<<20)
		if wantErr != nil {
			require.Error(t, err)
			return
		}
		require.NoError(t, err)
		require.Equal(t, string(want), got)
	})
}

func TestEarlyBinaryBlobSkipAndArchiveParity(t *testing.T) {
	repo := t.TempDir()
	gitFixture(t, repo, "init", "-q", "-b", "main")
	gitFixture(t, repo, "config", "user.name", "Binary Test")
	gitFixture(t, repo, "config", "user.email", "binary@example.test")

	// Commit 1: >1 MiB binary non-archive blob + >64 KiB binary archive with a secret.
	binBase := append([]byte("\x7fELF\x00binary-header"), bytes.Repeat([]byte("A"), 1<<20+8192)...)
	require.NoError(t, os.WriteFile(filepath.Join(repo, "app.bin"), binBase, 0600))

	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	w, err := zw.Create("pad.txt")
	require.NoError(t, err)
	_, err = w.Write([]byte("SECRET_IN_PACKED_ZIP\n"))
	require.NoError(t, err)
	// Write a >64 KiB zip entry stored uncompressed so the packed zip blob is >64 KiB.
	fh := &zip.FileHeader{Name: "big.txt", Method: zip.Store}
	w2, err := zw.CreateHeader(fh)
	require.NoError(t, err)
	_, err = w2.Write(bytes.Repeat([]byte("p"), 80<<10))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	require.NoError(t, os.WriteFile(filepath.Join(repo, "bundle.zip"), archive.Bytes(), 0600))

	gitFixture(t, repo, "add", ".")
	gitFixture(t, repo, "commit", "-qm", "add binary and archive")

	// Commit 2: small modification to app.bin so Git packs one version as a >1 MiB delta.
	binNext := bytes.Clone(binBase)
	copy(binNext[len(binNext)-16:], "UPDATED_TRAILING")
	require.NoError(t, os.WriteFile(filepath.Join(repo, "app.bin"), binNext, 0600))
	gitFixture(t, repo, "add", "app.bin")
	gitFixture(t, repo, "commit", "-qm", "delta binary")

	// Commit 3: replace app.bin header NUL byte with text so a deltified binary base
	// transitioning to a text blob must NOT be falsely skipped.
	textConverted := bytes.Clone(binNext)
	copy(textConverted[:20], "TEXT_SECRET_DELTA___")
	require.NoError(t, os.WriteFile(filepath.Join(repo, "app.bin"), textConverted, 0600))
	gitFixture(t, repo, "add", "app.bin")
	gitFixture(t, repo, "commit", "-qm", "binary to text delta")

	gitFixture(t, repo, "repack", "-adf", "--window=10", "--depth=10")

	fs := collect(t, &Source{
		RepoPath:              repo,
		MaxArchiveDepth:       2,
		BuiltinArchiveFormats: true,
	})
	var foundZipSecret, foundConvertedText bool
	for _, f := range fs {
		if strings.Contains(f.Raw, "SECRET_IN_PACKED_ZIP") {
			foundZipSecret = true
		}
		if strings.Contains(f.Raw, "TEXT_SECRET_DELTA___") {
			foundConvertedText = true
		}
		require.NotContains(t, f.Raw, "\x7fELF\x00binary-header", "binary non-archive blob should be skipped")
	}
	require.True(t, foundZipSecret, "large packed binary archive must still be extracted")
	require.True(t, foundConvertedText, "delta converting binary base to text must still be scanned")
}

func TestPackWindowsIntegration(t *testing.T) {
	// Build a packfile larger than 8 * 4 KiB = 32 KiB with incompressible >64 KiB
	// text/binary blobs and delta chains so PackWindows hits, evictions,
	// cross-window headers/bodies, and >64 KiB bypass are all exercised.
	var history bytes.Buffer
	makePseudo := func(seed uint64, size int, binaryHeader string) string {
		buf := make([]byte, size)
		copy(buf, binaryHeader)
		x := seed
		for i := len(binaryHeader); i < size; i++ {
			x ^= x << 13
			x ^= x >> 7
			x ^= x << 17
			if i%80 == 79 {
				buf[i] = '\n'
			} else {
				buf[i] = byte('!' + x%90)
			}
		}
		return string(buf)
	}
	bigText := makePseudo(0x123456789abcdef1, 80<<10, "BIG_TEXT_HEADER\n")
	bigBin := makePseudo(0xfedcba9876543211, 80<<10, "\x7fELF\x00BIN_HEADER\n")
	fmt.Fprintf(&history, "commit refs/heads/main\ncommitter Win Test <win@example.test> 1700000000 +0000\ndata <<END\nbase\nEND\n")
	fmt.Fprintf(&history, "M 100644 inline big.txt\ndata %d\n%s\n", len(bigText), bigText)
	fmt.Fprintf(&history, "M 100644 inline big.bin\ndata %d\n%s\n", len(bigBin), bigBin)
	for rev := range 24 {
		small := makePseudo(uint64(rev+1)*0x9e3779b97f4a7c15, 2500, fmt.Sprintf("REV_%02d\n", rev))
		delta := bigText[:len(bigText)-32] + fmt.Sprintf("DELTA_TAIL_%02d___________________", rev)
		fmt.Fprintf(&history, "commit refs/heads/main\ncommitter Win Test <win@example.test> %d +0000\ndata <<END\nrev %d\nEND\n", 1700000001+rev, rev)
		fmt.Fprintf(&history, "M 100644 inline small_%02d.txt\ndata %d\n%s\n", rev, len(small), small)
		fmt.Fprintf(&history, "M 100644 inline big.txt\ndata %d\n%s\n", len(delta), delta)
	}

	repo := t.TempDir()
	gitFixture(t, repo, "init", "-q", "-b", "main")
	gitInput(t, repo, history.Bytes(), "fast-import", "--quiet")
	gitFixture(t, repo, "-c", "pack.writeReverseIndex=true", "repack", "-adf", "--window=10", "--depth=10")

	r, cleanup, err := (&Source{RepoPath: repo, CacheMiB: 1}).open(t.Context())
	require.NoError(t, err)
	defer cleanup()
	store := r.Storer.(*objectStorage)
	require.Len(t, store.packs, 1)
	p := store.packs[0]
	require.Greater(t, p.end, int64(8*(4<<10)), "pack must span more than 8 4 KiB windows to force evictions")

	p.data = nil
	p.windows = gitfs.NewPackWindows(p.file, p.end, 4<<10, 8)
	if runtime.GOOS != "windows" {
		require.NotNil(t, p.windows)
	}

	// Read every object (and repeat in reverse) to exercise hits, evictions,
	// cross-window headers/bodies, and >64 KiB bypass mode.
	iter, err := p.index.Entries()
	require.NoError(t, err)
	var ids []gitobj.Hash
	for {
		e, err := iter.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		ids = append(ids, e.Hash)
	}
	require.NoError(t, iter.Close())
	require.NotEmpty(t, ids)

	var bigBinID, bigTextID gitobj.Hash
	for _, id := range ids {
		store.objects.Clear()
		kind, err := store.ObjectType(id)
		require.NoError(t, err)
		o, err := store.read(id)
		require.NoError(t, err)
		require.Equal(t, o.Type(), kind)
		h := gitobj.NewHasher(format.SHA1, o.Type(), o.Size())
		h.Write([]byte(o.raw))
		require.Equal(t, id, h.Sum())
		if o.raw == bigBin {
			bigBinID = id
		}
		if o.raw == bigText {
			bigTextID = id
		}
	}
	require.False(t, bigBinID.IsZero())
	require.False(t, bigTextID.IsZero())

	// Reverse pass exercises repeated hits and evictions across the 8-window cache.
	for i := len(ids) - 1; i >= 0; i-- {
		store.objects.Clear()
		o, err := store.read(ids[i])
		require.NoError(t, err)
		h := gitobj.NewHasher(format.SHA1, o.Type(), o.Size())
		h.Write([]byte(o.raw))
		require.Equal(t, ids[i], h.Sum())
	}

	// Exercise >64 KiB undeltified sniff + bypass (both skipped binary and kept text).
	store.objects.Clear()
	_, err = store.readWithOptions(bigBinID, true, binarySkipPolicy{path: "big.bin", maxBlobBytes: 1 << 20, enabled: true})
	require.ErrorIs(t, err, errSkippedBinary)

	store.objects.Clear()
	o, err := store.readWithOptions(bigTextID, true, binarySkipPolicy{path: "big.txt", maxBlobBytes: 1 << 20, enabled: true})
	require.NoError(t, err)
	require.Equal(t, bigText, o.raw)

	// Closing PackWindows explicitly verifies zero leaked window pins.
	require.NoError(t, p.windows.Close())
	p.windows = nil
}

// Verify that small bases expanding through tiny repeated-copy deltas still
// acquire largeSem based on the reconstructed target size (for both final and
// intermediate links) and still trigger binary/maxBlobBytes checks before gating.
func TestDeltaTargetGatingAndSniffing(t *testing.T) {
	encodeObjHeader := func(kind byte, size int) []byte {
		var out []byte
		b := (kind << 4) | byte(size&0x0f)
		size >>= 4
		for size > 0 {
			out = append(out, b|0x80)
			b = byte(size & 0x7f)
			size >>= 7
		}
		return append(out, b)
	}
	encodeOfsDist := func(dist int64) []byte {
		var rev []byte
		rev = append(rev, byte(dist&0x7f))
		for dist >>= 7; dist > 0; dist >>= 7 {
			dist--
			rev = append(rev, byte(dist&0x7f)|0x80)
		}
		for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
			rev[i], rev[j] = rev[j], rev[i]
		}
		return rev
	}
	zlibCompress := func(raw []byte) []byte {
		var buf bytes.Buffer
		w := zlib.NewWriter(&buf)
		_, err := w.Write(raw)
		require.NoError(t, err)
		require.NoError(t, w.Close())
		return buf.Bytes()
	}
	repeatCopyDelta := func(baseSize, copySize, count int) []byte {
		delta := binary.AppendUvarint(nil, uint64(baseSize))
		delta = binary.AppendUvarint(delta, uint64(copySize*count))
		// Copy from offset 0 with 2-byte size (0x80 | 0x10 | 0x20).
		for range count {
			delta = append(delta, 0xb0, byte(copySize), byte(copySize>>8))
		}
		return delta
	}

	const chunk = 16 << 10
	baseText := bytes.Repeat([]byte("A"), chunk)
	baseBin := append([]byte{0x7f, 'E', 'L', 'F', 0x00}, bytes.Repeat([]byte("B"), chunk-5)...)
	gateCopies := int(largeObjectGateBytes) / chunk
	midDelta := repeatCopyDelta(chunk, chunk, gateCopies)               // 16 KiB -> 4 MiB
	leafSmallDelta := repeatCopyDelta(int(largeObjectGateBytes), 64, 1) // 4 MiB -> 64 B
	bigBinDelta := repeatCopyDelta(chunk, chunk, gateCopies)            // 16 KiB -> 4 MiB binary

	var pack bytes.Buffer
	pack.WriteString("PACK")
	pack.Write([]byte{0, 0, 0, 2}) // version 2
	pack.Write([]byte{0, 0, 0, 5}) // 5 objects

	baseTextOff := int64(pack.Len())
	pack.Write(encodeObjHeader(3, len(baseText)))
	pack.Write(zlibCompress(baseText))

	baseBinOff := int64(pack.Len())
	pack.Write(encodeObjHeader(3, len(baseBin)))
	pack.Write(zlibCompress(baseBin))

	midOff := int64(pack.Len())
	pack.Write(encodeObjHeader(6, len(midDelta)))
	pack.Write(encodeOfsDist(midOff - baseTextOff))
	pack.Write(zlibCompress(midDelta))

	leafSmallOff := int64(pack.Len())
	pack.Write(encodeObjHeader(6, len(leafSmallDelta)))
	pack.Write(encodeOfsDist(leafSmallOff - midOff))
	pack.Write(zlibCompress(leafSmallDelta))

	bigBinOff := int64(pack.Len())
	pack.Write(encodeObjHeader(6, len(bigBinDelta)))
	pack.Write(encodeOfsDist(bigBinOff - baseBinOff))
	pack.Write(zlibCompress(bigBinDelta))

	sum := sha1.Sum(pack.Bytes()) //nolint:gosec // Git SHA-1 packfile trailer.
	pack.Write(sum[:])

	dir := t.TempDir()
	packPath := filepath.Join(dir, "pack-test.pack")
	require.NoError(t, os.WriteFile(packPath, pack.Bytes(), 0600))
	gitFixture(t, dir, "index-pack", packPath)

	idxFile, err := os.Open(filepath.Join(dir, "pack-test.idx"))
	require.NoError(t, err)
	defer idxFile.Close()
	idx, err := gitobj.OpenIndex(t.Context(), idxFile, nil, gitobj.NewHash(fmt.Sprintf("%x", sum)))
	require.NoError(t, err)
	defer idx.Close()

	hashBlob := func(raw []byte) gitobj.Hash {
		h := gitobj.NewHasher(format.SHA1, gitobj.BlobObject, int64(len(raw)))
		_, _ = h.Write(raw)
		return h.Sum()
	}
	midID := hashBlob(bytes.Repeat(baseText, gateCopies))
	leafSmallID := hashBlob(baseText[:64])
	bigBinID := hashBlob(bytes.Repeat(baseBin, gateCopies))

	p := &objectPack{
		index:    idx,
		file:     packBytes{bytes.NewReader(pack.Bytes())},
		end:      int64(pack.Len() - 20),
		hashSize: 20,
	}
	store := &objectStorage{
		ctx:      t.Context(),
		objects:  newObjectCache(8 << 20),
		limit:    16 << 20,
		largeSem: semaphore.NewWeighted(2),
		packs:    []*objectPack{p},
	}

	// Hold all largeSem weight so any gated reconstruction blocks until deadline.
	require.NoError(t, store.largeSem.Acquire(t.Context(), 2))

	// 1. Final 4 MiB target from 16 KiB base + tiny delta must wait on largeSem.
	ctx1, cancel1 := context.WithTimeout(t.Context(), 30*time.Millisecond)
	store.ctx = ctx1
	_, err = store.readPacked(p, midOff, midID, false, binarySkipPolicy{})
	cancel1()
	require.ErrorIs(t, err, context.DeadlineExceeded)

	// 2. Intermediate 4 MiB target beneath a 64-byte leaf must also wait on largeSem.
	store.objects.Clear()
	ctx2, cancel2 := context.WithTimeout(t.Context(), 30*time.Millisecond)
	store.ctx = ctx2
	_, err = store.readPacked(p, leafSmallOff, leafSmallID, false, binarySkipPolicy{})
	cancel2()
	require.ErrorIs(t, err, context.DeadlineExceeded)

	// 3. Small binary base expanding to 4 MiB binary must sniff and skip BEFORE gating.
	store.objects.Clear()
	store.ctx = t.Context()
	_, err = store.readPacked(p, bigBinOff, bigBinID, false, binarySkipPolicy{
		path: "gen.bin", maxBlobBytes: 8 << 20, enabled: true,
	})
	require.ErrorIs(t, err, errSkippedBinary)

	// 4. Target exceeding maxBlobBytes must fail BEFORE gating or allocating.
	store.objects.Clear()
	_, err = store.readPacked(p, bigBinOff, bigBinID, false, binarySkipPolicy{
		path: "gen.bin", maxBlobBytes: 2 << 20, enabled: true,
	})
	require.True(t, isLimit(err), "expected limit error, got %v", err)

	// Release largeSem and verify both gated objects reconstruct cleanly.
	store.largeSem.Release(2)
	store.objects.Clear()
	gotMid, err := store.readPacked(p, midOff, midID, false, binarySkipPolicy{})
	require.NoError(t, err)
	require.Len(t, gotMid.raw, int(largeObjectGateBytes))

	store.objects.Clear()
	gotLeaf, err := store.readPacked(p, leafSmallOff, leafSmallID, false, binarySkipPolicy{})
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("A", 64), gotLeaf.raw)
}
