package gitobj

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type testIndexFile struct{ *bytes.Reader }

func (testIndexFile) Close() error     { return nil }
func indexFile(b []byte) testIndexFile { return testIndexFile{bytes.NewReader(b)} }

func fixtureIndex(format ObjectFormat) ([]byte, Hash, []Hash, []int64) {
	var idx []byte
	var ids []Hash
	pack := NewHash(strings.Repeat("c", FromObjectFormat(format).Size()*2))
	for _, prefix := range []string{"01", "01", "80", "ff"} {
		id := pack
		id.data[0] = NewHash(prefix + strings.Repeat("0", pack.Size()*2-2)).data[0]
		id.data[1] = byte(len(ids))
		ids = append(ids, id)
	}
	offsets := []int64{100, 12, 1 << 33, 55}
	idx = []byte{255, 't', 'O', 'c', 0, 0, 0, 2}
	for b := range 256 {
		n := uint32(0)
		for _, id := range ids {
			if int(id.data[0]) <= b {
				n++
			}
		}
		idx = binary.BigEndian.AppendUint32(idx, n)
	}
	for _, id := range ids {
		idx = append(idx, id.Bytes()...)
	}
	for range ids {
		idx = binary.BigEndian.AppendUint32(idx, 0)
	}
	for _, off := range offsets {
		if off > 0x7fffffff {
			idx = binary.BigEndian.AppendUint32(idx, 0x80000000)
		} else {
			idx = binary.BigEndian.AppendUint32(idx, uint32(off))
		}
	}
	idx = binary.BigEndian.AppendUint64(idx, 1<<33)
	idx = append(idx, pack.Bytes()...)
	idx = append(idx, make([]byte, pack.Size())...)
	return idx, pack, ids, offsets
}

func TestLazyIndex(t *testing.T) {
	for _, format := range []ObjectFormat{SHA1, SHA256} {
		idx, pack, ids, offsets := fixtureIndex(format)
		i, err := OpenIndex(t.Context(), indexFile(idx), pack)
		require.NoError(t, err)
		defer i.Close()
		for n, id := range ids {
			off, err := i.FindOffset(id)
			require.NoError(t, err)
			require.Equal(t, offsets[n], off)
		}
		for _, tc := range []struct {
			prefix string
			want   []Hash
		}{
			{"0", ids[:2]}, {"01", ids[:2]}, {"010", ids[:2]},
			{"0100", ids[:1]}, {"0101", ids[1:2]}, {"0102", nil},
			{"8", ids[2:3]}, {"f", ids[3:]}, {"FF", ids[3:]},
			{ids[0].String(), ids[:1]}, {"7", nil},
		} {
			var matches []Hash
			err := i.ForEachHashWithPrefix(tc.prefix, func(id Hash) bool {
				matches = append(matches, id)
				return true
			})
			require.NoError(t, err)
			require.Equal(t, tc.want, matches, tc.prefix)
		}
		for _, prefix := range []string{"", "z", "0z", strings.Repeat("1", pack.Size()*2+1)} {
			require.Error(t, i.ForEachHashWithPrefix(prefix, func(Hash) bool { return true }))
		}
		_, err = i.FindOffset(NewHash(strings.Repeat("f", pack.Size()*2)))
		require.ErrorIs(t, err, ErrObjectNotFound)
		iter, err := i.Entries()
		require.NoError(t, err)
		for n := range ids {
			entry, err := iter.Next()
			require.NoError(t, err)
			require.Equal(t, ids[n], entry.Hash)
			require.Equal(t, uint64(offsets[n]), entry.Offset)
		}
		_, err = iter.Next()
		require.ErrorIs(t, err, io.EOF)
	}
}

type countedIndexFile struct {
	testIndexFile
	reads int
}

func (f *countedIndexFile) ReadAt(p []byte, off int64) (int, error) {
	f.reads++
	return f.testIndexFile.ReadAt(p, off)
}

// A million sorted IDs, evenly distributed over all fanout buckets.
// Only the header and requested IDs need to be read.
func largePrefixIndex() ([]byte, Hash) {
	const count = 1 << 20
	pack := NewHash(strings.Repeat("c", 40))
	data := make([]byte, 1032+count*28+40)
	copy(data, []byte{255, 't', 'O', 'c', 0, 0, 0, 2})
	for n := range 256 {
		binary.BigEndian.PutUint32(data[8+n*4:], uint32(n+1)*(count/256))
	}
	for n := range count {
		binary.BigEndian.PutUint32(data[1032+n*20:], uint32(n)<<12)
	}
	copy(data[len(data)-40:], pack.Bytes())
	return data, pack
}

func TestIndexPrefixStopsEarly(t *testing.T) {
	data, pack := largePrefixIndex()
	file := &countedIndexFile{testIndexFile: indexFile(data), reads: 0}
	idx, err := OpenIndex(t.Context(), file, pack)
	require.NoError(t, err)
	defer idx.Close()
	for _, prefix := range []string{"0", "a", "f", "abcd"} {
		file.reads = 0
		count := 0
		err := idx.ForEachHashWithPrefix(prefix, func(id Hash) bool {
			require.True(t, strings.HasPrefix(id.String(), prefix))
			count++
			return count < 2
		})
		require.NoError(t, err)
		require.Equal(t, 2, count)
		require.Less(t, file.reads, 32, "a broad revision prefix must not read the entire object table")
	}
}

func BenchmarkIndexShortPrefix(b *testing.B) {
	data, pack := largePrefixIndex()
	idx, err := OpenIndex(b.Context(), indexFile(data), pack)
	if err != nil {
		b.Fatal(err)
	}
	defer idx.Close()
	b.ReportAllocs()
	for b.Loop() {
		count := 0
		err := idx.ForEachHashWithPrefix("a", func(Hash) bool {
			count++
			return count < 2
		})
		if err != nil || count != 2 {
			b.Fatalf("prefix lookup returned %d matches: %v", count, err)
		}
	}
}

func TestIndexCorruption(t *testing.T) {
	idx, pack, _, _ := fixtureIndex(SHA1)
	targets := []string{
		"short-header", "version", "fanout", "count", "truncated", "pack-checksum",
	}
	for _, mapped := range []bool{false, true} {
		mode := "readat"
		if mapped {
			mode = "mapped"
		}
		for _, target := range targets {
			t.Run(mode+"/"+target, func(t *testing.T) {
				a := bytes.Clone(idx)
				switch target {
				case "short-header":
					a = a[:100]
				case "version":
					a[7] = 1
				case "fanout":
					binary.BigEndian.PutUint32(a[8:12], 3)
				case "count":
					binary.BigEndian.PutUint32(a[1028:1032], 0xffffffff)
				case "truncated":
					a = a[:len(a)-1]
				case "pack-checksum":
					a[len(a)-40] ^= 1
				}
				var idxArg ReadAtCloser = indexFile(a)
				if mapped {
					idxArg = newMappedIndexFile(a)
				}
				_, err := OpenIndex(t.Context(), idxArg, pack)
				require.Error(t, err)
			})
		}
	}
}

func FuzzIndex(f *testing.F) {
	a, _, _, _ := fixtureIndex(SHA1)
	f.Add(a)
	f.Fuzz(func(t *testing.T, idx []byte) {
		if len(idx) > 65536 {
			t.Skip()
		}
		pack := NewHash(strings.Repeat("c", 40))
		i, err := OpenIndex(t.Context(), indexFile(idx), pack)
		if err != nil {
			return
		}
		defer i.Close()
		_, _ = i.FindOffset(pack)
		_ = i.ForEachHashWithPrefix("0", func(Hash) bool { return true })
	})
}

func TestIndexCancellation(t *testing.T) {
	idx, pack, ids, _ := fixtureIndex(SHA1)
	ctx, cancel := context.WithCancel(t.Context())
	i, err := OpenIndex(ctx, indexFile(idx), pack)
	require.NoError(t, err)
	defer i.Close()
	cancel()
	_, err = i.FindOffset(ids[0])
	require.ErrorIs(t, err, context.Canceled)
	err = i.ForEachHashWithPrefix("01", func(Hash) bool { return true })
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, i.ForEachHashWithPrefix("0", func(Hash) bool { return true }), context.Canceled)
}

// sampledIndex builds a valid index of n objects. Every eighth hash repeats its
// predecessor's first eight bytes. Larger groups also share a sampled prefix,
// including the maximum uint64. Offsets beyond 2 GiB use the large-offset table.
func sampledIndex(t testing.TB, format ObjectFormat, n int, seed uint64) ([]byte, Hash, []Hash, []int64) {
	t.Helper()
	rng := rand.New(rand.NewPCG(seed, seed+1))
	pack := NewHash(strings.Repeat("c", FromObjectFormat(format).Size()*2))
	size := pack.Size()
	seen := map[string]bool{}
	var ids []Hash
	for len(ids) < n {
		id := pack
		for b := range size {
			id.data[b] = byte(rng.IntN(256))
		}
		switch len(ids) % 4 {
		case 0:
			binary.BigEndian.PutUint64(id.data[:8], 12345)
		case 1:
			binary.BigEndian.PutUint64(id.data[:8], ^uint64(0))
		}
		if len(ids)%8 == 7 {
			copy(id.data[:8], ids[len(ids)-1].data[:8])
		}
		if !seen[string(id.data[:size])] {
			seen[string(id.data[:size])] = true
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b Hash) int { return bytes.Compare(a.data[:size], b.data[:size]) })
	offsets := make([]int64, n)
	used := map[int64]bool{}
	for k := range offsets {
		for {
			off := int64(12 + rng.IntN(1<<20))
			if rng.IntN(4) == 0 {
				off += 3 << 30
			}
			if !used[off] {
				used[off], offsets[k] = true, off
				break
			}
		}
	}
	idx := []byte{255, 't', 'O', 'c', 0, 0, 0, 2}
	for b := range 256 {
		count := 0
		for _, id := range ids {
			if int(id.data[0]) <= b {
				count++
			}
		}
		idx = binary.BigEndian.AppendUint32(idx, uint32(count))
	}
	for _, id := range ids {
		idx = append(idx, id.Bytes()...)
	}
	for range ids {
		idx = binary.BigEndian.AppendUint32(idx, 0)
	}
	var large []int64
	for _, off := range offsets {
		if off > 0x7fffffff {
			idx = binary.BigEndian.AppendUint32(idx, 0x80000000|uint32(len(large)))
			large = append(large, off)
		} else {
			idx = binary.BigEndian.AppendUint32(idx, uint32(off))
		}
	}
	for _, off := range large {
		idx = binary.BigEndian.AppendUint64(idx, uint64(off))
	}
	idx = append(idx, pack.Bytes()...)
	idx = append(idx, make([]byte, size)...)
	return idx, pack, ids, offsets
}

func TestSparseIndexLookups(t *testing.T) {
	idx, pack, ids, offsets := sampledIndex(t, SHA1, 8192, 22)
	file := &countedIndexFile{testIndexFile: indexFile(idx), reads: 0}
	i, err := OpenIndex(t.Context(), file, pack)
	require.NoError(t, err)
	defer i.Close()
	file.reads = 0
	off, err := i.FindOffset(ids[0])
	require.NoError(t, err)
	require.Equal(t, offsets[0], off)
	require.Less(t, file.reads, 32, "sparse lookup should only probe the binary search path")
}

func TestSampledIndexLookups(t *testing.T) {
	for _, format := range []ObjectFormat{SHA1, SHA256} {
		for _, n := range []int{1, 15, 16, 17, 33, 1000} {
			idx, pack, ids, offsets := sampledIndex(t, format, n, uint64(n))
			i, err := OpenIndex(t.Context(), indexFile(idx), pack)
			require.NoError(t, err)
			for k, id := range ids {
				off, err := i.FindOffset(id)
				require.NoError(t, err)
				require.Equal(t, offsets[k], off)
				// Neighbors of a present hash are absent.
				next := id
				next.data[pack.Size()-1]++
				if !slices.ContainsFunc(ids, func(h Hash) bool { return h == next }) {
					_, err = i.FindOffset(next)
					require.ErrorIs(t, err, ErrObjectNotFound)
				}
			}
			require.NoError(t, i.Close())
		}
	}
}

type mappedIndexFile struct {
	countedIndexFile
	data []byte
}

func (f *mappedIndexFile) Bytes() []byte { return f.data }

func newMappedIndexFile(b []byte) *mappedIndexFile {
	return &mappedIndexFile{
		countedIndexFile: countedIndexFile{testIndexFile: indexFile(b), reads: 0},
		data:             b,
	}
}

func TestMappedIndexZeroReadAtAndAllocs(t *testing.T) {
	for _, format := range []ObjectFormat{SHA1, SHA256} {
		idxBytes, pack, ids, offsets := sampledIndex(t, format, 1000, 42)
		idxFile := newMappedIndexFile(idxBytes)
		i, err := OpenIndex(t.Context(), idxFile, pack)
		require.NoError(t, err)
		require.NotNil(t, i.idxData)
		require.Zero(t, idxFile.reads, "mapped OpenIndex must not call ReadAt")

		// Exercise both sparse (before sampling) and sampled lookups.
		for k, id := range ids {
			off, err := i.FindOffset(id)
			require.NoError(t, err)
			require.Equal(t, offsets[k], off)
		}
		_, err = i.FindOffset(NewHash(strings.Repeat("0", pack.Size()*2)))
		require.ErrorIs(t, err, ErrObjectNotFound)

		// Prefix search and iterator.
		prefix := ids[0].String()[:4]
		var prefixMatches int
		err = i.ForEachHashWithPrefix(prefix, func(id Hash) bool {
			require.True(t, strings.HasPrefix(id.String(), prefix))
			prefixMatches++
			return true
		})
		require.NoError(t, err)
		require.Positive(t, prefixMatches)

		oddPrefix := ids[0].String()[:3]
		var oddMatches int
		err = i.ForEachHashWithPrefix(oddPrefix, func(id Hash) bool {
			require.True(t, strings.HasPrefix(id.String(), oddPrefix))
			oddMatches++
			return oddMatches < 2
		})
		require.NoError(t, err)
		require.Positive(t, oddMatches)

		iter, err := i.Entries()
		require.NoError(t, err)
		for k := range 5 {
			entry, err := iter.Next()
			require.NoError(t, err)
			require.Equal(t, ids[k], entry.Hash)
			require.Equal(t, uint64(offsets[k]), entry.Offset)
		}

		// Verify zero ReadAt calls across all operations.
		require.Zero(t, idxFile.reads, "mapped index must not call ReadAt")

		// Verify zero allocations on hot lookup paths after warm-up (sampling built).
		targetID := ids[len(ids)/2]
		targetOff := offsets[len(offsets)/2]
		allocs := testing.AllocsPerRun(200, func() {
			off, err := i.FindOffset(targetID)
			if err != nil || off != targetOff {
				t.Fatalf("FindOffset failed: %d, %v", off, err)
			}
		})
		require.Zero(t, allocs, "mapped FindOffset must not allocate")

		allocs = testing.AllocsPerRun(200, func() {
			err := i.ForEachHashWithPrefix(prefix, func(Hash) bool { return false })
			if err != nil {
				t.Fatalf("ForEachHashWithPrefix failed: %v", err)
			}
		})
		require.Zero(t, allocs, "mapped ForEachHashWithPrefix (even prefix) must not allocate")

		// Verify Close clears idxData.
		require.NoError(t, i.Close())
		require.Nil(t, i.idxData)
	}
}

func TestMappedIndexNilBytesFallback(t *testing.T) {
	idxBytes, pack, ids, offsets := sampledIndex(t, SHA1, 64, 7)

	// Unmapped gitfs.File returns Bytes() == nil; verify ReadAt fallback works.
	nilMappedIdx := &mappedIndexFile{
		countedIndexFile: countedIndexFile{testIndexFile: indexFile(idxBytes), reads: 0},
		data:             nil,
	}
	i, err := OpenIndex(t.Context(), nilMappedIdx, pack)
	require.NoError(t, err)
	require.Nil(t, i.idxData)
	for k, id := range ids {
		off, err := i.FindOffset(id)
		require.NoError(t, err)
		require.Equal(t, offsets[k], off)
	}
	require.Positive(t, nilMappedIdx.reads)
	require.NoError(t, i.Close())

	// Out-of-bounds hash(n) and offset(n) match ReadAt path.
	mappedIdx := newMappedIndexFile(idxBytes)
	i, err = OpenIndex(t.Context(), mappedIdx, pack)
	require.NoError(t, err)
	_, err = i.hash(uint32(len(ids)))
	require.ErrorContains(t, err, "out of bounds")
	_, err = i.offset(uint32(len(ids)))
	require.ErrorContains(t, err, "out of bounds")
	require.NoError(t, i.Close())
}

func BenchmarkIndexLookups(b *testing.B) {
	idxBytes, pack, ids, _ := sampledIndex(b, SHA1, 4096, 123)
	for _, tc := range []struct {
		name   string
		mapped bool
	}{
		{"ReadAt", false},
		{"MappedBytes", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var idxArg ReadAtCloser
			if tc.mapped {
				idxArg = newMappedIndexFile(idxBytes)
			} else {
				idxArg = indexFile(idxBytes)
			}
			i, err := OpenIndex(b.Context(), idxArg, pack)
			if err != nil {
				b.Fatal(err)
			}
			defer i.Close()
			// Warm up sampling tables.
			for k := range 64 {
				if _, err := i.FindOffset(ids[k]); err != nil {
					b.Fatal(err)
				}
			}
			b.Run("FindOffset", func(b *testing.B) {
				b.ReportAllocs()
				k := 0
				for b.Loop() {
					if _, err := i.FindOffset(ids[k%len(ids)]); err != nil {
						b.Fatal(err)
					}
					k++
				}
			})
		})
	}
}
