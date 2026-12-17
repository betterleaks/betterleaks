package gitobj

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testIndexFile struct{ *bytes.Reader }

func (testIndexFile) Close() error     { return nil }
func indexFile(b []byte) testIndexFile { return testIndexFile{bytes.NewReader(b)} }

func fixtureIndex(format ObjectFormat) ([]byte, []byte, Hash, []Hash, []int64) {
	var idx, rev []byte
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
	algo := uint32(1)
	if format == SHA256 {
		algo = 2
	}
	rev = []byte{'R', 'I', 'D', 'X', 0, 0, 0, 1}
	rev = binary.BigEndian.AppendUint32(rev, algo)
	for _, n := range []uint32{1, 3, 0, 2} {
		rev = binary.BigEndian.AppendUint32(rev, n)
	}
	rev = append(rev, pack.Bytes()...)
	rev = append(rev, make([]byte, pack.Size())...)
	return idx, rev, pack, ids, offsets
}

func TestLazyIndex(t *testing.T) {
	for _, format := range []ObjectFormat{SHA1, SHA256} {
		for _, reverse := range []bool{false, true} {
			idx, rev, pack, ids, offsets := fixtureIndex(format)
			var reverseFile ReadAtCloser
			if reverse {
				reverseFile = indexFile(rev)
			}
			i, err := OpenIndex(t.Context(), indexFile(idx), reverseFile, pack)
			require.NoError(t, err)
			defer i.Close()
			require.Nil(t, i.order, "opening an index must not allocate per-object tables")
			for n, id := range ids {
				off, err := i.FindOffset(id)
				require.NoError(t, err)
				require.Equal(t, offsets[n], off)
			}
			require.Nil(t, i.order, "forward lookups must remain lazy even without .rev")
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					for n, off := range offsets {
						id, err := i.FindHash(off)
						assert.NoError(t, err)
						assert.Equal(t, ids[n], id)
					}
				})
			}
			wg.Wait()
			if reverse {
				require.Nil(t, i.order)
			} else {
				require.Len(t, i.order, len(ids))
			}
			got, err := i.HashesWithPrefix([]byte{1})
			require.NoError(t, err)
			require.Equal(t, ids[:2], got)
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
			_, err = i.FindHash(77)
			require.ErrorIs(t, err, ErrObjectNotFound)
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
}

type countedIndexFile struct {
	testIndexFile
	reads int
}

func (f *countedIndexFile) ReadAt(p []byte, off int64) (int, error) {
	f.reads++
	return f.testIndexFile.ReadAt(p, off)
}

// A million sorted IDs, evenly distributed over all fanout buckets, with no
// reverse table. Only the header and requested IDs need to be read.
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
	idx, err := OpenIndex(t.Context(), file, nil, pack)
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
	idx, err := OpenIndex(b.Context(), indexFile(data), nil, pack)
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
	idx, rev, pack, _, _ := fixtureIndex(SHA1)
	for _, target := range []string{"version", "fanout", "count", "truncated", "pack-checksum", "reverse-version", "reverse-width", "reverse-count", "reverse-checksum"} {
		t.Run(target, func(t *testing.T) {
			a, b := bytes.Clone(idx), bytes.Clone(rev)
			switch target {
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
			case "reverse-version":
				b[7] = 2
			case "reverse-width":
				b[11] = 2
			case "reverse-count":
				b = b[:len(b)-1]
			case "reverse-checksum":
				b[len(b)-40] ^= 1
			}
			_, err := OpenIndex(t.Context(), indexFile(a), indexFile(b), pack)
			require.Error(t, err)
		})
	}
}

func FuzzIndex(f *testing.F) {
	a, b, _, _, _ := fixtureIndex(SHA1)
	f.Add(a, b)
	f.Add(a, []byte(nil))
	f.Fuzz(func(t *testing.T, idx, rev []byte) {
		if len(idx)+len(rev) > 65536 {
			t.Skip()
		}
		pack := NewHash(strings.Repeat("c", 40))
		var reverseFile ReadAtCloser
		if len(rev) > 0 {
			reverseFile = indexFile(rev)
		}
		i, err := OpenIndex(t.Context(), indexFile(idx), reverseFile, pack)
		if err != nil {
			return
		}
		defer i.Close()
		_, _ = i.FindOffset(pack)
		_, _ = i.FindHash(12)
		_, _ = i.HashesWithPrefix([]byte{0})
		_ = i.ForEachHashWithPrefix("0", func(Hash) bool { return true })
	})
}

func TestIndexCancellation(t *testing.T) {
	idx, _, pack, _, offsets := fixtureIndex(SHA1)
	ctx, cancel := context.WithCancel(t.Context())
	i, err := OpenIndex(ctx, indexFile(idx), nil, pack)
	require.NoError(t, err)
	defer i.Close()
	cancel()
	_, err = i.FindHash(offsets[0])
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, i.order)
	_, err = i.HashesWithPrefix([]byte{1})
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, i.ForEachHashWithPrefix("0", func(Hash) bool { return true }), context.Canceled)
}

// sampledIndex builds a valid index of n objects. Every eighth hash repeats its
// predecessor's first eight bytes. Larger groups also share a sampled prefix,
// including the maximum uint64. Offsets beyond 2 GiB use the large-offset table.
func sampledIndex(t testing.TB, format ObjectFormat, n int, seed uint64) ([]byte, []byte, Hash, []Hash, []int64) {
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
	order := make([]uint32, n)
	for k := range order {
		order[k] = uint32(k)
	}
	slices.SortFunc(order, func(a, b uint32) int { return cmp.Compare(offsets[a], offsets[b]) })
	algo := uint32(1)
	if format == SHA256 {
		algo = 2
	}
	rev := []byte{'R', 'I', 'D', 'X', 0, 0, 0, 1}
	rev = binary.BigEndian.AppendUint32(rev, algo)
	for _, k := range order {
		rev = binary.BigEndian.AppendUint32(rev, k)
	}
	rev = append(rev, pack.Bytes()...)
	rev = append(rev, make([]byte, size)...)
	return idx, rev, pack, ids, offsets
}

func TestSparseIndexLookups(t *testing.T) {
	idx, rev, pack, ids, offsets := sampledIndex(t, SHA1, 8192, 22)
	file := &countedIndexFile{testIndexFile: indexFile(idx), reads: 0}
	reverse := &countedIndexFile{testIndexFile: indexFile(rev), reads: 0}
	i, err := OpenIndex(t.Context(), file, reverse, pack)
	require.NoError(t, err)
	defer i.Close()
	file.reads, reverse.reads = 0, 0
	off, err := i.FindOffset(ids[0])
	require.NoError(t, err)
	require.Equal(t, offsets[0], off)
	id, err := i.FindHash(off)
	require.NoError(t, err)
	require.Equal(t, ids[0], id)
	require.Less(t, file.reads+reverse.reads, 64, "sparse lookups should only probe the two binary search paths")
}

func TestSampledIndexLookups(t *testing.T) {
	for _, format := range []ObjectFormat{SHA1, SHA256} {
		for _, n := range []int{1, 15, 16, 17, 33, 1000} {
			for _, reverse := range []bool{false, true} {
				idx, rev, pack, ids, offsets := sampledIndex(t, format, n, uint64(n))
				var reverseFile ReadAtCloser
				if reverse {
					reverseFile = indexFile(rev)
				}
				i, err := OpenIndex(t.Context(), indexFile(idx), reverseFile, pack)
				require.NoError(t, err)
				for k, id := range ids {
					off, err := i.FindOffset(id)
					require.NoError(t, err)
					require.Equal(t, offsets[k], off)
					got, err := i.FindHash(offsets[k])
					require.NoError(t, err)
					require.Equal(t, id, got)
					// Neighbors of a present hash and offset are absent.
					next := id
					next.data[pack.Size()-1]++
					if !slices.ContainsFunc(ids, func(h Hash) bool { return h == next }) {
						_, err = i.FindOffset(next)
						require.ErrorIs(t, err, ErrObjectNotFound)
					}
					if !slices.Contains(offsets, offsets[k]+1) {
						_, err = i.FindHash(offsets[k] + 1)
						require.ErrorIs(t, err, ErrObjectNotFound)
					}
				}
				_, err = i.FindHash(11)
				require.ErrorIs(t, err, ErrObjectNotFound)
				require.NoError(t, i.Close())
			}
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
		for _, reverse := range []bool{false, true} {
			idxBytes, revBytes, pack, ids, offsets := sampledIndex(t, format, 1000, 42)
			idxFile := newMappedIndexFile(idxBytes)
			var revFile *mappedIndexFile
			var revArg ReadAtCloser
			if reverse {
				revFile = newMappedIndexFile(revBytes)
				revArg = revFile
			}
			i, err := OpenIndex(t.Context(), idxFile, revArg, pack)
			require.NoError(t, err)
			require.NotNil(t, i.idxData)
			if reverse {
				require.NotNil(t, i.revData)
			}
			require.Zero(t, idxFile.reads, "mapped OpenIndex must not call ReadAt")
			if revFile != nil {
				require.Zero(t, revFile.reads, "mapped OpenIndex must not call ReadAt on rev")
			}

			// Exercise both sparse (before sampling) and sampled lookups, plus buildReverse when !reverse.
			for k, id := range ids {
				off, err := i.FindOffset(id)
				require.NoError(t, err)
				require.Equal(t, offsets[k], off)
				got, err := i.FindHash(offsets[k])
				require.NoError(t, err)
				require.Equal(t, id, got)
			}
			_, err = i.FindOffset(NewHash(strings.Repeat("0", pack.Size()*2)))
			require.ErrorIs(t, err, ErrObjectNotFound)
			_, err = i.FindHash(11)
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

			byPrefix, err := i.HashesWithPrefix(ids[0].Bytes()[:2])
			require.NoError(t, err)
			require.NotEmpty(t, byPrefix)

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
			if revFile != nil {
				require.Zero(t, revFile.reads, "mapped reverse index must not call ReadAt")
			}

			// Verify zero allocations on hot lookup paths after warm-up (sampling & reverse built).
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
				h, err := i.FindHash(targetOff)
				if err != nil || h != targetID {
					t.Fatalf("FindHash failed: %v, %v", h, err)
				}
			})
			require.Zero(t, allocs, "mapped FindHash must not allocate")

			allocs = testing.AllocsPerRun(200, func() {
				err := i.ForEachHashWithPrefix(prefix, func(Hash) bool { return false })
				if err != nil {
					t.Fatalf("ForEachHashWithPrefix failed: %v", err)
				}
			})
			require.Zero(t, allocs, "mapped ForEachHashWithPrefix (even prefix) must not allocate")

			// Verify Close clears idxData and revData.
			require.NoError(t, i.Close())
			require.Nil(t, i.idxData)
			require.Nil(t, i.revData)
		}
	}
}

func TestMappedIndexMixedAndNilBytesFallback(t *testing.T) {
	idxBytes, revBytes, pack, ids, offsets := sampledIndex(t, SHA1, 64, 7)

	// Unmapped gitfs.File returns Bytes() == nil; verify ReadAt fallback works.
	nilMappedIdx := &mappedIndexFile{
		countedIndexFile: countedIndexFile{testIndexFile: indexFile(idxBytes), reads: 0},
		data:             nil,
	}
	nilMappedRev := &mappedIndexFile{
		countedIndexFile: countedIndexFile{testIndexFile: indexFile(revBytes), reads: 0},
		data:             nil,
	}
	i, err := OpenIndex(t.Context(), nilMappedIdx, nilMappedRev, pack)
	require.NoError(t, err)
	require.Nil(t, i.idxData)
	require.Nil(t, i.revData)
	for k, id := range ids {
		off, err := i.FindOffset(id)
		require.NoError(t, err)
		require.Equal(t, offsets[k], off)
		got, err := i.FindHash(offsets[k])
		require.NoError(t, err)
		require.Equal(t, id, got)
	}
	require.Positive(t, nilMappedIdx.reads)
	require.Positive(t, nilMappedRev.reads)
	require.NoError(t, i.Close())

	// Mixed: mapped idx + ReadAt-only rev.
	mappedIdx := newMappedIndexFile(idxBytes)
	plainRev := &countedIndexFile{testIndexFile: indexFile(revBytes), reads: 0}
	i, err = OpenIndex(t.Context(), mappedIdx, plainRev, pack)
	require.NoError(t, err)
	for k, id := range ids {
		got, err := i.FindHash(offsets[k])
		require.NoError(t, err)
		require.Equal(t, id, got)
	}
	require.Zero(t, mappedIdx.reads)
	require.Positive(t, plainRev.reads)
	require.NoError(t, i.Close())

	// Corruption cases on mapped files.
	for _, tc := range []struct {
		name     string
		idx, rev []byte
	}{
		{"short-idx", idxBytes[:100], nil},
		{"bad-idx-checksum", func() []byte { b := bytes.Clone(idxBytes); b[len(b)-40] ^= 1; return b }(), nil},
		{"short-rev", idxBytes, revBytes[:8]},
		{"bad-rev-checksum", idxBytes, func() []byte { b := bytes.Clone(revBytes); b[len(b)-40] ^= 1; return b }()},
	} {
		var revArg ReadAtCloser
		if tc.rev != nil {
			revArg = newMappedIndexFile(tc.rev)
		}
		_, err := OpenIndex(t.Context(), newMappedIndexFile(tc.idx), revArg, pack)
		require.Error(t, err, tc.name)
	}

	// Out-of-bounds hash(n) and offset(n) match ReadAt path.
	mappedIdx = newMappedIndexFile(idxBytes)
	i, err = OpenIndex(t.Context(), mappedIdx, nil, pack)
	require.NoError(t, err)
	_, err = i.hash(uint32(len(ids)))
	require.ErrorContains(t, err, "out of bounds")
	_, err = i.offset(uint32(len(ids)))
	require.ErrorContains(t, err, "out of bounds")
	require.NoError(t, i.Close())
}

func BenchmarkIndexLookups(b *testing.B) {
	idxBytes, revBytes, pack, ids, offsets := sampledIndex(b, SHA1, 4096, 123)
	for _, tc := range []struct {
		name   string
		mapped bool
	}{
		{"ReadAt", false},
		{"MappedBytes", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var idxArg, revArg ReadAtCloser
			if tc.mapped {
				idxArg = newMappedIndexFile(idxBytes)
				revArg = newMappedIndexFile(revBytes)
			} else {
				idxArg = indexFile(idxBytes)
				revArg = indexFile(revBytes)
			}
			i, err := OpenIndex(b.Context(), idxArg, revArg, pack)
			if err != nil {
				b.Fatal(err)
			}
			defer i.Close()
			// Warm up sampling tables.
			for k := range 64 {
				if _, err := i.FindOffset(ids[k]); err != nil {
					b.Fatal(err)
				}
				if _, err := i.FindHash(offsets[k]); err != nil {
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
			b.Run("FindHash", func(b *testing.B) {
				b.ReportAllocs()
				k := 0
				for b.Loop() {
					if _, err := i.FindHash(offsets[k%len(offsets)]); err != nil {
						b.Fatal(err)
					}
					k++
				}
			})
		})
	}
}
