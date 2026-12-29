//nolint:exhaustruct // Index tables and iterator positions are initialized incrementally.
package gitobj

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"slices"
	"sync"
	"sync/atomic"
)

type ReadAtCloser interface {
	io.ReaderAt
	io.Closer
	Size() int64
}

// Index reads v2 pack indexes without retaining their object tables on the Go
// heap. Forward lookups use a lazily sampled hash-prefix table once enough
// lookups accumulate to amortize building it.
type Index struct {
	ctx                      context.Context
	idx                      ReadAtCloser
	idxData                  []byte
	id                       Hash
	count                    uint32
	fanout                   [256]uint32
	offsets, large, largeEnd int64
	// Every sampleStride-th entry's hash prefix (in hash order). Searching
	// these in memory leaves one short run of the mapped index to read,
	// instead of a cache miss at every bisection step.
	hashOnce    sync.Once
	hashLookups atomic.Uint32
	hashSamples []uint64
	hashErr     error
}

const sampleStride = 16

// Sampling costs one read per stride. Use ordinary binary searches until
// enough lookups have accumulated to amortize building the sample table. In
// particular, a detached HEAD or a short commit list may need very few reads.
func useSamples(lookups *atomic.Uint32, objects uint32) bool {
	threshold := objects / (sampleStride * sampleStride)
	return lookups.Load() >= threshold || lookups.Add(1) >= threshold
}

func sampleCount(objects uint32) uint32 {
	return uint32((uint64(objects) + sampleStride - 1) / sampleStride)
}

func readBytes(data []byte, r io.ReaderAt, buf []byte, off int64, n int) ([]byte, error) {
	if data != nil {
		if off < 0 || off > int64(len(data))-int64(n) {
			return nil, io.EOF
		}
		return data[off : off+int64(n)], nil
	}
	if _, err := r.ReadAt(buf[:n], off); err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func OpenIndex(ctx context.Context, idx ReadAtCloser, id Hash) (*Index, error) {
	i := &Index{ctx: ctx, idx: idx, id: id}
	if bf, ok := idx.(interface{ Bytes() []byte }); ok {
		i.idxData = bf.Bytes()
	}
	var buf []byte
	if i.idxData == nil {
		buf = make([]byte, 1032)
	}
	header, err := readBytes(i.idxData, idx, buf, 0, 1032)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(header[:4], []byte{255, 't', 'O', 'c'}) || binary.BigEndian.Uint32(header[4:8]) != 2 {
		return nil, errors.New("unsupported Git pack index")
	}
	for n := range i.fanout {
		i.fanout[n] = binary.BigEndian.Uint32(header[8+n*4:])
		if n > 0 && i.fanout[n] < i.fanout[n-1] {
			return nil, errors.New("invalid Git index fanout")
		}
	}
	i.count = i.fanout[255]
	i.offsets = 1032 + int64(i.count)*int64(id.Size()+4)
	i.large = i.offsets + int64(i.count)*4
	i.largeEnd = idx.Size() - int64(id.Size()*2)
	if i.largeEnd < i.large || (i.largeEnd-i.large)%8 != 0 {
		return nil, errors.New("invalid Git index size")
	}
	checksum, err := readBytes(i.idxData, idx, buf, i.largeEnd, id.Size())
	if err != nil {
		return nil, err
	}
	if id.Compare(checksum) != 0 {
		return nil, errors.New("git index pack checksum mismatch")
	}
	return i, nil
}

func (i *Index) Count() int64 { return int64(i.count) }
func (i *Index) Close() error {
	err := i.idx.Close()
	i.idxData = nil
	return err
}

func (i *Index) hash(n uint32) (Hash, error) {
	if n >= i.count {
		return Hash{}, errors.New("git index position out of bounds")
	}
	size := i.id.Size()
	var buf []byte
	if i.idxData == nil {
		buf = make([]byte, size)
	}
	raw, err := readBytes(i.idxData, i.idx, buf, 1032+int64(n)*int64(size), size)
	if err != nil {
		return Hash{}, err
	}
	id := Hash{sha256: i.id.sha256}
	copy(id.data[:size], raw)
	return id, nil
}

func (i *Index) offset(n uint32) (int64, error) {
	var buf []byte
	if i.idxData == nil {
		buf = make([]byte, 8)
	}
	return i.readOffset(n, buf)
}

func (i *Index) readOffset(n uint32, b []byte) (int64, error) {
	if n >= i.count {
		return 0, errors.New("git index position out of bounds")
	}
	raw, err := readBytes(i.idxData, i.idx, b, i.offsets+int64(n)*4, 4)
	if err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint32(raw)
	if v&0x80000000 == 0 {
		return int64(v), nil
	}
	off := i.large + int64(v&0x7fffffff)*8
	if off+8 > i.largeEnd {
		return 0, errors.New("git large offset out of bounds")
	}
	raw, err = readBytes(i.idxData, i.idx, b, off, 8)
	if err != nil {
		return 0, err
	}
	n64 := binary.BigEndian.Uint64(raw)
	if n64 > math.MaxInt64 {
		return 0, errors.New("git pack offset overflow")
	}
	return int64(n64), nil
}

func (i *Index) FindOffset(id Hash) (int64, error) {
	if err := i.ctx.Err(); err != nil {
		return 0, err
	}
	if id.Size() != i.id.Size() {
		return 0, ErrObjectNotFound
	}
	lo := uint32(0)
	if id.data[0] > 0 {
		lo = i.fanout[id.data[0]-1]
	}
	hi := i.fanout[id.data[0]]
	if hi-lo > sampleStride && useSamples(&i.hashLookups, i.count) {
		if err := i.loadHashSamples(); err != nil {
			return 0, err
		}
		// Search only samples in this fanout bucket. Equal prefixes can
		// straddle a sample, so exclude only strictly smaller/larger ones.
		first := sampleCount(lo)
		samples := i.hashSamples[first:sampleCount(hi)]
		prefix := binary.BigEndian.Uint64(id.data[:8])
		k, found := slices.BinarySearch(samples, prefix)
		if k > 0 {
			lo = (first+uint32(k-1))*sampleStride + 1
		}
		if found {
			if prefix == math.MaxUint64 {
				k = len(samples)
			} else {
				next, _ := slices.BinarySearch(samples[k+1:], prefix+1)
				k += 1 + next
			}
		}
		if k < len(samples) {
			hi = (first + uint32(k)) * sampleStride
		}
	}
	size := id.Size()
	target := id.data[:size]
	// Reuse one scratch buffer across the search when reading via ReaderAt.
	// Only allocate when unmapped so mapped lookups stay at 0 allocs/op.
	var buf []byte
	if i.idxData == nil {
		buf = make([]byte, size)
	}
	for lo < hi {
		mid := lo + (hi-lo)/2
		raw, err := readBytes(i.idxData, i.idx, buf, 1032+int64(mid)*int64(size), size)
		if err != nil {
			return 0, err
		}
		switch c := bytes.Compare(raw, target); {
		case c < 0:
			lo = mid + 1
		case c > 0:
			hi = mid
		default:
			return i.readOffset(mid, buf)
		}
	}
	return 0, ErrObjectNotFound
}

func (i *Index) loadHashSamples() error {
	i.hashOnce.Do(func() {
		if i.hashErr = i.ctx.Err(); i.hashErr != nil {
			return
		}
		samples := make([]uint64, sampleCount(i.count))
		stride := sampleStride * int64(i.id.Size())
		var buf []byte
		if i.idxData == nil {
			buf = make([]byte, 8)
		}
		for k := range samples {
			if k%4096 == 0 {
				if i.hashErr = i.ctx.Err(); i.hashErr != nil {
					return
				}
			}
			var raw []byte
			if raw, i.hashErr = readBytes(i.idxData, i.idx, buf, 1032+int64(k)*stride, 8); i.hashErr != nil {
				return
			}
			samples[k] = binary.BigEndian.Uint64(raw)
		}
		i.hashSamples = samples
	})
	return i.hashErr
}

type IndexEntry struct {
	Hash   Hash
	Offset uint64
}
type IndexIter struct {
	index *Index
	pos   uint32
}

func (i *Index) Entries() (*IndexIter, error) { return &IndexIter{index: i}, nil }
func (*IndexIter) Close() error               { return nil }
func (it *IndexIter) Next() (*IndexEntry, error) {
	if it.pos == it.index.count {
		return nil, io.EOF
	}
	h, err := it.index.hash(it.pos)
	if err != nil {
		return nil, err
	}
	off, err := it.index.offset(it.pos)
	if err != nil {
		return nil, err
	}
	it.pos++
	return &IndexEntry{h, uint64(off)}, nil
}

// ForEachHashWithPrefix visits matching IDs without allocating a result set.
// prefix is hexadecimal and may end in a half-byte. Returning false stops the
// walk, allowing revision lookup to stop as soon as ambiguity is established.
func (i *Index) ForEachHashWithPrefix(prefix string, yield func(Hash) bool) error {
	if err := i.ctx.Err(); err != nil {
		return err
	}
	if len(prefix) == 0 || len(prefix) > i.id.Size()*2 {
		return errors.New("invalid git hash prefix length")
	}
	whole, odd := len(prefix)/2, len(prefix)%2 != 0
	if odd {
		prefix += "0"
	}
	first := Hash{sha256: i.id.sha256}
	if _, err := hex.Decode(first.data[:], []byte(prefix)); err != nil {
		return err
	}
	low, high := first.data[0], first.data[0]
	if whole == 0 {
		high |= 0x0f
	}
	lo, hi := uint32(0), i.fanout[high]
	if low > 0 {
		lo = i.fanout[low-1]
	}
	// The index is sorted by object ID. Seek directly to the first possible
	// match when the prefix narrows within a fanout bucket.
	end := hi
	if whole > 1 || odd {
		size := i.id.Size()
		target := first.data[:size]
		var buf []byte
		if i.idxData == nil {
			buf = make([]byte, size)
		}
		for lo < hi {
			mid := lo + (hi-lo)/2
			raw, err := readBytes(i.idxData, i.idx, buf, 1032+int64(mid)*int64(size), size)
			if err != nil {
				return err
			}
			if bytes.Compare(raw, target) < 0 {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
	}
	for n := lo; n < end; n++ {
		if n%4096 == 0 {
			if err := i.ctx.Err(); err != nil {
				return err
			}
		}
		id, err := i.hash(n)
		if err != nil {
			return err
		}
		if !bytes.Equal(id.data[:whole], first.data[:whole]) || odd && id.data[whole]&0xf0 != first.data[whole] {
			break
		}
		if !yield(id) {
			break
		}
	}
	return nil
}
