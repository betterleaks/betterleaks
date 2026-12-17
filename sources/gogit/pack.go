package gogit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"unsafe"

	"github.com/betterleaks/betterleaks/v2/internal/gitfs"
	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/betterleaks/betterleaks/v2/internal/gitpack"
	"github.com/betterleaks/betterleaks/v2/sources/filesystem"
	"github.com/klauspost/compress/zlib"
)

type objectPack struct {
	index *gitobj.Index
	file  interface {
		io.ReaderAt
		io.Closer
	}
	// windows maps bounded LRU chunks of the packfile so reads stay fast
	// without charging the entire packfile size to process RSS.
	windows *gitfs.PackWindows
	// data is the full mapped pack, if a caller provided one.
	data     []byte
	end      int64
	hashSize int
}

const (
	directPackLimit       = 32
	smallPackMmapMaxBytes = 24 << 20  // Directly mmap small packfiles <=24 MiB (e.g., Flask)
	smallPackMmapTotalMax = 32 << 20  // Cap cumulative directly-mapped small packfiles
	largePackThreshold    = 512 << 20 // Scale PackWindows to 64 MiB for multi-GiB packfiles
	packWindowBytes       = 16 << 10  // 16 KiB off-heap blocks for ordinary packs (2048 = 32 MiB)
	packMaxWindows        = 2048
	packLargeWindowBytes  = 8 << 10 // 8 KiB off-heap blocks for >512 MiB packs (8192 = 64 MiB)
	packLargeMaxWindows   = 8192
)

func (s *objectStorage) openPacks(fs readOnlyFS) error {
	roots := append([]readOnlyFS{fs}, s.alternates...)
	type packCandidate struct {
		fs   readOnlyFS
		hex  string
		path string
	}
	var candidates []packCandidate
	for _, root := range roots {
		entries, err := root.ReadDir("objects/pack")
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := s.ctx.Err(); err != nil {
				return err
			}
			name := entry.Name()
			if !strings.HasPrefix(name, "pack-") || !strings.HasSuffix(name, ".idx") {
				continue
			}
			hex := strings.TrimSuffix(strings.TrimPrefix(name, "pack-"), ".idx")
			if !gitobj.IsHash(hex) || len(hex) != gitobj.FromObjectFormat(s.cfg.Extensions.ObjectFormat).Size()*2 {
				return errors.New("invalid pack filename")
			}
			candidates = append(candidates, packCandidate{fs: root, hex: hex, path: "objects/pack/pack-" + hex})
		}
	}
	// Keep descriptors lock-free for ordinary repositories (<=32 packs), and
	// fall back to FilePool eviction when many packfiles are present.
	usePool := len(candidates) > directPackLimit
	var mappedSmallBytes int64
	for _, cand := range candidates {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		id := gitobj.NewHash(cand.hex)
		idx, err := cand.fs.Open(cand.path + ".idx")
		if err != nil {
			return err
		}
		rev, err := cand.fs.Open(cand.path + ".rev")
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			idx.Close()
			return err
		}
		index, err := gitobj.OpenIndex(s.ctx, idx, rev, id)
		if err != nil {
			idx.Close()
			if rev != nil {
				rev.Close()
			}
			return err
		}

		mmapPack := false
		if info, err := cand.fs.Stat(cand.path + ".pack"); err == nil && info.Mode().IsRegular() {
			if sz := info.Size(); sz > 0 && sz <= smallPackMmapMaxBytes && mappedSmallBytes+sz <= smallPackMmapTotalMax {
				mmapPack = true
				mappedSmallBytes += sz
			}
		}
		f, err := cand.fs.openPack(cand.path+".pack", usePool, mmapPack)
		if err != nil {
			index.Close()
			return err
		}
		end, err := f.Seek(0, io.SeekEnd)
		if err != nil {
			f.Close()
			index.Close()
			return err
		}
		p := &objectPack{index: index, file: f, windows: nil, data: nil, end: end - int64(id.Size()), hashSize: id.Size()}
		if mapped, ok := f.(interface{ Bytes() []byte }); ok && int64(len(mapped.Bytes())) == end {
			p.data = mapped.Bytes()
		} else if raw, ok := f.(interface{ RawFile() *os.File }); ok && raw.RawFile() != nil {
			blockSize, maxWin := int64(packWindowBytes), packMaxWindows
			if end > largePackThreshold {
				blockSize, maxWin = int64(packLargeWindowBytes), packLargeMaxWindows
			}
			p.windows = gitfs.NewPackWindows(raw.RawFile(), end, blockSize, maxWin)
		}
		s.packs = append(s.packs, p)
		var header [12]byte
		if _, err := f.ReadAt(header[:], 0); err != nil {
			return err
		}
		version := binary.BigEndian.Uint32(header[4:8])
		if string(header[:4]) != "PACK" || (version != 2 && version != 3) {
			return errors.New("invalid git pack header")
		}
		count, err := index.Count()
		if err != nil {
			return err
		}
		if int64(binary.BigEndian.Uint32(header[8:])) != count {
			return errors.New("git pack/index object count mismatch")
		}
		var footer [32]byte
		if _, err := f.ReadAt(footer[:id.Size()], p.end); err != nil {
			return err
		}
		if id.Compare(footer[:id.Size()]) != 0 {
			return errors.New("git pack/index checksum mismatch")
		}
	}
	return nil
}

func (s *objectStorage) closePacks() {
	s.objects.Close()
	s.disk.close()
	for _, p := range s.packs {
		p.windows.Close()
		p.index.Close()
		p.file.Close()
	}
	s.packs = nil
}

// packReader provides zero-allocation buffered sequential reading over an
// io.ReaderAt slice [off, end), keeping packfile reads in the OS page cache
// without per-call SectionReader or bufio allocations.
type packReader struct {
	r   io.ReaderAt
	off int64
	end int64
	pos int
	lim int
	buf [16 << 10]byte
}

func (r *packReader) reset(src io.ReaderAt, off, end int64) {
	r.r, r.off, r.end, r.pos, r.lim = src, off, end, 0, 0
}

func (r *packReader) clear() {
	r.r, r.off, r.end, r.pos, r.lim = nil, 0, 0, 0, 0
}

func (r *packReader) currentOffset() int64 {
	return r.off - int64(r.lim-r.pos)
}

func (r *packReader) fill() error {
	r.pos, r.lim = 0, 0
	rem := r.end - r.off
	if rem <= 0 {
		return io.EOF
	}
	toRead := min(int64(len(r.buf)), rem)
	n, err := r.r.ReadAt(r.buf[:toRead], r.off)
	if n > 0 {
		r.off += int64(n)
		r.lim = n
		return nil
	}
	if err == nil {
		return io.EOF
	}
	return err
}

func (r *packReader) Read(p []byte) (int, error) {
	if r.pos < r.lim {
		n := copy(p, r.buf[r.pos:r.lim])
		r.pos += n
		return n, nil
	}
	rem := r.end - r.off
	if rem <= 0 {
		return 0, io.EOF
	}
	if len(p) >= len(r.buf) {
		toRead := min(int64(len(p)), rem)
		n, err := r.r.ReadAt(p[:toRead], r.off)
		r.off += int64(n)
		if n > 0 && errors.Is(err, io.EOF) {
			err = nil
		}
		return n, err
	}
	if err := r.fill(); err != nil {
		return 0, err
	}
	n := copy(p, r.buf[r.pos:r.lim])
	r.pos += n
	return n, nil
}

func (r *packReader) ReadByte() (byte, error) {
	if r.pos < r.lim {
		b := r.buf[r.pos]
		r.pos++
		return b, nil
	}
	if err := r.fill(); err != nil {
		return 0, err
	}
	b := r.buf[r.pos]
	r.pos++
	return b, nil
}

// windowReader streams directly from bounded LRU mmap windows of an objectPack,
// transparently advancing across window boundaries and falling back to pread if
// all window slots are simultaneously pinned.
type windowReader struct {
	pw       *gitfs.PackWindows
	fallback io.ReaderAt
	off      int64
	end      int64
	win      gitfs.PackWindow
	slice    []byte
	pos      int
}

func (r *windowReader) reset(p *objectPack, off, end int64) {
	// Keep the currently pinned block when seeking within the same window
	// (common along spatially clustered packfile delta chains).
	if r.pw == p.windows && r.win.Data != nil && off >= r.win.Off && off < r.win.Off+int64(len(r.win.Data)) {
		rel := int(off - r.win.Off)
		avail := r.win.Data[rel:]
		if rem := end - off; int64(len(avail)) > rem {
			avail = avail[:rem]
		}
		r.fallback = p.file
		r.off = off
		r.end = end
		r.slice = avail
		r.pos = 0
		return
	}
	r.clear()
	r.pw = p.windows
	r.fallback = p.file
	r.off = off
	r.end = end
}

func (r *windowReader) clear() {
	r.win.Release()
	r.pw = nil
	r.fallback = nil
	r.slice = nil
	r.pos = 0
}

func (r *windowReader) currentOffset() int64 {
	return r.off
}

func (r *windowReader) ensure() error {
	if r.pos < len(r.slice) {
		return nil
	}
	r.win.Release()
	r.slice = nil
	r.pos = 0
	if r.off >= r.end {
		return io.EOF
	}
	w, ok, err := r.pw.Acquire(r.off)
	if err != nil {
		return err
	}
	if !ok {
		return nil // caller falls back to ReadAt
	}
	rel := int(r.off - w.Off)
	avail := w.Data[rel:]
	if rem := r.end - r.off; int64(len(avail)) > rem {
		avail = avail[:rem]
	}
	r.win = w
	r.slice = avail
	return nil
}

func (r *windowReader) Read(p []byte) (int, error) {
	if r.pos < len(r.slice) {
		n := copy(p, r.slice[r.pos:])
		r.pos += n
		r.off += int64(n)
		return n, nil
	}
	if err := r.ensure(); err != nil {
		return 0, err
	}
	if r.pos < len(r.slice) {
		n := copy(p, r.slice[r.pos:])
		r.pos += n
		r.off += int64(n)
		return n, nil
	}
	// Fallback when all windows are concurrently pinned.
	rem := r.end - r.off
	if rem <= 0 {
		return 0, io.EOF
	}
	toRead := min(int64(len(p)), rem)
	n, err := r.fallback.ReadAt(p[:toRead], r.off)
	r.off += int64(n)
	if n > 0 && errors.Is(err, io.EOF) {
		err = nil
	}
	return n, err
}

func (r *windowReader) ReadByte() (byte, error) {
	if r.pos < len(r.slice) {
		b := r.slice[r.pos]
		r.pos++
		r.off++
		return b, nil
	}
	if err := r.ensure(); err != nil {
		return 0, err
	}
	if r.pos < len(r.slice) {
		b := r.slice[r.pos]
		r.pos++
		r.off++
		return b, nil
	}
	var b [1]byte
	if r.off >= r.end {
		return 0, io.EOF
	}
	n, err := r.fallback.ReadAt(b[:], r.off)
	if n == 1 {
		r.off++
		return b[0], nil
	}
	if err == nil {
		err = io.EOF
	}
	return 0, err
}

// readHeader parses the pack header directly from the mapped window slice when
// enough bytes remain in the current window (avoiding ReadByte dispatch),
// falling back seamlessly across rare window boundaries.
func (r *windowReader) readHeader(offset int64, hashSize int, limit int64) (gitpack.Header, error) {
	if err := r.ensure(); err != nil {
		return gitpack.Header{}, err
	}
	// Maximum Git pack header length is 10 (size) + 32 (SHA-256 REF base) = 42 bytes.
	if rem := r.slice[r.pos:]; len(rem) >= 48 || r.off+int64(len(rem)) == r.end {
		h, n, err := gitpack.ReadHeaderBytes(rem, offset, hashSize, limit)
		if err != nil {
			return h, err
		}
		r.pos += n
		r.off += int64(n)
		return h, nil
	}
	return gitpack.ReadHeader(r, offset, hashSize, limit)
}

// prefixReader drains an already-loaded byte prefix (e.g., remaining bytes in
// the pinned PackWindow after readHeader) before streaming from r, avoiding a
// redundant pread of the first block when inflating large records directly.
type prefixReader struct {
	prefix []byte
	r      io.Reader
}

func (p *prefixReader) reset(prefix []byte, r io.Reader) {
	p.prefix = prefix
	p.r = r
}

func (p *prefixReader) clear() {
	p.prefix = nil
	p.r = nil
}

func (p *prefixReader) Read(dst []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(dst, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.r.Read(dst)
}

type packInflater struct {
	wr     windowReader
	pr     packReader
	pref   prefixReader
	mapped bytes.Reader
	br     *bufio.Reader
	reader io.ReadCloser
	buffer [32 << 10]byte
}

func (p *packInflater) reset() {
	p.wr.clear()
	p.pr.clear()
	p.pref.clear()
	p.mapped.Reset(nil)
	if p.br != nil {
		p.br.Reset(nil)
	}
}

// bufferedStream wraps non-mmapped pack readers in a pooled 64 KiB *bufio.Reader
// so klauspost/flate uses its specialized huffmanBufioReader instead of falling
// back to byte-by-byte huffmanGenericReader. Large (>64 KiB) records drain any
// remaining bytes already pinned in PackWindows and then stream directly from
// pack.file via 64 KiB preads so multi-MB blobs do not pollute PackWindows.
func (p *packInflater) bufferedStream(pack *objectPack, r io.Reader, size int) io.Reader {
	if pack.data != nil {
		return r
	}
	if p.br == nil {
		p.br = bufio.NewReaderSize(nil, 64<<10)
	}
	if pack.windows != nil && size > 64<<10 {
		off := p.wr.currentOffset()
		if p.wr.pos < len(p.wr.slice) {
			rem := p.wr.slice[p.wr.pos:]
			p.pr.reset(pack.file, off+int64(len(rem)), pack.end)
			p.pref.reset(rem, &p.pr)
			p.br.Reset(&p.pref)
			return p.br
		}
		p.pr.reset(pack.file, off, pack.end)
		p.br.Reset(&p.pr)
		return p.br
	}
	p.br.Reset(r)
	return p.br
}

func (p *packInflater) bind(pack *objectPack, offset int64) interface {
	io.Reader
	io.ByteReader
} {
	if pack.data != nil {
		p.mapped.Reset(pack.data[offset:pack.end])
		return &p.mapped
	}
	if pack.windows != nil {
		p.wr.reset(pack, offset, pack.end)
		return &p.wr
	}
	p.pr.reset(pack.file, offset, pack.end)
	return &p.pr
}

func (p *packInflater) readHeader(pack *objectPack, offset int64, limit int64) (gitpack.Header, interface {
	io.Reader
	io.ByteReader
}, error) {
	if pack.data != nil {
		data := pack.data[offset:pack.end]
		h, n, err := gitpack.ReadHeaderBytes(data, offset, pack.hashSize, limit)
		if err != nil {
			return h, nil, err
		}
		p.mapped.Reset(data[n:])
		return h, &p.mapped, nil
	}
	if pack.windows != nil {
		p.wr.reset(pack, offset, pack.end)
		h, err := p.wr.readHeader(offset, pack.hashSize, limit)
		return h, &p.wr, err
	}
	p.pr.reset(pack.file, offset, pack.end)
	h, err := gitpack.ReadHeader(&p.pr, offset, pack.hashSize, limit)
	return h, &p.pr, err
}

// inflateFrom inflates size bytes starting at r. For small records (<=64 KiB)
// that plausibly fit in the currently pinned PackWindow slice, it feeds
// *bytes.Reader directly to klauspost/flate (huffmanBytesReader, zero copy).
// Larger or boundary-crossing records stream through a pooled *bufio.Reader
// (huffmanBufioReader) without wasting a failed optimistic allocation.
func (p *packInflater) inflateFrom(ctx context.Context, pack *objectPack, r interface {
	io.Reader
	io.ByteReader
}, size int) (string, error) {
	if pack.data == nil && pack.windows != nil {
		if err := p.wr.ensure(); err == nil {
			rem := p.wr.slice[p.wr.pos:]
			atEnd := p.wr.off+int64(len(rem)) == p.wr.end
			if atEnd || (size <= 64<<10 && len(rem) >= max(size/4+64, 128)) {
				p.mapped.Reset(rem)
				var err error
				if p.reader == nil {
					p.reader, err = zlib.NewReader(&p.mapped)
				} else {
					err = p.reader.(zlib.Resetter).Reset(&p.mapped, nil)
				}
				if err == nil {
					raw, readErr := p.readBody(ctx, size)
					if closeErr := p.reader.Close(); readErr == nil {
						readErr = closeErr
					}
					if readErr == nil || atEnd || ctx.Err() != nil {
						return raw, readErr
					}
				} else if atEnd {
					return "", err
				}
				// Record crossed a block boundary; fall through to buffered stream.
			}
		}
	}
	stream := p.bufferedStream(pack, r, size)
	var err error
	if p.reader == nil {
		p.reader, err = zlib.NewReader(stream)
	} else {
		err = p.reader.(zlib.Resetter).Reset(stream, nil)
	}
	if err != nil {
		return "", err
	}
	raw, err := p.readBody(ctx, size)
	if closeErr := p.reader.Close(); err == nil {
		err = closeErr
	}
	return raw, err
}

func (p *packInflater) dataOffset(pack *objectPack, startOffset int64) int64 {
	if pack.data != nil {
		return pack.end - int64(p.mapped.Len())
	}
	if pack.windows != nil {
		return p.wr.currentOffset()
	}
	return p.pr.currentOffset()
}

var packInflaters = sync.Pool{New: func() any {
	return new(packInflater)
}}

var deltaChains = sync.Pool{New: func() any {
	return new(gitpack.DeltaChain)
}}

// readPacked reconstructs a packed object. It walks the delta chain down to a
// cached or undeltified base reading only record headers, then inflates and
// applies one delta at a time back up. Chain depth costs one position per
// link. Large intermediate versions borrow ranges between checkpoints.
func (s *objectStorage) readPacked(p *objectPack, offset int64, id gitobj.Hash, cacheLeaf bool, skip binarySkipPolicy) (*storedObject, error) {
	type link struct {
		id         gitobj.Hash
		pack       *objectPack
		offset     int64
		dataOffset int64
		size       int64
	}
	var chain []link
	var base *storedObject
	var releaseLarge func()
	var holdingHuge bool
	var inflater *packInflater
	defer func() {
		if inflater != nil {
			inflater.reset()
			packInflaters.Put(inflater)
		}
		if releaseLarge != nil {
			releaseLarge()
		}
	}()
	getInflater := func() *packInflater {
		if inflater == nil {
			inflater = packInflaters.Get().(*packInflater)
		}
		return inflater
	}
	gateLarge := func(n int64) error {
		if n >= hugeObjectGateBytes {
			if holdingHuge {
				return nil
			}
			// Release largeSem before acquiring hugeSem to guarantee lock-free ordering.
			if releaseLarge != nil {
				releaseLarge()
				releaseLarge = nil
			}
			var err error
			releaseLarge, err = s.acquireHuge()
			if err == nil {
				holdingHuge = true
			}
			return err
		}
		if releaseLarge != nil || n < largeObjectGateBytes {
			return nil
		}
		var err error
		releaseLarge, err = s.acquireLarge()
		return err
	}
	// work tracks reconstruction cost for GDS cache priority.
	work := float64(0)
	for base == nil {
		if err := s.ctx.Err(); err != nil {
			return nil, err
		}
		if base = s.cached(id); base != nil {
			// Carry forward bounded base work so active delta-chain checkpoints
			// do not lose GDS priority to one-shot leaf objects.
			work = min(base.work, inflateWork*float64(len(base.raw)))
			break
		}
		if o, ok := s.disk.get(id); ok {
			s.objects.Put(o)
			base = o
			work = inflateWork * float64(len(base.raw))
			break
		}
		hdr, dataOff, raw, err := s.readRecordHeaderOrBody(getInflater(), p, offset, gateLarge)
		if err != nil {
			return nil, fmt.Errorf("pack object %s: %w", id, err)
		}
		if !hdr.Type.IsDelta() {
			isDeltaBase := len(chain) > 0
			w := inflateWork * float64(len(raw))
			// Proven delta bases (len(chain) > 0) are much more valuable to keep
			// than one-shot leaf objects.
			if isDeltaBase {
				w *= 2
			}
			base = &storedObject{id: id, kind: hdr.Type, raw: raw, work: w}
			if isDeltaBase || (cacheLeaf && hdr.Type != gitobj.CommitObject) {
				s.keep(base)
			}
			work = base.work
			break
		}
		if len(chain) == maxDeltaChain {
			return nil, fmt.Errorf("git delta chain for %s exceeds %d links", chain[0].id, maxDeltaChain)
		}
		chain = append(chain, link{id: id, pack: p, offset: offset, dataOffset: dataOff, size: hdr.Size})
		if hdr.Type == gitobj.OFSDeltaObject {
			offset = hdr.BaseOffset
			if id, err = p.index.FindHash(offset); err != nil {
				return nil, err
			}
			continue
		}
		id = hdr.BaseID
		next, nextOffset, err := s.locate(id)
		if err != nil {
			return nil, err
		}
		if next == nil {
			if base, err = s.readFallback(id, true); err != nil {
				return nil, err
			}
			work = 2 * inflateWork * float64(len(base.raw))
			break
		}
		p, offset = next, nextOffset
	}
	if len(chain) == 0 {
		return base, nil
	}
	if err := gateLarge(int64(len(base.raw))); err != nil {
		return nil, err
	}
	versions := deltaChains.Get().(*gitpack.DeltaChain)
	defer func() {
		versions.Reset("")
		deltaChains.Put(versions)
	}()
	versions.Reset(base.raw)
	for i := len(chain) - 1; i >= 0; i-- {
		l := chain[i]
		if len(base.raw) >= 64<<10 {
			if cached := s.cached(l.id); cached != nil {
				base = cached
				versions.Reset(base.raw)
				work = min(base.work, inflateWork*float64(len(base.raw)))
				continue
			}
		}
		if err := gateLarge(l.size); err != nil {
			return nil, err
		}
		deltaRaw, err := s.inflateBodyAt(getInflater(), l.pack, l.dataOffset, int(l.size))
		if err != nil {
			return nil, fmt.Errorf("pack object %s: %w", l.id, err)
		}
		// On the final link of a huge blob delta, sniff only the leading 8 KiB
		// before allocating the full target string so multi-MB deltified
		// binaries (e.g., compiled test executables) never allocate their target.
		if i == 0 && skip.enabled && base.kind == gitobj.BlobObject && (versions.Size() >= deltaSniffMinBytes || l.size >= deltaSniffMinBytes) {
			var sniff [binarySniffBytes]byte
			targetSize, n, serr := versions.SniffPrefix(s.ctx, deltaRaw, s.limit, sniff[:])
			if errors.Is(serr, gitpack.ErrLimit) {
				return nil, fmt.Errorf("delta %s: %w", l.id, limitf("%s", serr))
			}
			if serr != nil {
				return nil, fmt.Errorf("delta %s: %w", l.id, serr)
			}
			if skip.maxBlobBytes > 0 && int64(targetSize) > skip.maxBlobBytes {
				return nil, limitf("blob %s size %d exceeds limit %d", l.id, targetSize, skip.maxBlobBytes)
			}
			prefix := sniff[:n]
			if bytes.IndexByte(prefix, 0) >= 0 {
				if !skip.checkArchive || !filesystem.MaybeBuiltinArchive(skip.path, unsafe.String(unsafe.SliceData(prefix), len(prefix))) {
					return nil, errSkippedBinary
				}
			}
		}
		// Materializing every large intermediate can evict the very bases
		// neighboring commits need. Bound borrowed inputs to eight deltas.
		checkpoint := i%8 == 0 || s.disk != nil
		err = versions.Apply(s.ctx, deltaRaw, s.limit, checkpoint)
		if errors.Is(err, gitpack.ErrLimit) {
			err = limitf("%s", err)
		}
		if err != nil {
			return nil, fmt.Errorf("delta %s: %w", l.id, err)
		}
		work += inflateWork * float64(len(deltaRaw))
		if raw, ready := versions.Text(); ready {
			work += float64(len(raw))
			isIntermediate := i > 0
			base = &storedObject{id: l.id, kind: base.kind, raw: raw, work: work}
			shouldKeep := isIntermediate || (cacheLeaf && base.kind != gitobj.CommitObject)
			if shouldKeep && (checkpoint || len(raw) < 256<<10) {
				s.keep(base)
			}
		}
	}
	return base, nil
}

// tryReadPackedBlobForScan fast-paths undeltified packed blobs during commit
// diff scanning: validates MaxBlobBytes before allocating and aborts inflation
// after sniffing binarySniffBytes for non-archive binary blobs (e.g., multi-MB
// compiled test binaries), preventing transient multi-MB allocations and cache
// pollution.
func (s *objectStorage) tryReadPackedBlobForScan(p *objectPack, offset int64, id gitobj.Hash, path string, maxBlobBytes int64, checkArchive bool) (string, bool, bool, error) {
	if offset < 12 || offset >= p.end {
		return "", false, false, errors.New("git pack offset out of bounds")
	}
	inflater := packInflaters.Get().(*packInflater)
	defer func() {
		inflater.reset()
		packInflaters.Put(inflater)
	}()
	header, r, err := inflater.readHeader(p, offset, s.limit)
	if errors.Is(err, gitpack.ErrLimit) {
		return "", false, true, limitf("%s", err)
	}
	if err != nil {
		return "", false, true, err
	}
	if header.Type.IsDelta() {
		return "", false, false, nil
	}
	if header.Type != gitobj.BlobObject {
		return "", false, true, gitobj.ErrObjectNotFound
	}
	if header.Size > maxBlobBytes {
		return "", false, true, limitf("blob %s size %d exceeds limit %d", id, header.Size, maxBlobBytes)
	}
	if header.Size <= 64<<10 {
		// Small blobs go through the shared singleflight read path.
		return "", false, false, nil
	}
	stream := inflater.bufferedStream(p, r, int(header.Size))
	if inflater.reader == nil {
		inflater.reader, err = zlib.NewReader(stream)
	} else {
		err = inflater.reader.(zlib.Resetter).Reset(stream, nil)
	}
	if err != nil {
		return "", false, true, err
	}
	defer inflater.reader.Close()

	// Inflate only the sniff prefix first to detect non-archive binary blobs
	// without allocating header.Size bytes.
	sniffTarget := min(int(header.Size), binarySniffBytes)
	sniff := inflater.buffer[:sniffTarget]
	got := 0
	for got < sniffTarget {
		if err := s.ctx.Err(); err != nil {
			return "", false, true, err
		}
		n, rerr := inflater.reader.Read(sniff[got:])
		got += n
		if rerr != nil {
			if rerr == io.EOF {
				if got < sniffTarget {
					return "", false, true, errors.New("git packed object size mismatch")
				}
				break
			}
			return "", false, true, rerr
		}
	}
	prefix := sniff[:got]
	isBin := bytes.IndexByte(prefix, 0) >= 0
	if isBin {
		if !checkArchive || !filesystem.MaybeBuiltinArchive(path, unsafe.String(unsafe.SliceData(prefix), len(prefix))) {
			return "", true, true, nil
		}
	}

	if header.Size >= hugeObjectGateBytes {
		release, err := s.acquireHuge()
		if err != nil {
			return "", false, true, err
		}
		defer release()
	} else if header.Size >= largeObjectGateBytes {
		release, err := s.acquireLarge()
		if err != nil {
			return "", false, true, err
		}
		defer release()
	}

	raw, err := inflater.readBodyWithPrefix(s.ctx, int(header.Size), prefix)
	if closeErr := inflater.reader.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", false, true, err
	}
	if !isBin || len(raw) < 256<<10 {
		s.keep(&storedObject{id: id, kind: gitobj.BlobObject, raw: raw, work: inflateWork * float64(len(raw))})
	}
	return raw, isBin, true, nil
}

// readRecordHeaderOrBody parses the pack header at offset using inflater. If
// the record is a delta it returns the body offset without inflating; if
// undeltified it inflates the body immediately using the positioned reader.
func (s *objectStorage) readRecordHeaderOrBody(inflater *packInflater, p *objectPack, offset int64, gateLarge func(int64) error) (gitpack.Header, int64, string, error) {
	if offset < 12 || offset >= p.end {
		return gitpack.Header{}, 0, "", errors.New("git pack offset out of bounds")
	}
	header, r, err := inflater.readHeader(p, offset, s.limit)
	if errors.Is(err, gitpack.ErrLimit) {
		return gitpack.Header{}, 0, "", limitf("%s", err)
	}
	if err != nil {
		return gitpack.Header{}, 0, "", err
	}
	dataOff := inflater.dataOffset(p, offset)
	if header.Type.IsDelta() {
		return header, dataOff, "", nil
	}
	if gateLarge != nil {
		if err := gateLarge(header.Size); err != nil {
			return gitpack.Header{}, 0, "", err
		}
	}
	raw, err := inflater.inflateFrom(s.ctx, p, r, int(header.Size))
	return header, dataOff, raw, err
}

func (s *objectStorage) inflateBodyAt(inflater *packInflater, p *objectPack, dataOffset int64, size int) (string, error) {
	if dataOffset < 12 || dataOffset >= p.end {
		return "", errors.New("git pack offset out of bounds")
	}
	r := inflater.bind(p, dataOffset)
	return inflater.inflateFrom(s.ctx, p, r, size)
}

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
	header, r, err := inflater.readHeader(p, offset, s.limit)
	if errors.Is(err, gitpack.ErrLimit) {
		return e, limitf("%s", err)
	}
	if err != nil {
		return e, err
	}
	e.kind, e.baseOffset, e.baseID = header.Type, header.BaseOffset, header.BaseID
	size := header.Size
	if e.kind.IsDelta() && !deltas {
		return e, nil
	}
	e.raw, err = inflater.inflateFrom(s.ctx, p, r, int(size))
	return e, err
}

// Read through EOF to verify zlib's checksum, even when the declared size
// has already been reached. Keep the builder and size accounting local.
func (p *packInflater) readBody(ctx context.Context, size int) (string, error) {
	return p.readBodyWithPrefix(ctx, size, nil)
}

func (p *packInflater) readBodyWithPrefix(ctx context.Context, size int, prefix []byte) (string, error) {
	var out strings.Builder
	out.Grow(size)
	if len(prefix) > 0 {
		out.Write(prefix)
	}
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		remaining := size - out.Len()
		buf := p.buffer[:]
		if remaining < len(buf) {
			buf = buf[:remaining+1]
		}
		n, err := p.reader.Read(buf)
		if err != nil && err != io.EOF {
			return "", err
		}
		if n > remaining || (err == io.EOF && n < remaining) {
			return "", errors.New("git packed object size mismatch")
		}
		out.Write(buf[:n])
		if err == io.EOF {
			return out.String(), nil
		}
	}
}
