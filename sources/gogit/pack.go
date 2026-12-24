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
	blutf16 "github.com/betterleaks/betterleaks/v2/internal/utf16"
	"github.com/betterleaks/betterleaks/v2/sources/filesystem"
	"github.com/klauspost/compress/zlib"
)

type objectPack struct {
	index *gitobj.Index
	file  interface {
		io.ReaderAt
		io.Closer
	}
	// windows maps bounded off-heap CLOCK blocks of the packfile so reads stay
	// fast without charging the entire packfile size to process RSS.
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
	largePackThreshold    = 512 << 20 // Scale PackWindows cap to 64 MiB for multi-GiB packfiles
	packWindowBytes       = 16 << 10  // 16 KiB off-heap blocks for ordinary packs
	packWindowBudget      = 32 << 20  // Cumulative off-heap PackWindows cap for ordinary repos
	packLargeWindowBytes  = 8 << 10   // 8 KiB off-heap blocks for >512 MiB repos
	packLargeWindowBudget = 64 << 20  // Cumulative off-heap PackWindows cap for multi-GiB repos
)

func (s *objectStorage) openPacks(fs readOnlyFS) error {
	roots := append([]readOnlyFS{fs}, s.alternates...)
	type packCandidate struct {
		fs   readOnlyFS
		hex  string
		path string
	}
	var candidates []packCandidate
	hashLen := gitobj.FromObjectFormat(s.cfg.Extensions.ObjectFormat).Size() * 2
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
			if strings.HasPrefix(name, "pack-") && strings.HasSuffix(name, ".promisor") {
				hex := strings.TrimSuffix(strings.TrimPrefix(name, "pack-"), ".promisor")
				if gitobj.IsHash(hex) && len(hex) == hashLen {
					s.partialClone = true
				}
				continue
			}
			if !strings.HasPrefix(name, "pack-") || !strings.HasSuffix(name, ".idx") {
				continue
			}
			hex := strings.TrimSuffix(strings.TrimPrefix(name, "pack-"), ".idx")
			if !gitobj.IsHash(hex) || len(hex) != hashLen {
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
			mappedSmallBytes += end
		}
		s.packs = append(s.packs, p)
		if p.end < 12 {
			return errors.New("invalid git pack header")
		}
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
	if !usePool {
		var totalPackBytes, unmappedBytes int64
		for _, p := range s.packs {
			totalPackBytes += p.end
			if p.data == nil {
				unmappedBytes += p.end
			}
		}
		if unmappedBytes > 0 {
			blockSize, budgetBytes := int64(packWindowBytes), int64(packWindowBudget)
			if totalPackBytes > largePackThreshold {
				blockSize, budgetBytes = int64(packLargeWindowBytes), int64(packLargeWindowBudget)
			}
			totalWin := int(budgetBytes / blockSize)
			remainingWin := totalWin
			for _, p := range s.packs {
				if p.data != nil || remainingWin < 2 {
					continue
				}
				share := int(min(int64(remainingWin), max(2, int64(float64(totalWin)*(float64(p.end)/float64(unmappedBytes))))))
				fileBlocks := (p.end-1)/blockSize + 1
				if fileBlocks < int64(share) {
					share = int(fileBlocks)
				}
				if share < 2 {
					continue
				}
				p.windows = gitfs.NewPackWindows(p.file, p.end, blockSize, share)
				if p.windows != nil {
					remainingWin -= share
				}
			}
		}
	}
	return nil
}

func (s *objectStorage) closePacks() {
	s.disk.close()
	for _, p := range s.packs {
		p.windows.Close()
		p.index.Close()
		p.file.Close()
	}
	s.packs = nil
}

// windowReader streams from bounded off-heap PackWindows of an objectPack,
// transparently advancing across window boundaries, falling back to ReadAt
// when pw is nil or all shard slots are pinned, and auto-releasing a pinned
// window once its remaining slice drains in bypass mode (pw == nil).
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
	if p.windows != nil && r.pw == p.windows && r.win.Data != nil && off >= r.win.Off && off < r.win.Off+int64(len(r.win.Data)) {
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

func (r *windowReader) unpin() {
	r.win.Release()
	r.slice = nil
	r.pos = 0
}

func (r *windowReader) clear() {
	r.unpin()
	r.pw = nil
	r.fallback = nil
	r.off = 0
	r.end = 0
}

func (r *windowReader) ensure() error {
	if r.pos < len(r.slice) {
		return nil
	}
	r.unpin()
	if r.off >= r.end {
		return io.EOF
	}
	if r.pw == nil {
		return nil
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
		if r.pw == nil && r.pos == len(r.slice) {
			r.unpin()
		}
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
		if r.pw == nil && r.pos == len(r.slice) {
			r.unpin()
		}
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
	if r.off >= r.end {
		return 0, io.EOF
	}
	var b [1]byte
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

// readHeader parses the pack header directly from the pinned window slice when
// enough bytes remain (avoiding ReadByte dispatch), reads a small stack buffer
// in one ReadAt when pw is nil or all slots are pinned, and falls back to
// gitpack.ReadHeader across rare window boundaries.
func (r *windowReader) readHeader(offset int64, hashSize int, limit int64) (gitpack.Header, error) {
	if err := r.ensure(); err != nil {
		return gitpack.Header{}, err
	}
	// Maximum Git pack header length is 10 (size) + 32 (SHA-256 REF base) = 42 bytes.
	if rem := r.slice[r.pos:]; len(rem) >= 48 || (len(rem) > 0 && r.off+int64(len(rem)) == r.end) {
		h, n, err := gitpack.ReadHeaderBytes(rem, offset, hashSize, limit)
		if err != nil {
			return h, err
		}
		r.pos += n
		r.off += int64(n)
		return h, nil
	}
	if r.pos == len(r.slice) {
		var buf [48]byte
		toRead := min(int64(len(buf)), r.end-r.off)
		n, readErr := r.fallback.ReadAt(buf[:toRead], r.off)
		if n == 0 {
			if readErr == nil {
				readErr = io.EOF
			}
			return gitpack.Header{}, readErr
		}
		h, consumed, err := gitpack.ReadHeaderBytes(buf[:n], offset, hashSize, limit)
		if err != nil {
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return gitpack.Header{}, readErr
			}
			return h, err
		}
		r.off += int64(consumed)
		return h, nil
	}
	return gitpack.ReadHeader(r, offset, hashSize, limit)
}

type packInflater struct {
	wr     windowReader
	mapped bytes.Reader
	br     *bufio.Reader
	reader io.ReadCloser
	buffer [32 << 10]byte
}

func (p *packInflater) reset() {
	p.wr.clear()
	p.mapped.Reset(nil)
	if p.br != nil {
		p.br.Reset(nil)
	}
}

func (p *packInflater) seek(pack *objectPack, offset int64) {
	if pack.data != nil {
		p.mapped.Reset(pack.data[offset:pack.end])
		return
	}
	p.wr.reset(pack, offset, pack.end)
}

func (p *packInflater) readHeader(pack *objectPack, offset, limit int64) (gitpack.Header, error) {
	if pack.data != nil {
		data := pack.data[offset:pack.end]
		h, n, err := gitpack.ReadHeaderBytes(data, offset, pack.hashSize, limit)
		if err != nil {
			return h, err
		}
		p.mapped.Reset(data[n:])
		return h, nil
	}
	p.wr.reset(pack, offset, pack.end)
	return p.wr.readHeader(offset, pack.hashSize, limit)
}

func (p *packInflater) dataOffset(pack *objectPack) int64 {
	if pack.data != nil {
		return pack.end - int64(p.mapped.Len())
	}
	return p.wr.off
}

// streamFor returns the zlib input reader for a positioned record. Non-mmapped
// packs wrap windowReader in a pooled 64 KiB *bufio.Reader so klauspost/flate
// uses its specialized huffmanBufioReader. Large (>64 KiB) records switch
// windowReader into bypass mode so they drain any already-pinned window slice,
// immediately unpin it, and stream via 64 KiB preads without polluting PackWindows.
func (p *packInflater) streamFor(pack *objectPack, size int) io.Reader {
	if pack.data != nil {
		return &p.mapped
	}
	if p.br == nil {
		p.br = bufio.NewReaderSize(nil, 64<<10)
	}
	if size > 64<<10 {
		p.wr.pw = nil
		if p.wr.pos >= len(p.wr.slice) {
			p.wr.unpin()
		}
	}
	p.br.Reset(&p.wr)
	return p.br
}

func (p *packInflater) resetZlib(r io.Reader) error {
	if p.reader == nil {
		var err error
		p.reader, err = zlib.NewReader(r)
		return err
	}
	return p.reader.(zlib.Resetter).Reset(r, nil)
}

// inflateReader inflates size bytes starting at the inflater's current offset.
// Small records (<=64 KiB) that plausibly fit in the pinned PackWindow slice
// feed *bytes.Reader directly to klauspost/flate (huffmanBytesReader, zero copy).
// Larger or boundary-crossing records stream through streamFor.
func (p *packInflater) inflateReader(ctx context.Context, pack *objectPack, size int) (string, error) {
	if pack.data == nil && pack.windows != nil && size <= 64<<10 {
		if err := p.wr.ensure(); err == nil {
			rem := p.wr.slice[p.wr.pos:]
			atEnd := len(rem) > 0 && p.wr.off+int64(len(rem)) == p.wr.end
			if atEnd || len(rem) >= max(size/4+64, 128) {
				p.mapped.Reset(rem)
				if err := p.resetZlib(&p.mapped); err == nil {
					raw, readErr := p.readBody(ctx, size, nil)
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
	if err := p.resetZlib(p.streamFor(pack, size)); err != nil {
		return "", err
	}
	raw, err := p.readBody(ctx, size, nil)
	if closeErr := p.reader.Close(); err == nil {
		err = closeErr
	}
	return raw, err
}

// inflateSniffed inflates the leading binarySniffBytes first so non-archive
// binary blobs abort before waiting on largeSem or allocating size bytes.
func (p *packInflater) inflateSniffed(ctx context.Context, pack *objectPack, size int, skip binarySkipPolicy, gate func(int64) error) (string, error) {
	if err := p.resetZlib(p.streamFor(pack, size)); err != nil {
		return "", err
	}
	closed := false
	defer func() {
		if !closed {
			_ = p.reader.Close()
		}
	}()
	sniffTarget := min(size, binarySniffBytes)
	sniff := p.buffer[:sniffTarget]
	got := 0
	for got < sniffTarget {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, rerr := p.reader.Read(sniff[got:])
		got += n
		if rerr != nil {
			if rerr == io.EOF {
				if got < sniffTarget {
					return "", errors.New("git packed object size mismatch")
				}
				break
			}
			return "", rerr
		}
	}
	prefix := sniff[:got]
	if skip.skipBinary(prefix) {
		return "", errSkippedBinary
	}
	if err := gate(int64(size)); err != nil {
		return "", err
	}
	raw, err := p.readBody(ctx, size, prefix)
	closed = true
	if closeErr := p.reader.Close(); err == nil {
		err = closeErr
	}
	return raw, err
}

// Read through EOF to verify zlib's checksum, even when the declared size
// has already been reached. Keep the builder and size accounting local.
func (p *packInflater) readBody(ctx context.Context, size int, prefix []byte) (string, error) {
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

func (p binarySkipPolicy) skipBinary(prefix []byte) bool {
	if bytes.IndexByte(prefix, 0) < 0 {
		return false
	}
	if enc, _ := blutf16.Detect(prefix, false); enc != blutf16.None {
		return false
	}
	return !p.checkArchive || !filesystem.MaybeBuiltinArchive(p.path, unsafe.String(unsafe.SliceData(prefix), len(prefix)))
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
		dataOffset int64
		size       int64
	}
	var chain []link
	var base *storedObject
	var heldWeight int64
	var inflater *packInflater
	defer func() {
		if inflater != nil {
			inflater.reset()
			packInflaters.Put(inflater)
		}
		if heldWeight > 0 {
			s.largeSem.Release(heldWeight)
		}
	}()
	getInflater := func() *packInflater {
		if inflater == nil {
			inflater = packInflaters.Get().(*packInflater)
		}
		return inflater
	}
	gateLarge := func(n int64) error {
		if s.largeSem == nil {
			return nil
		}
		var want int64
		switch {
		case n >= hugeObjectGateBytes:
			want = 2
		case n >= largeObjectGateBytes:
			want = 1
		default:
			return nil
		}
		if heldWeight >= want {
			return nil
		}
		if heldWeight > 0 {
			s.largeSem.Release(heldWeight)
			heldWeight = 0
		}
		if inflater != nil {
			inflater.wr.unpin()
		}
		if err := s.largeSem.Acquire(s.ctx, want); err != nil {
			return err
		}
		heldWeight = want
		return nil
	}
	// work tracks reconstruction cost for GDS cache priority.
	work := float64(0)
	for base == nil {
		if err := s.ctx.Err(); err != nil {
			return nil, err
		}
		if len(chain) > 0 {
			if base = s.cached(id); base != nil {
				// Carry forward bounded base work so active delta-chain checkpoints
				// do not lose GDS priority to one-shot leaf objects.
				work = min(base.work, inflateWork*float64(len(base.raw)))
				break
			}
		}
		if o, ok := s.disk.get(id); ok {
			s.objects.Put(o)
			base = o
			work = inflateWork * float64(len(base.raw))
			break
		}
		if offset < 12 || offset >= p.end {
			return nil, fmt.Errorf("pack object %s: git pack offset out of bounds", id)
		}
		inf := getInflater()
		hdr, err := inf.readHeader(p, offset, s.limit)
		if errors.Is(err, gitpack.ErrLimit) {
			return nil, fmt.Errorf("pack object %s: %w", id, limitf("%s", err))
		}
		if err != nil {
			return nil, fmt.Errorf("pack object %s: %w", id, err)
		}
		if !hdr.Type.IsDelta() {
			isDeltaBase := len(chain) > 0
			sniffBlob := !isDeltaBase && skip.enabled && hdr.Type == gitobj.BlobObject
			if sniffBlob && skip.maxBlobBytes > 0 && hdr.Size > skip.maxBlobBytes {
				return nil, limitf("blob %s size %d exceeds limit %d", id, hdr.Size, skip.maxBlobBytes)
			}
			var raw string
			if sniffBlob && hdr.Size > 64<<10 {
				raw, err = inf.inflateSniffed(s.ctx, p, int(hdr.Size), skip, gateLarge)
				if errors.Is(err, errSkippedBinary) {
					return nil, err
				}
			} else {
				if err = gateLarge(hdr.Size); err != nil {
					return nil, err
				}
				raw, err = inf.inflateReader(s.ctx, p, int(hdr.Size))
			}
			if err != nil {
				return nil, fmt.Errorf("pack object %s: %w", id, err)
			}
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
		dataOff := inf.dataOffset(p)
		if len(chain) == maxDeltaChain {
			return nil, fmt.Errorf("git delta chain for %s exceeds %d links", chain[0].id, maxDeltaChain)
		}
		chain = append(chain, link{id: id, pack: p, dataOffset: dataOff, size: hdr.Size})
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
		if l.dataOffset < 12 || l.dataOffset >= l.pack.end {
			return nil, fmt.Errorf("pack object %s: git pack offset out of bounds", l.id)
		}
		inf := getInflater()
		inf.seek(l.pack, l.dataOffset)
		deltaRaw, err := inf.inflateReader(s.ctx, l.pack, int(l.size))
		if err != nil {
			return nil, fmt.Errorf("pack object %s: %w", l.id, err)
		}
		targetSize, err := versions.TargetSize(deltaRaw, s.limit)
		if errors.Is(err, gitpack.ErrLimit) {
			return nil, fmt.Errorf("delta %s: %w", l.id, limitf("%s", err))
		}
		if err != nil {
			return nil, fmt.Errorf("delta %s: %w", l.id, err)
		}
		// On the final link of a huge blob delta, check maxBlobBytes and sniff
		// only the leading 8 KiB before gating or allocating the full target so
		// multi-MB deltified binaries never allocate their target.
		if i == 0 && skip.enabled && base.kind == gitobj.BlobObject {
			if skip.maxBlobBytes > 0 && int64(targetSize) > skip.maxBlobBytes {
				return nil, limitf("blob %s size %d exceeds limit %d", l.id, targetSize, skip.maxBlobBytes)
			}
			if targetSize >= deltaSniffMinBytes {
				var sniff [binarySniffBytes]byte
				_, n, serr := versions.SniffPrefix(s.ctx, deltaRaw, s.limit, sniff[:])
				if errors.Is(serr, gitpack.ErrLimit) {
					return nil, fmt.Errorf("delta %s: %w", l.id, limitf("%s", serr))
				}
				if serr != nil {
					return nil, fmt.Errorf("delta %s: %w", l.id, serr)
				}
				if skip.skipBinary(sniff[:n]) {
					return nil, errSkippedBinary
				}
			}
		}
		if err := gateLarge(int64(targetSize)); err != nil {
			return nil, err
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
